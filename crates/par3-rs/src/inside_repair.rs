//! Explicit self-repair from an authenticated embedded carrier manifest.

use crate::runtime::{EngineFile as File, MemoryCategory, OpenBudgeted};
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{ContainerKind, ContainerLayout, ContainerLimits};
use crate::Fingerprint;
use crate::carrier::CarrierPlan;
use crate::ingest::IngestedPacket;
use crate::packet::PacketBody;
use crate::runtime::{EngineError, EngineResult};
use crate::session::Par3RepairSession;
use crate::source::{DiskSourceAccess, SourceAccess, SourceId, SourceSnapshot};

/// A known embedded packet layout. Capture it while all packet boundaries are
/// available, then retain it across missing carrier ranges and source changes.
/// Missing packet order or lengths cannot be inferred from a volume filename.
pub struct SelfRepairPlan {
    carrier: CarrierPlan,
    identity: Fingerprint,
    gap: Range<u64>,
    length: u64,
    limits: ContainerLimits,
}

/// A separately installed archive with verified protected bytes and protection.
#[derive(Debug)]
pub struct SelfRepairReport {
    /// Destination explicitly selected by the caller.
    pub path: PathBuf,
    /// Container framing validated after reconstruction.
    pub kind: ContainerKind,
    /// Lost logical blocks reconstructed, counting aliases once.
    pub reconstructed_blocks: u64,
    /// Distinct recovery packets regenerated from verified source blocks.
    pub recovery_packets: usize,
    /// Whether the original carrier bytes were restored or explicitly replaced.
    pub restoration: crate::carrier::CarrierRestoration,
}

/// The unused gap a replacement may always leave.
const MAX_GAP_SLACK: u64 = 1 << 30;

/// Whether an archive with `protected` bytes outside its packet gap may be
/// written with `slack` bytes of that gap unused. The gap's length is only
/// declared, and it sets the length of the file written.
fn slack_allowed(slack: u64, protected: u64) -> bool {
    slack <= protected.max(MAX_GAP_SLACK)
}

impl SelfRepairPlan {
    /// Capture all authenticated packets in their original carrier order.
    /// The session supplies the authenticated File layout. Only a single-file,
    /// single-gap, Cauchy insertion layout is accepted. Archive framing is checked
    /// after protected data reconstruction, so damaged headers can be repaired.
    pub fn capture(
        session: &mut Par3RepairSession,
        packets: &[IngestedPacket],
        limits: ContainerLimits,
    ) -> EngineResult<Self> {
        Self::build(session, limits, |session, gap| {
            if packets.iter().any(|packet| {
                packet.input_set_id() != session.set.as_ref().expect("resolved set").input_set_id()
            }) {
                return Err(EngineError::InvalidState(
                    "embedded packets belong to another set",
                ));
            }
            CarrierPlan::capture_range(packets, gap, &session.options)
        })
    }

    /// Explicitly replace an unknown packet order within the authenticated gap.
    /// Preserve all available authenticated packets and add the requested recovery
    /// indices. Unused unprotected capacity reads as zeros and is not written.
    /// The gap and protected layout never move; requests which do not fit are
    /// refused before execution, and so is a gap that would leave more unused
    /// than the larger of 1 GiB and the archive's protected bytes.
    /// This cannot recover missing essential metadata or claim byte-exact repair.
    pub fn replacement(
        session: &mut Par3RepairSession,
        matrix: Fingerprint,
        indices: &[u64],
        limits: ContainerLimits,
    ) -> EngineResult<Self> {
        Self::build(session, limits, |session, _| {
            CarrierPlan::replacement_preserving(session, matrix, indices)
        })
    }

    fn build(
        session: &mut Par3RepairSession,
        limits: ContainerLimits,
        carrier: impl FnOnce(&mut Par3RepairSession, Range<u64>) -> EngineResult<CarrierPlan>,
    ) -> EngineResult<Self> {
        let layout = session
            .layout()?
            .ok_or(EngineError::InvalidState("incomplete embedded metadata"))?;
        let set = session.set.as_ref().expect("resolved set");
        if layout.files.len() != 1
            || set
                .matrix_packets()
                .iter()
                .any(|packet| !matches!(packet.body(), PacketBody::CauchyMatrix(_)))
        {
            return Err(EngineError::Unsupported(
                "embedded single-file Cauchy layout",
            ));
        }
        let file = &layout.files[0];
        let mut gaps = (0..file.extents.len())
            .filter(|index| file.extents.is_unprotected(*index))
            .filter_map(|index| file.extents.range(index));
        let gap = gaps.next().ok_or(EngineError::InvalidState(
            "embedded layout has no packet gap",
        ))?;
        if gaps.next().is_some() || gap.start == 0 || gap.end > file.len {
            return Err(EngineError::Unsupported("ambiguous embedded packet gaps"));
        }
        let carrier = carrier(session, gap.clone())?;
        if carrier.output_bytes() > gap.end - gap.start {
            return Err(EngineError::resource_limit(
                "replacement exceeds authenticated packet gap",
            ));
        }
        if !slack_allowed(
            gap.end - gap.start - carrier.output_bytes(),
            file.len - (gap.end - gap.start),
        ) {
            return Err(EngineError::resource_limit(
                "embedded packet gap far exceeds its carrier",
            ));
        }
        Ok(Self {
            carrier,
            identity: layout.identity,
            gap,
            length: file.len,
            limits,
        })
    }

    /// Full staged archive bytes required before installation.
    pub fn output_bytes(&self) -> u64 {
        self.length
    }

    /// Exact restoration or an explicitly requested replacement.
    pub fn restoration(&self) -> crate::carrier::CarrierRestoration {
        self.carrier.restoration()
    }

    /// Auxiliary carrier and equation scratch, excluding the staged archive.
    pub fn scratch_bytes(&self, block_size: u64) -> EngineResult<u64> {
        self.carrier
            .scratch_bytes(block_size)?
            .checked_add(self.carrier.output_bytes())
            .ok_or(EngineError::resource_limit("self-repair scratch size"))
    }

    /// Restore to an absent destination, preserving the authenticated original
    /// packet bytes. The source remains read-only. An unknown original packet
    /// layout must be handled as an explicitly requested replacement carrier.
    ///
    /// On Unix the output is staged readable by its owner only and takes the
    /// permission bits of the damaged archive when that is a local file; it
    /// stays owner-only on a filesystem that refuses the change.
    pub fn execute(
        &self,
        session: &mut Par3RepairSession,
        destination: &Path,
        scratch_directory: &Path,
    ) -> EngineResult<SelfRepairReport> {
        let _progress = session.options.stage(crate::runtime::Stage::Container)?;
        let layout = session
            .layout()?
            .ok_or(EngineError::InvalidState("incomplete embedded metadata"))?;
        if layout.identity != self.identity {
            return Err(EngineError::InvalidState("self-repair layout changed"));
        }
        match std::fs::symlink_metadata(destination) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "self-repair output exists",
                )
                .into());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let options = session.options.clone();
        options.validate()?;
        let size = options.stripe_bytes.min(64 << 10);
        let _buffer = options
            .memory
            .reserve_as(MemoryCategory::OutputStaging, size + 4096)?;
        let mut buffer = vec![0; size];
        let mode = session
            .bindings
            .get(&layout.files[0].path)
            .and_then(|&source| {
                crate::session_repair::original_mode(session.access.as_ref(), source)
            });
        let staging =
            crate::session_repair::ScratchFile::replacement(destination, &options, mode.is_some())?;
        let temporary = staging.path().to_owned();
        // Reserve a unique scratch name; installation remains exclusive if
        // another caller independently creates the derived carrier path.
        let scratch_marker = crate::session_repair::ScratchFile::new(
            &scratch_directory.join("self-repair"),
            &options,
        )?;
        let carrier_output = scratch_marker.path().with_extension("carrier");
        let mut carrier_installed = false;
        let result = (|| {
            // The carrier is written into this same temporary below.
            let reconstructed_blocks = crate::session_repair::stage_embedded(session, &temporary)?;
            let mut disk = DiskSourceAccess::with_options(options.clone());
            disk.insert(SourceId(0), temporary.clone());
            let disk = Arc::new(disk);
            let mut verified = Par3RepairSession::new(
                session.set.as_ref().expect("set").input_set_id(),
                disk.clone(),
                options.clone(),
            )?;
            // Recovery packets may be preserved after reauthentication. Data
            // regeneration consumes only the newly verified archive.
            for packet in session.input.packets().filter(|packet| {
                packet.metadata().is_some()
                    || packet.payload().is_some_and(|payload| {
                        matches!(payload.kind(), crate::ingest::PayloadKind::Recovery { .. })
                    })
            }) {
                verified.merge(packet.clone())?;
            }
            verified.bind_file(&layout.files[0].path, SourceId(0))?;
            if !verified.assess()?.files[0].complete {
                return Err(EngineError::InvalidState(
                    "rebuilt embedded data is incomplete",
                ));
            }
            let prefix = Prefix {
                access: disk.as_ref(),
                length: self.gap.start,
            };
            let container = ContainerLayout::inspect(&prefix, SourceId(0), &options, &self.limits)?;
            let footer = container.footer();
            if self.length - self.gap.end != footer.end - footer.start {
                return Err(EngineError::Unsupported(
                    "embedded footer duplication length",
                ));
            }
            let report = self
                .carrier
                .execute(&mut verified, &carrier_output, scratch_directory)?;
            carrier_installed = true;
            let mut carrier = File::open(&carrier_output, &options)?;
            let mut reopen = OpenOptions::new();
            reopen.read(true).write(true);
            // The staged archive is a regular file this repair created at
            // the name; a symlink there now fails the open instead of taking
            // the carrier.
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            std::os::unix::fs::OpenOptionsExt::custom_flags(&mut reopen, libc::O_NOFOLLOW);
            let mut output = reopen.open_budgeted(&temporary, &options)?;
            output.seek(SeekFrom::Start(self.gap.start))?;
            let mut remaining = self.carrier.output_bytes();
            while remaining != 0 {
                options.cancel.check()?;
                let take = remaining.min(size as u64) as usize;
                carrier.read_exact(&mut buffer[..take])?;
                output.write_all(&buffer[..take])?;
                remaining -= take as u64;
            }
            // What the carrier leaves of the gap is explicit unprotected
            // slack. The archive was staged at its full length and nothing
            // writes there, so it already reads as zeros.
            output.flush()?;
            crate::session_repair::finish_mode(&output, mode);
            drop(output);
            // Writing the carrier changes the disk generation; verify the
            // installed candidate again against the protected layout and footer.
            let proof = crate::evidence::verify_source(
                layout.clone(),
                0,
                disk.as_ref(),
                SourceId(0),
                &options,
            )?;
            if !proof.protected_complete() {
                return Err(EngineError::InvalidState(
                    "self-repair final verification failed",
                ));
            }
            let mut at = 0;
            let mut duplicate = [0u8; 4096];
            while at < footer.end - footer.start {
                options.cancel.check()?;
                let take =
                    (footer.end - footer.start - at).min(size.min(duplicate.len()) as u64) as usize;
                crate::source::read_exact_at(
                    &options.diagnostics,
                    disk.as_ref(),
                    SourceId(0),
                    footer.start + at,
                    &mut buffer[..take],
                )?;
                crate::source::read_exact_at(
                    &options.diagnostics,
                    disk.as_ref(),
                    SourceId(0),
                    self.gap.end + at,
                    &mut duplicate[..take],
                )?;
                if buffer[..take] != duplicate[..take] {
                    return Err(EngineError::Unsupported(
                        "embedded ZIP footer differs from original",
                    ));
                }
                at += take as u64;
            }
            options.cancel.check()?;
            std::fs::hard_link(&temporary, destination)?;
            Ok(SelfRepairReport {
                path: destination.to_owned(),
                kind: container.kind(),
                reconstructed_blocks,
                recovery_packets: report.recovery_packets,
                restoration: report.restoration,
            })
        })();
        if carrier_installed {
            let _ = std::fs::remove_file(&carrier_output);
        }
        result
    }
}

struct Prefix<'a> {
    access: &'a dyn SourceAccess,
    length: u64,
}
impl SourceAccess for Prefix<'_> {
    fn snapshot(&self, source: SourceId) -> io::Result<Option<SourceSnapshot>> {
        Ok(self
            .access
            .snapshot(source)?
            .map(|snapshot| SourceSnapshot {
                len: snapshot.len.min(self.length),
                ..snapshot
            }))
    }
    fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let take = self.length.saturating_sub(offset).min(out.len() as u64) as usize;
        if take == 0 {
            return Ok(0);
        }
        self.access.read_at(source, offset, &mut out[..take])
    }
    fn next_available(&self, source: SourceId, offset: u64) -> io::Result<Option<Range<u64>>> {
        Ok(self
            .access
            .next_available(source, offset)?
            .and_then(|range| {
                let end = range.end.min(self.length);
                (range.start < end).then_some(range.start..end)
            }))
    }
    /// A window onto the start of the wrapped source reads as that source does.
    fn positioned_reads(&self, source: SourceId) -> bool {
        self.access.positioned_reads(source)
    }
    fn advise(&self, source: SourceId, offset: u64, len: u64) -> io::Result<bool> {
        let take = self.length.saturating_sub(offset).min(len);
        if take == 0 {
            return Ok(false);
        }
        self.access.advise(source, offset, take)
    }
    /// A pin of the wrapped source would drop the window.
    fn pin(
        &self,
        _source: SourceId,
        _options: &crate::runtime::ExecutionOptions,
    ) -> io::Result<Option<std::sync::Arc<dyn SourceAccess>>> {
        Ok(None)
    }
    fn open_sequential(&self, _source: SourceId) -> io::Result<Option<Box<dyn io::Read + Send>>> {
        Ok(None)
    }
    /// The wrapped file is longer than the window, so it is no clone source.
    fn open_file(&self, _source: SourceId) -> io::Result<Option<crate::source::SourceFile>> {
        Ok(None)
    }
    fn mount_kind(&self, source: SourceId) -> crate::mount::MountKind {
        self.access.mount_kind(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unused_gap_is_bounded_by_the_archive() {
        assert!(slack_allowed(0, 0));
        assert!(slack_allowed(MAX_GAP_SLACK, 10));
        assert!(!slack_allowed(MAX_GAP_SLACK + 1, 10));
        assert!(slack_allowed(5 * MAX_GAP_SLACK, 5 * MAX_GAP_SLACK));
        assert!(!slack_allowed(u64::MAX, 5 * MAX_GAP_SLACK));
    }

    /// The repaired archive is as private, or as readable, as the damaged one,
    /// whatever the umask gives a new file. One from memory has no mode to
    /// give and gets that of a new file.
    #[cfg(unix)]
    #[test]
    fn self_repair_keeps_the_mode_of_the_archive() {
        use crate::ingest::{PacketScanner, ScanEvent};
        use crate::source::MemorySourceAccess;
        use crate::test_reference::{TempTree, inside_zip};
        use std::os::unix::fs::PermissionsExt;

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let pristine = inside_zip();
        let options = crate::runtime::ExecutionOptions::default();
        let mut clean = MemorySourceAccess::default();
        clean.insert(SourceId(1), 1, pristine.clone().into());
        let mut scanner = PacketScanner::new(
            Arc::new(clean),
            SourceId(1),
            options.clone(),
            crate::ScanLimits::default(),
        )
        .unwrap();
        let mut packets = Vec::new();
        while let ScanEvent::Packet(packet) = scanner.poll().unwrap() {
            packets.push(packet);
        }
        // Protected archive data only; every packet stays as it was written.
        let mut damaged = pristine.clone();
        damaged[100] ^= 0x80;
        for given in [Some(0o600), Some(0o640), Some(0o664), Some(0o4755), None] {
            let tree = TempTree::new(&format!("self-repair-mode-{given:?}"));
            tree.mkdir("scratch");
            let access: Arc<dyn SourceAccess> = if let Some(bits) = given {
                let source = tree.write("damaged.zip", &damaged);
                std::fs::set_permissions(&source, std::fs::Permissions::from_mode(bits)).unwrap();
                let mut access = DiskSourceAccess::with_options(options.clone());
                access.insert(SourceId(2), source);
                Arc::new(access)
            } else {
                let mut access = MemorySourceAccess::default();
                access.insert(SourceId(2), 1, damaged.clone().into());
                Arc::new(access)
            };
            let mut session =
                Par3RepairSession::new(packets[0].input_set_id(), access, options.clone()).unwrap();
            for packet in &packets {
                session.merge(packet.clone()).unwrap();
            }
            let plan = SelfRepairPlan::capture(&mut session, &packets, ContainerLimits::default())
                .unwrap();
            let name = session.layout().unwrap().unwrap().files()[0].path.clone();
            session.bind_file(&name, SourceId(2)).unwrap();
            let output = tree.path().join("repaired.zip");
            let report = plan
                .execute(&mut session, &output, &tree.path().join("scratch"))
                .unwrap();
            assert_ne!(report.reconstructed_blocks, 0);
            assert_eq!(std::fs::read(&output).unwrap(), pristine);
            let expected =
                given.map_or_else(|| mode(&tree.write("new-file", b"")), |bits| bits & 0o777);
            assert_eq!(mode(&output), expected, "{given:?}");
        }
    }
}
