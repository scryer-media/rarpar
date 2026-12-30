//! High-level PAR2 verifier/repairer.
//!
//! This module mirrors the repairer shape used by traditional PAR2 tools:
//! load packets, build source blocks, scan job-local files for usable blocks,
//! stage/copy known-good blocks, run RS reconstruction for the missing blocks,
//! and verify repaired output before installing it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt as _;
#[cfg(windows)]
use std::os::windows::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use crate::DiskFileAccess;
use crate::checksum::{self, Crc32Hasher, Md5State};
use crate::disk::{RepairRoot, RepairStaging};
use crate::error::{Par2Error, Result};
use crate::evidence::FileStatFingerprint;
use crate::md5_simd;
use crate::packet::budget::packet_retained_bytes;
use crate::packet::{
    Packet, PacketScanBudget, PacketScanLimits, PacketSink, scan_packets_from_path_bounded,
};
use crate::par2_set::{FileDescription, PacketAdmission, Par2FileSet, Par2FileSetBuilder};
use crate::path::is_generated_par2_artifact_name;
use crate::rebuilt_check::{RebuiltSliceMismatch, RebuiltSlices};
use crate::repair::{
    RepairOptions, default_repair_memory_limit, execute_repair_checked,
    plan_repair_with_memory_limit, repair_matrix_resource_limit_reason,
};

/// What the in-memory check of a repair's rebuilt slices found.
type RebuiltCheck = std::result::Result<RebuiltSlices, RebuiltSliceMismatch>;
use crate::types::{
    CancellationToken, FileId, MAX_SLICES_PER_FILE, ProgressCallback, RecoverySetId, SliceChecksum,
};
use crate::verify::{
    self, FileAccess, FileStatus, FileVerification, Repairability, VerificationResult,
};
use rayon::prelude::*;
use thiserror::Error;
use tracing::{debug, warn};

mod gap_oracle;
use gap_oracle::{GapOracleConfig, GapStop};

const ZERO_PAD_CHUNK: [u8; 8192] = [0u8; 8192];
const SCANNER_MD5_BATCH_MEMORY_BYTES: usize = 4 * 1024 * 1024;
const SCANNER_IO_TARGET_BYTES: usize = 4 * 1024 * 1024;
const SCANNER_MMAP_FALLBACK_SLICE_BYTES: usize = 8 * 1024 * 1024;
/// Scan progress between cancellation polls: byte steps on a rolling walk,
/// and bytes hashed inside one window's CRC.
///
/// Coarse on purpose: the poll is an atomic load, and one per byte step would
/// sit inside the CRC slide. At 1 MiB a cancel is observed within roughly a
/// millisecond of scanning work, while the check itself is one predictable
/// compare per step.
const SCANNER_CANCEL_CHECK_BYTES: usize = 1024 * 1024;
const SCANNER_PARALLEL_SEGMENT_TARGET_BYTES: usize = 8 * 1024 * 1024;
const ORDERED_SCAN_SERIAL_ENV: &str = "RARPAR_PAR2_SERIAL_SCAN";
const ORDERED_SCAN_PARALLEL_ENV: &str = "RARPAR_PAR2_PARALLEL_SCAN";
const CANONICAL_COMPLETE_HASH_SKIP_BYTES: u64 = 1024 * 1024;
const ORDERED_SCAN_DEFAULT_SKIP_LEEWAY: u64 = 64;
const SCANNER_SLOW_WARN_STEPS: u64 = 5_000_000;
const SCANNER_SLOW_WARN_DURATION: Duration = Duration::from_secs(5);

/// Bytes mapped at once when the target cannot map the whole file.
const MAP_WINDOW_BYTES: u64 = 256 << 20;
/// A window starts at a multiple of this, which every page size divides.
const MAP_WINDOW_ALIGN: u64 = 64 << 10;

/// Read-only view over a file, used by the block scanner: one window
/// `[base, base + len)` of the file, moved forward as the scan asks for later
/// bytes.
///
/// A file the target can map in one piece is mapped whole, once, so on a
/// 64-bit target the window is always the whole file and never moves. On a
/// narrower target a larger file is mapped `window` bytes at a time.
///
/// On wasm targets, where `mmap` does not exist under wasip1, the whole file
/// is read into an owned `Vec<u8>` instead; its window is the whole file.
///
/// A window is shared, so a reader can keep the bytes of a window it was
/// handed while the file moves on to the next one.
struct MappedFile {
    inner: Arc<MapBytes>,
    /// File position of the window's first byte.
    base: u64,
    /// File length.
    len: u64,
    /// Bytes a window spans: the file length when the file is mapped whole.
    window: u64,
    /// The handle later windows are mapped from; `None` when the file is
    /// mapped whole.
    #[cfg(not(target_family = "wasm"))]
    file: Option<File>,
}

#[cfg(not(target_family = "wasm"))]
type MapBytes = memmap2::Mmap;
#[cfg(target_family = "wasm")]
type MapBytes = Vec<u8>;

/// Bytes each window of a `len`-byte file spans, for a caller whose largest
/// single request is `largest` bytes. `forced` sets the window size instead
/// of the target's limit.
fn map_window_bytes(len: u64, largest: usize, forced: Option<u64>) -> u64 {
    let window = match forced {
        Some(window) => window,
        None if len <= isize::MAX as u64 => return len,
        None => MAP_WINDOW_BYTES,
    };
    // A window starts up to one alignment below the first byte asked for.
    window.max((largest as u64).saturating_add(MAP_WINDOW_ALIGN))
}

impl MappedFile {
    /// Map the `len`-byte file `file` for a caller whose largest single
    /// request is `largest` bytes. `forced` sets the window size; see
    /// [`map_window_bytes`].
    #[cfg(not(target_family = "wasm"))]
    fn open(file: &File, len: u64, largest: usize, forced: Option<u64>) -> io::Result<Self> {
        let window = map_window_bytes(len, largest, forced);
        if window >= len {
            // SAFETY: the scanner only reads through the returned slice and
            // drops the map before the file is truncated or rewritten.
            let inner = unsafe { memmap2::MmapOptions::new().map(file)? };
            return Ok(Self {
                inner: Arc::new(inner),
                base: 0,
                len,
                window: len,
                file: None,
            });
        }
        let file = file.try_clone()?;
        let inner = Self::map_window(&file, 0, len.min(window))?;
        Ok(Self {
            inner: Arc::new(inner),
            base: 0,
            len,
            window,
            file: Some(file),
        })
    }

    /// wasip1 has no `mmap`; buffer the whole file into memory instead. The
    /// scanner treats the result as an immutable `&[u8]`, so behaviour matches
    /// the native mmap path (only the backing storage differs).
    #[cfg(target_family = "wasm")]
    fn open(file: &File, len: u64, largest: usize, forced: Option<u64>) -> io::Result<Self> {
        if map_window_bytes(len, largest, forced) < len {
            return Err(too_large_to_map());
        }
        let mut inner = Vec::new();
        // Clone the handle so this read does not disturb any cursor the caller
        // holds, mirroring mmap's independence from the file position.
        (&mut &*file).read_to_end(&mut inner)?;
        Ok(Self {
            inner: Arc::new(inner),
            base: 0,
            len,
            window: len,
        })
    }

    #[cfg(not(target_family = "wasm"))]
    fn map_window(file: &File, base: u64, len: u64) -> io::Result<memmap2::Mmap> {
        let len = usize::try_from(len).map_err(|_| too_large_to_map())?;
        // SAFETY: as in `open`; the window lies inside the file.
        unsafe { memmap2::MmapOptions::new().offset(base).len(len).map(file) }
    }

    /// File position of the window's first byte.
    #[inline]
    fn base(&self) -> u64 {
        self.base
    }

    /// The window's bytes.
    #[inline]
    fn bytes(&self) -> &[u8] {
        &self.inner
    }

    /// Make the window hold file bytes `[pos, pos + need)`, mapping a new
    /// window that starts at the alignment boundary at or below `pos` when the
    /// current one does not.
    #[inline]
    fn ensure(&mut self, pos: u64, need: usize) -> io::Result<()> {
        let end = pos.checked_add(need as u64).filter(|end| *end <= self.len);
        let Some(end) = end else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "mapped range is past the end of the file",
            ));
        };
        if pos >= self.base && end <= self.base + self.inner.len() as u64 {
            return Ok(());
        }
        self.remap(pos, need)
    }

    #[cold]
    fn remap(&mut self, pos: u64, need: usize) -> io::Result<()> {
        if need as u64 > self.window {
            return Err(too_large_to_map());
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some(file) = &self.file {
            let base = pos / MAP_WINDOW_ALIGN * MAP_WINDOW_ALIGN;
            let span = self.window.max(pos - base + need as u64);
            let end = self.len.min(base.saturating_add(span));
            self.inner = Arc::new(Self::map_window(file, base, end - base)?);
            self.base = base;
            return Ok(());
        }
        #[cfg(target_family = "wasm")]
        let _ = pos;
        // The whole file is mapped, and `ensure` checked the range is in it.
        unreachable!("a whole-file mapping holds every range of the file")
    }

    /// A window holding at least `[pos, pos + need)`, and the file position
    /// of its first byte. The window stays readable after the file moves on.
    fn shared(&mut self, pos: u64, need: usize) -> io::Result<(Arc<MapBytes>, u64)> {
        self.ensure(pos, need)?;
        Ok((Arc::clone(&self.inner), self.base))
    }

    /// The file's bytes from `pos` to the end of a window holding at least
    /// `[pos, pos + need)`.
    fn range(&mut self, pos: u64, need: usize) -> io::Result<&[u8]> {
        self.ensure(pos, need)?;
        Ok(&self.inner[(pos - self.base) as usize..])
    }
}

fn too_large_to_map() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "file is too large to map on this target",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Par2RepairStatus {
    Verified,
    RepairPossible,
    Repaired,
    Insufficient,
    ResourceLimited,
}

#[derive(Debug, Clone, Default)]
pub struct PacketDiagnostics {
    pub packets_loaded: u32,
    pub corrupt_packets: u32,
    pub duplicate_packets: u32,
    pub discarded_recovery_blocks: u32,
    pub inconsistent_packets: u32,
    pub conflicting_packets: u32,
}

#[derive(Debug, Clone, Default)]
// A pass learns to report more about itself over time; a new counter should
// not cost every consumer a major version.
#[non_exhaustive]
pub struct ScanDiagnostics {
    pub files_scanned: u32,
    pub bytes_scanned: u64,
    pub blocks_found: u32,
    pub duplicate_blocks: u32,
    pub files_skipped: u32,
    /// Candidates the deferred short-block relocation search re-read. Zero is
    /// the healthy shape: it means the merged scan state already placed every
    /// short block, so nothing had to be hunted for.
    pub short_relocation_candidates_scanned: u32,
    /// Candidates the relocation search declined to re-read because the merged
    /// scan state already accounts for every byte of them.
    pub short_relocation_candidates_skipped: u32,
    /// Rolling windows the relocation search stepped, summed over candidates.
    /// This is the counter that makes an exhaustive relocation search visible;
    /// the ordinary per-file scan counters never see its work.
    pub short_relocation_windows_stepped: u64,
    /// Bytes the relocation search re-read from candidate files.
    pub short_relocation_bytes_read: u64,
    /// Short blocks the relocation search matched and placed. A block whose
    /// held location the search may not displace is skipped before the match
    /// check, so a match counted here is never a futile offer.
    pub short_relocation_blocks_placed: u32,
    /// True when this pass installed a prior pass's scan instead of running
    /// its own. Every counter above then describes that earlier scan, and this
    /// pass read no source bytes to analyse the set.
    pub carried: bool,
    /// Source slices this pass declined to read because evidence had already
    /// located them and the file still matched the stat fingerprint that
    /// evidence was admitted against. Zero unless the host opted in with
    /// [`crate::Par2RepairSessionOptions::trust_seeded_evidence_for_scan`], or
    /// supplied a carry built from its own verification
    /// ([`ScanCarry::from_verification`]), where every located slice is one
    /// this crate never read.
    pub slices_settled_by_evidence: u32,
    /// Source bytes covered by [`Self::slices_settled_by_evidence`], and
    /// therefore neither read nor hashed. [`Self::bytes_scanned`] excludes
    /// them, so an outcome reached without reading its sources in full is
    /// distinguishable from one that was: this counter is non-zero.
    pub bytes_skipped_by_evidence: u64,
}

/// How a pass treated the scan state it was handed.
///
/// A host that wants to know whether a repair cost one scan or two reads three
/// fields together: `carry_applied` says this pass installed carried state
/// instead of scanning, `carry_retried_fresh` says a second pass ran from a
/// real scan anyway, and `carry_consumed_for_repair` says the mutation itself
/// ran on the carried analysis. `carry_applied && carry_consumed_for_repair &&
/// !carry_retried_fresh` is the single-scan shape; the accompanying
/// [`ScanDiagnostics::carried`] flag says the same thing about the scan
/// counters in the same outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CarryDiagnostics {
    pub carry_attempted: bool,
    pub carry_applied: bool,
    pub carry_retried_fresh: bool,
    pub carry_retry_reason: Option<CarryRetryReason>,
    /// The mutating repair ran on the carried analysis, with no second scan.
    /// Set only after every source the repair would read was re-stat'd
    /// immediately before mutation and still matched the fingerprint the
    /// carried scan captured.
    pub carry_consumed_for_repair: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// New reasons are diagnostic detail, not a contract change for matchers.
#[non_exhaustive]
pub enum CarryRetryReason {
    TerminalStatus(Par2RepairStatus),
    RepairRequested,
    PostRepairVerificationFailed,
    /// A source the repair would have read no longer matches the stat
    /// fingerprint the carried scan captured for it — it changed, was
    /// replaced, or is gone. Also reported when validated reads found the
    /// bytes themselves changed under a fingerprint that did not move.
    RepairInputChanged,
    /// A source the repair would have read carries no fingerprint the carry
    /// can be checked against — an access-backed source, whose validity is a
    /// property of the serving handle rather than of the filesystem.
    RepairInputNotFingerprinted,
}

/// Scan state carried from an analyze pass to a later execute pass over the
/// same set, letting later scheduling avoid re-scanning every source file.
/// Application re-stats every file the scan observed (including recording
/// nonexistence) and refuses on visible drift.
///
/// A repair consumes an applied carry only after a second, narrower check
/// immediately before it mutates anything: every source the repair will read
/// must still match the fingerprint the scan captured for it. That repair then
/// reads through the validated path, so a change too subtle for `stat` is
/// still caught on the bytes rather than written into the output.
///
/// Every carried result that does *not* mutate stays speculative and is
/// re-established from a fresh content scan before it is reported.
///
/// A carry never discovers source files that appeared after the analyze
/// pass — callers that allow drop-ins between passes should not supply one.
///
/// A carry can also come from outside this crate:
/// [`ScanCarry::from_verification`] turns a host's own verification pass into
/// one, so a host that already read the payload does not pay for the
/// repairer's scan to read it again. Both origins meet the same gates — the
/// set match, the per-path stat snapshot, the pre-mutation re-stat of every
/// repair input, and the validated read during repair — and nothing
/// downstream can tell them apart.
#[derive(Debug)]
pub struct ScanCarry {
    /// Identity of the set this carry describes. Checked before the carried
    /// files and blocks are installed, because those vectors are swapped in
    /// wholesale: their `first_block` offsets, expected lengths and slice
    /// checksums are only meaningful for the set they were laid out from.
    /// File IDs alone nearly settle this (a `FileId` hashes the file's first
    /// 16 KiB, length and name), but they say nothing about the slice size
    /// that turns a local slice index into a byte offset.
    recovery_set_id: RecoverySetId,
    slice_size: u64,
    set_file_ids: Vec<FileId>,
    snapshot: Vec<CarriedFileStat>,
    files: Vec<SourceFileEntry>,
    blocks: Vec<SourceBlock>,
    diagnostics: ScanDiagnostics,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CarriedFileStat {
    path: PathBuf,
    /// The stat fingerprint when the path existed as a regular file, and
    /// `None` when it did not. Recording nonexistence is load-bearing: a file
    /// that appears between two passes is drift just as much as one that
    /// changes.
    state: Option<FileStatFingerprint>,
}

/// Fingerprint `path` as the carry gate sees it.
///
/// Symlinks are not followed and only regular files fingerprint, so a path
/// that becomes a directory, a symlink, or a device reads as absent rather
/// than as an unchanged file. What the fingerprint covers — length, mtime,
/// and on Unix device and inode — is what `stat` can prove; a same-length
/// rewrite that also restores the original mtime in place is invisible to it,
/// which is why the repair that consumes a carry re-checks the bytes
/// themselves against their slice checksums as it reads them.
fn stat_for_carry(path: &Path) -> CarriedFileStat {
    CarriedFileStat {
        path: path.to_path_buf(),
        state: stat_fingerprint(path),
    }
}

/// Fingerprint `path` as every stat gate in this crate compares it: symlinks
/// are not followed and only regular files fingerprint, so a path that became
/// a directory, a symlink or a device reads as absent rather than unchanged.
///
/// This is a one-line forward to [`FileStatFingerprint::capture_path`], the
/// public capture a host uses when it builds a carry from its own verification
/// ([`ScanCarry::from_verification`]). Having exactly one implementation is the
/// point: a host-captured fingerprint and the gate that re-checks it must
/// agree about what "the same file" means, and two copies of this rule would
/// eventually stop agreeing.
pub(crate) fn stat_fingerprint(path: &Path) -> Option<FileStatFingerprint> {
    FileStatFingerprint::capture_path(path)
}

/// Why a host's verification could not be turned into a [`ScanCarry`].
///
/// Every variant names a disagreement between the attestation and the set it
/// claims to describe, not a property of the files on disk. They are caller
/// bugs — a mismatched set, an attestation that contradicts itself — and are
/// reported rather than absorbed, because a carry built from an attestation
/// this crate could not make sense of is exactly the thing that must never
/// reach a repair.
#[derive(Debug, Error)]
// New ways for an attestation to be inconsistent are detail, not a contract
// change for matchers.
#[non_exhaustive]
pub enum ExternalCarryError {
    /// The verification covers a file the set does not describe.
    #[error("verification names file {file_id}, which is not in the recovery set")]
    UnknownFile { file_id: FileId },
    /// Two entries in the verification claim the same file.
    #[error("verification names file {file_id} more than once")]
    DuplicateFile { file_id: FileId },
    /// A recoverable file in the set has no entry in the verification. A carry
    /// must describe the whole set: what it does not mention would otherwise
    /// be silently taken as unrecoverable.
    #[error("verification does not cover recovery-set file {file_id}")]
    UncoveredFile { file_id: FileId },
    /// The per-slice validity vector is not the length the set's slice layout
    /// requires for that file.
    #[error(
        "file {file_id} has {expected} slices in the set but the verification supplied {supplied}"
    )]
    SliceCountMismatch {
        file_id: FileId,
        expected: usize,
        supplied: usize,
    },
    /// `missing_slice_count` disagrees with the count of invalid slices, or a
    /// `Damaged(n)` status disagrees with either.
    #[error(
        "file {file_id} declares {declared} damaged slices but its validity vector shows {actual}"
    )]
    DamagedCountMismatch {
        file_id: FileId,
        declared: u32,
        actual: u32,
    },
    /// A file claimed `Complete` whose validity vector is not all-valid.
    #[error("file {file_id} is reported complete but its validity vector has invalid slices")]
    IncompleteCompleteFile { file_id: FileId },
    /// A file claimed `Missing` for which a stat fingerprint was supplied, or
    /// whose validity vector claims a valid slice. A missing file has neither.
    #[error("file {file_id} is reported missing but the verification also claims content for it")]
    MissingFileWithContent { file_id: FileId },
    /// A file that is not `Missing` but carries no stat fingerprint. Without
    /// one there is nothing for the carry gate to re-check, so the carry would
    /// be refused at repair time anyway; refusing to build it says so up front.
    #[error("file {file_id} is present in the verification but carries no stat fingerprint")]
    UnfingerprintedFile { file_id: FileId },
    /// A `Renamed` status. A carry built from a host verification describes
    /// files at their canonical paths only (see [`ScanCarry::from_verification`]).
    #[error(
        "file {file_id} is reported at a non-canonical path, which an external carry cannot describe"
    )]
    RelocatedFile { file_id: FileId },
    /// The set could not be laid out into source files and blocks at all.
    #[error("PAR2 set cannot be laid out for a carry: {0}")]
    Set(#[from] Par2Error),
}

impl ScanCarry {
    /// Build a carry from a verification pass this crate did not run.
    ///
    /// # What this is for
    ///
    /// A host that verifies a set itself — a full strict read through
    /// [`crate::verify`] — and then decides to repair would otherwise watch
    /// [`Par2Repairer`] scan and hash the very bytes it just read. Handing the
    /// repairer a carry built from that verification skips the repairer's
    /// scan: the payload is read once, by the host, and the repair proceeds on
    /// what the host found.
    ///
    /// # The trust contract
    ///
    /// The caller attests that it read the bytes it claims: that
    /// `verification`'s per-slice validity is what a real read of each file
    /// produced, and that each `fingerprints` entry was captured
    /// ([`FileStatFingerprint::capture_path`]) at the moment of that read. This
    /// crate cannot check the first claim — that is what "attest" means — and
    /// it does not try to.
    ///
    /// What it does instead is refuse to let a false attestation reach the
    /// output, through the same three gates a natively-produced carry passes:
    ///
    /// 1. **The snapshot gate.** Before the carried analysis is installed,
    ///    every path the carry names is re-stat'd and must still match the
    ///    fingerprint the caller captured. A file that changed after the
    ///    caller read it — including one whose length is unchanged but whose
    ///    mtime moved — refuses the carry, and the pass scans for real.
    /// 2. **The pre-mutation gate.** Immediately before a repair mutates
    ///    anything, every source it will read is re-stat'd again against the
    ///    same fingerprints. Anything else sends the pass back to a full scan
    ///    before a byte is written.
    /// 3. **The validated read.** A repair that consumes a carry — whatever
    ///    produced it — reads every source slice through the validated path,
    ///    checking it against its IFSC checksum on the way into staging and
    ///    into the Reed-Solomon input stream. This is unconditional, and it is
    ///    what covers the one drift `stat` cannot see: a same-length rewrite
    ///    that also restored the original mtime.
    ///
    /// So a false attestation degrades to a rescan (gates 1 and 2) or to a
    /// caught checksum mismatch that retries from a fresh scan before
    /// installing anything (gate 3). It never produces corrupt output. The
    /// cost of being wrong is the scan the carry was meant to save, which is
    /// the honest price.
    ///
    /// # What a carry built this way describes
    ///
    /// Only canonical placement. A host verification reads each file at its
    /// recorded path, so this constructor can only say "this file's slice *i*
    /// is intact, at its canonical offset, at its canonical path". It cannot
    /// describe a file found under a different name, a copy in an extra search
    /// path, or a block relocated within a file — the three things the
    /// repairer's own scanner exists to find. Those are not lost, only
    /// unclaimed: a slice this carry does not locate is a slice the repair
    /// reconstructs from parity, which costs Reed-Solomon work but produces
    /// the same bytes. A [`FileStatus::Renamed`] entry is refused outright
    /// rather than silently downgraded, because a host that found a renamed
    /// file is describing a placement this form has no way to carry.
    ///
    /// Non-recovery files (those the set describes but does not protect) are
    /// neither required in `verification` nor recorded here: they are never
    /// repair inputs and never repair targets.
    ///
    /// # Consistency the constructor does check
    ///
    /// The attestation must agree with itself and with the set: one entry per
    /// recoverable file, validity vectors of the length the set's slice layout
    /// requires, damage counts that match their validity vectors, a
    /// fingerprint for every file not reported [`FileStatus::Missing`] and
    /// none for one that is. These are caller bugs, and each returns an
    /// [`ExternalCarryError`] instead of a carry.
    ///
    /// A slice claimed valid whose bytes would fall past the end of the file
    /// the fingerprint describes is dropped rather than carried: the caller
    /// cannot have read bytes that are not there. Dropping it makes the
    /// repair reconstruct that slice, which is the conservative direction.
    ///
    /// # Cost
    ///
    /// `set` is cloned to lay out the source files and blocks through exactly
    /// the same code path [`Par2Repairer`] uses, so the two layouts cannot
    /// drift. The clone is of the set's metadata; recovery slice payloads are
    /// reference-counted and are not copied. No file is opened or read here,
    /// and nothing is stat'd — the fingerprints are the caller's, by design.
    pub fn from_verification(
        base_dir: &Path,
        set: &Par2FileSet,
        verification: &VerificationResult,
        fingerprints: &HashMap<FileId, FileStatFingerprint>,
    ) -> std::result::Result<Self, ExternalCarryError> {
        // Laid out by the repairer's own constructor, not by a parallel
        // reimplementation: `try_apply_carry` swaps these vectors in wholesale,
        // so a layout that differed by one block offset would be undetectable
        // and catastrophic.
        let mut state = RepairState::from_set(base_dir, set.clone())?;
        let slice_size = state.set.slice_size;

        let mut attested: HashMap<FileId, &FileVerification> =
            HashMap::with_capacity(verification.files.len());
        for file in &verification.files {
            if attested.insert(file.file_id, file).is_some() {
                return Err(ExternalCarryError::DuplicateFile {
                    file_id: file.file_id,
                });
            }
        }

        let mut located_blocks = 0u32;
        let mut located_bytes = 0u64;

        for file_index in 0..state.files.len() {
            if !state.files[file_index].recoverable {
                continue;
            }
            let file_id = state.files[file_index].file_id;
            let attestation = attested
                .remove(&file_id)
                .ok_or(ExternalCarryError::UncoveredFile { file_id })?;
            let fingerprint = fingerprints.get(&file_id);
            check_attestation(&state.files[file_index], attestation, fingerprint)?;

            let Some(fingerprint) = fingerprint else {
                // Reported missing, and checked as such above: no target, no
                // locations. `verification_result` reads that back as
                // `FileStatus::Missing`, which is what a scan of an absent
                // file produces, so repair treats the file as a target rather
                // than as an input.
                state.files[file_index].target_exists = false;
                continue;
            };
            state.files[file_index].target_exists = true;

            let first_block = state.files[file_index].first_block;
            let block_count = state.files[file_index].block_count;
            let safe_path = state.files[file_index].safe_path.clone();
            for (local, &valid) in attestation.valid_slices[..block_count].iter().enumerate() {
                if !valid {
                    continue;
                }
                let block_index = first_block + local;
                let expected_len = state.blocks[block_index].expected_len;
                let offset = local as u64 * slice_size;
                if offset.saturating_add(expected_len) > fingerprint.length() {
                    // The caller claims a slice that does not fit in the file
                    // it fingerprinted. It cannot have read those bytes, so
                    // the block stays unlocated and repair rebuilds it.
                    continue;
                }
                state.blocks[block_index].location = Some(BlockLocation {
                    source: SourceLocation::Path(safe_path.clone()),
                    offset,
                    len: expected_len,
                    kind: BlockLocationKind::Canonical,
                });
                located_blocks = located_blocks.saturating_add(1);
                located_bytes = located_bytes.saturating_add(expected_len);
            }

            if external_carry_layout_is_complete(&state, file_index, fingerprint.length()) {
                let file = &state.files[file_index];
                let complete = BlockLocation {
                    source: SourceLocation::Path(file.safe_path.clone()),
                    offset: 0,
                    len: file.length,
                    kind: BlockLocationKind::Canonical,
                };
                state.files[file_index].complete_location = Some(complete);
            }
        }

        if let Some(file_id) = attested.keys().next().copied() {
            return Err(ExternalCarryError::UnknownFile { file_id });
        }

        // The snapshot is the caller's fingerprints verbatim. Re-statting the
        // paths here would defeat the whole gate: it would record the file as
        // it is *now* rather than as it was when the caller read it, and any
        // change in between would become invisible.
        let present_files = state
            .files
            .iter()
            .filter(|file| file.recoverable && file.target_exists)
            .count() as u32;
        let absent_files = state
            .files
            .iter()
            .filter(|file| file.recoverable && !file.target_exists)
            .count() as u32;
        let snapshot: Vec<CarriedFileStat> = state
            .files
            .iter()
            .filter(|file| file.recoverable)
            .map(|file| CarriedFileStat {
                path: file.safe_path.clone(),
                state: fingerprints.get(&file.file_id).cloned(),
            })
            .collect();

        Ok(ScanCarry {
            recovery_set_id: state.set.recovery_set_id,
            slice_size,
            set_file_ids: state.files.iter().map(|file| file.file_id).collect(),
            snapshot,
            files: state.files.clone(),
            blocks: state.blocks.clone(),
            diagnostics: ScanDiagnostics {
                files_scanned: present_files,
                // This pass read nothing. The bytes behind the carried
                // verdicts are counted as skipped-by-evidence below, which is
                // the counter that exists to disclose an analysis reached
                // without reading its sources.
                bytes_scanned: 0,
                blocks_found: located_blocks,
                files_skipped: absent_files,
                slices_settled_by_evidence: located_blocks,
                bytes_skipped_by_evidence: located_bytes,
                ..ScanDiagnostics::default()
            },
        })
    }
}

/// Check one host attestation against the set entry it claims to describe.
///
/// Only self-consistency is checked — whether the vector, the counts and the
/// status agree with each other and with the set's slice layout. Whether the
/// validity bits are *true* is the caller's attestation and is not checkable
/// here; see [`ScanCarry::from_verification`] for what defends against a false
/// one.
fn check_attestation(
    file: &SourceFileEntry,
    attestation: &FileVerification,
    fingerprint: Option<&FileStatFingerprint>,
) -> std::result::Result<(), ExternalCarryError> {
    let file_id = file.file_id;
    if attestation.valid_slices.len() != file.expected_block_count {
        return Err(ExternalCarryError::SliceCountMismatch {
            file_id,
            expected: file.expected_block_count,
            supplied: attestation.valid_slices.len(),
        });
    }

    let invalid = attestation
        .valid_slices
        .iter()
        .filter(|valid| !**valid)
        .count() as u32;
    if attestation.missing_slice_count != invalid {
        return Err(ExternalCarryError::DamagedCountMismatch {
            file_id,
            declared: attestation.missing_slice_count,
            actual: invalid,
        });
    }

    match &attestation.status {
        FileStatus::Renamed(_) => return Err(ExternalCarryError::RelocatedFile { file_id }),
        FileStatus::Missing => {
            // A missing file has no bytes to have read and no file to have
            // fingerprinted. Either claim contradicts the status.
            if fingerprint.is_some() || attestation.valid_slices.iter().any(|valid| *valid) {
                return Err(ExternalCarryError::MissingFileWithContent { file_id });
            }
            return Ok(());
        }
        FileStatus::Complete => {
            if invalid != 0 {
                return Err(ExternalCarryError::IncompleteCompleteFile { file_id });
            }
        }
        FileStatus::Damaged(declared) => {
            if *declared != invalid {
                return Err(ExternalCarryError::DamagedCountMismatch {
                    file_id,
                    declared: *declared,
                    actual: invalid,
                });
            }
        }
    }

    if fingerprint.is_none() {
        return Err(ExternalCarryError::UnfingerprintedFile { file_id });
    }
    Ok(())
}

/// Whether this file's carried block locations amount to a whole-file
/// canonical source, using the caller's fingerprinted length in place of the
/// `stat` a scan would do.
///
/// This mirrors `RepairState::file_has_canonical_block_layout` exactly, with
/// the one substitution the external form requires: the length comes from the
/// fingerprint the caller captured when it read the file, not from a fresh
/// `stat`, for the same reason the snapshot does. A length read now would
/// describe a file that may already have moved on.
fn external_carry_layout_is_complete(
    state: &RepairState,
    file_index: usize,
    fingerprinted_length: u64,
) -> bool {
    let file = &state.files[file_index];
    if !file.target_exists {
        return false;
    }
    if file.block_count == 0 {
        return file.length == 0 && fingerprinted_length == 0;
    }
    if fingerprinted_length != file.length {
        return false;
    }
    (0..file.block_count).all(|local| {
        let block = &state.blocks[file.first_block + local];
        block.location.as_ref().is_some_and(|location| {
            location.kind == BlockLocationKind::Canonical
                && location.source.is_path(&file.safe_path)
                && location.offset == local as u64 * state.set.slice_size
                && location.len == block.expected_len
        })
    })
}

/// Which seeded slice verdicts an analysis pass is permitted to take on trust
/// instead of re-reading, and the proof each one must still carry.
///
/// This is empty unless the host opted in with
/// [`crate::Par2RepairSessionOptions::trust_seeded_evidence_for_scan`], and an
/// empty plan leaves the scan byte-for-byte what it always was. Only path-keyed
/// evidence can appear here: an access-backed session never scans a directory,
/// so it has no reads to skip, and committed whole-file evidence removes its
/// file from the candidate list outright.
///
/// The fingerprint is captured per slice verdict rather than per file, because
/// verdicts admitted at different moments describe different states of the same
/// path. A host that feeds verdicts while the file is still growing will find
/// most of them refused at scan time; that is the honest answer, not a defect.
#[derive(Debug, Default)]
pub(crate) struct EvidenceScanTrust {
    files: HashMap<FileId, EvidenceTrustEntry>,
}

#[derive(Debug)]
struct EvidenceTrustEntry {
    /// The path the evidence named. A skip is offered only when the candidate
    /// being scanned is this exact path.
    path: PathBuf,
    /// Set once a second path is named for the same PAR2 file, and never
    /// cleared. That is not a picture this can reason about, so the whole
    /// entry stops offering anything — latched rather than recomputed, because
    /// verdicts arrive in map order and a rule that only cleared what it had
    /// seen so far would depend on that order.
    conflicted: bool,
    /// Local slice index and the fingerprint the path carried when that
    /// verdict was admitted.
    slices: Vec<(u32, FileStatFingerprint)>,
}

impl EvidenceScanTrust {
    pub(crate) fn record(
        &mut self,
        file_id: FileId,
        path: &Path,
        slice_index: u32,
        fingerprint: FileStatFingerprint,
    ) {
        let entry = self
            .files
            .entry(file_id)
            .or_insert_with(|| EvidenceTrustEntry {
                path: path.to_path_buf(),
                conflicted: false,
                slices: Vec::new(),
            });
        if entry.conflicted {
            return;
        }
        if entry.path != path {
            entry.conflicted = true;
            entry.slices.clear();
            return;
        }
        entry.slices.push((slice_index, fingerprint));
    }

    /// Slice verdicts admitted for `path` under `file_id`, or `None` when this
    /// plan says nothing about that pair.
    fn slices_for(&self, file_id: &FileId, path: &Path) -> Option<&[(u32, FileStatFingerprint)]> {
        let entry = self.files.get(file_id)?;
        (!entry.conflicted && entry.path == path).then_some(entry.slices.as_slice())
    }
}

/// Per-local-slice bitmap of what one candidate's scan may skip.
///
/// A local index is set only when *all* of the following hold: seeded evidence
/// named it for exactly this path, the path still carries the fingerprint that
/// verdict was admitted against, the block is a full slice, and the scan state
/// already holds a location for it at this path and this offset. The last
/// condition is what makes a skip incapable of losing a block — the scan
/// declines to look for a block that is already placed.
///
/// The converse is deliberate and is the whole meaning of opting in: if the
/// host's verdict was wrong about bytes that never moved, the fingerprint still
/// matches, the range is still skipped, and the wrong verdict stands. Nothing
/// here re-derives it. That is why the evidence admission bar
/// ([`crate::SliceEvidence::may_seed_repair_input`]) exists on the way in.
fn evidence_settled_slices(
    trust: &EvidenceScanTrust,
    target_file: &SourceFileEntry,
    path: &Path,
    blocks: &ScanBlockState<'_>,
    slice_size: u64,
) -> Vec<bool> {
    let Some(slices) = trust.slices_for(&target_file.file_id, path) else {
        return Vec::new();
    };
    if slices.is_empty() || slice_size == 0 {
        return Vec::new();
    }
    // The fresh stat happens here, immediately before this candidate is read,
    // and nowhere earlier: a fingerprint checked at plan-build time would leave
    // a window in which the file could change before the scan reached it.
    let Some(current) = stat_fingerprint(path) else {
        return Vec::new();
    };

    let mut settled = vec![false; target_file.block_count];
    for (local_index, fingerprint) in slices {
        if *fingerprint != current {
            continue;
        }
        let local = *local_index as usize;
        if local >= target_file.block_count {
            continue;
        }
        let block_index = target_file.first_block + local;
        let block = blocks.block(block_index);
        if block.file_id != target_file.file_id || block.expected_len != slice_size {
            continue;
        }
        let offset = local as u64 * slice_size;
        if blocks.location(block_index).is_some_and(|location| {
            location.offset == offset
                && location.len == block.expected_len
                && location.source.is_path(path)
        }) {
            settled[local] = true;
        }
    }
    settled
}

/// Coalesce settled local slice indices into byte ranges.
///
/// Consecutive settled slices become one range, so a file whose damage is a
/// single burst costs one seek rather than one per intact slice. A slice whose
/// range would run past the file on disk is dropped: the file is shorter than
/// the set describes, which is a discrepancy for the scan to find, not one to
/// seek over.
fn settled_byte_runs(settled: &[bool], slice_size: u64, len: u64) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    if slice_size == 0 {
        return runs;
    }
    for (local, _) in settled.iter().enumerate().filter(|(_, set)| **set) {
        let start = local as u64 * slice_size;
        let end = start + slice_size;
        if end > len {
            continue;
        }
        match runs.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            _ => runs.push((start, end)),
        }
    }
    runs
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileScanMode {
    Complete,
    OrderedCanonical,
    /// The ordered walk over a mapped window source: the same jumps and the
    /// same matches, taken when the two-slice ring is unaffordable.
    OrderedCanonicalMapped,
    OrderedCanonicalParallel,
    RollingGeneric,
}

impl FileScanMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::OrderedCanonical => "ordered_canonical",
            Self::OrderedCanonicalMapped => "ordered_canonical_mapped",
            Self::OrderedCanonicalParallel => "ordered_canonical_parallel",
            Self::RollingGeneric => "rolling_generic",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FileScanStats {
    mode: FileScanMode,
    bytes_scanned: u64,
    windows_stepped: u64,
    /// Unaligned windows the ordered walk computed a slice-sized MD5 for.
    windows_hashed: u64,
    jumps_taken: u64,
    max_consecutive_steps: u64,
    /// Bytes this file's scan seeked past instead of reading, because seeded
    /// evidence already accounted for them: the file less every byte the walk
    /// or its gap pre-pass read, each counted once. Always zero without the
    /// opt-in.
    bytes_skipped_by_evidence: u64,
    slices_settled_by_evidence: u32,
}

impl FileScanStats {
    fn new(mode: FileScanMode, bytes_scanned: u64) -> Self {
        Self {
            mode,
            bytes_scanned,
            windows_stepped: 0,
            windows_hashed: 0,
            jumps_taken: 0,
            max_consecutive_steps: 0,
            bytes_skipped_by_evidence: 0,
            slices_settled_by_evidence: 0,
        }
    }
}

/// Accounting for the exhaustive short-block relocation search.
///
/// That search is the one scan phase whose cost is not proportional to the
/// candidate it was asked about: it re-reads a candidate's unexplained bytes
/// once per distinct still-open short length. It used to update no counter at
/// all, so a quadratic blow-up surfaced in the logs as a slow file scan
/// reporting zero windows stepped. These fields exist so it can never hide
/// again, and `bytes_unexplained` says how much of the candidate the sweep
/// was entitled to read, so a re-read close to it is the expected shape and
/// one far above it is a bug.
#[derive(Debug, Default, Clone, Copy)]
struct ShortRelocationStats {
    windows_stepped: u64,
    bytes_read: u64,
    bytes_unexplained: u64,
    blocks_placed: u64,
}

impl ShortRelocationStats {
    fn accumulate(&mut self, other: &Self) {
        self.windows_stepped = self.windows_stepped.saturating_add(other.windows_stepped);
        self.bytes_read = self.bytes_read.saturating_add(other.bytes_read);
        self.bytes_unexplained = self
            .bytes_unexplained
            .saturating_add(other.bytes_unexplained);
        self.blocks_placed = self.blocks_placed.saturating_add(other.blocks_placed);
    }
}

#[derive(Debug, Clone)]
struct ScanCandidate {
    path: PathBuf,
    kind: BlockLocationKind,
}

/// One candidate the deferred relocation search may re-read: a candidate that
/// reached the block-scan phase, so its bytes were never claimed wholesale by
/// a complete-file match.
#[derive(Debug, Clone)]
struct ShortRelocationTarget {
    path: PathBuf,
    kind: BlockLocationKind,
    len: u64,
}

#[derive(Debug, Clone)]
struct CompleteFileMatch {
    file_index: usize,
    location: BlockLocation,
}

type CompleteScanMatches = (Vec<CompleteFileMatch>, Vec<(usize, BlockLocation)>);

struct ScanBlockState<'a> {
    blocks: &'a [SourceBlock],
    locations: Vec<Option<BlockLocation>>,
}

impl<'a> ScanBlockState<'a> {
    fn new(blocks: &'a [SourceBlock]) -> Self {
        Self {
            blocks,
            locations: blocks
                .iter()
                .map(|block| block.location.clone())
                .collect::<Vec<_>>(),
        }
    }

    fn block(&self, block_index: usize) -> &SourceBlock {
        &self.blocks[block_index]
    }

    fn baseline(&self) -> &'a [SourceBlock] {
        self.blocks
    }

    fn location(&self, block_index: usize) -> Option<&BlockLocation> {
        self.locations[block_index].as_ref()
    }

    fn record_location(&mut self, block_index: usize, location: BlockLocation) {
        let replace = self.locations[block_index].as_ref().is_none_or(|existing| {
            location.kind < existing.kind
                || (location.kind == existing.kind && location.source < existing.source)
        });
        if replace {
            self.locations[block_index] = Some(location);
        }
    }

    fn changed_locations(&self) -> Vec<(usize, BlockLocation)> {
        self.locations
            .iter()
            .zip(self.blocks.iter())
            .enumerate()
            .filter_map(|(idx, (location, block))| {
                (location != &block.location)
                    .then(|| location.clone().map(|location| (idx, location)))
                    .flatten()
            })
            .collect()
    }

    #[cfg(test)]
    fn apply_to_blocks(self, blocks: &mut [SourceBlock]) {
        for (block, location) in blocks.iter_mut().zip(self.locations) {
            block.location = location;
        }
    }
}

#[derive(Debug)]
struct CandidateScanResult {
    path: PathBuf,
    kind: BlockLocationKind,
    files_scanned: u32,
    files_skipped: u32,
    /// The candidate's length — the bytes this scan was asked to account for.
    /// What it actually read is this minus [`Self::bytes_skipped_by_evidence`];
    /// the two are separate because the deferred short-block relocation search
    /// needs the file length, not the read total.
    bytes_scanned: u64,
    bytes_skipped_by_evidence: u64,
    slices_settled_by_evidence: u32,
    stats: Option<FileScanStats>,
    elapsed: Duration,
    complete_files: Vec<CompleteFileMatch>,
    block_locations: Vec<(usize, BlockLocation)>,
}

impl CandidateScanResult {
    fn ignored(path: &Path, kind: BlockLocationKind) -> Self {
        Self {
            path: path.to_path_buf(),
            kind,
            files_scanned: 0,
            files_skipped: 0,
            bytes_scanned: 0,
            bytes_skipped_by_evidence: 0,
            slices_settled_by_evidence: 0,
            stats: None,
            elapsed: Duration::ZERO,
            complete_files: Vec::new(),
            block_locations: Vec::new(),
        }
    }

    fn skipped(path: &Path, kind: BlockLocationKind) -> Self {
        Self {
            files_skipped: 1,
            ..Self::ignored(path, kind)
        }
    }

    /// The relocation target this candidate offers, if any.
    ///
    /// Only a candidate that actually reached the block-scan phase qualifies.
    /// [`FileScanMode::Complete`] marks the early exits — a whole-file hash
    /// match, or a rename-only pass — which never looked at short blocks
    /// before this change either.
    fn short_relocation_target(&self) -> Option<ShortRelocationTarget> {
        let stats = self.stats?;
        (stats.mode != FileScanMode::Complete && self.bytes_scanned > 0).then(|| {
            ShortRelocationTarget {
                path: self.path.clone(),
                kind: self.kind,
                len: self.bytes_scanned,
            }
        })
    }
}

#[derive(Debug, Clone)]
pub struct Par2RepairOutcome {
    pub status: Par2RepairStatus,
    pub files_complete: u32,
    pub files_renamed: u32,
    pub files_damaged: u32,
    pub files_missing: u32,
    pub available_blocks: u32,
    pub missing_blocks: u32,
    pub recovery_blocks_available: u32,
    pub recovery_blocks_used: u32,
    pub bytes_copied: u64,
    pub bytes_reconstructed: u64,
    pub packets: PacketDiagnostics,
    pub scan: ScanDiagnostics,
    pub carry: CarryDiagnostics,
    pub verification: VerificationResult,
}

#[derive(Clone)]
pub struct Par2RepairerOptions {
    pub base_dir: PathBuf,
    pub file_set: Option<Par2FileSet>,
    pub par2_paths: Vec<PathBuf>,
    pub recovery_paths: Vec<PathBuf>,
    pub extra_paths: Vec<PathBuf>,
    /// Paths that must never be offered to the scan as extra candidates, even
    /// though they sit under [`base_dir`].
    ///
    /// An extra candidate is a file the set does not describe, rolling-scanned
    /// window by window on the chance that it holds a copy of some slice. That
    /// is worth doing for a renamed or concatenated source. It is pure waste
    /// for a file whose bytes provably belong to something else — most often a
    /// *different* recovery set's volumes sitting in the same directory, which
    /// cannot contain this set's slices at any offset. Without a way to say so,
    /// a directory holding two sets makes each set read the other set's
    /// payload end to end, finding nothing, once per scanning pass.
    ///
    /// Entries are canonicalised the same way discovered candidates and
    /// [`extra_paths`] are, so a symlink and its target name the same
    /// exclusion. An entry that names nothing, or that names a file the set
    /// itself describes, is inert: source files are never extra candidates.
    ///
    /// This bounds only the *extra* scan. Canonical source files, `.par2`
    /// packet inputs, and explicit [`recovery_paths`] are unaffected.
    ///
    /// [`base_dir`]: Self::base_dir
    /// [`extra_paths`]: Self::extra_paths
    /// [`recovery_paths`]: Self::recovery_paths
    pub exclude_paths: Vec<PathBuf>,
    /// Whether the extra scan walks [`base_dir`] looking for candidates.
    ///
    /// `true` — the default, and what every release before this field did —
    /// enrols every non-`.par2` file under the directory. `false` restricts the
    /// extra scan to the explicit [`extra_paths`], for a caller that already
    /// knows what the directory holds and does not want the walk to enrol
    /// anything else. Canonical source files are scanned either way; only the
    /// extra candidates come from this walk.
    ///
    /// [`base_dir`]: Self::base_dir
    /// [`extra_paths`]: Self::extra_paths
    pub discover_extras: bool,
    pub repair: bool,
    /// Working-memory budget applied to scanning and repair. Parallel ordered
    /// scans fall back to the bounded serial scanner when their fixed
    /// bookkeeping cannot fit; `None` uses the crate default.
    pub memory_limit: Option<usize>,
    /// Resource bounds for the packet-inventory load, shared across every
    /// `.par2` input of the pass. The defaults come from what the PAR2 format
    /// can describe; see [`PacketScanLimits`].
    pub packet_scan_limits: PacketScanLimits,
    pub rename_only: bool,
    pub purge: bool,
    pub scan_skip_data: bool,
    pub scan_skip_leeway: u64,
    pub cancel: Option<CancellationToken>,
    pub progress: Option<ProgressCallback>,
    /// Scan state from a prior pass over the same set (see
    /// [`Par2Repairer::verify_or_repair_carrying`]). Applied only when the
    /// set matches and every observed file's stat snapshot still matches;
    /// otherwise this pass scans normally. A mutating repair additionally
    /// re-checks every source it will read immediately before mutating, and
    /// consumes the carry only when all of them still match; every other
    /// accepted-carry result is retried from a fresh content scan before
    /// reporting. Must come from a pass with the same `base_dir`/
    /// `extra_paths`/`exclude_paths`/`discover_extras`/`scan_skip_*`
    /// configuration: those five decide which files the scan was allowed to
    /// look at, and carried block locations are only a complete account of the
    /// tree for a pass that was allowed to look at the same ones.
    pub scan_carry: Option<Arc<ScanCarry>>,
    /// How the scan and the read-back of staged files read one file. The
    /// crate never inspects the storage: the caller, which knows what the
    /// files sit on, picks the shape. The default is
    /// [`ReadStrategy::Positioned`](crate::ReadStrategy::Positioned) on every
    /// worker.
    pub read_strategy: crate::ReadStrategy,
    /// Counts what the reads did, such as the advice
    /// [`ReadStrategy::Prefetch`](crate::ReadStrategy::Prefetch) gives.
    /// Clones share the counters.
    pub read_diagnostics: crate::ReadDiagnostics,
}

impl Par2RepairerOptions {
    pub fn new(base_dir: PathBuf, par2_paths: Vec<PathBuf>) -> Self {
        Self {
            base_dir,
            file_set: None,
            par2_paths,
            recovery_paths: Vec::new(),
            extra_paths: Vec::new(),
            exclude_paths: Vec::new(),
            discover_extras: true,
            repair: true,
            memory_limit: Some(default_repair_memory_limit()),
            packet_scan_limits: PacketScanLimits::default(),
            rename_only: false,
            purge: false,
            scan_skip_data: false,
            scan_skip_leeway: ORDERED_SCAN_DEFAULT_SKIP_LEEWAY,
            cancel: None,
            progress: None,
            scan_carry: None,
            read_strategy: crate::ReadStrategy::positioned(),
            read_diagnostics: crate::ReadDiagnostics::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockLocationKind {
    Canonical,
    Renamed,
    Extra,
}

/// Where the bytes behind a verified source block actually live.
///
/// PAR2 sources are not always files. A [`SourceLocation::Path`] is read with
/// `std::fs`; a [`SourceLocation::Access`] names its source only by PAR2
/// [`FileId`] and is read exclusively through the session's
/// [`FileAccess`] handle. The distinction is a type,
/// not a convention: an access-backed source carries no path, so no code path
/// can accidentally open it from disk.
///
/// ```
/// use par2_rs::{BlockLocation, BlockLocationKind, FileId, SourceLocation};
/// use std::path::PathBuf;
///
/// let on_disk = BlockLocation {
///     source: SourceLocation::Path(PathBuf::from("/downloads/release.r00")),
///     offset: 0,
///     len: 4096,
///     kind: BlockLocationKind::Canonical,
/// };
/// assert!(on_disk.path().is_some());
/// assert!(on_disk.file_id().is_none());
///
/// let virtual_volume = BlockLocation {
///     source: SourceLocation::Access(FileId::from_bytes([7; 16])),
///     offset: 0,
///     len: 4096,
///     kind: BlockLocationKind::Canonical,
/// };
/// assert!(virtual_volume.path().is_none());
/// assert_eq!(virtual_volume.file_id(), Some(FileId::from_bytes([7; 16])));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceLocation {
    /// A real file on disk, addressed by path.
    Path(PathBuf),
    /// A source served by a [`FileAccess`] handle,
    /// addressed only by its PAR2 file identifier.
    Access(FileId),
}

impl SourceLocation {
    /// The backing path, or `None` for an access-backed source.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Path(path) => Some(path.as_path()),
            Self::Access(_) => None,
        }
    }

    /// The backing PAR2 file identifier, or `None` for a path-backed source.
    pub fn file_id(&self) -> Option<FileId> {
        match self {
            Self::Path(_) => None,
            Self::Access(file_id) => Some(*file_id),
        }
    }

    /// Whether this source is the file at `path`. Access-backed sources are
    /// never at any path, so this is always `false` for them.
    pub fn is_path(&self, path: &Path) -> bool {
        matches!(self, Self::Path(owned) if owned == path)
    }

    /// Whether this source is served through a
    /// [`FileAccess`] handle.
    pub fn is_access(&self) -> bool {
        matches!(self, Self::Access(_))
    }

    /// Whether this source *is* the described file rather than a copy of it
    /// found elsewhere. For a path that means the file sits at its canonical
    /// location; for an access-backed source it means the handle was asked for
    /// this very file identifier, which is the only thing it can be asked for.
    fn is_canonical_for(&self, file: &SourceFileEntry) -> bool {
        match self {
            Self::Path(path) => *path == file.safe_path,
            Self::Access(file_id) => *file_id == file.file_id,
        }
    }

    /// Heap bytes owned by this location. A [`FileId`] lives inline in the
    /// enum, so an access-backed source owns nothing on the heap; a path owns
    /// its own bytes.
    pub(crate) fn heap_bytes(&self) -> usize {
        match self {
            Self::Path(path) => path.as_os_str().len(),
            Self::Access(_) => 0,
        }
    }
}

/// One resolved span of source data: where it lives, and how much of it
/// belongs to the block or file that resolved to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockLocation {
    /// Where the bytes are. Scanning only ever produces
    /// [`SourceLocation::Path`]; evidence fed to a session over a
    /// [`FileAccess`] handle produces [`SourceLocation::Access`].
    pub source: SourceLocation,
    /// Byte offset of this span within `source`.
    pub offset: u64,
    /// Length of this span.
    pub len: u64,
    /// How this location was matched to the set.
    pub kind: BlockLocationKind,
}

impl BlockLocation {
    /// The backing path, or `None` for an access-backed source.
    pub fn path(&self) -> Option<&Path> {
        self.source.path()
    }

    /// The backing PAR2 file identifier, or `None` for a path-backed source.
    pub fn file_id(&self) -> Option<FileId> {
        self.source.file_id()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockCopyRange {
    src: SourceLocation,
    src_offset: u64,
    /// The staged file, by its name in the staging folder.
    dst: PathBuf,
    dst_offset: u64,
    len: u64,
}

/// Destination for an intact source block while reconstruction is active.
/// The source bytes are copied from the same buffer that is submitted to the
/// Reed-Solomon controller so copy and reconstruction observe identical data.
type ReconstructionCopyTargets = HashMap<(FileId, u32), BlockCopyRange>;

impl BlockCopyRange {
    fn can_extend(&self, next: &Self) -> bool {
        self.src == next.src
            && self.dst == next.dst
            && self.src_offset.checked_add(self.len) == Some(next.src_offset)
            && self.dst_offset.checked_add(self.len) == Some(next.dst_offset)
    }

    fn extend(&mut self, next: &Self) {
        self.len += next.len;
    }
}

#[derive(Debug, Clone)]
pub struct SourceBlock {
    pub global_index: usize,
    pub file_id: FileId,
    pub local_index: u32,
    pub expected_len: u64,
    pub checksum: SliceChecksum,
    pub location: Option<BlockLocation>,
}

#[derive(Debug, Clone)]
pub struct SourceFileEntry {
    pub file_id: FileId,
    pub par2_name: String,
    pub safe_path: PathBuf,
    pub safe_name: String,
    pub length: u64,
    pub hash_full: [u8; 16],
    pub hash_16k: [u8; 16],
    pub recoverable: bool,
    pub first_block: usize,
    pub expected_block_count: usize,
    pub block_count: usize,
    pub target_exists: bool,
    pub complete_location: Option<BlockLocation>,
    pub non_canonical_complete_source_count: u32,
}

#[derive(Debug, Clone)]
pub struct PacketInventory {
    pub set: Par2FileSet,
    pub diagnostics: PacketDiagnostics,
    pub purge_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct PacketInputPath {
    path: PathBuf,
    optional: bool,
    purgeable: bool,
}

pub struct Par2Repairer {
    options: Par2RepairerOptions,
}

struct RepairPassSuccess {
    outcome: Par2RepairOutcome,
    carry: Option<Arc<ScanCarry>>,
    /// Set when a carried pass refused, before installing anything, to mutate
    /// on the carried analysis. The reason names what the pre-mutation
    /// fingerprint gate — or a validated read — saw, and the caller retries
    /// the whole pass from a fresh scan.
    carry_gate_rejection: Option<CarryRetryReason>,
}

impl RepairPassSuccess {
    fn new(outcome: Par2RepairOutcome, carry: Option<Arc<ScanCarry>>) -> Self {
        Self {
            outcome,
            carry,
            carry_gate_rejection: None,
        }
    }
}

enum RepairPassResult {
    // Boxed: the outcome is several times the size of the failure variant.
    Success(Box<RepairPassSuccess>),
    PostRepairVerificationFailed {
        error: Par2Error,
        carry: CarryDiagnostics,
    },
}

impl RepairPassResult {
    fn success(success: RepairPassSuccess) -> Self {
        Self::Success(Box::new(success))
    }
}

impl Par2Repairer {
    pub fn new(options: Par2RepairerOptions) -> Self {
        Self { options }
    }

    pub fn verify_or_repair(&self) -> Result<Par2RepairOutcome> {
        Ok(self.verify_or_repair_inner(false)?.0)
    }

    /// Like [`Self::verify_or_repair`], additionally returning this pass's
    /// scan state for reuse by a later pass over the same set
    /// ([`Par2RepairerOptions::scan_carry`]). A repair consumes such a carry
    /// when every source it will read still matches the fingerprint the scan
    /// captured; carried results that do not mutate stay speculative and are
    /// retried from a fresh content scan before they are reported.
    pub fn verify_or_repair_carrying(&self) -> Result<(Par2RepairOutcome, Option<Arc<ScanCarry>>)> {
        self.verify_or_repair_inner(true)
    }

    fn verify_or_repair_inner(
        &self,
        want_carry: bool,
    ) -> Result<(Par2RepairOutcome, Option<Arc<ScanCarry>>)> {
        // No-op on native. On `wasm32-wasip1-threads` this is what lets the
        // scan fan-out, the GF elimination, and the streamed repair
        // controller's `rayon::current_num_threads()` worker sizing see more
        // than one worker; the width comes from the same process-stable
        // embedder-supplied value creation uses.
        reedsolomon_rs::threading::ensure_pool(crate::create::configured_create_threads_for_pool);
        // This entry point carries repair intent: pages the scan verifies are
        // read again by staging and by copy-only repair, which never reaches
        // `execute_repair_with_options`' own deferral.
        let _cache_retention = crate::file_cache::CacheEvictionDeferral::acquire();
        match self.verify_or_repair_pass(want_carry)? {
            RepairPassResult::Success(success) => self.finish_or_retry(*success, want_carry),
            RepairPassResult::PostRepairVerificationFailed { error, carry } => {
                if carry.carry_applied {
                    debug!(
                        retry_reason = ?CarryRetryReason::PostRepairVerificationFailed,
                        "carried PAR2 repair failed post-verification; retrying from a fresh scan"
                    );
                    return self
                        .retry_fresh(want_carry, CarryRetryReason::PostRepairVerificationFailed);
                }
                Err(error)
            }
        }
    }

    fn finish_or_retry(
        &self,
        success: RepairPassSuccess,
        want_carry: bool,
    ) -> Result<(Par2RepairOutcome, Option<Arc<ScanCarry>>)> {
        let status = success.outcome.status;
        if let Some(reason) = success.carry_gate_rejection {
            debug!(
                ?status,
                retry_reason = ?reason,
                "carried PAR2 pass could not prove its repair inputs; retrying from a fresh scan before mutation"
            );
            return self.retry_fresh(want_carry, reason);
        }
        // A carried pass that reached a mutating repair and proved every
        // input still matches its scan-time fingerprint has already repaired
        // on the carried analysis; re-running it from a fresh scan would only
        // read the whole set a second time to reach the same place.
        if success.outcome.carry.carry_applied
            && self.options.repair
            && !success.outcome.carry.carry_consumed_for_repair
        {
            debug!(
                ?status,
                "carried PAR2 pass reached a repair request; retrying from a fresh scan before mutation"
            );
            return self.retry_fresh(want_carry, CarryRetryReason::RepairRequested);
        }
        if success.outcome.carry.carry_applied && Self::is_terminal_non_repair_status(status) {
            debug!(
                ?status,
                "carried PAR2 pass returned terminal non-repair status; retrying from a fresh scan"
            );
            return self.retry_fresh(want_carry, CarryRetryReason::TerminalStatus(status));
        }
        Ok((success.outcome, success.carry))
    }

    fn retry_fresh(
        &self,
        want_carry: bool,
        retry_reason: CarryRetryReason,
    ) -> Result<(Par2RepairOutcome, Option<Arc<ScanCarry>>)> {
        let mut options = self.options.clone();
        options.scan_carry = None;
        match Par2Repairer::new(options).verify_or_repair_pass(want_carry)? {
            RepairPassResult::Success(mut success) => {
                success.outcome.carry = CarryDiagnostics {
                    carry_attempted: true,
                    carry_applied: true,
                    carry_retried_fresh: true,
                    carry_retry_reason: Some(retry_reason),
                    // This outcome came from a fresh scan of the tree, not
                    // from the carried analysis, whatever the retried pass
                    // decided about its own (absent) carry.
                    carry_consumed_for_repair: false,
                };
                Ok((success.outcome, success.carry))
            }
            RepairPassResult::PostRepairVerificationFailed { error, .. } => Err(error),
        }
    }

    fn is_terminal_non_repair_status(status: Par2RepairStatus) -> bool {
        matches!(
            status,
            Par2RepairStatus::Verified
                | Par2RepairStatus::RepairPossible
                | Par2RepairStatus::Insufficient
                | Par2RepairStatus::ResourceLimited
        )
    }

    fn with_carry_diagnostics(
        mut outcome: Par2RepairOutcome,
        carry: &CarryDiagnostics,
    ) -> Par2RepairOutcome {
        outcome.carry = carry.clone();
        outcome
    }

    fn verify_or_repair_pass(&self, want_carry: bool) -> Result<RepairPassResult> {
        let PacketInventory {
            set,
            diagnostics,
            purge_paths,
        } = self.load_inventory()?;
        let mut state = RepairState::from_set(&self.options.base_dir, set)?;
        let mut packet_diagnostics = diagnostics;

        packet_diagnostics.discarded_recovery_blocks = state.discarded_recovery_blocks;
        packet_diagnostics.inconsistent_packets = state.inconsistent_packets;

        let mut carry_diagnostics = CarryDiagnostics {
            carry_attempted: self.options.scan_carry.is_some(),
            ..CarryDiagnostics::default()
        };
        let scan = match self.options.scan_carry.as_deref().and_then(|carry| {
            let diagnostics = state.try_apply_carry(carry);
            if diagnostics.is_some() {
                carry_diagnostics.carry_applied = true;
            }
            diagnostics
        }) {
            Some(mut diagnostics) => {
                // The counters describe the pass that produced them, not this
                // one. Say so, so a host reading a single outcome can tell a
                // scan that happened here from one it inherited.
                diagnostics.carried = true;
                diagnostics
            }
            None => state.scan(&self.options)?,
        };
        let mut verification = state.verification_result();
        if let Some(reason) = repair_matrix_resource_limit_reason(
            &state.set,
            &verification,
            self.options.memory_limit,
        )? {
            verification.repairable = Repairability::ResourceLimited { reason };
        }
        let carry = want_carry.then(|| Arc::new(state.scan_carry(&scan)));

        if carry_diagnostics.carry_applied {
            let status = if verification.total_missing_blocks == 0
                && state.files_are_canonical_complete()
            {
                Par2RepairStatus::Verified
            } else {
                match &verification.repairable {
                    Repairability::NotNeeded => Par2RepairStatus::Verified,
                    Repairability::Repairable { .. } => Par2RepairStatus::RepairPossible,
                    Repairability::Insufficient { .. }
                    | Repairability::IncompleteMetadata { .. } => Par2RepairStatus::Insufficient,
                    Repairability::ResourceLimited { .. } => Par2RepairStatus::ResourceLimited,
                }
            };
            // Only a request that will actually rewrite the tree can consume
            // the carried analysis. Every other carried result — a clean
            // verify (which may still purge), an insufficient or
            // resource-limited verdict, and any verify-only pass — is still
            // speculative and is re-established from a real scan before it is
            // reported, exactly as before.
            let mutation_requested =
                self.options.repair && status == Par2RepairStatus::RepairPossible;
            let gate = mutation_requested
                .then(|| {
                    let applied = self
                        .options
                        .scan_carry
                        .as_deref()
                        .expect("carry_applied implies a supplied carry");
                    state.carry_repair_inputs_unchanged(applied)
                })
                .transpose();
            match gate {
                // Not a mutating request: report the carried result and let
                // the caller re-establish it from a fresh scan.
                Ok(None) => {
                    return Ok(RepairPassResult::success(RepairPassSuccess::new(
                        Self::with_carry_diagnostics(
                            state.outcome(status, 0, 0, packet_diagnostics, scan, verification),
                            &carry_diagnostics,
                        ),
                        carry,
                    )));
                }
                // Every input the repair would read is still the file the scan
                // read. Fall through and repair on the carried analysis.
                Ok(Some(())) => {
                    carry_diagnostics.carry_consumed_for_repair = true;
                }
                Err(reason) => {
                    debug!(
                        ?status,
                        ?reason,
                        "carried PAR2 repair inputs no longer match their scan-time fingerprints"
                    );
                    return Ok(RepairPassResult::success(RepairPassSuccess {
                        outcome: Self::with_carry_diagnostics(
                            state.outcome(status, 0, 0, packet_diagnostics, scan, verification),
                            &carry_diagnostics,
                        ),
                        carry,
                        carry_gate_rejection: Some(reason),
                    }));
                }
            }
        }

        if verification.total_missing_blocks == 0 && state.files_are_canonical_complete() {
            if self.options.purge {
                purge_files_best_effort(&purge_paths);
            }
            return Ok(RepairPassResult::success(RepairPassSuccess::new(
                Self::with_carry_diagnostics(
                    state.outcome(
                        Par2RepairStatus::Verified,
                        0,
                        0,
                        packet_diagnostics,
                        scan,
                        verification,
                    ),
                    &carry_diagnostics,
                ),
                carry,
            )));
        }

        if !self.options.repair {
            let status = match &verification.repairable {
                Repairability::NotNeeded => Par2RepairStatus::Verified,
                Repairability::Repairable { .. } => Par2RepairStatus::RepairPossible,
                Repairability::Insufficient { .. } | Repairability::IncompleteMetadata { .. } => {
                    Par2RepairStatus::Insufficient
                }
                Repairability::ResourceLimited { .. } => Par2RepairStatus::ResourceLimited,
            };
            return Ok(RepairPassResult::success(RepairPassSuccess::new(
                Self::with_carry_diagnostics(
                    state.outcome(status, 0, 0, packet_diagnostics, scan, verification),
                    &carry_diagnostics,
                ),
                carry,
            )));
        }

        if matches!(
            &verification.repairable,
            Repairability::Insufficient { .. }
                | Repairability::IncompleteMetadata { .. }
                | Repairability::ResourceLimited { .. }
        ) {
            let status = match &verification.repairable {
                Repairability::ResourceLimited { .. } => Par2RepairStatus::ResourceLimited,
                _ => Par2RepairStatus::Insufficient,
            };
            return Ok(RepairPassResult::success(RepairPassSuccess::new(
                Self::with_carry_diagnostics(
                    state.outcome(status, 0, 0, packet_diagnostics, scan, verification),
                    &carry_diagnostics,
                ),
                carry,
            )));
        }

        let repair = if carry_diagnostics.carry_consumed_for_repair {
            // The analysis feeding this repair was taken before the caller's
            // own gap between passes, so the validated read path is used: each
            // source slice is checked against its IFSC checksum on the way
            // into staging and into the Reed-Solomon input stream, and every
            // path is re-stat'd as it is opened. That covers the one drift a
            // stat fingerprint cannot see — a same-length rewrite that also
            // restored the original mtime in place — by catching it on the
            // bytes instead of on the metadata. Nothing has been installed at
            // this point, so a caught change simply falls back to a fresh
            // scan.
            match state.repair_validated(&self.options, &verification) {
                Ok(repair) => repair,
                Err(error) if is_source_changed_error(&error) => {
                    debug!(
                        %error,
                        "carried PAR2 repair read a changed source; retrying from a fresh scan"
                    );
                    return Ok(RepairPassResult::success(RepairPassSuccess {
                        outcome: Self::with_carry_diagnostics(
                            state.outcome(
                                Par2RepairStatus::RepairPossible,
                                0,
                                0,
                                packet_diagnostics,
                                scan,
                                verification,
                            ),
                            &carry_diagnostics,
                        ),
                        carry,
                        carry_gate_rejection: Some(CarryRetryReason::RepairInputChanged),
                    }));
                }
                Err(error) => return Err(error),
            }
        } else {
            state.repair(&self.options, &verification)?
        };
        // Staged files are verified slice-by-slice against IFSC before
        // installation: rebuilt slices were checked as they were written, the
        // copied ones are read back.
        let post = match repair.verify_staged(
            &state.set,
            &state.files,
            state.source_access.clone(),
            &verification,
            verify::Reads::new(self.options.read_strategy, &self.options.read_diagnostics),
        ) {
            Ok(post) => post,
            Err(error) => {
                return Ok(RepairPassResult::PostRepairVerificationFailed {
                    error,
                    carry: carry_diagnostics,
                });
            }
        };

        state.install_repaired_files(&repair, &self.options)?;
        if self.options.purge {
            purge_files_best_effort(&purge_paths);
        }

        Ok(RepairPassResult::success(RepairPassSuccess::new(
            Self::with_carry_diagnostics(
                state.outcome(
                    Par2RepairStatus::Repaired,
                    repair.bytes_copied,
                    repair.bytes_reconstructed,
                    packet_diagnostics,
                    scan,
                    post,
                ),
                &carry_diagnostics,
            ),
            carry,
        )))
    }

    pub(crate) fn load_inventory(&self) -> Result<PacketInventory> {
        self.load_inventory_with_adjacent_recovery(true)
    }

    pub(crate) fn load_inventory_without_adjacent_recovery(&self) -> Result<PacketInventory> {
        self.load_inventory_with_adjacent_recovery(false)
    }

    fn load_inventory_with_adjacent_recovery(
        &self,
        discover_adjacent_recovery: bool,
    ) -> Result<PacketInventory> {
        if let Some(set) = self.options.file_set.clone() {
            return Ok(PacketInventory {
                set,
                diagnostics: PacketDiagnostics::default(),
                purge_paths: Vec::new(),
            });
        }

        let mut paths = Vec::<PacketInputPath>::new();
        let mut seen = HashSet::<PathBuf>::new();
        let mut primary_par2_paths = Vec::new();

        for path in &self.options.par2_paths {
            if is_par2_path(path) {
                if seen.insert(path.clone()) {
                    paths.push(PacketInputPath {
                        path: path.clone(),
                        optional: false,
                        purgeable: true,
                    });
                }
                primary_par2_paths.push(path.clone());
                continue;
            }

            if let Some(primary) = discover_source_primary_par2_file(path)? {
                if seen.insert(primary.clone()) {
                    paths.push(PacketInputPath {
                        path: primary.clone(),
                        optional: false,
                        purgeable: true,
                    });
                }
                primary_par2_paths.push(primary);
                continue;
            }

            if seen.insert(path.clone()) {
                paths.push(PacketInputPath {
                    path: path.clone(),
                    optional: false,
                    purgeable: false,
                });
            }
        }

        for path in &self.options.recovery_paths {
            if is_par2_path(path) {
                if seen.insert(path.clone()) {
                    paths.push(PacketInputPath {
                        path: path.clone(),
                        optional: false,
                        purgeable: true,
                    });
                }
                continue;
            }

            if let Some(primary) = discover_source_primary_par2_file(path)? {
                if seen.insert(primary.clone()) {
                    paths.push(PacketInputPath {
                        path: primary,
                        optional: false,
                        purgeable: true,
                    });
                }
                continue;
            }

            if seen.insert(path.clone()) {
                paths.push(PacketInputPath {
                    path: path.clone(),
                    optional: false,
                    purgeable: false,
                });
            }
        }

        if discover_adjacent_recovery {
            for adjacent in discover_adjacent_par2_files(&primary_par2_paths)? {
                if seen.insert(adjacent.clone()) {
                    paths.push(PacketInputPath {
                        path: adjacent,
                        optional: true,
                        purgeable: true,
                    });
                }
            }
        }

        for path in self
            .options
            .extra_paths
            .iter()
            .filter(|path| has_par2_marker(path))
        {
            if seen.insert(path.clone()) {
                paths.push(PacketInputPath {
                    path: path.clone(),
                    optional: true,
                    purgeable: false,
                });
            }
        }

        let budget = PacketScanBudget::with_cancellation(
            self.options.packet_scan_limits,
            self.options.cancel.clone(),
        );
        let mut loader = InventoryLoader::new(&budget);

        for input in paths {
            budget.check_cancelled()?;
            loader.begin_file(input.path.clone(), input.purgeable);
            match scan_packets_from_path_bounded(&input.path, &budget, &mut loader) {
                Ok(()) => {}
                // A budget refusal or a cancellation is never softened into
                // "this optional input contributed nothing": that would hand
                // back a silently short inventory.
                Err(error @ (Par2Error::ResourceLimitExceeded { .. } | Par2Error::Cancelled)) => {
                    return Err(error);
                }
                Err(_) if input.optional => {}
                Err(error) => return Err(error),
            }
            loader.end_file(input.optional);
        }

        loader.finish()
    }
}

/// Streams scanned packets into one deduplicated inventory.
///
/// Replaces the scan-into-`Vec` / retain-per-file / move-into-`Vec<Packet>` /
/// build chain that used to hold the same packets in three places at once. A
/// packet is now filtered, deduplicated, and either absorbed or dropped at the
/// point it is parsed.
///
/// # Choosing the active recovery set
///
/// The active recovery-set ID is the one carried by the first Main packet seen
/// across the inputs, in input order — the same packet the previous two-pass
/// loader picked. Every later packet is filtered against it and a foreign
/// packet is discarded before its contents are retained.
///
/// Packets seen *before* that first Main cannot be filtered yet, so they are
/// staged, and the stage is flushed the moment the ID is known. Staging is
/// charged to the same budget as everything else, so a file that never yields a
/// Main cannot use the stage to escape the bound. Real volumes put their Main
/// packet within the first handful of packets, so the stage is normally short
/// lived and only ever holds part of the first input.
///
/// # Deliberate difference from the previous loader
///
/// The old loader dropped a whole file when the file's own first Main packet
/// disagreed with the active set. For a file whose packets all belong to that
/// foreign set — the case that actually occurs — the per-packet filter drops
/// exactly the same packets and reports exactly the same count. The two differ
/// only for a file that mixes packets from two recovery sets, where the
/// per-packet filter now keeps the packets that do belong to the active set
/// instead of discarding the file wholesale.
struct InventoryLoader<'a> {
    budget: &'a PacketScanBudget,
    builder: Par2FileSetBuilder,
    diagnostics: PacketDiagnostics,
    active_set_id: Option<RecoverySetId>,
    staged: Vec<StagedPacket>,
    files: Vec<InventoryFile>,
}

/// A packet held until the active recovery-set ID is known.
enum StagedPacket {
    /// Contents kept, charged to the budget's retained meters.
    Held {
        packet: Packet,
        set_id: RecoverySetId,
        bytes: usize,
        file: usize,
    },
    /// Contents dropped on arrival because the builder already holds this key.
    /// Only the record survives, so the packet can still be counted as work
    /// once the set filter has been applied.
    KnownDuplicate { set_id: RecoverySetId, file: usize },
}

struct InventoryFile {
    path: PathBuf,
    purgeable: bool,
    /// At least one packet from this file survived the recovery-set filter.
    contributed: bool,
    /// Packets this file yielded, whatever became of them.
    scanned: u32,
}

impl<'a> InventoryLoader<'a> {
    fn new(budget: &'a PacketScanBudget) -> Self {
        Self {
            budget,
            builder: Par2FileSetBuilder::new(),
            diagnostics: PacketDiagnostics::default(),
            active_set_id: None,
            staged: Vec::new(),
            files: Vec::new(),
        }
    }

    fn begin_file(&mut self, path: PathBuf, purgeable: bool) {
        self.files.push(InventoryFile {
            path,
            purgeable,
            contributed: false,
            scanned: 0,
        });
    }

    fn end_file(&mut self, optional: bool) {
        let file = self.files.last().expect("begin_file precedes end_file");
        if file.scanned == 0 && !optional {
            self.diagnostics.corrupt_packets += 1;
        }
    }

    /// Absorb a packet whose recovery set has already been checked.
    ///
    /// The budget is charged inside the builder, and only for what the builder
    /// actually keeps.
    fn commit(&mut self, packet: Packet, set_id: RecoverySetId, file: usize) -> Result<()> {
        self.diagnostics.packets_loaded += 1;
        self.files[file].contributed = true;
        if self
            .builder
            .add_packet_budgeted(packet, 0, Some(set_id), self.budget)?
            == PacketAdmission::Duplicate
        {
            self.diagnostics.duplicate_packets += 1;
        }
        Ok(())
    }

    /// Move everything staged into the builder now that the active set is known.
    fn flush_staged(&mut self) -> Result<()> {
        for staged in std::mem::take(&mut self.staged) {
            self.budget.release_bytes(size_of::<StagedPacket>());
            match staged {
                StagedPacket::Held {
                    packet,
                    set_id,
                    bytes,
                    file,
                } => {
                    // Hand back the staging charge; `commit` re-charges for
                    // whatever the builder ends up keeping.
                    self.budget.release_retained(bytes);
                    if self.active_set_id.is_some_and(|active| active != set_id) {
                        self.diagnostics.conflicting_packets += 1;
                        continue;
                    }
                    self.commit(packet, set_id, file)?;
                }
                StagedPacket::KnownDuplicate { set_id, file } => {
                    if self.active_set_id.is_some_and(|active| active != set_id) {
                        self.diagnostics.conflicting_packets += 1;
                        continue;
                    }
                    self.diagnostics.packets_loaded += 1;
                    self.diagnostics.duplicate_packets += 1;
                    self.files[file].contributed = true;
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<PacketInventory> {
        // No Main packet anywhere leaves the stage unfiltered; flush it so the
        // builder can report the real reason rather than an empty set.
        self.flush_staged()?;
        self.budget.check_cancelled()?;

        let purge_paths = self
            .files
            .iter()
            .filter(|file| {
                file.purgeable
                    && (file.contributed || !file.path.exists() || is_par2_path(&file.path))
            })
            .map(|file| file.path.clone())
            .collect();

        self.budget.check_cancelled()?;
        let set = self.builder.build()?;
        Ok(PacketInventory {
            set,
            diagnostics: self.diagnostics,
            purge_paths,
        })
    }
}

impl PacketSink for InventoryLoader<'_> {
    fn accept(
        &mut self,
        packet: Packet,
        _offset: u64,
        recovery_set_id: RecoverySetId,
    ) -> Result<()> {
        let file = self.files.len() - 1;
        self.files[file].scanned += 1;

        let newly_active = match (&packet, self.active_set_id) {
            (Packet::Main(main), None) => {
                self.active_set_id = Some(main.recovery_set_id);
                true
            }
            _ => false,
        };

        if let Some(active) = self.active_set_id
            && recovery_set_id != active
        {
            self.diagnostics.conflicting_packets += 1;
            return Ok(());
        }

        if newly_active {
            // Everything staged behind this Main can now be filtered.
            self.flush_staged()?;
        }

        if self.active_set_id.is_some() {
            return self.commit(packet, recovery_set_id, file);
        }

        // Still waiting on the first Main packet. Stage the packet, unless the
        // builder already holds its key, in which case only the fact of it
        // needs to survive.
        self.budget.charge_bytes(size_of::<StagedPacket>())?;
        crate::packet::budget::reserve_fallible(&mut self.staged, 1)?;
        if self.builder.would_duplicate(&packet) {
            self.staged.push(StagedPacket::KnownDuplicate {
                set_id: recovery_set_id,
                file,
            });
            return Ok(());
        }
        let bytes = packet_retained_bytes(&packet);
        self.budget.charge_retained(bytes)?;
        self.staged.push(StagedPacket::Held {
            packet,
            set_id: recovery_set_id,
            bytes,
            file,
        });
        Ok(())
    }
}

pub(crate) struct RepairState {
    pub(crate) set: Par2FileSet,
    pub(crate) files: Vec<SourceFileEntry>,
    pub(crate) blocks: Vec<SourceBlock>,
    file_index_by_id: HashMap<FileId, usize>,
    block_index_by_file_slice: HashMap<(FileId, u32), usize>,
    hash_table: VerificationHashTable,
    /// Handle serving every [`SourceLocation::Access`] location this state
    /// holds. `None` is the ordinary filesystem-only state.
    pub(crate) source_access: Option<Arc<dyn FileAccess + Send + Sync>>,
    discarded_recovery_blocks: u32,
    inconsistent_packets: u32,
    discarded_recoverable_files: u32,
}

pub(crate) struct RepairInstall {
    pub(crate) staging: RepairStaging,
    pub(crate) staged_file_ids: HashSet<FileId>,
    pub(crate) bytes_copied: u64,
    pub(crate) bytes_reconstructed: u64,
    pub(crate) validation_bytes: u64,
    /// Per staged file, the slices the repair rebuilt and checked in memory
    /// against their IFSC entries as it wrote them. Post-repair verification
    /// reads back only the other slices.
    pub(crate) rebuilt_checked: HashMap<FileId, Vec<bool>>,
    /// Set when a rebuilt slice failed that check: the staged output is not
    /// to be installed.
    pub(crate) rebuilt_failure: Option<RebuiltSliceMismatch>,
}

impl RepairInstall {
    /// Post-repair verification of the staged files: the slices the repair
    /// rebuilt were checked as they were written, so only the slices staging
    /// copied are read back. A rebuilt slice that failed its check returns
    /// [`Par2Error::RebuiltSliceCheckFailed`]; anything left damaged,
    /// [`Par2Error::ReedSolomonError`].
    pub(crate) fn verify_staged(
        &self,
        set: &Par2FileSet,
        files: &[SourceFileEntry],
        source_access: Option<Arc<dyn FileAccess + Send + Sync>>,
        verification: &VerificationResult,
        reads: verify::Reads<'_>,
    ) -> Result<VerificationResult> {
        if let Some(failure) = &self.rebuilt_failure {
            return Err(failure.clone().into_error());
        }
        let repaired_access = RepairVerificationAccess::new(
            files,
            &self.staging,
            &self.staged_file_ids,
            source_access,
        );
        let staged_ids: Vec<FileId> = set
            .recovery_file_ids
            .iter()
            .filter(|file_id| self.staged_file_ids.contains(file_id))
            .copied()
            .collect();
        let post_staged = verify::verify_repaired_file_ids_parallel_with_proven(
            set,
            &repaired_access,
            &staged_ids,
            &self.rebuilt_checked,
            reads,
        );
        let post = verify::merge_verification_results(set, verification, post_staged);
        if post.total_missing_blocks > 0
            || !post
                .files
                .iter()
                .all(|file| matches!(file.status, FileStatus::Complete))
        {
            return Err(Par2Error::ReedSolomonError {
                reason: format!(
                    "post-repair verification failed: {} blocks remain damaged",
                    post.total_missing_blocks
                ),
            });
        }
        Ok(post)
    }
}

struct RepairExecutionAccess<'a> {
    slice_size: u64,
    staging: &'a RepairStaging,
    /// The staged files, by their names in the staging folder.
    staged_names: HashMap<FileId, PathBuf>,
    source_locations: HashMap<(FileId, u32), BlockLocation>,
    source_blocks: HashMap<(FileId, u32), SourceBlock>,
    source_files: HashMap<PathBuf, File>,
    reconstruction_copy_targets: ReconstructionCopyTargets,
    staged_writers: Mutex<HashMap<FileId, File>>,
    /// Handle serving every [`SourceLocation::Access`] location. Absent when
    /// the state has no access-backed sources.
    source_access: Option<Arc<dyn FileAccess + Send + Sync>>,
    source_snapshots: Option<HashMap<PathBuf, CarriedFileStat>>,
    stream_validation: Mutex<HashMap<(FileId, u32), StreamSourceValidation>>,
    validation_bytes: AtomicU64,
}

#[derive(Default)]
struct RepairExecutionContext {
    source_access: Option<Arc<dyn FileAccess + Send + Sync>>,
    source_snapshots: Option<HashMap<PathBuf, CarriedFileStat>>,
    reconstruction_copy_targets: ReconstructionCopyTargets,
}

struct StreamSourceValidation {
    next_offset: u64,
    crc32: Option<Crc32Hasher>,
    last_stripe: Option<(u64, usize, u32)>,
    finalized: bool,
}

impl<'a> RepairExecutionAccess<'a> {
    fn new(
        staging: &'a RepairStaging,
        files: &[SourceFileEntry],
        blocks: &[SourceBlock],
        staged_file_ids: &HashSet<FileId>,
        slice_size: u64,
        context: RepairExecutionContext,
    ) -> io::Result<Self> {
        let RepairExecutionContext {
            source_access,
            source_snapshots,
            reconstruction_copy_targets,
        } = context;
        let staged_names: HashMap<FileId, PathBuf> = files
            .iter()
            .filter(|file| staged_file_ids.contains(&file.file_id))
            .map(|file| (file.file_id, PathBuf::from(&file.safe_name)))
            .collect();
        let source_locations: HashMap<(FileId, u32), BlockLocation> = blocks
            .iter()
            .filter_map(|block| {
                block
                    .location
                    .clone()
                    .map(|location| ((block.file_id, block.local_index), location))
            })
            .collect();
        let source_blocks = blocks
            .iter()
            .filter(|block| block.location.is_some())
            .map(|block| ((block.file_id, block.local_index), block.clone()))
            .collect();
        // Only path-backed sources get a file handle. Access-backed sources
        // are read through `source_access` and never opened from disk.
        let source_files = source_locations
            .values()
            .filter_map(|location| location.path().map(Path::to_path_buf))
            .collect::<HashSet<_>>()
            .into_iter()
            .map(|path| {
                File::open(&path)
                    .map(|file| (path.clone(), file))
                    .map_err(|_| source_changed_io(&path))
            })
            .collect::<io::Result<HashMap<_, _>>>()?;
        let staged_writers = staged_names
            .iter()
            .map(|(file_id, name)| staging.open_write(name).map(|file| (*file_id, file)))
            .collect::<io::Result<HashMap<_, _>>>()?;

        Ok(Self {
            slice_size,
            staging,
            staged_names,
            source_locations,
            source_blocks,
            source_files,
            reconstruction_copy_targets,
            staged_writers: Mutex::new(staged_writers),
            source_access,
            source_snapshots,
            stream_validation: Mutex::new(HashMap::new()),
            validation_bytes: AtomicU64::new(0),
        })
    }

    /// The handle serving access-backed sources. Reaching an access-backed
    /// location without one is a wiring defect, so it reports as a changed
    /// source rather than silently falling back to disk.
    fn access(&self, file_id: FileId) -> io::Result<&(dyn FileAccess + Send + Sync)> {
        self.source_access
            .as_deref()
            .ok_or_else(|| source_location_changed_io(&SourceLocation::Access(file_id)))
    }

    fn validation_bytes(&self) -> u64 {
        self.validation_bytes.load(Ordering::Relaxed)
    }

    fn ensure_source_unchanged(&self, path: &Path) -> io::Result<()> {
        let Some(snapshots) = self.source_snapshots.as_ref() else {
            return Ok(());
        };
        let Some(expected) = snapshots.get(path) else {
            return Ok(());
        };
        if stat_for_carry(path) == *expected {
            Ok(())
        } else {
            Err(source_changed_io(path))
        }
    }

    fn validate_source_chunk(
        &self,
        file_id: FileId,
        local_slice: u32,
        slice_offset: u64,
        data: &[u8],
    ) -> io::Result<()> {
        let Some(expected) = self.source_blocks.get(&(file_id, local_slice)) else {
            return Ok(());
        };
        let stripe_crc = checksum::crc32(data);
        let mut states = self
            .stream_validation
            .lock()
            .map_err(|_| io::Error::other("source validation state lock poisoned"))?;
        let state =
            states
                .entry((file_id, local_slice))
                .or_insert_with(|| StreamSourceValidation {
                    next_offset: 0,
                    crc32: Some(Crc32Hasher::new()),
                    last_stripe: None,
                    finalized: false,
                });

        if state.finalized {
            return match state.last_stripe {
                Some((start, len, crc))
                    if start == slice_offset && len == data.len() && crc == stripe_crc =>
                {
                    // GPU fallback replays only the current outer stripe.
                    // Do not advance checksum or accounting twice.
                    Ok(())
                }
                _ => Err(source_location_changed_io(
                    &self.source_locations[&(file_id, local_slice)].source,
                )),
            };
        }
        if slice_offset != state.next_offset {
            return match state.last_stripe {
                Some((start, len, crc))
                    if start == slice_offset && len == data.len() && crc == stripe_crc =>
                {
                    // GPU fallback replays only the current outer stripe.
                    // Do not advance checksum or accounting twice.
                    Ok(())
                }
                _ => Err(source_location_changed_io(
                    &self.source_locations[&(file_id, local_slice)].source,
                )),
            };
        }
        if state.next_offset.saturating_add(data.len() as u64) > expected.expected_len {
            return Err(source_location_changed_io(
                &self.source_locations[&(file_id, local_slice)].source,
            ));
        }
        state
            .crc32
            .as_mut()
            .expect("unfinalized source checksum")
            .update(data);
        self.validation_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        state.last_stripe = Some((slice_offset, data.len(), stripe_crc));
        state.next_offset += data.len() as u64;
        if state.next_offset == expected.expected_len {
            let mut crc32 = state.crc32.take().expect("unfinalized source checksum");
            update_crc_zeros(
                &mut crc32,
                self.slice_size.saturating_sub(expected.expected_len),
            );
            if crc32.finalize() != expected.checksum.crc32 {
                return Err(source_location_changed_io(
                    &self.source_locations[&(file_id, local_slice)].source,
                ));
            }
            state.finalized = true;
        }
        Ok(())
    }

    fn staged_name(&self, file_id: &FileId) -> io::Result<&Path> {
        self.staged_names
            .get(file_id)
            .map(PathBuf::as_path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "repair target not staged"))
    }

    /// Copy one source stripe into its staged destination after the source
    /// bytes have been read and, when requested, checksum-validated. Replays
    /// after a backend fallback write the same positional range again, which
    /// keeps the operation idempotent without rereading the source.
    fn copy_reconstruction_chunk(
        &self,
        file_id: FileId,
        local_slice: u32,
        slice_offset: u64,
        data: &[u8],
    ) -> io::Result<()> {
        let Some(target) = self
            .reconstruction_copy_targets
            .get(&(file_id, local_slice))
        else {
            return Ok(());
        };
        let Some(relative_end) = slice_offset.checked_add(data.len() as u64) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reconstruction copy range overflow",
            ));
        };
        if relative_end > target.len {
            return Err(source_location_changed_io(&target.src));
        }
        let dst_offset = target
            .dst_offset
            .checked_add(slice_offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "staged offset overflow"))?;
        let mut writers = self
            .staged_writers
            .lock()
            .map_err(|_| io::Error::other("staged writer lock poisoned"))?;
        let writer = writers.get_mut(&file_id).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "staged writer handle not cached")
        })?;
        write_all_file_at(writer, data, dst_offset)
    }
}

impl crate::verify::FileAccess for RepairExecutionAccess<'_> {
    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        if offset.is_multiple_of(self.slice_size) {
            let local_slice = u32::try_from(offset / self.slice_size).ok();
            if let Some((location, expected)) = local_slice.and_then(|local_slice| {
                self.source_locations
                    .get(&(*file_id, local_slice))
                    .zip(self.source_blocks.get(&(*file_id, local_slice)))
            }) && len == expected.expected_len
                && location.len == expected.expected_len
            {
                let mut buf = vec![0u8; expected.expected_len as usize];
                match &location.source {
                    SourceLocation::Path(path) => {
                        self.ensure_source_unchanged(path)?;
                        let file = self.source_files.get(path).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::NotFound, "source file handle not cached")
                        })?;
                        read_exact_file_at(file, &mut buf, location.offset)
                            .map_err(|_| source_changed_io(path))?;
                        let file_len = file
                            .metadata()
                            .ok()
                            .map_or(location.len, |metadata| metadata.len());
                        crate::file_cache::drop_touched_file_cache(
                            file,
                            path,
                            file_len,
                            location.offset,
                            buf.len() as u64,
                        );
                    }
                    SourceLocation::Access(source_id) => {
                        read_exact_from_access(
                            self.access(*source_id)?,
                            source_id,
                            location.offset,
                            &mut buf,
                        )
                        .map_err(|_| source_location_changed_io(&location.source))?;
                    }
                }
                let mut checksum = checksum::SliceChecksumState::new();
                checksum.update(&buf);
                let (crc32, md5) = checksum.finalize(Some(self.slice_size));
                if crc32 != expected.checksum.crc32 || md5 != expected.checksum.md5 {
                    return Err(source_location_changed_io(&location.source));
                }
                self.validation_bytes
                    .fetch_add(buf.len() as u64, Ordering::Relaxed);
                let local_slice = u32::try_from(offset / self.slice_size).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "source slice index overflow")
                })?;
                self.copy_reconstruction_chunk(*file_id, local_slice, 0, &buf)?;
                return Ok(buf);
            }
        }
        let requested = crate::disk::read_range_len(len)?;
        let mut buf = Vec::with_capacity(requested);
        let mut current_offset = offset;
        while buf.len() < requested {
            let slice_offset = current_offset % self.slice_size;
            let chunk_len =
                (self.slice_size - slice_offset).min((requested - buf.len()) as u64) as usize;
            if chunk_len == 0 {
                break;
            }
            let start = buf.len();
            buf.resize(start + chunk_len, 0);
            let read_len = self.read_file_range_into(
                file_id,
                current_offset,
                &mut buf[start..start + chunk_len],
            )?;
            buf.truncate(start + read_len);
            if read_len == 0 {
                break;
            }
            current_offset += read_len as u64;
        }
        Ok(buf)
    }

    /// Single reader: each read of a source slice feeds that slice's
    /// in-order stream validation and its copy into the staged output.
    fn positioned_reads(&self, _file_id: &FileId) -> bool {
        false
    }

    fn advise(&self, _file_id: &FileId, _offset: u64, _len: u64) -> io::Result<bool> {
        Ok(false)
    }

    fn open_range_reader(
        &self,
        _file_id: &FileId,
    ) -> io::Result<Option<Box<dyn crate::verify::FileRangeReader>>> {
        Ok(None)
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        if let Some(slice_index) = offset.checked_div(self.slice_size) {
            let local_slice = slice_index as u32;
            let slice_offset = offset % self.slice_size;
            if let Some(location) = self.source_locations.get(&(*file_id, local_slice)) {
                if slice_offset >= location.len {
                    if let SourceLocation::Path(path) = &location.source {
                        self.ensure_source_unchanged(path)?;
                    }
                    return Ok(0);
                }
                let len = (dst.len() as u64).min(location.len - slice_offset) as usize;
                let read_offset = location.offset + slice_offset;
                match &location.source {
                    SourceLocation::Path(path) => {
                        self.ensure_source_unchanged(path)?;
                        let file = self.source_files.get(path).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::NotFound, "source file handle not cached")
                        })?;
                        // `read_exact_file_at`, not a bare `read_file_at` plus a
                        // length check: a positional read may legally come back
                        // short, and `fd_pread` under wasmtime always does above
                        // 64 KiB (on *both* wasm targets — see
                        // `disk::read_filled`). Treating that as a changed source
                        // would abort reconstruction on any set whose slice size
                        // exceeds the host's cap. The loop keeps the same
                        // "anything less than a full fill is a changed source"
                        // outcome for a genuinely truncated file.
                        read_exact_file_at(file, &mut dst[..len], read_offset)
                            .map_err(|_| source_changed_io(path))?;
                        let read = len;
                        let file_len = file
                            .metadata()
                            .ok()
                            .map_or(location.len, |metadata| metadata.len());
                        crate::file_cache::drop_touched_file_cache(
                            file,
                            path,
                            file_len,
                            read_offset,
                            read as u64,
                        );
                    }
                    SourceLocation::Access(source_id) => {
                        read_exact_from_access(
                            self.access(*source_id)?,
                            source_id,
                            read_offset,
                            &mut dst[..len],
                        )
                        .map_err(|_| source_location_changed_io(&location.source))?;
                    }
                }
                self.validate_source_chunk(*file_id, local_slice, slice_offset, &dst[..len])?;
                self.copy_reconstruction_chunk(*file_id, local_slice, slice_offset, &dst[..len])?;
                return Ok(len);
            }
        }

        let name = self.staged_name(file_id)?;
        let mut file = self.staging.open_read(name)?;
        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(offset))?;
        let read = crate::disk::read_filled(&mut file, dst)?;
        crate::file_cache::drop_touched_file_cache(&file, name, file_len, offset, read as u64);
        Ok(read)
    }

    fn open_sequential_reader(
        &self,
        file_id: &FileId,
    ) -> io::Result<Option<Box<dyn std::io::Read>>> {
        if self
            .source_locations
            .keys()
            .any(|(source_file_id, _)| source_file_id == file_id)
        {
            return Ok(None);
        }

        let name = self.staged_name(file_id)?;
        Ok(Some(Box::new(crate::file_cache::CacheAdvisedReader::over(
            self.staging.open_read(name)?,
            name,
        )?)))
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.file_length(file_id).is_some()
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        self.staging.file_len(self.staged_names.get(file_id)?)
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        let name = self.staged_name(file_id)?;
        crate::file_cache::CacheAdvisedReader::over(self.staging.open_read(name)?, name)?
            .read_to_vec()
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        self.staged_name(file_id)?;
        let mut writers = self
            .staged_writers
            .lock()
            .map_err(|_| io::Error::other("staged writer lock poisoned"))?;
        let file = writers.get_mut(file_id).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "staged writer handle not cached")
        })?;
        write_all_file_at(file, data, offset)
    }

    /// Provided recovery payloads come from the caller's handle, the same one
    /// that serves access-backed sources. Without one, the default refusal.
    fn read_recovery_range_into(
        &self,
        exponent: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<()> {
        match self.source_access.as_deref() {
            Some(access) => access.read_recovery_range_into(exponent, offset, dst),
            None => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "recovery block {exponent} is provided by the caller, but the repair has no caller FileAccess"
                ),
            )),
        }
    }
}

#[cfg(unix)]
pub(crate) fn read_file_at(file: &File, dst: &mut [u8], offset: u64) -> io::Result<usize> {
    file.read_at(dst, offset)
}

#[cfg(unix)]
fn write_file_at(file: &File, src: &[u8], offset: u64) -> io::Result<usize> {
    file.write_at(src, offset)
}

#[cfg(windows)]
fn write_file_at(file: &File, src: &[u8], offset: u64) -> io::Result<usize> {
    file.seek_write(src, offset)
}

/// Positional write on wasi, via `libc::pwrite`.
///
/// The previous portable fallback (`try_clone` + `seek` + `write`) could never
/// succeed here: `File::try_clone` is `Unsupported` on wasip1, so every staged
/// repair write failed at the first call. `pwrite` is both correct and a closer
/// match to the `unix` arm — it does not disturb the handle's seek cursor,
/// which is the property the shared-handle callers rely on.
#[cfg(target_os = "wasi")]
fn write_file_at(file: &File, src: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    // SAFETY: `src` is a valid initialized slice of `src.len()` bytes and the
    // fd is owned by `file`, which outlives the call.
    let written = unsafe {
        libc::pwrite(
            file.as_raw_fd(),
            src.as_ptr().cast::<libc::c_void>(),
            src.len(),
            offset as libc::off_t,
        )
    };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(written as usize)
}

#[cfg(not(any(unix, windows, target_os = "wasi")))]
fn write_file_at(file: &File, src: &[u8], offset: u64) -> io::Result<usize> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.write(src)
}

pub(crate) fn write_all_file_at(file: &File, mut src: &[u8], mut offset: u64) -> io::Result<()> {
    while !src.is_empty() {
        let written = write_file_at(file, src, offset)?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write the complete staged range",
            ));
        }
        src = &src[written..];
        offset += written as u64;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn read_file_at(file: &File, dst: &mut [u8], offset: u64) -> io::Result<usize> {
    file.seek_read(dst, offset)
}

/// Positional read on wasi, via `libc::pread`; see [`write_file_at`] for why
/// the `try_clone` fallback is unusable on this target.
#[cfg(target_os = "wasi")]
pub(crate) fn read_file_at(file: &File, dst: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    // SAFETY: `dst` is a valid writable slice of `dst.len()` bytes and the fd is
    // owned by `file`, which outlives the call.
    let read = unsafe {
        libc::pread(
            file.as_raw_fd(),
            dst.as_mut_ptr().cast::<libc::c_void>(),
            dst.len(),
            offset as libc::off_t,
        )
    };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(read as usize)
}

#[cfg(not(any(unix, windows, target_os = "wasi")))]
pub(crate) fn read_file_at(file: &File, dst: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read(dst)
}

/// Positional `read_exact`: fills `dst` from `offset` without relying on the
/// handle's seek cursor, so parallel scan segments can share one handle.
pub(crate) fn read_exact_file_at(
    file: &File,
    mut dst: &mut [u8],
    mut offset: u64,
) -> io::Result<()> {
    while !dst.is_empty() {
        match read_file_at(file, dst, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(read) => {
                dst = &mut dst[read..];
                offset += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Where post-repair verification reads a file from.
enum VerifiedFile {
    /// Its name in the staging folder.
    Staged(PathBuf),
    /// Its own path: the repair left it alone.
    InPlace(PathBuf),
}

pub(crate) struct RepairVerificationAccess<'a> {
    staging: &'a RepairStaging,
    files: HashMap<FileId, VerifiedFile>,
    /// Handle serving files that were *not* staged for repair. Present only
    /// for access-backed states, where an unstaged file's bytes were never on
    /// disk and reading its `safe_path` would read whatever else lives there.
    unstaged_access: Option<Arc<dyn FileAccess + Send + Sync>>,
}

impl<'a> RepairVerificationAccess<'a> {
    pub(crate) fn new(
        files: &[SourceFileEntry],
        staging: &'a RepairStaging,
        staged_file_ids: &HashSet<FileId>,
        unstaged_access: Option<Arc<dyn FileAccess + Send + Sync>>,
    ) -> Self {
        let files = files
            .iter()
            .filter(|file| unstaged_access.is_none() || staged_file_ids.contains(&file.file_id))
            .map(|file| {
                let from = if staged_file_ids.contains(&file.file_id) {
                    VerifiedFile::Staged(PathBuf::from(&file.safe_name))
                } else {
                    VerifiedFile::InPlace(file.safe_path.clone())
                };
                (file.file_id, from)
            })
            .collect();

        Self {
            staging,
            files,
            unstaged_access,
        }
    }

    /// Open a file for one read, with the name its cache advice is logged by.
    fn open(&self, file_id: &FileId) -> io::Result<(File, &Path)> {
        match self.files.get(file_id) {
            Some(VerifiedFile::Staged(name)) => Ok((self.staging.open_read(name)?, name)),
            Some(VerifiedFile::InPlace(path)) => Ok((File::open(path)?, path)),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "unknown file ID")),
        }
    }

    /// The serving handle for a file that has no staged output. Only an
    /// access-backed verification has one; otherwise the file is on disk.
    fn unstaged(&self, file_id: &FileId) -> Option<&(dyn FileAccess + Send + Sync)> {
        if self.files.contains_key(file_id) {
            return None;
        }
        self.unstaged_access.as_deref()
    }
}

impl crate::verify::FileAccess for RepairVerificationAccess<'_> {
    /// A staged file is opened for every read, so reads of it from several
    /// threads share nothing; an unstaged one answers through its access.
    fn positioned_reads(&self, file_id: &FileId) -> bool {
        match self.unstaged(file_id) {
            Some(access) => access.positioned_reads(file_id),
            None => self.files.contains_key(file_id),
        }
    }

    fn advise(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<bool> {
        if let Some(access) = self.unstaged(file_id) {
            return access.advise(file_id, offset, len);
        }
        // Where the platform has no advice, open nothing to be told so.
        if !crate::read_strategy::ADVISES {
            return Ok(false);
        }
        crate::read_strategy::advise_file(&self.open(file_id)?.0, offset, len)
    }

    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        if let Some(access) = self.unstaged(file_id) {
            return access.read_file_range(file_id, offset, len);
        }
        let (mut file, path) = self.open(file_id)?;
        let file_len = file.metadata()?.len();
        let mut buf = vec![0u8; crate::disk::read_range_len(len)?];
        file.seek(SeekFrom::Start(offset))?;
        let read_len = crate::disk::read_filled(&mut file, &mut buf)?;
        crate::file_cache::drop_touched_file_cache(&file, path, file_len, offset, read_len as u64);
        buf.truncate(read_len);
        Ok(buf)
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        if let Some(access) = self.unstaged(file_id) {
            return access.read_file_range_into(file_id, offset, dst);
        }
        let (mut file, path) = self.open(file_id)?;
        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(offset))?;
        let read = crate::disk::read_filled(&mut file, dst)?;
        crate::file_cache::drop_touched_file_cache(&file, path, file_len, offset, read as u64);
        Ok(read)
    }

    fn open_sequential_reader(
        &self,
        file_id: &FileId,
    ) -> io::Result<Option<Box<dyn std::io::Read>>> {
        if self.unstaged(file_id).is_some() {
            return Ok(None);
        }
        let (file, path) = self.open(file_id)?;
        Ok(Some(Box::new(crate::file_cache::CacheAdvisedReader::over(
            file, path,
        )?)))
    }

    /// Range readers serve repair input; verification reads through
    /// [`Self::read_file_range_into`].
    fn open_range_reader(
        &self,
        _file_id: &FileId,
    ) -> io::Result<Option<Box<dyn crate::verify::FileRangeReader>>> {
        Ok(None)
    }

    /// Verification reads no recovery data.
    fn read_recovery_range_into(
        &self,
        exponent: u32,
        _offset: u64,
        _dst: &mut [u8],
    ) -> io::Result<()> {
        Err(crate::verify::no_recovery_data(exponent))
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        if let Some(access) = self.unstaged(file_id) {
            return access.file_exists(file_id);
        }
        match self.files.get(file_id) {
            Some(VerifiedFile::Staged(name)) => self.staging.file_len(name).is_some(),
            Some(VerifiedFile::InPlace(path)) => path.exists(),
            None => false,
        }
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        if let Some(access) = self.unstaged(file_id) {
            return access.file_length(file_id);
        }
        match self.files.get(file_id)? {
            VerifiedFile::Staged(name) => self.staging.file_len(name),
            VerifiedFile::InPlace(path) => fs::metadata(path).ok().map(|metadata| metadata.len()),
        }
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        if let Some(access) = self.unstaged(file_id) {
            return access.read_file(file_id);
        }
        let (file, path) = self.open(file_id)?;
        crate::file_cache::CacheAdvisedReader::over(file, path)?.read_to_vec()
    }

    fn write_file_range(
        &mut self,
        _file_id: &FileId,
        _offset: u64,
        _data: &[u8],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "verification access is read-only",
        ))
    }
}

impl RepairState {
    /// Conservative preflight estimate used before allocating the retained
    /// block map and verification hash table.
    pub(crate) fn estimated_retained_bytes_from_set(base_dir: &Path, set: &Par2FileSet) -> usize {
        let recoverable_blocks = set
            .recovery_file_ids
            .iter()
            .filter_map(|file_id| set.slice_checksums.get(file_id))
            .fold(0usize, |total, checksums| {
                total.saturating_add(checksums.len())
            });
        let recoverable_files = set.recovery_file_ids.len();
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(std::mem::size_of::<Par2FileSet>())
            .saturating_add(
                recoverable_files.saturating_mul(
                    std::mem::size_of::<SourceFileEntry>()
                        .saturating_add(std::mem::size_of::<(FileId, usize)>() * 2),
                ),
            )
            .saturating_add(
                recoverable_blocks.saturating_mul(
                    std::mem::size_of::<SourceBlock>()
                        .saturating_add(std::mem::size_of::<((FileId, u32), usize)>() * 2)
                        .saturating_add(std::mem::size_of::<(u32, Vec<usize>)>() * 2)
                        .saturating_add(std::mem::size_of::<usize>()),
                ),
            )
            .saturating_add(
                set.recovery_file_ids
                    .len()
                    .saturating_mul(std::mem::size_of::<FileId>()),
            )
            .saturating_add(
                set.non_recovery_file_ids
                    .len()
                    .saturating_mul(std::mem::size_of::<FileId>()),
            )
            .saturating_add(
                set.files
                    .len()
                    .saturating_mul(std::mem::size_of::<(FileId, FileDescription)>() * 2),
            )
            .saturating_add(
                set.slice_checksums
                    .len()
                    .saturating_mul(std::mem::size_of::<(FileId, Vec<SliceChecksum>)>() * 2),
            );

        for description in set.files.values() {
            bytes = bytes
                .saturating_add(description.par2_name.len())
                .saturating_add(description.filename.len())
                .saturating_add(description.filename.len())
                .saturating_add(base_dir.as_os_str().len())
                .saturating_add(1);
        }
        for checksums in set.slice_checksums.values() {
            bytes = bytes.saturating_add(
                checksums
                    .len()
                    .saturating_mul(std::mem::size_of::<SliceChecksum>()),
            );
        }
        for recovery in set.recovery_slices.values() {
            bytes = bytes
                .saturating_add(std::mem::size_of_val(recovery).saturating_mul(2))
                .saturating_add(match recovery.data.as_bytes() {
                    Some(data) => data.len(),
                    None => recovery
                        .data
                        .file_span()
                        .map_or(0, |(path, _, _)| path.as_os_str().len()),
                });
        }
        if let Some(creator) = &set.creator {
            bytes = bytes.saturating_add(creator.len());
        }
        bytes
    }

    pub(crate) fn from_set(base_dir: &Path, set: Par2FileSet) -> Result<Self> {
        Self::from_set_with_access(base_dir, set, None)
    }

    /// Build a state whose sources are served by `source_access` instead of
    /// (or alongside) the filesystem. `base_dir` still names where repair
    /// *output* lands; only source reads change.
    pub(crate) fn from_set_with_access(
        base_dir: &Path,
        mut set: Par2FileSet,
        source_access: Option<Arc<dyn FileAccess + Send + Sync>>,
    ) -> Result<Self> {
        crate::par2_set::checked_slice_len(set.slice_size)?;
        let mut discarded_recovery_blocks = 0;
        let slice_size = set.slice_size;
        set.recovery_slices.retain(|_, recovery| {
            let keep = recovery.data.len() as u64 == slice_size;
            if !keep {
                discarded_recovery_blocks += 1;
            }
            keep
        });

        let mut inconsistent_packets = 0;
        let mut discarded_recoverable_files = 0;
        let mut files = Vec::new();
        let mut blocks = Vec::new();
        let mut file_index_by_id = HashMap::new();
        let mut block_index_by_file_slice = HashMap::new();

        for file_id in set
            .recovery_file_ids
            .iter()
            .chain(set.non_recovery_file_ids.iter())
        {
            let recoverable = set.recovery_file_ids.contains(file_id);
            let Some(desc) = set.files.get(file_id) else {
                inconsistent_packets += 1;
                if recoverable {
                    discarded_recoverable_files += 1;
                }
                continue;
            };
            let safe_path = base_dir.join(&desc.filename);
            let first_block = blocks.len();
            let expected_blocks =
                usize::try_from(set.slice_count_for_file(desc.length)).map_err(|_| {
                    Par2Error::ResourceLimitExceeded {
                        reason: format!(
                            "file {} has more than {MAX_SLICES_PER_FILE} addressable PAR2 slices",
                            desc.filename
                        ),
                    }
                })?;
            if expected_blocks > MAX_SLICES_PER_FILE {
                return Err(Par2Error::ResourceLimitExceeded {
                    reason: format!(
                        "file {} has {expected_blocks} PAR2 slices; max is {MAX_SLICES_PER_FILE}",
                        desc.filename
                    ),
                });
            }
            let mut block_count = 0usize;

            if recoverable {
                if expected_blocks == 0 {
                    // Zero-length files have no IFSC entries but still need a
                    // source entry so repair can create/verify the target.
                } else if let Some(checksum_count) = set
                    .slice_checksums
                    .get(file_id)
                    .map(|checksums| checksums.len())
                {
                    if checksum_count != expected_blocks {
                        // A bad IFSC packet is unusable block metadata, not
                        // proof that the described file can be ignored.
                        set.slice_checksums.remove(file_id);
                        inconsistent_packets += 1;
                    } else if let Some(checksums) = set.slice_checksums.get(file_id) {
                        block_count = checksums.len();
                        for (local_index, checksum) in checksums.iter().enumerate() {
                            let offset = local_index as u64 * slice_size;
                            let expected_len = desc.length.saturating_sub(offset).min(slice_size);
                            let global_index = blocks.len();
                            block_index_by_file_slice
                                .insert((*file_id, local_index as u32), global_index);
                            blocks.push(SourceBlock {
                                global_index,
                                file_id: *file_id,
                                local_index: local_index as u32,
                                expected_len,
                                checksum: *checksum,
                                location: None,
                            });
                        }
                    }
                } else {
                    // A missing IFSC packet removes block-scanner evidence for
                    // this file, but FileDesc still permits exact full-hash
                    // verification and RS output.
                    inconsistent_packets += 1;
                }
            }

            let entry = SourceFileEntry {
                file_id: *file_id,
                par2_name: desc.par2_name.clone(),
                safe_path,
                safe_name: desc.filename.clone(),
                length: desc.length,
                hash_full: desc.hash_full,
                hash_16k: desc.hash_16k,
                recoverable,
                first_block,
                expected_block_count: if recoverable { expected_blocks } else { 0 },
                block_count: if recoverable { block_count } else { 0 },
                target_exists: false,
                complete_location: None,
                non_canonical_complete_source_count: 0,
            };
            file_index_by_id.insert(*file_id, files.len());
            files.push(entry);
        }

        let hash_table = VerificationHashTable::new(&blocks, slice_size);

        Ok(Self {
            set,
            files,
            blocks,
            file_index_by_id,
            block_index_by_file_slice,
            hash_table,
            source_access,
            discarded_recovery_blocks,
            inconsistent_packets,
            discarded_recoverable_files,
        })
    }

    /// Conservative heap bytes that may be added when a complete source
    /// location is cloned into the file entry and each of its block locations.
    /// An access-backed source owns no heap, so its budget is zero — which is
    /// the honest number, not a placeholder.
    pub(crate) fn complete_location_budget(
        &self,
        file_id: FileId,
        source: &SourceLocation,
    ) -> Option<usize> {
        let file = &self.files[*self.file_index_by_id.get(&file_id)?];
        file.recoverable.then(|| {
            source
                .heap_bytes()
                .saturating_mul(file.block_count.saturating_add(1))
        })
    }

    /// Conservative heap bytes that may be added for one slice location.
    pub(crate) fn block_location_budget(
        &self,
        file_id: FileId,
        local_index: u32,
        source: &SourceLocation,
    ) -> Option<usize> {
        self.block_index_by_file_slice
            .contains_key(&(file_id, local_index))
            .then_some(source.heap_bytes())
    }

    /// Seed a complete, independently committed source. The retained-session
    /// caller is responsible for checking its evidence before calling this;
    /// repair-time validation still checks every byte that is later consumed.
    pub(crate) fn seed_complete_location(
        &mut self,
        file_id: FileId,
        source: SourceLocation,
    ) -> bool {
        let Some(file_index) = self.file_index_by_id.get(&file_id).copied() else {
            return false;
        };
        let (recoverable, length, first_block, block_count, canonical) = {
            let file = &self.files[file_index];
            (
                file.recoverable,
                file.length,
                file.first_block,
                file.block_count,
                source.is_canonical_for(file),
            )
        };
        if !recoverable {
            return false;
        }
        let kind = if canonical {
            BlockLocationKind::Canonical
        } else {
            BlockLocationKind::Extra
        };
        self.files[file_index].complete_location = Some(BlockLocation {
            source: source.clone(),
            offset: 0,
            len: length,
            kind,
        });
        for block_index in first_block..first_block + block_count {
            let block = &self.blocks[block_index];
            self.record_block_location(
                block_index,
                BlockLocation {
                    source: source.clone(),
                    offset: block.local_index as u64 * self.set.slice_size,
                    len: block.expected_len,
                    kind,
                },
            );
        }
        true
    }

    /// Seed one IFSC-verified source slice. This never promotes a file to a
    /// whole-file match: only a full committed hash may do that.
    pub(crate) fn seed_block_location(
        &mut self,
        file_id: FileId,
        local_index: u32,
        source: SourceLocation,
    ) -> bool {
        let Some(block_index) = self
            .block_index_by_file_slice
            .get(&(file_id, local_index))
            .copied()
        else {
            return false;
        };
        let file = &self.files[*self
            .file_index_by_id
            .get(&file_id)
            .expect("block file exists")];
        let block = &self.blocks[block_index];
        let kind = if source.is_canonical_for(file) {
            BlockLocationKind::Canonical
        } else {
            BlockLocationKind::Extra
        };
        self.record_block_location(
            block_index,
            BlockLocation {
                source,
                offset: local_index as u64 * self.set.slice_size,
                len: block.expected_len,
                kind,
            },
        );
        true
    }

    /// Forget every retained location belonging to one PAR2 file, whichever
    /// kind of source backs it. Packet metadata and other files stay intact,
    /// so the next analysis re-resolves only what this dropped.
    pub(crate) fn invalidate_file(&mut self, file_id: FileId) -> bool {
        let Some(file_index) = self.file_index_by_id.get(&file_id).copied() else {
            return false;
        };
        let mut changed = false;
        let file = &mut self.files[file_index];
        if file.complete_location.take().is_some() {
            changed = true;
        }
        file.target_exists = false;
        file.non_canonical_complete_source_count = 0;
        let (first_block, block_count) = (file.first_block, file.block_count);
        for block in &mut self.blocks[first_block..first_block + block_count] {
            if block.location.take().is_some() {
                changed = true;
            }
        }
        changed
    }

    /// Forget every access-backed location, leaving physical ones untouched.
    /// Used when the handle's coverage generation moves on.
    pub(crate) fn invalidate_access_sources(&mut self) -> bool {
        let mut changed = false;
        for file in &mut self.files {
            if file
                .complete_location
                .as_ref()
                .is_some_and(|location| location.source.is_access())
            {
                file.complete_location = None;
                file.non_canonical_complete_source_count = 0;
                changed = true;
            }
        }
        for block in &mut self.blocks {
            if block
                .location
                .as_ref()
                .is_some_and(|location| location.source.is_access())
            {
                block.location = None;
                changed = true;
            }
        }
        changed
    }

    /// Promote every access-backed file whose slices are all seeded, and mark
    /// existence from the serving handle. This is the access counterpart of
    /// [`Self::refresh_file_states`] and touches no filesystem path: a
    /// directory walk over virtual sources would be meaningless.
    pub(crate) fn refresh_access_file_states(&mut self) {
        let Some(access) = self.source_access.clone() else {
            return;
        };
        for file_index in 0..self.files.len() {
            let file_id = self.files[file_index].file_id;
            self.files[file_index].target_exists = access.file_exists(&file_id);
            if !self.files[file_index].recoverable
                || self.files[file_index].complete_location.is_some()
            {
                continue;
            }
            let file = &self.files[file_index];
            if file.block_count == 0 || file.block_count != file.expected_block_count {
                continue;
            }
            let complete = (0..file.block_count).all(|local| {
                let block = &self.blocks[file.first_block + local];
                block.location.as_ref().is_some_and(|location| {
                    location.source == SourceLocation::Access(file_id)
                        && location.offset == local as u64 * self.set.slice_size
                        && location.len == block.expected_len
                })
            });
            if complete {
                let length = file.length;
                self.files[file_index].complete_location = Some(BlockLocation {
                    source: SourceLocation::Access(file_id),
                    offset: 0,
                    len: length,
                    kind: BlockLocationKind::Canonical,
                });
            }
        }
    }

    pub(crate) fn invalidate_path(&mut self, path: &Path) -> bool {
        let mut changed = false;
        for file in &mut self.files {
            if file
                .complete_location
                .as_ref()
                .is_some_and(|location| location.source.is_path(path))
            {
                file.complete_location = None;
                changed = true;
            }
            if file.safe_path == path {
                file.target_exists = false;
            }
        }
        for block in &mut self.blocks {
            if block
                .location
                .as_ref()
                .is_some_and(|location| location.source.is_path(path))
            {
                block.location = None;
                changed = true;
            }
        }
        changed
    }

    pub(crate) fn invalidate_all_sources(&mut self) {
        for file in &mut self.files {
            file.complete_location = None;
            file.target_exists = false;
            file.non_canonical_complete_source_count = 0;
        }
        for block in &mut self.blocks {
            block.location = None;
        }
    }

    /// Conservative accounting for memory retained by a stateful session.
    /// File-backed recovery packets count only their owned path metadata, not
    /// their on-disk payload; in-memory recovery packets count their bytes.
    pub(crate) fn estimated_retained_bytes(&self) -> usize {
        self.estimated_retained_bytes_with_set(&self.set)
    }

    pub(crate) fn estimated_retained_bytes_with_set(&self, set: &Par2FileSet) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(
                self.files
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SourceFileEntry>()),
            )
            .saturating_add(
                self.blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SourceBlock>()),
            )
            .saturating_add(
                self.file_index_by_id
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(FileId, usize)>()),
            )
            .saturating_add(
                self.block_index_by_file_slice
                    .capacity()
                    .saturating_mul(std::mem::size_of::<((FileId, u32), usize)>()),
            )
            .saturating_add(
                set.recovery_file_ids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<FileId>()),
            )
            .saturating_add(
                set.non_recovery_file_ids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<FileId>()),
            )
            .saturating_add(
                set.files
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(FileId, FileDescription)>()),
            )
            .saturating_add(
                set.slice_checksums
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(FileId, Vec<SliceChecksum>)>()),
            )
            .saturating_add(set.unicode_names.estimated_retained_bytes())
            .saturating_add(self.hash_table.estimated_retained_bytes());
        for file in &self.files {
            bytes = bytes
                .saturating_add(file.par2_name.capacity())
                .saturating_add(file.safe_name.capacity())
                .saturating_add(file.safe_path.as_os_str().len())
                .saturating_add(
                    file.complete_location
                        .as_ref()
                        .map_or(0, |location| location.source.heap_bytes()),
                );
        }
        for block in &self.blocks {
            bytes = bytes.saturating_add(
                block
                    .location
                    .as_ref()
                    .map_or(0, |location| location.source.heap_bytes()),
            );
        }
        for recovery in set.recovery_slices.values() {
            bytes = bytes
                .saturating_add(std::mem::size_of_val(recovery).saturating_mul(2))
                .saturating_add(match recovery.data.as_bytes() {
                    Some(data) => data.len(),
                    None => recovery
                        .data
                        .file_span()
                        .map_or(0, |(path, _, _)| path.as_os_str().len()),
                });
        }
        for description in set.files.values() {
            bytes = bytes
                .saturating_add(std::mem::size_of_val(description).saturating_mul(2))
                .saturating_add(description.par2_name.capacity())
                .saturating_add(description.filename.capacity());
        }
        for checksums in set.slice_checksums.values() {
            bytes = bytes.saturating_add(
                checksums
                    .capacity()
                    .saturating_mul(std::mem::size_of::<SliceChecksum>()),
            );
        }
        if let Some(creator) = &set.creator {
            bytes = bytes.saturating_add(creator.capacity());
        }
        bytes
    }

    fn sources_resolved(&self) -> bool {
        self.files
            .iter()
            .filter(|file| file.recoverable)
            .all(|file| {
                file.complete_location.is_some()
                    || (file.block_count == file.expected_block_count
                        && (0..file.block_count)
                            .all(|local| self.blocks[file.first_block + local].location.is_some()))
            })
    }

    /// The files this pass may rolling-scan as extra candidates: everything
    /// under `base_dir` that carries no `.par2` marker, plus the caller's
    /// explicit `extra_paths`, minus the set's own source files and minus
    /// `exclude_paths`.
    ///
    /// Every membership test runs on the canonicalised path, so a discovered
    /// path, an explicit extra, a source file and an exclusion that all resolve
    /// to the same inode collapse to one entry rather than being scanned twice
    /// or excluded by name only.
    ///
    /// `discover_extras == false` skips the directory walk entirely: the
    /// caller's explicit extras are then the whole candidate list.
    fn extra_scan_candidates(&self, options: &Par2RepairerOptions) -> Result<Vec<ScanCandidate>> {
        let source_file_keys: HashSet<PathBuf> = self
            .files
            .iter()
            .map(|file| canonical_extra_path(&file.safe_path))
            .collect();
        let excluded_keys: HashSet<PathBuf> = options
            .exclude_paths
            .iter()
            .map(|path| canonical_extra_path(path))
            .collect();
        let mut extra_candidates = BTreeMap::new();
        if options.discover_extras {
            for path in discover_candidate_files(&options.base_dir)? {
                extra_candidates
                    .entry(canonical_extra_path(&path))
                    .or_insert(path);
            }
        }
        for path in &options.extra_paths {
            if !has_par2_marker(path)
                && fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
            {
                let canonical = canonical_extra_path(path);
                extra_candidates.insert(canonical.clone(), canonical);
            }
        }
        Ok(extra_candidates
            .into_iter()
            .filter_map(|(key, path)| {
                (!source_file_keys.contains(&key) && !excluded_keys.contains(&key)).then_some(
                    ScanCandidate {
                        path,
                        kind: BlockLocationKind::Extra,
                    },
                )
            })
            .collect())
    }

    /// Scan only files that do not already have committed whole-file or
    /// per-slice evidence. This is deliberately separate from `scan`, which
    /// remains the one-shot scanner and preserves its existing behaviour.
    ///
    /// `trust` names the seeded slice verdicts whose byte ranges this pass may
    /// take on trust rather than re-read. It is empty unless the host opted in,
    /// and an empty plan makes this function read exactly what it read before
    /// the policy existed.
    pub(crate) fn scan_unresolved(
        &mut self,
        options: &Par2RepairerOptions,
        trust: &EvidenceScanTrust,
    ) -> Result<ScanDiagnostics> {
        let mut diagnostics = ScanDiagnostics::default();
        let mut canonical_candidates = self
            .files
            .iter()
            .filter(|file| file.recoverable && file.complete_location.is_none())
            .filter(|file| {
                file.block_count == 0
                    || (0..file.block_count)
                        .any(|local| self.blocks[file.first_block + local].location.is_none())
            })
            .map(|file| ScanCandidate {
                path: file.safe_path.clone(),
                kind: BlockLocationKind::Canonical,
            })
            .collect::<Vec<_>>();
        canonical_candidates.sort_by(|left, right| left.path.cmp(&right.path));
        canonical_candidates.dedup_by(|left, right| left.path == right.path);
        self.scan_candidates(options, &canonical_candidates, &mut diagnostics, trust)?;

        self.refresh_file_states();
        if self.sources_resolved() {
            return Ok(diagnostics);
        }

        let extra_candidates = self.extra_scan_candidates(options)?;
        // Extra candidates are, by construction, paths no source file claims,
        // so no seeded verdict can name one. The empty plan states that rather
        // than relying on the lookup to miss.
        self.scan_candidates(
            options,
            &extra_candidates,
            &mut diagnostics,
            &EvidenceScanTrust::default(),
        )?;
        self.refresh_file_states();
        Ok(diagnostics)
    }

    /// Scan exactly `paths` as canonical candidates, and nothing else: no
    /// extra-candidate walk and no file-state refresh. Used by
    /// [`crate::locate_displaced_slices`], whose caller has already verified
    /// every other file.
    pub(crate) fn scan_canonical_paths(
        &mut self,
        options: &Par2RepairerOptions,
        paths: &[PathBuf],
        trust: &EvidenceScanTrust,
    ) -> Result<ScanDiagnostics> {
        let mut diagnostics = ScanDiagnostics::default();
        let candidates: Vec<_> = paths
            .iter()
            .map(|path| ScanCandidate {
                path: path.clone(),
                kind: BlockLocationKind::Canonical,
            })
            .collect();
        self.scan_candidates(options, &candidates, &mut diagnostics, trust)?;
        Ok(diagnostics)
    }

    fn scan(&mut self, options: &Par2RepairerOptions) -> Result<ScanDiagnostics> {
        let mut diagnostics = ScanDiagnostics::default();
        let mut canonical_candidates = self
            .files
            .iter()
            .map(|file| ScanCandidate {
                path: file.safe_path.clone(),
                kind: BlockLocationKind::Canonical,
            })
            .collect::<Vec<_>>();
        canonical_candidates.sort_by(|left, right| left.path.cmp(&right.path));
        canonical_candidates.dedup_by(|left, right| left.path == right.path);
        // The one-shot repairer holds no seeded evidence: nothing is located
        // before it starts, so there is nothing for a skip policy to skip.
        self.scan_candidates(
            options,
            &canonical_candidates,
            &mut diagnostics,
            &EvidenceScanTrust::default(),
        )?;

        self.refresh_file_states();
        if self.files_are_canonical_complete() {
            return Ok(diagnostics);
        }

        let extra_candidates = self.extra_scan_candidates(options)?;
        self.scan_candidates(
            options,
            &extra_candidates,
            &mut diagnostics,
            &EvidenceScanTrust::default(),
        )?;

        self.refresh_file_states();
        Ok(diagnostics)
    }

    fn scan_candidates(
        &mut self,
        options: &Par2RepairerOptions,
        candidates: &[ScanCandidate],
        diagnostics: &mut ScanDiagnostics,
        trust: &EvidenceScanTrust,
    ) -> Result<()> {
        if candidates.is_empty() {
            return Ok(());
        }
        let baseline_blocks = &self.blocks;
        let files = &self.files;
        let file_index_by_id = &self.file_index_by_id;
        let block_index_by_file_slice = &self.block_index_by_file_slice;
        let hash_table = &self.hash_table;
        let slice_size = self.set.slice_size;

        // Parallelism runs on exactly one axis: across candidates here, or
        // inside a single candidate's scan — never both (nested fan-out
        // measured as an intermittent worker stack overflow via rayon's
        // steal-on-block recursion).
        //
        // `parallel_enabled()` const-folds to `true` on native (the guard is
        // unchanged). On wasm it is a cached runtime probe: `false` on
        // single-threaded `wasm32-wasip1`, so the candidate scan is sequential
        // there and `rayon::current_num_threads` is never called; `true` on
        // `wasm32-wasip1-threads`, where the candidate fan-out is real.
        let results = if reedsolomon_rs::threading::parallel_enabled()
            && candidates.len() > 1
            && rayon::current_num_threads() > 1
        {
            candidates
                .par_iter()
                .map(|candidate| {
                    Self::scan_candidate_snapshot(
                        options,
                        candidate,
                        files,
                        file_index_by_id,
                        block_index_by_file_slice,
                        baseline_blocks,
                        hash_table,
                        slice_size,
                        false,
                        trust,
                    )
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            candidates
                .iter()
                .map(|candidate| {
                    Self::scan_candidate_snapshot(
                        options,
                        candidate,
                        files,
                        file_index_by_id,
                        block_index_by_file_slice,
                        baseline_blocks,
                        hash_table,
                        slice_size,
                        true,
                        trust,
                    )
                })
                .collect::<Result<Vec<_>>>()?
        };

        let mut relocation_targets = Vec::new();
        for result in results {
            if let Some(target) = result.short_relocation_target() {
                relocation_targets.push(target);
            }
            self.apply_scan_result(result, diagnostics);
        }
        self.relocate_open_short_blocks(options, &relocation_targets, diagnostics)?;

        Ok(())
    }

    /// Exhaustive short-block relocation, run once per candidate batch over the
    /// merged scan state.
    ///
    /// Every candidate above scans a private pre-merge snapshot, so a candidate
    /// cannot see that another candidate has already placed a short block.
    /// Searching for relocated short blocks inside that phase therefore made
    /// every candidate sweep its whole file once per distinct short length in
    /// the set — quadratic in set size, and reached in both passes, because a
    /// fully obfuscated download makes every file an extra candidate. Deferring
    /// the search to the merged state searches only for blocks that are still
    /// open, and only inside candidates the merged state cannot already account
    /// for byte-for-byte.
    ///
    /// Inside a candidate the sweep reads only the bytes the merged state
    /// cannot account for, plus one window of lead-in, and tests only the
    /// windows that cover at least one such byte. A short block shifted
    /// inside, concatenated into, or otherwise relocated within a candidate is
    /// still found there, because wherever it landed is by definition
    /// unexplained. What goes unsalvaged is a short block whose bytes are
    /// *duplicated* inside bytes already placed as other blocks, and that
    /// costs a recovery block, not the data — the same trade the
    /// whole-candidate skip below already makes, applied byte-for-byte.
    /// A damaged canonical volume is the case that pays: its intact slices
    /// are all placed, so a sweep that used to re-read the whole file once per
    /// open short length now reads only the damaged tail.
    fn relocate_open_short_blocks(
        &mut self,
        options: &Par2RepairerOptions,
        targets: &[ShortRelocationTarget],
        diagnostics: &mut ScanDiagnostics,
    ) -> Result<()> {
        if targets.is_empty() || self.hash_table.short_blocks.is_empty() {
            return Ok(());
        }

        let started = Instant::now();
        let mut candidates_scanned = 0u32;
        let mut candidates_skipped = 0u32;
        let mut totals = ShortRelocationStats::default();
        let mut open_short_block_count;

        let changed = {
            let table = &self.hash_table;
            let slice_size = self.set.slice_size;
            // Built on demand: the healthy path breaks out below before any
            // candidate is considered, and never pays for the span map.
            let mut explained = None;
            let mut blocks = ScanBlockState::new(&self.blocks);
            let mut open = open_short_blocks(table, &blocks, slice_size);
            open_short_block_count = open.iter().filter(|open| **open).count();

            for target in targets {
                if open_short_block_count == 0 {
                    break;
                }
                check_cancel(options)?;
                let unexplained = match explained
                    .get_or_insert_with(|| self.explained_bytes_by_path())
                    .get_mut(&target.path)
                {
                    Some(spans) => unexplained_byte_ranges(spans, target.len),
                    None => vec![(0, target.len)],
                };
                if unexplained.is_empty() {
                    candidates_skipped = candidates_skipped.saturating_add(1);
                    continue;
                }

                candidates_scanned = candidates_scanned.saturating_add(1);
                let candidate_started = Instant::now();
                let mut stats = ShortRelocationStats {
                    bytes_unexplained: unexplained.iter().map(|(start, end)| end - start).sum(),
                    ..ShortRelocationStats::default()
                };
                let attempted = {
                    let mut scan = ShortRelocationScan {
                        table,
                        path: &target.path,
                        kind: target.kind,
                        open: &open,
                        unexplained: &unexplained,
                        blocks: &mut blocks,
                        stats: &mut stats,
                        map_window: None,
                    };
                    scan_shifted_short_blocks_from_file(&mut scan, target.len)
                };
                let attempted = match attempted {
                    Ok(attempted) => attempted,
                    Err(error) => {
                        log_short_relocation(
                            &target.path,
                            target.kind,
                            &[],
                            &stats,
                            candidate_started.elapsed(),
                        );
                        return Err(error);
                    }
                };
                log_short_relocation(
                    &target.path,
                    target.kind,
                    &attempted,
                    &stats,
                    candidate_started.elapsed(),
                );
                totals.accumulate(&stats);
                if stats.blocks_placed > 0 {
                    open = open_short_blocks(table, &blocks, slice_size);
                    open_short_block_count = open.iter().filter(|open| **open).count();
                }
            }

            blocks.changed_locations()
        };

        let found_before = self
            .blocks
            .iter()
            .filter(|block| block.location.is_some())
            .count();
        for (block_index, location) in changed {
            self.record_block_location(block_index, location);
        }
        let found_after = self
            .blocks
            .iter()
            .filter(|block| block.location.is_some())
            .count();
        diagnostics.blocks_found = diagnostics
            .blocks_found
            .saturating_add(found_after.saturating_sub(found_before) as u32);
        diagnostics.short_relocation_candidates_scanned = diagnostics
            .short_relocation_candidates_scanned
            .saturating_add(candidates_scanned);
        diagnostics.short_relocation_candidates_skipped = diagnostics
            .short_relocation_candidates_skipped
            .saturating_add(candidates_skipped);
        diagnostics.short_relocation_windows_stepped = diagnostics
            .short_relocation_windows_stepped
            .saturating_add(totals.windows_stepped);
        diagnostics.short_relocation_bytes_read = diagnostics
            .short_relocation_bytes_read
            .saturating_add(totals.bytes_read);
        diagnostics.short_relocation_blocks_placed = diagnostics
            .short_relocation_blocks_placed
            .saturating_add(totals.blocks_placed.min(u64::from(u32::MAX)) as u32);

        log_short_relocation_pass(
            targets.len(),
            candidates_scanned,
            candidates_skipped,
            open_short_block_count,
            &totals,
            started.elapsed(),
        );

        Ok(())
    }

    /// Located byte spans of every path the merged state can account for,
    /// keyed by path. A candidate whose spans already cover its whole length
    /// holds no byte the merged state cannot already name, so the relocation
    /// search skips it. What that gives up is narrow and deliberate: a short
    /// block whose bytes are *duplicated* inside such a candidate is real but
    /// no longer salvaged from there, costing one recovery block instead of a
    /// whole-candidate sweep per still-open short length.
    fn explained_bytes_by_path(&self) -> HashMap<PathBuf, Vec<(u64, u64)>> {
        let mut spans: HashMap<PathBuf, Vec<(u64, u64)>> = HashMap::new();
        let mut push = |location: &BlockLocation| {
            if let Some(path) = location.path() {
                spans
                    .entry(path.to_path_buf())
                    .or_default()
                    .push((location.offset, location.len));
            }
        };
        for file in &self.files {
            if let Some(location) = file.complete_location.as_ref() {
                push(location);
            }
        }
        for block in &self.blocks {
            if let Some(location) = block.location.as_ref() {
                push(location);
            }
        }
        spans
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_candidate_snapshot(
        options: &Par2RepairerOptions,
        candidate: &ScanCandidate,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        block_index_by_file_slice: &HashMap<(FileId, u32), usize>,
        baseline_blocks: &[SourceBlock],
        hash_table: &VerificationHashTable,
        slice_size: u64,
        inner_parallel: bool,
        trust: &EvidenceScanTrust,
    ) -> Result<CandidateScanResult> {
        let path = &candidate.path;
        let kind = candidate.kind;
        check_cancel(options)?;
        if should_skip_candidate(path) {
            return Ok(CandidateScanResult::skipped(path, kind));
        }
        let metadata = if kind == BlockLocationKind::Extra {
            let Ok(metadata) = fs::symlink_metadata(path) else {
                return Ok(CandidateScanResult::ignored(path, kind));
            };
            if !metadata.file_type().is_file() {
                return Ok(CandidateScanResult::ignored(path, kind));
            }
            metadata
        } else {
            if !path.is_file() {
                return Ok(CandidateScanResult::ignored(path, kind));
            }
            fs::metadata(path)?
        };

        let mut result = CandidateScanResult {
            path: path.clone(),
            kind,
            files_scanned: 1,
            files_skipped: 0,
            bytes_scanned: metadata.len(),
            bytes_skipped_by_evidence: 0,
            slices_settled_by_evidence: 0,
            stats: None,
            elapsed: Duration::ZERO,
            complete_files: Vec::new(),
            block_locations: Vec::new(),
        };
        if kind == BlockLocationKind::Extra && metadata.len() == 0 {
            return Ok(result);
        }

        let started = Instant::now();
        let (complete_files, block_locations) = Self::scan_complete_file_matches(
            path,
            kind,
            metadata.len(),
            files,
            block_index_by_file_slice,
            baseline_blocks,
            slice_size,
        )?;
        if !complete_files.is_empty() {
            result.complete_files = complete_files;
            result.block_locations = block_locations;
            result.stats = Some(FileScanStats::new(FileScanMode::Complete, metadata.len()));
            result.elapsed = started.elapsed();
            return Ok(result);
        }
        if options.rename_only && kind == BlockLocationKind::Extra {
            result.stats = Some(FileScanStats::new(FileScanMode::Complete, metadata.len()));
            result.elapsed = started.elapsed();
            return Ok(result);
        }

        let ordered_target = (kind == BlockLocationKind::Canonical)
            .then(|| {
                files
                    .iter()
                    .find(|file| {
                        file.safe_path == *path && file.recoverable && file.block_count > 0
                    })
                    .cloned()
            })
            .flatten();
        let scanner = RollingBlockScanner::new(hash_table, slice_size).with_reads(
            verify::Reads::new(options.read_strategy, &options.read_diagnostics),
        );
        let mut scan_blocks = ScanBlockState::new(baseline_blocks);
        let stats = if let Some(target_file) = ordered_target.as_ref() {
            // Seeded-evidence skipping reaches exactly here: the ordered
            // canonical scan is the path a damaged source file takes, and the
            // only one where a seeded verdict names the same path and offsets
            // the scanner is about to walk.
            let settled =
                evidence_settled_slices(trust, target_file, path, &scan_blocks, slice_size);
            scanner.scan_file_ordered_canonical_state(
                path,
                kind,
                SourceFileScanLookup {
                    files,
                    file_index_by_id,
                },
                target_file,
                &mut scan_blocks,
                ScanSkipOptions {
                    skip_data: options.scan_skip_data,
                    skip_leeway: options.scan_skip_leeway,
                },
                inner_parallel,
                options
                    .memory_limit
                    .unwrap_or_else(default_repair_memory_limit),
                options.cancel.as_ref(),
                &settled,
            )?
        } else {
            scanner.scan_file_with_state_options(
                path,
                kind,
                files,
                file_index_by_id,
                &mut scan_blocks,
                ScanSkipOptions {
                    skip_data: options.scan_skip_data,
                    skip_leeway: options.scan_skip_leeway,
                },
                options.cancel.as_ref(),
            )?
        };

        result.block_locations = scan_blocks.changed_locations();
        result.bytes_skipped_by_evidence = stats.bytes_skipped_by_evidence;
        result.slices_settled_by_evidence = stats.slices_settled_by_evidence;
        result.stats = Some(stats);
        result.elapsed = started.elapsed();

        Ok(result)
    }

    fn scan_complete_file_matches(
        path: &Path,
        kind: BlockLocationKind,
        len: u64,
        files: &[SourceFileEntry],
        block_index_by_file_slice: &HashMap<(FileId, u32), usize>,
        baseline_blocks: &[SourceBlock],
        slice_size: u64,
    ) -> Result<CompleteScanMatches> {
        let first = read_first_16k(path, kind)?;
        let hash_16k = checksum::md5(&first);

        let candidates: Vec<usize> = files
            .iter()
            .enumerate()
            .filter_map(|(idx, file)| {
                (file.length == len && file.hash_16k == hash_16k).then_some(idx)
            })
            .collect();

        if candidates.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }

        let should_skip_full_hash = kind == BlockLocationKind::Canonical
            && len >= CANONICAL_COMPLETE_HASH_SKIP_BYTES.max(slice_size.saturating_mul(4))
            && candidates
                .iter()
                .copied()
                .any(|idx| files[idx].safe_path == path && files[idx].block_count > 0);
        if should_skip_full_hash {
            return Ok((Vec::new(), Vec::new()));
        }

        let full = hash_file(path, kind)?;
        let mut complete_files = Vec::new();
        let mut block_locations = Vec::new();
        for idx in candidates {
            if files[idx].hash_full != full {
                continue;
            }

            let file = &files[idx];
            let file_id = file.file_id;
            let complete_kind = if file.safe_path == path {
                BlockLocationKind::Canonical
            } else {
                kind
            };
            complete_files.push(CompleteFileMatch {
                file_index: idx,
                location: BlockLocation {
                    source: SourceLocation::Path(path.to_path_buf()),
                    offset: 0,
                    len,
                    kind: complete_kind,
                },
            });

            for local_index in 0..file.block_count {
                let Some(block_index) = block_index_by_file_slice
                    .get(&(file_id, local_index as u32))
                    .copied()
                else {
                    continue;
                };
                let offset = local_index as u64 * slice_size;
                let expected_len = baseline_blocks[block_index].expected_len;
                block_locations.push((
                    block_index,
                    BlockLocation {
                        source: SourceLocation::Path(path.to_path_buf()),
                        offset,
                        len: expected_len,
                        kind: complete_kind,
                    },
                ));
            }
        }

        Ok((complete_files, block_locations))
    }

    fn apply_scan_result(
        &mut self,
        result: CandidateScanResult,
        diagnostics: &mut ScanDiagnostics,
    ) {
        diagnostics.files_scanned = diagnostics
            .files_scanned
            .saturating_add(result.files_scanned);
        diagnostics.files_skipped = diagnostics
            .files_skipped
            .saturating_add(result.files_skipped);
        // `bytes_scanned` is what this pass read. Ranges a seeded verdict
        // settled were seeked past, so they are subtracted here and reported
        // separately: the two counters together say both how big the candidate
        // was and how much of it the pass actually looked at.
        diagnostics.bytes_scanned = diagnostics.bytes_scanned.saturating_add(
            result
                .bytes_scanned
                .saturating_sub(result.bytes_skipped_by_evidence),
        );
        diagnostics.bytes_skipped_by_evidence = diagnostics
            .bytes_skipped_by_evidence
            .saturating_add(result.bytes_skipped_by_evidence);
        diagnostics.slices_settled_by_evidence = diagnostics
            .slices_settled_by_evidence
            .saturating_add(result.slices_settled_by_evidence);

        let found_before = self
            .blocks
            .iter()
            .filter(|block| block.location.is_some())
            .count();
        for complete in result.complete_files {
            if self.files[complete.file_index].safe_path != result.path {
                self.files[complete.file_index].non_canonical_complete_source_count = self.files
                    [complete.file_index]
                    .non_canonical_complete_source_count
                    .saturating_add(1);
            }
            self.files[complete.file_index].complete_location = Some(complete.location);
        }
        for (block_index, location) in result.block_locations {
            self.record_block_location(block_index, location);
        }
        let found_after = self
            .blocks
            .iter()
            .filter(|block| block.location.is_some())
            .count();
        let blocks_confirmed = found_after.saturating_sub(found_before) as u32;
        diagnostics.blocks_found = diagnostics.blocks_found.saturating_add(blocks_confirmed);

        if let Some(stats) = result.stats {
            log_file_scan(
                &result.path,
                result.kind,
                stats,
                blocks_confirmed,
                result.elapsed,
            );
        }
    }
    fn record_block_location(&mut self, block_index: usize, location: BlockLocation) {
        let replace = self.blocks[block_index]
            .location
            .as_ref()
            .is_none_or(|existing| {
                location.kind < existing.kind
                    || (location.kind == existing.kind && location.source < existing.source)
            });
        if replace {
            self.blocks[block_index].location = Some(location);
        }
    }

    fn refresh_file_states(&mut self) {
        for file_index in 0..self.files.len() {
            let target_exists = self.files[file_index].safe_path.exists();
            self.files[file_index].target_exists = target_exists;
            if !self.files[file_index].recoverable
                || self.files[file_index].complete_location.is_some()
            {
                continue;
            }
            if self.file_has_canonical_block_layout(file_index) {
                let file = &self.files[file_index];
                self.files[file_index].complete_location = Some(BlockLocation {
                    source: SourceLocation::Path(file.safe_path.clone()),
                    offset: 0,
                    len: file.length,
                    kind: BlockLocationKind::Canonical,
                });
            }
        }
    }

    fn file_has_canonical_block_layout(&self, file_index: usize) -> bool {
        let file = &self.files[file_index];
        if !file.target_exists {
            return false;
        }
        if file.block_count == 0 {
            return file.length == 0
                && fs::metadata(&file.safe_path)
                    .map(|metadata| metadata.len() == 0)
                    .unwrap_or(false);
        }
        if fs::metadata(&file.safe_path)
            .map(|metadata| metadata.len() != file.length)
            .unwrap_or(true)
        {
            return false;
        }

        (0..file.block_count).all(|local| {
            let block = &self.blocks[file.first_block + local];
            block.location.as_ref().is_some_and(|location| {
                location.kind == BlockLocationKind::Canonical
                    && location.source.is_path(&file.safe_path)
                    && location.offset == local as u64 * self.set.slice_size
                    && location.len == block.expected_len
            })
        })
    }

    /// Capture the scan's full effect (file states + block locations) plus
    /// a stat snapshot of every path it observed, for reuse by a later
    /// pass over the same set. Access-backed locations contribute no snapshot
    /// entry: their staleness is not a filesystem fact.
    fn scan_carry(&self, diagnostics: &ScanDiagnostics) -> ScanCarry {
        let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
        for file in &self.files {
            paths.insert(file.safe_path.clone());
            if let Some(path) = file
                .complete_location
                .as_ref()
                .and_then(BlockLocation::path)
            {
                paths.insert(path.to_path_buf());
            }
        }
        for block in &self.blocks {
            if let Some(path) = block.location.as_ref().and_then(BlockLocation::path) {
                paths.insert(path.to_path_buf());
            }
        }
        ScanCarry {
            recovery_set_id: self.set.recovery_set_id,
            slice_size: self.set.slice_size,
            set_file_ids: self.files.iter().map(|file| file.file_id).collect(),
            snapshot: paths.iter().map(|path| stat_for_carry(path)).collect(),
            files: self.files.clone(),
            blocks: self.blocks.clone(),
            diagnostics: diagnostics.clone(),
        }
    }

    /// Install a carried scan if it matches this state's set and every
    /// observed path is unchanged on disk (length + mtime, including
    /// nonexistence). Returns the carried diagnostics on success; `None`
    /// means the caller must run a real scan.
    fn try_apply_carry(&mut self, carry: &ScanCarry) -> Option<ScanDiagnostics> {
        // The carried vectors replace this state's own, so they must have been
        // laid out from this same set: same recovery set, same slice size.
        if carry.recovery_set_id != self.set.recovery_set_id
            || carry.slice_size != self.set.slice_size
        {
            return None;
        }
        let ids_match = self.files.len() == carry.set_file_ids.len()
            && self
                .files
                .iter()
                .zip(carry.set_file_ids.iter())
                .all(|(file, id)| file.file_id == *id);
        if !ids_match || self.blocks.len() != carry.blocks.len() {
            return None;
        }
        for expected in &carry.snapshot {
            if stat_for_carry(&expected.path) != *expected {
                return None;
            }
        }
        self.files = carry.files.clone();
        self.blocks = carry.blocks.clone();
        Some(carry.diagnostics.clone())
    }

    pub(crate) fn verification_result(&self) -> VerificationResult {
        let mut files = Vec::new();
        let mut total_missing_blocks = 0u32;
        // Only files whose FileDesc packet is missing are truly unrepairable:
        // without a length the global slice layout (and thus every RS
        // constant) is unknown. A file that merely lost its IFSC packet still
        // repairs positionally — all of its slices count as missing and the
        // FileDesc full-file hash validates the reconstruction afterwards.
        let missing_unrepairable_block_metadata = self.discarded_recoverable_files > 0;

        for file in self.files.iter().filter(|file| file.recoverable) {
            let mut valid_slices = vec![false; file.expected_block_count];
            for (local, valid) in valid_slices.iter_mut().enumerate().take(file.block_count) {
                let block = &self.blocks[file.first_block + local];
                *valid = block.location.is_some();
            }
            if file.complete_location.is_some() {
                valid_slices.fill(true);
            }
            let missing = if file.complete_location.is_some() {
                0
            } else {
                valid_slices.iter().filter(|valid| !**valid).count() as u32
            };
            total_missing_blocks = total_missing_blocks.saturating_add(missing);

            let status = if self.is_canonical_complete(file) {
                FileStatus::Complete
            } else if let Some(path) = file
                .complete_location
                .as_ref()
                .and_then(BlockLocation::path)
            {
                // Only a physical source can be "the same content under a
                // different name". An access-backed complete source is always
                // the file's own bytes, so it is complete, never renamed.
                FileStatus::Renamed(path.to_path_buf())
            } else if !file.target_exists && file.complete_location.is_none() && missing > 0 {
                FileStatus::Missing
            } else {
                FileStatus::Damaged(missing)
            };

            files.push(FileVerification {
                file_id: file.file_id,
                filename: file.safe_name.clone(),
                status,
                valid_slices,
                missing_slice_count: missing,
            });
        }

        let recovery_blocks_available = self.set.recovery_block_count();
        let blocks_needed = total_missing_blocks.saturating_add(self.discarded_recoverable_files);
        let repairable = if total_missing_blocks == 0 && self.files_are_canonical_complete() {
            Repairability::NotNeeded
        } else if missing_unrepairable_block_metadata {
            Repairability::Insufficient {
                blocks_needed,
                blocks_available: recovery_blocks_available,
                deficit: blocks_needed
                    .saturating_sub(recovery_blocks_available)
                    .max(1),
            }
        } else if total_missing_blocks <= recovery_blocks_available {
            Repairability::Repairable {
                blocks_needed: total_missing_blocks,
                blocks_available: recovery_blocks_available,
            }
        } else {
            Repairability::Insufficient {
                blocks_needed: total_missing_blocks,
                blocks_available: recovery_blocks_available,
                deficit: total_missing_blocks - recovery_blocks_available,
            }
        };

        VerificationResult {
            files,
            recovery_blocks_available,
            total_missing_blocks,
            repairable,
        }
    }

    pub(crate) fn files_are_canonical_complete(&self) -> bool {
        if self.discarded_recoverable_files > 0 {
            return false;
        }
        self.files
            .iter()
            .filter(|file| file.recoverable)
            .all(|file| self.is_canonical_complete(file))
    }

    fn is_canonical_complete(&self, file: &SourceFileEntry) -> bool {
        file.complete_location.as_ref().is_some_and(|location| {
            location.kind == BlockLocationKind::Canonical && location.source.is_canonical_for(file)
        })
    }

    /// Every source a repair on this state would read: each recoverable file's
    /// whole-file source, plus the source behind every located block, which
    /// together cover the copy-only path, the staged block copies and the
    /// Reed-Solomon input stream.
    ///
    /// The pre-mutation carry gate and the mid-repair change check are both
    /// built from this one enumeration so they can never come to disagree
    /// about what "a repair input" is.
    fn for_each_repair_input_source<'a>(&'a self, mut visit: impl FnMut(&'a SourceLocation)) {
        for file in self.files.iter().filter(|file| file.recoverable) {
            if let Some(location) = file.complete_location.as_ref() {
                visit(&location.source);
            }
        }
        for block in &self.blocks {
            if let Some(location) = block.location.as_ref() {
                visit(&location.source);
            }
        }
    }

    /// Stat every physical repair input so a mid-repair change is caught.
    /// Access-backed sources carry no stat: their staleness is governed by the
    /// serving handle's own coverage, not by device/inode/mtime.
    fn snapshot_repair_input_sources(&self) -> HashMap<PathBuf, CarriedFileStat> {
        let mut snapshots = HashMap::new();
        self.for_each_repair_input_source(|source| {
            if let Some(path) = source.path() {
                snapshots
                    .entry(path.to_path_buf())
                    .or_insert_with(|| stat_for_carry(path));
            }
        });
        snapshots
    }

    /// Decide whether this carried analysis may be mutated on without a fresh
    /// scan.
    ///
    /// Every source the repair would read is re-stat'd and compared against
    /// the fingerprint the carried scan captured for it. All of them matching
    /// is what licenses the repair to skip its own scan; anything else — a
    /// changed, replaced, truncated, renamed or deleted file, or an input the
    /// carry holds no fingerprint for — sends the caller back to a full scan.
    ///
    /// This is deliberately narrower than [`Self::try_apply_carry`], which
    /// re-stats everything the scan ever looked at: what licenses a *mutation*
    /// is the state of the bytes the mutation will read, and this check runs
    /// immediately before that mutation rather than at the top of the pass.
    fn carry_repair_inputs_unchanged<'a>(
        &'a self,
        carry: &ScanCarry,
    ) -> std::result::Result<(), CarryRetryReason> {
        let expected: HashMap<&Path, &CarriedFileStat> = carry
            .snapshot
            .iter()
            .map(|stat| (stat.path.as_path(), stat))
            .collect();
        let mut rejection = None;
        let mut checked: HashSet<&'a Path> = HashSet::new();
        self.for_each_repair_input_source(|source| {
            if rejection.is_some() {
                return;
            }
            let Some(path) = source.path() else {
                // An access-backed source has no filesystem identity to
                // re-stat, and a carry records no serving-handle generation,
                // so nothing available here can honestly say the bytes behind
                // it are still the ones the scan read. Refuse rather than
                // guess.
                rejection = Some(CarryRetryReason::RepairInputNotFingerprinted);
                return;
            };
            if !checked.insert(path) {
                return;
            }
            match expected.get(path) {
                Some(expected) if stat_for_carry(path) == **expected => {}
                // A repair input the carry never fingerprinted cannot be
                // checked at all, so it is refused for the same reason an
                // access-backed one is.
                None => rejection = Some(CarryRetryReason::RepairInputNotFingerprinted),
                Some(_) => rejection = Some(CarryRetryReason::RepairInputChanged),
            }
        });
        match rejection {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    pub(crate) fn repair(
        &self,
        options: &Par2RepairerOptions,
        verification: &VerificationResult,
    ) -> Result<RepairInstall> {
        self.repair_inner(options, verification, false)
    }

    /// Retained sessions call this path after analysis. Every source slice is
    /// checked against its IFSC checksum before it can enter staging or the
    /// Reed-Solomon input stream.
    pub(crate) fn repair_validated(
        &self,
        options: &Par2RepairerOptions,
        verification: &VerificationResult,
    ) -> Result<RepairInstall> {
        self.repair_inner(options, verification, true)
    }

    fn repair_inner(
        &self,
        options: &Par2RepairerOptions,
        verification: &VerificationResult,
        validate_sources: bool,
    ) -> Result<RepairInstall> {
        // The working directory and the staging folder made in it stay open
        // until the staging folder is removed: staged files are created,
        // written, read back and installed through these handles. Dropping
        // the staging on any path out removes the folder.
        let staging = RepairStaging::create(
            RepairRoot::open_or_create(&options.base_dir)?,
            &unique_repair_dir_name(),
        )?;
        // Files verification found absent install with the default mode;
        // every other staged file starts owner-only and takes its original's
        // permission bits at install.
        let missing_file_ids: HashSet<FileId> = verification
            .files
            .iter()
            .filter(|file| matches!(file.status, FileStatus::Missing))
            .map(|file| file.file_id)
            .collect();
        let mut bytes_copied = 0u64;
        let staged_file_ids: HashSet<FileId> = self
            .files
            .iter()
            .filter(|file| file.recoverable && !self.is_canonical_complete(file))
            .map(|file| file.file_id)
            .collect();
        let source_snapshots = validate_sources.then(|| self.snapshot_repair_input_sources());

        for file in self
            .files
            .iter()
            .filter(|file| staged_file_ids.contains(&file.file_id))
        {
            let owner_only = !missing_file_ids.contains(&file.file_id);
            staging
                .create_file(Path::new(&file.safe_name), owner_only)?
                .set_len(file.length)?;
        }

        let reconstruction_active = verification.total_missing_blocks > 0;
        let mut whole_file_copied_ids = HashSet::new();
        for file in self
            .files
            .iter()
            .filter(|file| staged_file_ids.contains(&file.file_id))
        {
            if reconstruction_active {
                continue;
            }
            let Some(location) = file.complete_location.as_ref() else {
                continue;
            };
            let target = Path::new(&file.safe_name);
            if validate_sources {
                copy_complete_file_validated(
                    file,
                    &self.blocks[file.first_block..file.first_block + file.block_count],
                    self.set.slice_size,
                    &location.source,
                    self.source_access.as_deref(),
                    &staging,
                    target,
                )?;
            } else {
                copy_source_range(
                    &location.source,
                    self.source_access.as_deref(),
                    0,
                    &staging,
                    target,
                    0,
                    file.length,
                )?;
            }
            bytes_copied += file.length;
            whole_file_copied_ids.insert(file.file_id);
        }

        let mut block_copy_ranges = Vec::new();
        let mut reconstruction_copy_targets = ReconstructionCopyTargets::new();
        let mut validated_block_copies = Vec::new();
        for block in &self.blocks {
            check_cancel(options)?;
            if !staged_file_ids.contains(&block.file_id)
                || whole_file_copied_ids.contains(&block.file_id)
            {
                continue;
            }
            let Some(location) = block.location.as_ref() else {
                continue;
            };
            let Some(file_idx) = self.file_index_by_id.get(&block.file_id).copied() else {
                continue;
            };
            let target = PathBuf::from(&self.files[file_idx].safe_name);
            let range = BlockCopyRange {
                src: location.source.clone(),
                src_offset: location.offset,
                dst: target,
                dst_offset: block.local_index as u64 * self.set.slice_size,
                len: block.expected_len,
            };
            if reconstruction_active {
                reconstruction_copy_targets.insert((block.file_id, block.local_index), range);
            } else if validate_sources {
                validated_block_copies.push((block.clone(), range));
            } else {
                push_block_copy_range(&mut block_copy_ranges, range);
            }
            bytes_copied += block.expected_len;
        }
        let copy_block_ranges = |ranges: &[BlockCopyRange]| -> Result<()> {
            for range in ranges {
                check_cancel(options)?;
                copy_source_range(
                    &range.src,
                    self.source_access.as_deref(),
                    range.src_offset,
                    &staging,
                    &range.dst,
                    range.dst_offset,
                    range.len,
                )?;
            }
            Ok(())
        };
        let copy_validated_blocks = || -> Result<()> {
            for (block, range) in &validated_block_copies {
                check_cancel(options)?;
                copy_block_range_validated(
                    block,
                    self.set.slice_size,
                    range,
                    self.source_access.as_deref(),
                    &staging,
                )?;
            }
            Ok(())
        };

        let reconstruct = || -> Result<(u64, u64, RebuiltCheck)> {
            let mut bytes_reconstructed = 0u64;
            let mut validation_bytes = 0u64;
            let mut rebuilt: RebuiltCheck = Ok(Default::default());
            if verification.total_missing_blocks > 0 {
                let mut access = RepairExecutionAccess::new(
                    &staging,
                    &self.files,
                    &self.blocks,
                    &staged_file_ids,
                    self.set.slice_size,
                    RepairExecutionContext {
                        source_access: self.source_access.clone(),
                        source_snapshots: source_snapshots.clone(),
                        reconstruction_copy_targets: reconstruction_copy_targets.clone(),
                    },
                )?;
                let plan =
                    plan_repair_with_memory_limit(&self.set, verification, options.memory_limit)?;
                bytes_reconstructed = plan
                    .missing_slices
                    .iter()
                    .filter_map(|(file_id, local)| {
                        if let Some(idx) = self.block_index_by_file_slice.get(&(*file_id, *local)) {
                            return Some(self.blocks[*idx].expected_len);
                        }
                        self.set.file_description(file_id).map(|desc| {
                            let offset = *local as u64 * self.set.slice_size;
                            desc.length.saturating_sub(offset).min(self.set.slice_size)
                        })
                    })
                    .sum();
                let repair_options = RepairOptions {
                    cancel: options.cancel.clone(),
                    progress: options.progress.clone(),
                    memory_limit: options.memory_limit,
                    // The repairer reads back only the slices the repair did not
                    // rebuild, so the rebuilt ones are always checked.
                    rebuilt_check: crate::repair::RebuiltCheckMode::Standard,
                };
                rebuilt =
                    execute_repair_checked(&plan, &self.set, &mut access, &repair_options, None)?;
                validation_bytes = access.validation_bytes();
            }
            Ok((bytes_reconstructed, validation_bytes, rebuilt))
        };

        // Copy-only repairs retain the direct copy path. When reconstruction
        // is active, intact blocks are copied by RepairExecutionAccess from
        // the source buffer immediately before it enters the controller.
        // Overlapping the copy with compute adds page-cache and memory-bandwidth
        // contention without improving throughput, so keep the work ordered.
        copy_block_ranges(&block_copy_ranges)?;
        copy_validated_blocks()?;
        let (bytes_reconstructed, reconstruction_validation_bytes, rebuilt) = reconstruct()?;
        let validation_bytes = if validate_sources { bytes_copied } else { 0 }
            .saturating_add(reconstruction_validation_bytes);
        // A rebuilt slice that failed its check is reported through
        // post-repair verification, which removes the staging directory and
        // installs nothing.
        let (rebuilt_checked, rebuilt_failure) = match rebuilt {
            Ok(rebuilt) => (rebuilt.checked, None),
            Err(failure) => (HashMap::new(), Some(failure)),
        };

        let repair = RepairInstall {
            staging,
            staged_file_ids,
            bytes_copied,
            bytes_reconstructed,
            validation_bytes,
            rebuilt_checked,
            rebuilt_failure,
        };
        Ok(repair)
    }

    pub(crate) fn install_repaired_files(
        &self,
        repair: &RepairInstall,
        options: &Par2RepairerOptions,
    ) -> Result<()> {
        if repair.staged_file_ids.is_empty() {
            return Ok(());
        }
        // The handles the staged files were written through: the renames, the
        // rollback and the backup purge all act on those directories,
        // whatever their paths come to name meanwhile.
        let staging = &repair.staging;
        let root = staging.root();
        let canonical_paths: HashSet<PathBuf> = self
            .files
            .iter()
            .filter(|file| file.recoverable)
            .map(|file| canonical_extra_path(&file.safe_path))
            .collect();
        let explicit_extra_paths: HashSet<PathBuf> = options
            .extra_paths
            .iter()
            .filter(|path| !has_par2_marker(path))
            .map(|path| canonical_extra_path(path))
            .collect();
        let consumed_complete_sources: HashSet<PathBuf> = self
            .files
            .iter()
            .filter(|file| repair.staged_file_ids.contains(&file.file_id))
            .filter_map(|file| {
                let location = file.complete_location.as_ref()?;
                let source = canonical_extra_path(location.path()?);
                (source != canonical_extra_path(&file.safe_path)
                    && file.non_canonical_complete_source_count == 1
                    && explicit_extra_paths.contains(&source)
                    && !canonical_paths.contains(&source))
                .then_some(source)
            })
            .collect();

        let mut installed_targets = Vec::new();
        let mut backups = Vec::new();
        let install_result = (|| -> Result<()> {
            for file in self
                .files
                .iter()
                .filter(|file| repair.staged_file_ids.contains(&file.file_id))
            {
                let staged = Path::new(&file.safe_name);
                let dst = &file.safe_path;
                match fs::symlink_metadata(dst) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let target_metadata = fs::metadata(dst).map_err(|error| {
                            Par2Error::Io(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "repair target is a dangling symbolic link: {} ({error})",
                                    dst.display()
                                ),
                            ))
                        })?;
                        if !target_metadata.file_type().is_file() {
                            return Err(Par2Error::Io(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "repair target symbolic link does not point to a file: {}",
                                    dst.display()
                                ),
                            )));
                        }
                        staging.prepare_install(staged, original_mode(&target_metadata))?;
                        let backup = unique_backup_path(root, dst)?;
                        root.rename(dst, &backup)?;
                        crate::file_cache::drop_path_cache(&backup);
                        backups.push((dst.clone(), backup));
                    }
                    Ok(metadata) if metadata.file_type().is_file() => {
                        staging.prepare_install(staged, original_mode(&metadata))?;
                        let backup = unique_backup_path(root, dst)?;
                        root.rename(dst, &backup)?;
                        crate::file_cache::drop_path_cache(&backup);
                        backups.push((dst.clone(), backup));
                    }
                    Ok(_) => {
                        return Err(Par2Error::Io(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "repair target exists and is not a regular file: {}",
                                dst.display()
                            ),
                        )));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        staging.prepare_install(staged, None)?;
                    }
                    Err(error) => return Err(error.into()),
                }
                staging.install(staged, dst)?;
                crate::file_cache::drop_path_cache(dst);
                installed_targets.push(dst.clone());
            }

            Ok(())
        })();

        if install_result.is_err() {
            rollback_installed_files(root, &installed_targets, &backups);
        } else {
            // The repaired targets are now accepted. Removing duplicate extra
            // sources is cleanup, not part of the rollback transaction: a
            // cleanup failure must never discard the valid source and then
            // restore a damaged target.
            purge_files_best_effort(&consumed_complete_sources);
            if options.purge {
                for (_, backup) in &backups {
                    if root.remove_file(backup).is_ok() {
                        crate::file_cache::drop_path_cache(backup);
                    }
                }
            }
        }
        install_result
    }

    pub(crate) fn outcome(
        &self,
        status: Par2RepairStatus,
        bytes_copied: u64,
        bytes_reconstructed: u64,
        packets: PacketDiagnostics,
        scan: ScanDiagnostics,
        verification: VerificationResult,
    ) -> Par2RepairOutcome {
        let mut files_complete = 0u32;
        let mut files_renamed = 0u32;
        let mut files_damaged = 0u32;
        let mut files_missing = self.discarded_recoverable_files;

        for file in &verification.files {
            match file.status {
                FileStatus::Complete => {
                    files_complete += 1;
                }
                FileStatus::Renamed(_) => {
                    files_renamed += 1;
                }
                FileStatus::Damaged(_) => {
                    files_damaged += 1;
                }
                FileStatus::Missing => {
                    files_missing += 1;
                }
            }
        }

        let available_blocks = self
            .blocks
            .iter()
            .filter(|block| block.location.is_some())
            .count() as u32;
        let missing_blocks = verification.total_missing_blocks;
        let recovery_blocks_used = verification
            .total_missing_blocks
            .min(self.set.recovery_block_count());

        Par2RepairOutcome {
            status,
            files_complete,
            files_renamed,
            files_damaged,
            files_missing,
            available_blocks,
            missing_blocks,
            recovery_blocks_available: self.set.recovery_block_count(),
            recovery_blocks_used,
            bytes_copied,
            bytes_reconstructed,
            packets,
            scan,
            carry: CarryDiagnostics::default(),
            verification,
        }
    }
}

/// [`std::hash::Hasher`] for maps keyed by a CRC32.
///
/// A CRC is already a uniformly distributed 32-bit value, so the only work
/// left is spreading it over the 64-bit hash the map takes its bucket and tag
/// bits from: one multiply, where the default SipHash costs a few dozen
/// cycles on a lookup the rolling scan makes once per byte. Deterministic,
/// which is fine here: the keys come from the PAR2 set, and a set crafted to
/// collide only lengthens its own buckets.
#[derive(Default, Clone, Copy)]
struct CrcKeyHasher(u64);

const CRC_KEY_HASH_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;

impl std::hash::Hasher for CrcKeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 =
                (self.0.rotate_left(8) ^ u64::from(byte)).wrapping_mul(CRC_KEY_HASH_MULTIPLIER);
        }
    }

    fn write_u32(&mut self, value: u32) {
        self.0 = (self.0 ^ u64::from(value)).wrapping_mul(CRC_KEY_HASH_MULTIPLIER);
    }
}

type CrcBuildHasher = std::hash::BuildHasherDefault<CrcKeyHasher>;

/// Filter bits per distinct CRC. At 32 the filter answers "absent" for all
/// but about 3% of the CRCs it was not built from, so a rolling scan reaches
/// the map on roughly one window in thirty.
const CRC_FILTER_BITS_PER_ENTRY: usize = 32;
/// Ceiling on a filter's size, in bits (8 MiB). A PAR2 set holds at most
/// 32,768 source slices, which needs a sixteenth of this.
const CRC_FILTER_MAX_BITS: usize = 1 << 26;

/// One-load membership pre-check for a set of CRCs: a bit table indexed by
/// the CRC's low bits. `may_contain` is `true` for every inserted CRC and for
/// a small fraction of others, so it can only ever widen what an exact lookup
/// behind it is asked, never narrow it.
struct CrcBitFilter {
    words: Vec<u64>,
    mask: u32,
}

impl CrcBitFilter {
    fn with_entries(entries: usize) -> Self {
        let bits = entries
            .saturating_mul(CRC_FILTER_BITS_PER_ENTRY)
            .clamp(64, CRC_FILTER_MAX_BITS)
            .next_power_of_two();
        Self {
            words: vec![0u64; bits / 64],
            mask: (bits - 1) as u32,
        }
    }

    fn insert(&mut self, crc: u32) {
        let bit = (crc & self.mask) as usize;
        self.words[bit >> 6] |= 1u64 << (bit & 63);
    }

    #[inline]
    fn may_contain(&self, crc: u32) -> bool {
        let bit = (crc & self.mask) as usize;
        self.words[bit >> 6] & (1u64 << (bit & 63)) != 0
    }

    fn retained_bytes(&self) -> usize {
        self.words
            .capacity()
            .saturating_mul(std::mem::size_of::<u64>())
    }
}

struct VerificationHashTable {
    /// Read through [`Self::candidates`], which puts [`Self::crc_filter`] in
    /// front of the map.
    by_crc: HashMap<u32, Vec<usize>, CrcBuildHasher>,
    /// Every key of `by_crc`. Most rolling windows match no block, and this
    /// turns their lookup into one load.
    crc_filter: CrcBitFilter,
    short_blocks: Vec<usize>,
    slice_size: u64,
    /// Longest `by_crc` bucket: the most CRC candidates a single window can
    /// ever produce, and so the ceiling on the parallel scanner's per-worker
    /// candidate scratch.
    max_crc_bucket: usize,
}

impl VerificationHashTable {
    fn new(blocks: &[SourceBlock], slice_size: u64) -> Self {
        let mut by_crc: HashMap<u32, Vec<usize>, CrcBuildHasher> = HashMap::default();
        let mut short_blocks = Vec::new();
        for block in blocks {
            by_crc
                .entry(block.checksum.crc32)
                .or_default()
                .push(block.global_index);
            if block.expected_len < slice_size {
                short_blocks.push(block.global_index);
            }
        }
        let mut crc_filter = CrcBitFilter::with_entries(by_crc.len());
        for crc in by_crc.keys() {
            crc_filter.insert(*crc);
        }
        let max_crc_bucket = by_crc.values().map(Vec::len).max().unwrap_or(0);
        Self {
            by_crc,
            crc_filter,
            short_blocks,
            slice_size,
            max_crc_bucket,
        }
    }

    /// Global block indices whose CRC32 is `crc`, if any.
    #[inline]
    fn candidates(&self, crc: u32) -> Option<&Vec<usize>> {
        if !self.crc_filter.may_contain(crc) {
            return None;
        }
        self.by_crc.get(&crc)
    }

    fn estimated_retained_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(
                self.by_crc
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u32, Vec<usize>)>()),
            )
            .saturating_add(self.crc_filter.retained_bytes())
            .saturating_add(
                self.short_blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<usize>()),
            );
        for indexes in self.by_crc.values() {
            bytes = bytes.saturating_add(
                indexes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<usize>()),
            );
        }
        bytes
    }
}

struct RollingBlockScanner<'a> {
    table: &'a VerificationHashTable,
    window_table: [u32; 256],
    /// How the ordered canonical scan reads one file across workers.
    reads: verify::Reads<'a>,
    /// The window size of the mapped scans, when set; see
    /// [`map_window_bytes`].
    map_window: Option<u64>,
    #[cfg(test)]
    after_ordered_facts: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

struct PendingMd5Check<'a> {
    block_index: usize,
    data: &'a [u8],
    offset: u64,
    len: u64,
    kind: BlockLocationKind,
}

#[derive(Debug, Clone, Copy)]
struct ScanSkipOptions {
    skip_data: bool,
    skip_leeway: u64,
}

impl ScanSkipOptions {
    #[cfg(test)]
    fn disabled() -> Self {
        Self {
            skip_data: false,
            skip_leeway: ORDERED_SCAN_DEFAULT_SKIP_LEEWAY,
        }
    }

    fn scan_distance(self, slice_size: usize) -> usize {
        if !self.skip_data {
            return 0;
        }
        let skip_leeway = if self.skip_leeway == 0 {
            ORDERED_SCAN_DEFAULT_SKIP_LEEWAY
        } else {
            self.skip_leeway
        };
        skip_leeway
            .saturating_mul(2)
            .min(slice_size as u64)
            .try_into()
            .unwrap_or(slice_size)
    }
}

#[derive(Debug, Clone, Copy)]
struct RollingScanProgress {
    current_step_run: u64,
    scan_offset: usize,
}

impl RollingScanProgress {
    fn new(scan_options: ScanSkipOptions, slice_size: usize) -> Self {
        Self {
            current_step_run: 0,
            scan_offset: scan_options.scan_distance(slice_size) / 2,
        }
    }

    fn record_step(&mut self, stats: &mut FileScanStats) {
        stats.windows_stepped += 1;
        self.current_step_run += 1;
    }

    fn record_jump(&mut self, stats: &mut FileScanStats) {
        stats.jumps_taken += 1;
        stats.max_consecutive_steps = stats.max_consecutive_steps.max(self.current_step_run);
        self.current_step_run = 0;
    }
}

struct BufferedWindowScan<'a, 'scanner, 'blocks> {
    scanner: &'a RollingBlockScanner<'scanner>,
    path: &'a Path,
    kind: BlockLocationKind,
    blocks: &'a mut ScanBlockState<'blocks>,
    scan_options: ScanSkipOptions,
    progress: &'a mut RollingScanProgress,
    stats: &'a mut FileScanStats,
}

#[derive(Clone, Copy)]
struct SourceFileScanLookup<'a> {
    files: &'a [SourceFileEntry],
    file_index_by_id: &'a HashMap<FileId, usize>,
}

struct OrderedWindowMatch<'a> {
    path: &'a Path,
    kind: BlockLocationKind,
    target_file_id: &'a FileId,
    expected_block: Option<usize>,
    data: &'a [u8],
    crc: u32,
    offset: u64,
}

/// Selection-half inputs for one ordered window: everything
/// `select_ordered_match` needs besides the hashed match set.
struct OrderedSelection<'a> {
    path: &'a Path,
    kind: BlockLocationKind,
    target_file_id: &'a FileId,
    expected_block: Option<usize>,
    offset: u64,
}

/// Facts for aligned window `i` (offset `i * slice_size`).
/// `matches` holds ascending block indices confirmed by CRC *and* MD5;
/// empty means no aligned selection is possible at this offset.
#[derive(Default)]
struct AlignedWindowFacts {
    matches: Vec<u32>,
}

fn ordered_scan_facts_allocation_bytes(window_count: usize) -> Option<usize> {
    window_count.checked_mul(std::mem::size_of::<AlignedWindowFacts>())
}

/// Byte budget for the match entries Phase A retains. Only the `u32` payload
/// behind `AlignedWindowFacts::matches` is charged here — the fixed headers,
/// the per-worker read buffers, and the per-worker candidate scratch are all
/// charged up front by [`ordered_scan_admission`]. Shared across Phase A
/// workers, so charges are atomic; a charge that cannot fit aborts the whole
/// phase and the file goes to the serial scanner.
struct OrderedScanMatchBudget {
    remaining: AtomicUsize,
}

impl OrderedScanMatchBudget {
    fn new(bytes: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(bytes),
        }
    }

    // `try_update`, its newer name, is not in the minimum supported Rust.
    #[allow(deprecated)]
    fn charge(&self, bytes: usize) -> bool {
        self.remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                remaining.checked_sub(bytes)
            })
            .is_ok()
    }
}

/// How much of `memory_limit` a parallel ordered scan may spend on match
/// entries, and how many windows each worker may hold in its read buffer.
struct OrderedScanAdmission {
    read_windows: usize,
    match_budget: usize,
}

/// Smallest match budget the read buffers must leave behind. A scan whose
/// buffers would swallow the whole limit is useless: every window that matches
/// anything would blow the budget and send the file straight back to the
/// serial scanner.
const ORDERED_SCAN_MATCH_RESERVE_BYTES: usize = 1024 * 1024;

/// Count of Phase A read buffers and scratch vectors that can be live at once.
/// `try_for_each_init` builds one pair per running task, and no more tasks run
/// concurrently than there are pool threads or segments.
fn ordered_scan_workers(window_count: usize, segment_windows: usize) -> usize {
    window_count
        .div_ceil(segment_windows.max(1))
        .min(rayon::current_num_threads())
        .max(1)
}

/// Admission accounting for one parallel ordered scan, in bytes of heap held
/// at once: the fixed `AlignedWindowFacts` headers, one read buffer plus one
/// CRC-candidate scratch per concurrent worker, and the data-dependent match
/// entries Phase A retains. Read buffers shrink to fit rather than refusing
/// the scan, but never below one window per worker and never past the match
/// reserve; whatever the fixed part leaves becomes the match budget. `None`
/// means the fixed part alone does not fit, so the serial scanner takes the
/// file.
fn ordered_scan_admission(
    window_count: usize,
    segment_windows: usize,
    slice_size: usize,
    max_crc_bucket: usize,
    workers: usize,
    memory_limit: usize,
) -> Option<OrderedScanAdmission> {
    if slice_size == 0 || workers == 0 || window_count == 0 {
        return None;
    }
    let facts_bytes = ordered_scan_facts_allocation_bytes(window_count)?;
    let scratch_bytes = max_crc_bucket
        .checked_mul(std::mem::size_of::<u32>())?
        .checked_mul(workers)?;
    let fixed_bytes = facts_bytes.checked_add(scratch_bytes)?;
    let spendable = memory_limit.checked_sub(fixed_bytes)?;

    let wanted_windows = (SCANNER_IO_TARGET_BYTES / slice_size)
        .max(1)
        .min(segment_windows.max(1))
        .min(window_count);
    let affordable_windows =
        spendable.saturating_sub(ORDERED_SCAN_MATCH_RESERVE_BYTES) / workers / slice_size;
    let read_windows = wanted_windows.min(affordable_windows).max(1);
    let read_bytes = read_windows.checked_mul(slice_size)?.checked_mul(workers)?;

    Some(OrderedScanAdmission {
        read_windows,
        match_budget: spendable.checked_sub(read_bytes)?,
    })
}

/// Phase A failure modes. `Refused` means the phase could not stay inside its
/// admitted memory (budget exhausted or an allocation the allocator declined);
/// the caller drops the partial facts and re-runs the file through the serial
/// scanner, which produces the same result either way.
enum WindowFactsError {
    Refused,
    Scan(Par2Error),
}

impl From<io::Error> for WindowFactsError {
    fn from(error: io::Error) -> Self {
        Self::Scan(Par2Error::Io(error))
    }
}

/// A resync cursor's position as the aligned window at or before it and the
/// distance past that window's start. It moves with the cursor, so no step
/// divides a file position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlignedPosition {
    window: usize,
    phase: usize,
}

impl AlignedPosition {
    /// The position of file offset `start` in a file of `window_count`
    /// aligned windows. A start past the last window clamps to the count,
    /// which indexes no window.
    fn new(start: u64, slice_size: u64, window_count: usize) -> Self {
        Self {
            window: (start / slice_size).min(window_count as u64) as usize,
            // The remainder is below the slice size.
            phase: (start % slice_size) as usize,
        }
    }

    /// The aligned window starting exactly here, if the position is aligned.
    #[inline]
    fn aligned_window(self) -> Option<usize> {
        (self.phase == 0).then_some(self.window)
    }

    /// One byte forward.
    #[inline]
    fn step(&mut self, slice_size: usize) {
        self.phase += 1;
        if self.phase == slice_size {
            self.phase = 0;
            self.window += 1;
        }
    }

    /// One slice forward.
    fn jump_slice(&mut self) {
        self.window += 1;
    }
}

/// How a gap resync hands control back to the aligned merge loop.
enum ResyncOutcome {
    Realigned {
        next_window: usize,
        preferred_next: Option<usize>,
    },
    End,
}

/// Shared read-only inputs for the gap resync loop.
struct OrderedResync<'a> {
    file_len: u64,
    facts: &'a [AlignedWindowFacts],
    ordered_full_blocks: &'a [usize],
    path: &'a Path,
    kind: BlockLocationKind,
    target_file_id: &'a FileId,
}

struct OrderedWindowCursor<'a> {
    file: File,
    path: PathBuf,
    len: u64,
    block_size: usize,
    buffer: Vec<u8>,
    first_offset: u64,
    read_offset: u64,
    current_offset: u64,
    out_index: usize,
    in_index: usize,
    tail_index: usize,
    crc: u32,
    /// Bytes this cursor has actually pulled off the disk, across seeks. A
    /// walk with no skips reads the file exactly once, so the shortfall
    /// against the file length is what the skips saved.
    bytes_read: u64,
    /// Contiguous byte ranges this cursor read, ascending: one per seek. The
    /// gap pre-pass reads beside this cursor, and the walk's "bytes not read"
    /// figure is the file less the union of the two.
    read_ranges: Vec<(u64, u64)>,
    /// The window at `current_offset` has not been read: the walk moved here
    /// over bytes the gap pre-pass already accounted for. [`Self::materialize`]
    /// reads it; a seek or another park replaces it.
    parked: bool,
    /// Byte range the gap pre-pass read through this file, evicted alongside
    /// the cursor's own range when it drops.
    pre_pass_extent: Option<(u64, u64)>,
    window_table: &'a [u32; 256],
}

impl<'a> OrderedWindowCursor<'a> {
    /// Cursor parked at `start` over an already-open `file` of length `len`:
    /// nothing is read until the walk materializes a window, seeks, or parks
    /// elsewhere. The gap-assisted walk starts here so that bytes the
    /// pre-pass already read are never streamed a second time.
    fn new_parked(
        mut file: File,
        path: &Path,
        len: u64,
        block_size: usize,
        window_table: &'a [u32; 256],
        start: u64,
    ) -> io::Result<Self> {
        // `read_offset` mirrors the handle's position, which positioned reads
        // through it never moved.
        file.seek(SeekFrom::Start(start))?;
        let buffer_len = block_size.checked_mul(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "scanner buffer overflow")
        })?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            len,
            block_size,
            buffer: vec![0u8; buffer_len],
            first_offset: start,
            read_offset: start,
            current_offset: start,
            out_index: 0,
            in_index: block_size,
            tail_index: 0,
            crc: 0,
            bytes_read: 0,
            read_ranges: Vec::new(),
            parked: true,
            pre_pass_extent: None,
            window_table,
        })
    }

    /// Move to `start` without reading anything. Callers guarantee a full
    /// window fits there.
    fn park(&mut self, start: u64) {
        debug_assert!(start <= self.last_full_offset());
        self.current_offset = start;
        self.parked = true;
    }

    /// Read the window a park left unread: exactly one window, from its
    /// first byte. A no-op on a cursor that is not parked.
    fn materialize(&mut self) -> io::Result<()> {
        if !self.parked {
            return Ok(());
        }
        self.parked = false;
        let start = self.current_offset;
        if self.read_offset != start {
            self.file.seek(SeekFrom::Start(start))?;
            self.read_offset = start;
        }
        self.out_index = 0;
        self.in_index = self.block_size;
        self.tail_index = 0;
        self.fill_to(self.block_size)?;
        self.crc = checksum::crc32(&self.buffer[..self.block_size]);
        Ok(())
    }

    fn is_parked(&self) -> bool {
        self.parked
    }

    fn read_ranges(&self) -> &[(u64, u64)] {
        &self.read_ranges
    }

    fn set_pre_pass_extent(&mut self, extent: (u64, u64)) {
        self.pre_pass_extent = Some(extent);
    }

    /// Cursor whose first window starts at `start` (callers guarantee a full
    /// window fits there). The parallel scan's gap resync uses this to read
    /// only the gap region through the bounded two-window buffer.
    fn new_at(
        path: &Path,
        block_size: usize,
        window_table: &'a [u32; 256],
        start: u64,
    ) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        if start > 0 {
            file.seek(SeekFrom::Start(start))?;
        }
        crate::file_cache::advise_range_sequential(&file, path, start, len.saturating_sub(start));
        let buffer_len = block_size.checked_mul(2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "scanner buffer overflow")
        })?;
        let mut cursor = Self {
            file,
            path: path.to_path_buf(),
            len,
            block_size,
            buffer: vec![0u8; buffer_len],
            first_offset: start,
            read_offset: start,
            current_offset: start,
            out_index: 0,
            in_index: block_size,
            tail_index: 0,
            crc: 0,
            bytes_read: 0,
            read_ranges: Vec::new(),
            parked: false,
            pre_pass_extent: None,
            window_table,
        };
        cursor.fill(true)?;
        cursor.crc = checksum::crc32(&cursor.buffer[..block_size]);
        Ok(cursor)
    }

    fn last_full_offset(&self) -> u64 {
        self.len - self.block_size as u64
    }

    fn offset(&self) -> u64 {
        self.current_offset
    }

    fn data(&self) -> &[u8] {
        &self.buffer[self.out_index..self.out_index + self.block_size]
    }

    fn crc(&self) -> u32 {
        self.crc
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Borrow four consecutive windows for Wasm's four-lane kernel. Only
    /// the digest work is speculative. Selection still uses the live state
    /// at each offset, including duplicate ranking and CRC collisions.
    fn batch_digests(
        &mut self,
        expected: &[usize],
        blocks: &ScanBlockState<'_>,
        path: &Path,
    ) -> io::Result<Option<[[u8; 16]; 4]>> {
        let size = self.block_size;
        if self.out_index != 0
            || expected.len() < 4
            || size > SCANNER_MD5_BATCH_MEMORY_BYTES / 4
            || self.len - self.current_offset < (4 * size) as u64
        {
            return Ok(None);
        }
        if self.buffer.len() < 4 * size {
            let extra = 4 * size - self.buffer.len();
            if self.buffer.try_reserve_exact(extra).is_err() {
                return Ok(None);
            }
            self.buffer.resize(4 * size, 0);
        }
        self.fill_to(4 * size)?;
        if self.tail_index < 4 * size {
            return Ok(None);
        }
        let windows: [&[u8]; 4] = std::array::from_fn(|i| &self.buffer[i * size..(i + 1) * size]);
        for (lane, &index) in expected[..4].iter().enumerate() {
            let crc = if lane == 0 {
                self.crc
            } else {
                checksum::crc32(windows[lane])
            };
            if blocks.block(index).checksum.crc32 != crc
                || !can_select_ordered_match(index, Some(index), path, blocks)
            {
                return Ok(None);
            }
        }
        let mut digests = [[0; 16]; 4];
        md5_simd::md5_multi_into(&windows, None, &mut digests);
        Ok(Some(digests))
    }

    /// Move to the next resident SIMD lane. Its CRC was checked against
    /// the expected block before any digests were calculated.
    fn advance_lane(&mut self, crc: u32) {
        self.current_offset += self.block_size as u64;
        self.in_index += self.block_size;
        self.out_index += self.block_size;
        debug_assert!(self.in_index <= self.tail_index);
        self.crc = crc;
    }

    fn step(&mut self) -> io::Result<bool> {
        debug_assert!(!self.parked, "a parked window has no bytes to slide");
        if self.current_offset >= self.last_full_offset() {
            self.current_offset = self.last_full_offset().saturating_add(1);
            return Ok(false);
        }

        // A failed SIMD lane may start several slices into the buffer.
        // Rebase it before sliding, including when the old window ended
        // exactly at the end of the allocation.
        if self.out_index >= self.block_size {
            self.buffer.copy_within(self.out_index..self.tail_index, 0);
            self.tail_index -= self.out_index;
            self.in_index -= self.out_index;
            self.out_index = 0;
        }
        self.current_offset += 1;
        if self.tail_index <= self.in_index {
            self.fill(true)?;
        }

        let incoming = self.buffer[self.in_index];
        let outgoing = self.buffer[self.out_index];
        self.in_index += 1;
        self.out_index += 1;
        self.crc = crc_slide_char(self.crc, incoming, outgoing, self.window_table);

        Ok(true)
    }

    fn jump(&mut self, mut distance: usize) -> io::Result<bool> {
        if distance == 0 {
            return Ok(self.current_offset <= self.last_full_offset());
        }
        if distance == 1 {
            return self.step();
        }
        debug_assert!(!self.parked, "a parked window has no buffered bytes");
        distance = distance.min(self.block_size);

        let next_offset = self.current_offset.saturating_add(distance as u64);
        if next_offset > self.last_full_offset() {
            self.current_offset = self.last_full_offset().saturating_add(1);
            return Ok(false);
        }

        self.current_offset = next_offset;
        let discard_start = self.out_index + distance;
        let keep = self.tail_index.saturating_sub(discard_start);
        if keep > 0 {
            self.buffer.copy_within(discard_start..self.tail_index, 0);
        }
        self.tail_index = keep;
        self.out_index = 0;
        self.in_index = self.block_size;
        self.fill(true)?;
        self.crc = checksum::crc32(&self.buffer[..self.block_size]);
        Ok(true)
    }

    /// Restart the window at `start`, reading nothing in between.
    ///
    /// This is the difference between [`Self::jump`] and a real skip: `jump`
    /// discards buffered bytes but still streams them off the disk, because
    /// every byte it passes over is a byte the scan was asked to explain. A
    /// seek is only sound where something else already explains the gap, which
    /// is the one thing the seeded-evidence policy establishes.
    ///
    /// Returns `false` when `start` leaves no room for a full window, which
    /// ends the aligned walk.
    fn seek_to(&mut self, start: u64) -> io::Result<bool> {
        if start > self.last_full_offset() {
            self.current_offset = self.last_full_offset().saturating_add(1);
            return Ok(false);
        }
        if start == self.current_offset && !self.parked {
            return Ok(true);
        }
        self.parked = false;
        if self.read_offset != start {
            self.file.seek(SeekFrom::Start(start))?;
            self.read_offset = start;
        }
        self.current_offset = start;
        self.out_index = 0;
        self.in_index = self.block_size;
        self.tail_index = 0;
        self.fill(true)?;
        self.crc = checksum::crc32(&self.buffer[..self.block_size]);
        Ok(true)
    }

    fn fill(&mut self, long_fill: bool) -> io::Result<()> {
        let target = if !long_fill && self.tail_index >= self.block_size {
            self.block_size
        } else {
            self.buffer.len()
        };
        self.fill_to(target)
    }

    /// Read until `target` bytes are buffered or the file ends, then zero the
    /// rest of the buffer.
    fn fill_to(&mut self, target: usize) -> io::Result<()> {
        if self.read_offset >= self.len {
            return Ok(());
        }

        let first = self.read_offset;
        while self.tail_index < target && self.read_offset < self.len {
            let want =
                (self.len - self.read_offset).min((target - self.tail_index) as u64) as usize;
            let read = self
                .file
                .read(&mut self.buffer[self.tail_index..self.tail_index + want])?;
            if read == 0 {
                break;
            }
            self.tail_index += read;
            self.read_offset += read as u64;
            self.bytes_read = self.bytes_read.saturating_add(read as u64);
        }
        if self.read_offset > first {
            let (start, end) = (first, self.read_offset);
            match self.read_ranges.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => self.read_ranges.push((start, end)),
            }
        }

        if self.tail_index < self.buffer.len() {
            self.buffer[self.tail_index..].fill(0);
        }
        Ok(())
    }
}

impl Drop for OrderedWindowCursor<'_> {
    fn drop(&mut self) {
        // A materialized window can sit behind an earlier read, so the span
        // runs to the furthest byte any read reached, not to `read_offset`.
        let mut start = self.first_offset;
        let mut end = self
            .read_ranges
            .iter()
            .fold(self.read_offset, |end, range| end.max(range.1));
        if let Some((extent_start, extent_end)) = self.pre_pass_extent {
            start = start.min(extent_start);
            end = end.max(extent_end);
        }
        crate::file_cache::drop_touched_file_cache(
            &self.file,
            &self.path,
            self.len,
            start,
            end.saturating_sub(start),
        );
    }
}

/// Which window source the serial ordered walk reads through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkCursorKind {
    /// The two-slice ring, streamed off the file.
    Ring,
    /// Windows read out of a mapping; nothing slice-sized is staged.
    Mapped,
}

/// The ordered walk's window source, in the shape [`OrderedWindowCursor`]
/// gave it.
///
/// The walk itself does not care where its windows come from; it wants an
/// offset, a window, a CRC, and a way to step, jump, and seek. The ring is the
/// right source whenever its two slices fit the repair memory limit, because
/// it streams the file exactly once and never faults a page it has not asked
/// for. When the declared slice makes the ring unaffordable, the same walk
/// runs over [`MappedWindowCursor`] instead: on native targets a mapping
/// stages nothing, and the walk keeps every ordered jump, so a candidate with
/// a huge slice is still visited once per matched slice rather than once per
/// byte.
///
/// A two-variant match per call, not a trait object: the ring's `step` is the
/// serial scan's hot path and stays monomorphic behind one predictable
/// branch.
enum OrderedWalkCursor<'a> {
    Ring(OrderedWindowCursor<'a>),
    Mapped(MappedWindowCursor<'a>),
}

impl<'a> OrderedWalkCursor<'a> {
    fn open(
        kind: WalkCursorKind,
        path: &Path,
        block_size: usize,
        window_table: &'a [u32; 256],
        start: u64,
        cancel: Option<&'a CancellationToken>,
        map_window: Option<u64>,
    ) -> Result<Self> {
        match kind {
            WalkCursorKind::Ring => Ok(Self::Ring(OrderedWindowCursor::new_at(
                path,
                block_size,
                window_table,
                start,
            )?)),
            WalkCursorKind::Mapped => {
                // wasip1 has no mmap: `MappedFile` there is the whole file
                // read into a `Vec`, which is the allocation this cursor
                // exists to avoid, only larger. Report the limit instead.
                if cfg!(target_family = "wasm") {
                    return Err(Par2Error::ResourceLimitExceeded {
                        reason: format!(
                            "PAR2 slice size {block_size} needs a {} byte scan buffer, \
                             which this target cannot map",
                            block_size.saturating_mul(2)
                        ),
                    });
                }
                Ok(Self::Mapped(MappedWindowCursor::new_at(
                    path,
                    block_size,
                    window_table,
                    start,
                    cancel,
                    map_window,
                )?))
            }
        }
    }

    #[inline]
    fn last_full_offset(&self) -> u64 {
        match self {
            Self::Ring(cursor) => cursor.last_full_offset(),
            Self::Mapped(cursor) => cursor.last_full_offset(),
        }
    }

    #[inline]
    fn offset(&self) -> u64 {
        match self {
            Self::Ring(cursor) => cursor.offset(),
            Self::Mapped(cursor) => cursor.offset(),
        }
    }

    #[inline]
    fn data(&self) -> &[u8] {
        match self {
            Self::Ring(cursor) => cursor.data(),
            Self::Mapped(cursor) => cursor.data(),
        }
    }

    #[inline]
    fn crc(&self) -> u32 {
        match self {
            Self::Ring(cursor) => cursor.crc(),
            Self::Mapped(cursor) => cursor.crc(),
        }
    }

    fn bytes_read(&self) -> u64 {
        match self {
            Self::Ring(cursor) => cursor.bytes_read(),
            Self::Mapped(cursor) => cursor.bytes_read(),
        }
    }

    #[inline]
    fn step(&mut self) -> Result<bool> {
        match self {
            Self::Ring(cursor) => Ok(cursor.step()?),
            Self::Mapped(cursor) => cursor.step(),
        }
    }

    fn jump(&mut self, distance: usize) -> Result<bool> {
        match self {
            Self::Ring(cursor) => Ok(cursor.jump(distance)?),
            Self::Mapped(cursor) => cursor.jump(distance),
        }
    }

    fn seek_to(&mut self, start: u64) -> Result<bool> {
        match self {
            Self::Ring(cursor) => Ok(cursor.seek_to(start)?),
            Self::Mapped(cursor) => cursor.seek_to(start),
        }
    }

    /// Move to `start` without reading its window; see
    /// [`OrderedWindowCursor::park`].
    fn park(&mut self, start: u64) {
        match self {
            Self::Ring(cursor) => cursor.park(start),
            Self::Mapped(cursor) => cursor.park(start),
        }
    }

    /// Read the window a park left unread.
    fn materialize(&mut self) -> Result<()> {
        match self {
            Self::Ring(cursor) => Ok(cursor.materialize()?),
            Self::Mapped(cursor) => cursor.materialize(),
        }
    }

    fn is_parked(&self) -> bool {
        match self {
            Self::Ring(cursor) => cursor.is_parked(),
            Self::Mapped(cursor) => cursor.parked,
        }
    }
}

/// [`OrderedWindowCursor`]'s contract over a mapped file.
///
/// The ring reads every byte between its first offset and wherever the walk
/// ends, in two-slice fills. This cursor reads nothing ahead of time: a window
/// is a slice of the mapping, a step slides it one byte, and a jump or seek
/// hashes the window it lands on. `bytes_read` is the high-water mark of bytes
/// any window has covered since the last seek, summed across seeks, so the
/// walk's "what the skips saved" arithmetic holds here too — measured, and
/// never more than the ring would have streamed for the same walk.
///
/// Offsets inside the cursor are file positions. The mapping holds a window
/// of the file that always covers the window at the current offset, and the
/// byte a step slides in.
struct MappedWindowCursor<'a> {
    file: File,
    path: PathBuf,
    map: MappedFile,
    len: u64,
    block_size: usize,
    first_offset: u64,
    current_offset: u64,
    /// One past the highest byte a window has covered. Bytes a seek passes
    /// over never move it.
    touched_end: u64,
    crc: u32,
    bytes_read: u64,
    /// As [`OrderedWindowCursor`]'s: the window at `current_offset` has not
    /// been hashed yet.
    parked: bool,
    window_table: &'a [u32; 256],
    cancel: Option<&'a CancellationToken>,
}

impl<'a> MappedWindowCursor<'a> {
    fn new_at(
        path: &Path,
        block_size: usize,
        window_table: &'a [u32; 256],
        start: u64,
        cancel: Option<&'a CancellationToken>,
        map_window: Option<u64>,
    ) -> Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        crate::file_cache::advise_range_sequential(&file, path, start, len.saturating_sub(start));
        let map = MappedFile::open(&file, len, block_size.saturating_mul(2), map_window)?;
        // Callers guarantee a full window at `start`, so it lies in the file.
        let start = start.min(len);
        let mut cursor = Self {
            file,
            path: path.to_path_buf(),
            map,
            len,
            block_size,
            first_offset: start,
            current_offset: start,
            touched_end: start,
            crc: 0,
            bytes_read: 0,
            parked: false,
            window_table,
            cancel,
        };
        cursor.crc = cursor.window_crc()?;
        Ok(cursor)
    }

    /// File position of the last full window.
    #[inline]
    fn last_full_offset(&self) -> u64 {
        self.len - self.block_size as u64
    }

    fn offset(&self) -> u64 {
        self.current_offset
    }

    /// The window at the current offset, which the mapping holds unless the
    /// cursor is parked.
    #[inline]
    fn data(&self) -> &[u8] {
        debug_assert!(!self.parked);
        let at = (self.current_offset - self.map.base()) as usize;
        &self.map.bytes()[at..at + self.block_size]
    }

    fn crc(&self) -> u32 {
        self.crc
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Account for the window at the current offset having been read.
    fn touch_window(&mut self) {
        let end = self.current_offset + self.block_size as u64;
        if end > self.touched_end {
            self.bytes_read = self.bytes_read.saturating_add(end - self.touched_end);
            self.touched_end = end;
        }
    }

    /// Hash the window at the current offset, polling cancellation as it goes.
    fn window_crc(&mut self) -> Result<u32> {
        self.map.ensure(self.current_offset, self.block_size)?;
        let crc = crc32_polled(self.data(), self.cancel)?;
        self.touch_window();
        Ok(crc)
    }

    #[inline]
    fn step(&mut self) -> Result<bool> {
        if self.current_offset >= self.last_full_offset() {
            self.current_offset = self.last_full_offset().saturating_add(1);
            return Ok(false);
        }
        // The window and the byte after it.
        self.map.ensure(self.current_offset, self.block_size + 1)?;
        let at = (self.current_offset - self.map.base()) as usize;
        let bytes = self.map.bytes();
        let outgoing = bytes[at];
        let incoming = bytes[at + self.block_size];
        self.current_offset += 1;
        self.crc = crc_slide_char(self.crc, incoming, outgoing, self.window_table);
        self.touch_window();
        Ok(true)
    }

    fn jump(&mut self, distance: usize) -> Result<bool> {
        if distance == 0 {
            return Ok(self.current_offset <= self.last_full_offset());
        }
        if distance == 1 {
            return self.step();
        }
        let distance = distance.min(self.block_size) as u64;
        let next_offset = self.current_offset.saturating_add(distance);
        if next_offset > self.last_full_offset() {
            self.current_offset = self.last_full_offset().saturating_add(1);
            return Ok(false);
        }
        self.current_offset = next_offset;
        self.crc = self.window_crc()?;
        Ok(true)
    }

    /// Restart the window at `start`, touching nothing in between. The same
    /// contract as the ring's seek: sound only where something else already
    /// explains the bytes passed over.
    fn seek_to(&mut self, start: u64) -> Result<bool> {
        let start = start.min(self.len);
        if start > self.last_full_offset() {
            self.current_offset = self.last_full_offset().saturating_add(1);
            return Ok(false);
        }
        if start == self.current_offset && !self.parked {
            return Ok(true);
        }
        self.parked = false;
        self.current_offset = start;
        self.crc = self.window_crc()?;
        Ok(true)
    }

    fn park(&mut self, start: u64) {
        debug_assert!(start <= self.last_full_offset());
        self.current_offset = start.min(self.len);
        self.parked = true;
    }

    fn materialize(&mut self) -> Result<()> {
        if self.parked {
            self.parked = false;
            self.crc = self.window_crc()?;
        }
        Ok(())
    }
}

impl Drop for MappedWindowCursor<'_> {
    fn drop(&mut self) {
        crate::file_cache::drop_touched_file_cache(
            &self.file,
            &self.path,
            self.len,
            self.first_offset,
            self.touched_end.saturating_sub(self.first_offset),
        );
    }
}

impl<'a> RollingBlockScanner<'a> {
    fn new(table: &'a VerificationHashTable, slice_size: u64) -> Self {
        Self {
            table,
            window_table: generate_window_table(slice_size),
            reads: verify::Reads::standard(),
            map_window: None,
            #[cfg(test)]
            after_ordered_facts: std::sync::Mutex::new(None),
        }
    }

    /// Read in the shape `reads` names instead of the default.
    fn with_reads(mut self, reads: verify::Reads<'a>) -> Self {
        self.reads = reads;
        self
    }

    /// Map files `window` bytes at a time in the mapped scans.
    #[cfg(test)]
    fn with_map_window(mut self, window: u64) -> Self {
        self.map_window = Some(window);
        self
    }

    #[cfg(test)]
    fn scan_file(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut [SourceBlock],
    ) -> Result<FileScanStats> {
        self.scan_file_with_options(
            path,
            kind,
            files,
            file_index_by_id,
            blocks,
            ScanSkipOptions::disabled(),
        )
    }

    #[cfg(test)]
    fn scan_file_with_options(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut [SourceBlock],
        scan_options: ScanSkipOptions,
    ) -> Result<FileScanStats> {
        let baseline = blocks.to_vec();
        let mut state = ScanBlockState::new(&baseline);
        let stats = self.scan_file_with_state_options(
            path,
            kind,
            files,
            file_index_by_id,
            &mut state,
            scan_options,
            None,
        )?;
        self.relocate_open_short_blocks_in(path, kind, &mut state)?;
        state.apply_to_blocks(blocks);
        Ok(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_file_with_state_options(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut ScanBlockState<'_>,
        scan_options: ScanSkipOptions,
        cancel: Option<&CancellationToken>,
    ) -> Result<FileScanStats> {
        if scanner_uses_mmap_fallback(self.table.slice_size) {
            return self.scan_file_mmap_state(
                path,
                kind,
                files,
                file_index_by_id,
                blocks,
                scan_options,
                cancel,
            );
        }

        self.scan_file_buffered_with_target_state_options(
            path,
            kind,
            SourceFileScanLookup {
                files,
                file_index_by_id,
            },
            blocks,
            SCANNER_IO_TARGET_BYTES,
            scan_options,
        )
    }

    #[cfg(test)]
    fn scan_file_ordered_canonical(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        target_file: &SourceFileEntry,
        blocks: &mut [SourceBlock],
        scan_options: ScanSkipOptions,
    ) -> Result<FileScanStats> {
        self.scan_file_ordered_canonical_settled(
            path,
            kind,
            lookup,
            target_file,
            blocks,
            scan_options,
            &[],
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn scan_file_ordered_canonical_settled(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        target_file: &SourceFileEntry,
        blocks: &mut [SourceBlock],
        scan_options: ScanSkipOptions,
        settled: &[bool],
    ) -> Result<FileScanStats> {
        let baseline = blocks.to_vec();
        let mut state = ScanBlockState::new(&baseline);
        let stats = self.scan_file_ordered_canonical_state(
            path,
            kind,
            lookup,
            target_file,
            &mut state,
            scan_options,
            true,
            default_repair_memory_limit(),
            None,
            settled,
        )?;
        self.relocate_open_short_blocks_in(path, kind, &mut state)?;
        state.apply_to_blocks(blocks);
        Ok(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_file_ordered_canonical_state(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        target_file: &SourceFileEntry,
        blocks: &mut ScanBlockState<'_>,
        scan_options: ScanSkipOptions,
        inner_parallel: bool,
        memory_limit: usize,
        cancel: Option<&CancellationToken>,
        // Local slice indices this scan may seek past instead of reading. All
        // false (or empty) is the default and every pre-policy caller.
        settled: &[bool],
    ) -> Result<FileScanStats> {
        // Decide before the first slice-sized allocation. The serial cursor
        // and the parallel scan's gap resync both stage a ring of two full
        // slices that no admission check weighs, so a declared slice whose
        // ring the limit cannot afford takes the serial walk over a mapped
        // window source instead: the same ordered jumps and the same matches,
        // with nothing slice-sized staged.
        let cursor_kind = if ordered_scan_ring_fits(self.table.slice_size, memory_limit) {
            WalkCursorKind::Ring
        } else {
            WalkCursorKind::Mapped
        };
        // Skip-data sampling is stateful and intentionally lossy, so it keeps
        // the serial scanner; single-thread pools do too. `inner_parallel`
        // is false when the caller is already fanning out across candidate
        // files: parallelism runs on exactly one axis, because nesting the
        // per-file fan-out inside the per-candidate fan-out lets a blocked
        // worker steal other files' whole scan frames onto one stack —
        // measured as an intermittent worker stack overflow on 16-file sets.
        // `!parallel_enabled()` const-folds away on native (the OR chain is
        // unchanged, byte-identical). On wasm it is a cached runtime probe: on
        // single-threaded `wasm32-wasip1` it forces the serial scanner and
        // short-circuits before `rayon::current_num_threads`, so the parallel
        // segment scanner (and its worker pool) is never reached; on
        // `wasm32-wasip1-threads` the ordinary parallel gating below applies.
        //
        // A file with honoured seeded-evidence skips joins skip-data on the
        // serial scanner for the same reason: the parallel scan's Phase A
        // computes facts for every aligned window up front, which is precisely
        // the reading the skip exists to avoid. Taking the serial path costs
        // this file its per-file fan-out and saves it most of its I/O; only a
        // file with at least one honoured skip pays that trade. Its gaps are
        // still spread over the pool: when settled skips are the only reason
        // the file is serial, a parallel pre-pass reads the unsettled ranges
        // and tells the walk which offsets it can step over (see
        // `gap_oracle`), and the walk keeps every selection.
        //
        // Under `ReadStrategy::Sequential` the serial scanner is the one
        // reader in file order, and the gap pre-pass does not run beside it.
        let has_settled_skips = settled.contains(&true);
        let parallel_allowed = self
            .reads
            .strategy
            .readers()
            .is_some_and(|readers| readers > 1)
            && reedsolomon_rs::threading::parallel_enabled()
            && !scan_options.skip_data
            && cursor_kind == WalkCursorKind::Ring
            && !ordered_scan_force_serial()
            && ordered_scan_parallel_enabled()
            && inner_parallel
            && rayon::current_num_threads() > 1;
        if !parallel_allowed || has_settled_skips {
            let gap_oracle =
                (parallel_allowed && has_settled_skips).then(|| GapOracleConfig::new(memory_limit));
            return self.scan_file_ordered_canonical_serial(
                path,
                kind,
                lookup,
                target_file,
                blocks,
                scan_options,
                settled,
                cursor_kind,
                cancel,
                gap_oracle,
            );
        }
        let segment_windows = ordered_scan_segment_windows(self.table.slice_size as usize);
        match self.scan_file_ordered_canonical_parallel(
            path,
            kind,
            lookup,
            target_file,
            blocks,
            scan_options,
            segment_windows,
            memory_limit,
            cancel,
        ) {
            Ok(stats) => Ok(stats),
            Err(Par2Error::Cancelled) => Err(Par2Error::Cancelled),
            // A changed source invalidates selections already made from the
            // facts. Let the caller restart the analysis with fresh state.
            Err(error) if is_source_changed_error(&error) => Err(error),
            // mmap or I/O setup failure: the serial scanner owns the error
            // story (and will surface the same error if it persists).
            Err(_) => self.scan_file_ordered_canonical_serial(
                path,
                kind,
                lookup,
                target_file,
                blocks,
                scan_options,
                settled,
                cursor_kind,
                cancel,
                None,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_file_ordered_canonical_serial(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        target_file: &SourceFileEntry,
        blocks: &mut ScanBlockState<'_>,
        scan_options: ScanSkipOptions,
        settled: &[bool],
        cursor_kind: WalkCursorKind,
        cancel: Option<&CancellationToken>,
        // Run the parallel gap pre-pass beside the walk (see `gap_oracle`).
        // Honoured only on the ring cursor without skip-data sampling; `None`
        // is the plain walk.
        gap_oracle: Option<GapOracleConfig>,
    ) -> Result<FileScanStats> {
        let len = fs::metadata(path)?.len();
        let mode = match cursor_kind {
            WalkCursorKind::Ring => FileScanMode::OrderedCanonical,
            WalkCursorKind::Mapped => FileScanMode::OrderedCanonicalMapped,
        };
        let mut stats = FileScanStats::new(mode, len);
        check_cancel_token(cancel)?;
        let slice_len = self.table.slice_size;
        let slice_size = slice_len as usize;
        if len == 0 || slice_size == 0 {
            return Ok(stats);
        }
        if len < slice_len {
            scan_short_blocks_from_file(
                self.table,
                path,
                kind,
                lookup.files,
                lookup.file_index_by_id,
                blocks,
                len,
            )?;
            return Ok(stats);
        }
        let ordered_full_blocks: Vec<usize> = (0..target_file.block_count)
            .map(|local| target_file.first_block + local)
            .filter(|block_index| blocks.block(*block_index).expected_len == self.table.slice_size)
            .collect();
        let settled_runs = settled_byte_runs(settled, slice_len, len);
        let mut next_run = 0usize;
        let mut settled_slices = 0u32;
        // Enter the file at its first unsettled byte rather than at zero. The
        // cursor fills its buffer as it is constructed, so opening at zero only
        // to seek away would read exactly the bytes this policy exists to
        // avoid.
        let mut entry_offset = 0u64;
        if let Some(&(start, end)) = settled_runs.first()
            && start == 0
        {
            entry_offset = end;
            next_run = 1;
            settled_slices += ((end - start) / slice_len) as u32;
        }
        if entry_offset > len - slice_len {
            // Every aligned window in the file belongs to a settled slice.
            // There is no walk left to run, only the short tail.
            stats.slices_settled_by_evidence = settled_slices;
            stats.bytes_skipped_by_evidence = entry_offset.min(len);
            scan_short_blocks_from_file(
                self.table,
                path,
                kind,
                lookup.files,
                lookup.file_index_by_id,
                blocks,
                len,
            )?;
            return Ok(stats);
        }
        let scan_distance = scan_options.scan_distance(slice_size);
        let scan_skip = if scan_distance > 0 {
            slice_size.saturating_sub(scan_distance)
        } else {
            0
        };
        let last_full_offset = len - slice_len;
        // The pre-pass reads the gaps through the same handle the cursor then
        // takes over, so the assisted walk opens the file once.
        let mut oracle = None;
        let mut cursor = match gap_oracle {
            Some(config) if cursor_kind == WalkCursorKind::Ring && scan_distance == 0 => {
                let file = File::open(path)?;
                oracle =
                    self.build_gap_oracle(&file, path, len, &settled_runs, blocks, config, cancel)?;
                if let Some(oracle) = oracle.as_ref() {
                    let mut ring = OrderedWindowCursor::new_parked(
                        file,
                        path,
                        len,
                        slice_size,
                        &self.window_table,
                        entry_offset,
                    )?;
                    if let Some(extent) = oracle.read_extent() {
                        ring.set_pre_pass_extent(extent);
                    }
                    OrderedWalkCursor::Ring(ring)
                } else {
                    // Close the handle before the plain walk reopens `path`.
                    #[allow(clippy::drop_non_drop)]
                    drop(file);
                    OrderedWalkCursor::open(
                        cursor_kind,
                        path,
                        slice_size,
                        &self.window_table,
                        entry_offset,
                        cancel,
                        self.map_window,
                    )?
                }
            }
            _ => OrderedWalkCursor::open(
                cursor_kind,
                path,
                slice_size,
                &self.window_table,
                entry_offset,
                cancel,
                self.map_window,
            )?,
        };
        let mut oracle_walk = oracle.as_ref().map(gap_oracle::GapOracle::walk);
        let entry_local = slice_index(entry_offset, slice_len);
        let mut preferred_next = ordered_full_blocks.iter().position(|block_index| {
            *block_index >= target_file.first_block.saturating_add(entry_local)
        });
        let mut current_step_run = 0u64;
        let mut steps_since_poll = 0u64;
        let mut scan_offset = scan_distance / 2;
        // Only a contiguous walk can retain read-ahead. Never widen the ring
        // for settled skips, the gap oracle, sampling, or mapped cursors.
        let batch_windows = cfg!(any(
            test,
            all(target_arch = "wasm32", target_feature = "simd128")
        )) && settled_runs.is_empty()
            && oracle_walk.is_none()
            && !scan_options.skip_data
            && scanner_md5_batch_lanes(slice_size) >= 4;
        let mut pending = None;

        while cursor.offset() <= cursor.last_full_offset() {
            // Retire runs the cursor has already passed. A block match or a
            // skip-data jump can land past or inside a run; either way the run
            // is simply not taken, and the bytes are read as they always were.
            while settled_runs
                .get(next_run)
                .is_some_and(|(_, end)| *end <= cursor.offset())
            {
                next_run += 1;
            }
            if let Some(&(start, end)) = settled_runs.get(next_run)
                && cursor.offset() == start
            {
                settled_slices = settled_slices.saturating_add(((end - start) / slice_len) as u32);
                stats.jumps_taken += 1;
                stats.max_consecutive_steps = stats.max_consecutive_steps.max(current_step_run);
                current_step_run = 0;
                scan_offset = scan_distance / 2;
                next_run += 1;
                // Resume the ordered expectation at the first full block that
                // starts at or after the run, exactly as a match-driven jump
                // would have left it.
                let next_local = slice_index(end, slice_len);
                preferred_next = ordered_full_blocks.iter().position(|block_index| {
                    *block_index >= target_file.first_block.saturating_add(next_local)
                });
                if oracle_walk.is_some() {
                    // Whatever follows the run is read only if the pre-pass
                    // does not vouch for it.
                    if end > last_full_offset {
                        break;
                    }
                    cursor.park(end);
                    continue;
                }
                if !cursor.seek_to(end)? {
                    break;
                }
                continue;
            }

            // With the gap pre-pass, an offset it vouches for is either a
            // recorded hit, whose CRC and MD5 matches it already holds, or the
            // first of a stretch of offsets where the body below would only
            // step. The stretch is counted as those steps and passed over
            // without reading it; only offsets it does not vouch for are read.
            let mut hit = None;
            if let Some(walk) = oracle_walk.as_mut() {
                match walk.locate(cursor.offset()) {
                    GapStop::Skip(stop) => {
                        let offset = cursor.offset();
                        // Past the last window the walk's final step fails
                        // there, uncounted, exactly as a byte-stepped walk's
                        // does.
                        let stepped = stop.min(last_full_offset) - offset;
                        preferred_next = None;
                        stats.windows_stepped += stepped;
                        current_step_run += stepped;
                        steps_since_poll = steps_since_poll.saturating_add(stepped);
                        if steps_since_poll >= SCANNER_CANCEL_CHECK_BYTES as u64 {
                            steps_since_poll = 0;
                            check_cancel_token(cancel)?;
                        }
                        if stop > last_full_offset {
                            break;
                        }
                        cursor.park(stop);
                        continue;
                    }
                    GapStop::Hit(recorded) => hit = Some(recorded),
                    GapStop::Uncovered => cursor.materialize()?,
                }
            }

            let crc = hit.map_or_else(|| cursor.crc(), |recorded| recorded.crc);
            let expected_block = preferred_next
                .and_then(|position| ordered_full_blocks.get(position))
                .copied();
            // Hash only a window some block could still be selected for. A
            // CRC hit on blocks that are all placed already selects nothing,
            // and hashing it anyway costs a whole slice per byte stepped: a
            // run of identical bytes longer than a slice would be hashed
            // once for every byte in it.
            let hashed = self.ordered_window_selectable(crc, expected_block, path, blocks);
            let selected = if hashed {
                stats.windows_hashed += 1;
                // A hash is a slice of work the step count does not see, so
                // it counts towards the cancellation poll at its own size.
                steps_since_poll = steps_since_poll.saturating_add(slice_len);
                let mut digest = None;
                if batch_windows
                    && let Some(position) = preferred_next
                    && let OrderedWalkCursor::Ring(ring) = &mut cursor
                {
                    if pending.is_none() {
                        check_cancel_token(cancel)?;
                        pending = ring
                            .batch_digests(&ordered_full_blocks[position..], blocks, path)?
                            .map(|digests| digests.into_iter());
                    }
                    if let Some(lanes) = pending.as_mut() {
                        digest = lanes.next();
                        if lanes.len() == 0 {
                            pending = None;
                        }
                    }
                }
                match hit {
                    // The pre-pass hashed this window already; its match set
                    // is the one `scan_ordered_window` would compute.
                    Some(recorded) => self.select_ordered_match(
                        OrderedSelection {
                            path,
                            kind,
                            target_file_id: &target_file.file_id,
                            expected_block,
                            offset: cursor.offset(),
                        },
                        &recorded.matches,
                        blocks,
                    ),
                    None => self.scan_ordered_window(
                        OrderedWindowMatch {
                            path,
                            kind,
                            target_file_id: &target_file.file_id,
                            expected_block,
                            data: cursor.data(),
                            crc,
                            offset: cursor.offset(),
                        },
                        digest,
                        blocks,
                    ),
                }
            } else {
                None
            };

            if let Some(selected) = selected {
                if Some(selected) != expected_block {
                    pending = None;
                }
                if batch_windows && Some(selected) == expected_block {
                    // The expected index is known even on the last lane. A
                    // search from the start for every match is quadratic.
                    preferred_next = preferred_next
                        .map(|position| position + 1)
                        .filter(|&position| position < ordered_full_blocks.len());
                } else if blocks.block(selected).file_id == target_file.file_id {
                    preferred_next = ordered_full_blocks
                        .iter()
                        .position(|block_index| *block_index == selected)
                        .and_then(|position| {
                            ordered_full_blocks.get(position + 1).map(|_| position + 1)
                        });
                } else {
                    preferred_next = None;
                }

                stats.jumps_taken += 1;
                stats.max_consecutive_steps = stats.max_consecutive_steps.max(current_step_run);
                current_step_run = 0;
                scan_offset = scan_distance / 2;

                // A selected block is at most a slice long.
                let distance = blocks.block(selected).expected_len.min(slice_len);
                if pending.is_some()
                    && let Some(position) = preferred_next
                    && let OrderedWalkCursor::Ring(ring) = &mut cursor
                {
                    debug_assert_eq!(distance, slice_len);
                    ring.advance_lane(blocks.block(ordered_full_blocks[position]).checksum.crc32);
                    continue;
                }
                if oracle_walk.is_some() {
                    // Land without reading; the next pass of the loop reads
                    // the window only if the pre-pass does not vouch for it.
                    let next = cursor.offset().saturating_add(distance);
                    if next > last_full_offset {
                        break;
                    }
                    cursor.park(next);
                    continue;
                }
                if !cursor.jump(distance as usize)? {
                    break;
                }
                continue;
            }

            pending = None;
            preferred_next = None;
            if cursor.is_parked() {
                // A recorded hit: its window was never read, so the step is a
                // move, and the next offset is the pre-pass's to vouch for.
                if cursor.offset() >= last_full_offset {
                    break;
                }
                cursor.park(cursor.offset() + 1);
            } else if !cursor.step()? {
                break;
            }

            stats.windows_stepped += 1;
            current_step_run += 1;
            steps_since_poll += 1;
            if steps_since_poll >= SCANNER_CANCEL_CHECK_BYTES as u64 {
                steps_since_poll = 0;
                check_cancel_token(cancel)?;
            }

            if scan_skip > 0 {
                scan_offset += 1;
                if scan_offset >= scan_distance && cursor.offset() < cursor.last_full_offset() {
                    stats.jumps_taken += 1;
                    stats.max_consecutive_steps = stats.max_consecutive_steps.max(current_step_run);
                    current_step_run = 0;

                    if !cursor.jump(scan_skip)? {
                        break;
                    }
                    scan_offset = 0;
                }
            }
        }

        stats.max_consecutive_steps = stats.max_consecutive_steps.max(current_step_run);
        stats.slices_settled_by_evidence = settled_slices;
        if settled_slices > 0 {
            // Measured, not assumed: without a skip this walk streams the whole
            // file, so whatever it did not read is what the skips saved. That
            // is narrower than the settled ranges themselves — a window
            // byte-stepping out of a damaged region still reads into the
            // settled slice that follows it — and this counter reports the
            // narrower, true number. With the gap pre-pass the bytes read are
            // the union of what it and the cursor read, each byte once.
            let bytes_read = match (oracle.as_ref(), &cursor) {
                (Some(oracle), OrderedWalkCursor::Ring(ring)) => {
                    gap_oracle::union_len(oracle.read_ranges(), ring.read_ranges())
                }
                _ => cursor.bytes_read(),
            };
            stats.bytes_skipped_by_evidence = len.saturating_sub(bytes_read);
        }

        scan_short_blocks_from_file(
            self.table,
            path,
            kind,
            lookup.files,
            lookup.file_index_by_id,
            blocks,
            len,
        )?;

        Ok(stats)
    }

    fn scan_ordered_window(
        &self,
        window: OrderedWindowMatch<'_>,
        digest: Option<[u8; 16]>,
        blocks: &mut ScanBlockState<'_>,
    ) -> Option<usize> {
        let matches =
            self.ordered_window_md5_matches(blocks.baseline(), window.data, window.crc, digest);
        self.select_ordered_match(
            OrderedSelection {
                path: window.path,
                kind: window.kind,
                target_file_id: window.target_file_id,
                expected_block: window.expected_block,
                offset: window.offset,
            },
            &matches,
            blocks,
        )
    }

    /// Whether a window with this CRC could select anything: some full-size
    /// block of that CRC passes the gate [`Self::select_ordered_match`]
    /// applies. When none does the selection is `None` whatever the MD5 says,
    /// so the caller skips the hash.
    fn ordered_window_selectable(
        &self,
        crc: u32,
        expected_block: Option<usize>,
        path: &Path,
        blocks: &ScanBlockState<'_>,
    ) -> bool {
        self.table.candidates(crc).is_some_and(|candidates| {
            candidates.iter().any(|block_index| {
                blocks.block(*block_index).expected_len == self.table.slice_size
                    && can_select_ordered_match(*block_index, expected_block, path, blocks)
            })
        })
    }

    /// Hashing half of the ordered window check: block indices whose CRC and
    /// MD5 both match the window, ascending. Expected-independent — the
    /// expected-block fast path can never select a block this set lacks, and
    /// the MD5 is computed exactly when any size-eligible CRC candidate
    /// exists, matching the serial lazy-init.
    fn ordered_window_md5_matches(
        &self,
        blocks: &[SourceBlock],
        data: &[u8],
        crc: u32,
        digest: Option<[u8; 16]>,
    ) -> Vec<u32> {
        let mut matches = Vec::new();
        self.collect_ordered_window_md5_matches(blocks, data, crc, digest, &mut matches);
        matches
    }

    /// [`Self::ordered_window_md5_matches`] into a caller-owned buffer, which
    /// it clears first. Phase A reuses one buffer per worker so it can size
    /// each retained match vector exactly, which is what its budget charges.
    fn collect_ordered_window_md5_matches(
        &self,
        blocks: &[SourceBlock],
        data: &[u8],
        crc: u32,
        mut md5: Option<[u8; 16]>,
        matches: &mut Vec<u32>,
    ) {
        matches.clear();
        let Some(candidates) = self.table.candidates(crc) else {
            return;
        };
        for block_index in candidates {
            let block = &blocks[*block_index];
            if block.expected_len != self.table.slice_size {
                continue;
            }
            let digest = *md5.get_or_insert_with(|| checksum::md5(data));
            if block.checksum.md5 == digest {
                matches.push(*block_index as u32);
            }
        }
    }

    /// Selection half of the ordered window check: applies the expected-block
    /// fast path, the duplicate-slice gate, and the rank preference over an
    /// already-hashed match set, then records the winner.
    fn select_ordered_match(
        &self,
        selection: OrderedSelection<'_>,
        matches: &[u32],
        blocks: &mut ScanBlockState<'_>,
    ) -> Option<usize> {
        let mut selected = None;

        if let Some(expected_block) = selection.expected_block
            && matches.contains(&(expected_block as u32))
            && can_select_ordered_match(
                expected_block,
                Some(expected_block),
                selection.path,
                blocks,
            )
        {
            selected = Some(expected_block);
        }

        for block_index in matches {
            let block_index = *block_index as usize;
            if Some(block_index) == selection.expected_block && selected == Some(block_index) {
                continue;
            }
            if can_select_ordered_match(
                block_index,
                selection.expected_block,
                selection.path,
                blocks,
            ) && preferred_ordered_match(
                selected,
                block_index,
                selection.expected_block,
                *selection.target_file_id,
                blocks,
            ) {
                selected = Some(block_index);
            }
        }

        if let Some(selected) = selected {
            let block = blocks.block(selected);
            record_block_location(
                blocks,
                selected,
                BlockLocation {
                    source: SourceLocation::Path(selection.path.to_path_buf()),
                    offset: selection.offset,
                    len: block.expected_len,
                    kind: selection.kind,
                },
            );
        }

        selected
    }

    /// Parallel ordered canonical scan: Phase A computes expected-independent
    /// facts for every slice-aligned window in parallel, Phase B replays the
    /// serial cursor state machine over those facts, and Phase C byte-steps
    /// through gaps, splicing back into Phase B when a match realigns. All
    /// reads go through bounded buffers (positional reads in Phase A, the
    /// serial cursor in Phase C). Everything the scan holds at once — facts
    /// headers, per-worker read buffers and scratch, and the match entries
    /// Phase A retains — is admitted under the configured working-memory
    /// budget; scans that do not fit, or that outgrow the match budget
    /// mid-flight, go to the serial scanner instead.
    #[allow(clippy::too_many_arguments)]
    fn scan_file_ordered_canonical_parallel(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        target_file: &SourceFileEntry,
        blocks: &mut ScanBlockState<'_>,
        scan_options: ScanSkipOptions,
        segment_windows: usize,
        memory_limit: usize,
        cancel: Option<&CancellationToken>,
    ) -> Result<FileScanStats> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        let slice_len = self.table.slice_size;
        let slice_size = slice_len as usize;
        // Phase A holds one fact per aligned window, so a window count that
        // `usize` cannot hold goes to the serial scanner as well.
        let window_count = (slice_len > 0 && len >= slice_len)
            .then(|| usize::try_from((len - slice_len) / slice_len + 1).ok())
            .flatten();
        let Some(window_count) = window_count else {
            // Close the handle before the serial scan reopens `path`. Only
            // wasm targets lint here: their `std::fs::File` is an unsupported
            // stub holding nothing droppable, whereas on unix/windows it owns
            // a descriptor whose `Drop` does the close this relies on.
            #[allow(clippy::drop_non_drop)]
            drop(file);
            // No settled slices: a file with any is routed to the serial
            // scanner before this function is reached.
            return self.scan_file_ordered_canonical_serial(
                path,
                kind,
                lookup,
                target_file,
                blocks,
                scan_options,
                &[],
                WalkCursorKind::Ring,
                cancel,
                None,
            );
        };
        let last_full_offset = len - slice_len;
        let segment_windows = segment_windows.max(1);
        let mut facts: Vec<AlignedWindowFacts> = Vec::new();
        let workers = ordered_scan_workers(window_count, segment_windows)
            .min(self.reads.strategy.readers().unwrap_or(1));
        // The header reservation runs only once the accounting admits the
        // scan, and is itself fallible; either refusal takes the serial path.
        let admission = ordered_scan_admission(
            window_count,
            segment_windows,
            slice_size,
            self.table.max_crc_bucket,
            workers,
            memory_limit,
        )
        .filter(|_| facts.try_reserve_exact(window_count).is_ok());
        let segment_bytes = (segment_windows * slice_size) as u64;
        let advise = |offset, count| crate::read_strategy::advise_file(&file, offset, count);
        // Prefetch whose first advice fails reads as Sequential does: on the
        // serial scanner.
        let prefetch = match (admission.is_some(), self.reads.strategy.ahead()) {
            (true, Some(ahead)) => Some(crate::read_strategy::Prefetcher::start(
                ahead,
                segment_bytes,
                0,
                0,
                len,
                self.reads.diagnostics,
                advise,
            )),
            _ => None,
        };
        let (admission, prefetch) = match prefetch {
            Some(None) => (None, None),
            Some(prefetch) => (admission, prefetch),
            None => (admission, None),
        };
        let Some(admission) = admission else {
            #[allow(clippy::drop_non_drop)]
            drop(file);
            return self.scan_file_ordered_canonical_serial(
                path,
                kind,
                lookup,
                target_file,
                blocks,
                scan_options,
                &[],
                WalkCursorKind::Ring,
                cancel,
                None,
            );
        };

        crate::file_cache::advise_sequential(&file, path, len);
        let mut stats = FileScanStats::new(FileScanMode::OrderedCanonicalParallel, len);
        facts.resize_with(window_count, AlignedWindowFacts::default);
        let baseline = blocks.baseline();
        let shared_file = &file;
        let match_budget = OrderedScanMatchBudget::new(admission.match_budget);
        // Segments leave an in-order queue, so the reads in flight are on
        // adjacent segments, each read front to back by one worker.
        let queue = std::sync::Mutex::new(facts.chunks_mut(segment_windows).enumerate());
        let stop = std::sync::atomic::AtomicBool::new(false);
        let phase_a = (0..workers).into_par_iter().try_for_each(|_| {
            let mut read_buffer = Vec::new();
            let mut candidates = Vec::new();
            loop {
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(());
                }
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
                let Some((segment_index, segment)) = next else {
                    return Ok(());
                };
                let first_window = segment_index * segment_windows;
                if let Some(prefetch) = &prefetch {
                    let end = ((first_window + segment.len()) as u64 * slice_len).min(len);
                    prefetch.before(0, end, len, advise);
                }
                let result = self.compute_aligned_window_facts(
                    shared_file,
                    baseline,
                    segment,
                    first_window,
                    admission.read_windows,
                    &mut read_buffer,
                    &mut candidates,
                    &match_budget,
                    cancel,
                );
                if result.is_err() {
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    return result;
                }
            }
        });
        match phase_a {
            Ok(()) => {}
            // Cancellation and I/O keep the pre-existing story: the caller
            // decides whether to propagate or re-run the file serially.
            Err(WindowFactsError::Scan(error)) => {
                #[allow(clippy::drop_non_drop)]
                drop(file);
                return Err(error);
            }
            // A refusal is not a failure — the partial facts go away and the
            // file is rescanned serially from a clean slate. Phase A only
            // reads `blocks`, so no partial selection has to be unwound.
            Err(WindowFactsError::Refused) => {
                drop(facts);
                #[allow(clippy::drop_non_drop)]
                drop(file);
                return self.scan_file_ordered_canonical_serial(
                    path,
                    kind,
                    lookup,
                    target_file,
                    blocks,
                    scan_options,
                    &[],
                    WalkCursorKind::Ring,
                    cancel,
                    None,
                );
            }
        }

        let ordered_full_blocks: Vec<usize> = (0..target_file.block_count)
            .map(|local| target_file.first_block + local)
            .filter(|block_index| blocks.block(*block_index).expected_len == self.table.slice_size)
            .collect();
        #[cfg(test)]
        if let Some(after_facts) = self.after_ordered_facts.lock().unwrap().take() {
            after_facts();
        }

        let resync = OrderedResync {
            file_len: len,
            facts: &facts,
            ordered_full_blocks: &ordered_full_blocks,
            path,
            kind,
            target_file_id: &target_file.file_id,
        };

        let mut preferred_next = (!ordered_full_blocks.is_empty()).then_some(0usize);
        let mut current_step_run = 0u64;
        let mut window_index = 0usize;
        while window_index < window_count {
            let expected_block = preferred_next
                .and_then(|position| ordered_full_blocks.get(position))
                .copied();
            let offset = window_index as u64 * slice_len;
            let selected = self.select_ordered_match(
                OrderedSelection {
                    path,
                    kind,
                    target_file_id: &target_file.file_id,
                    expected_block,
                    offset,
                },
                &facts[window_index].matches,
                blocks,
            );

            if let Some(selected) = selected {
                preferred_next = ordered_preferred_after_selection(
                    &ordered_full_blocks,
                    selected,
                    &target_file.file_id,
                    blocks,
                );
                stats.jumps_taken += 1;
                stats.max_consecutive_steps = stats.max_consecutive_steps.max(current_step_run);
                current_step_run = 0;
                window_index += 1;
                continue;
            }

            // A mismatch clears the expected chain; the resync outcome
            // carries the replacement `preferred_next` back across the
            // boundary. Mirrors the serial cursor: a failed step off the
            // last full window ends the scan without counting a step.
            if offset >= last_full_offset {
                break;
            }
            stats.windows_stepped += 1;
            current_step_run += 1;
            match self.rolling_resync_ordered(
                &resync,
                offset + 1,
                blocks,
                &mut stats,
                &mut current_step_run,
            )? {
                ResyncOutcome::Realigned {
                    next_window,
                    preferred_next: next_preferred,
                } => {
                    window_index = next_window;
                    preferred_next = next_preferred;
                }
                ResyncOutcome::End => break,
            }
        }

        stats.max_consecutive_steps = stats.max_consecutive_steps.max(current_step_run);

        let short_result = scan_short_blocks_from_file(
            self.table,
            path,
            kind,
            lookup.files,
            lookup.file_index_by_id,
            blocks,
            len,
        );
        crate::file_cache::drop_file_cache(&file, path, 0, len);
        short_result?;

        Ok(stats)
    }

    /// Phase A worker: fills one segment's facts. Reads only the hash table
    /// and the immutable baseline blocks, so segments run lock-free. Windows
    /// arrive through `read_buffer` in whole-window chunks of `read_windows`,
    /// positionally read from the shared handle. Hashing is the serial
    /// scanner's single-shot CRC-gated MD5: multi-lane MD5 batching lost here
    /// because every lane required a padded copy of its window (it may return
    /// per-arch if measurement justifies it).
    ///
    /// `read_buffer` and `candidates` are the worker-owned buffers the
    /// admission already paid for; every retained match vector is charged
    /// against `match_budget` at its exact size, so a duplicate-heavy file
    /// refuses rather than growing past the working-memory limit.
    #[allow(clippy::too_many_arguments)]
    fn compute_aligned_window_facts(
        &self,
        file: &File,
        blocks: &[SourceBlock],
        facts: &mut [AlignedWindowFacts],
        first_window: usize,
        read_windows: usize,
        read_buffer: &mut Vec<u8>,
        candidates: &mut Vec<u32>,
        match_budget: &OrderedScanMatchBudget,
        cancel: Option<&CancellationToken>,
    ) -> std::result::Result<(), WindowFactsError> {
        if let Some(cancel) = cancel
            && cancel.is_cancelled()
        {
            return Err(WindowFactsError::Scan(Par2Error::Cancelled));
        }

        let slice_size = self.table.slice_size as usize;
        let read_windows = read_windows.max(1);
        let mut slot = 0usize;
        while slot < facts.len() {
            let read_count = read_windows.min(facts.len() - slot);
            let read_len = read_count
                .checked_mul(slice_size)
                .ok_or(WindowFactsError::Refused)?;
            if read_buffer.len() < read_len {
                read_buffer
                    .try_reserve(read_len - read_buffer.len())
                    .map_err(|_| WindowFactsError::Refused)?;
                read_buffer.resize(read_len, 0);
            }
            let read_offset = (first_window + slot) as u64 * self.table.slice_size;
            read_exact_file_at(file, &mut read_buffer[..read_len], read_offset)?;
            for (index, window) in read_buffer[..read_len].chunks_exact(slice_size).enumerate() {
                let crc = checksum::crc32(window);
                self.collect_ordered_window_md5_matches(blocks, window, crc, None, candidates);
                if candidates.is_empty() {
                    continue;
                }
                let charge = candidates
                    .len()
                    .checked_mul(std::mem::size_of::<u32>())
                    .ok_or(WindowFactsError::Refused)?;
                if !match_budget.charge(charge) {
                    return Err(WindowFactsError::Refused);
                }
                let mut retained = Vec::new();
                retained
                    .try_reserve_exact(candidates.len())
                    .map_err(|_| WindowFactsError::Refused)?;
                retained.extend_from_slice(candidates);
                facts[slot + index].matches = retained;
            }
            slot += read_count;
        }
        Ok(())
    }

    /// Phase C: byte-steps from `start` exactly as the serial cursor would
    /// after a failed window, consuming precomputed facts whenever the
    /// position is slice-aligned. Returns `Realigned` when a match lands on
    /// an aligned offset so the merge loop can resume from facts. Gap bytes
    /// are read through the serial scanner's bounded cursor, so only the gap
    /// region is touched and only two windows are ever resident.
    fn rolling_resync_ordered(
        &self,
        resync: &OrderedResync<'_>,
        start: u64,
        blocks: &mut ScanBlockState<'_>,
        stats: &mut FileScanStats,
        current_step_run: &mut u64,
    ) -> Result<ResyncOutcome> {
        let slice_len = self.table.slice_size;
        let slice_size = slice_len as usize;
        let mut preferred_next: Option<usize> = None;
        let mut cursor =
            OrderedWindowCursor::new_at(resync.path, slice_size, &self.window_table, start)?;
        // The reopened cursor and precomputed windows must describe the same
        // extent. A growing source could otherwise index beyond the facts.
        if cursor.len != resync.file_len {
            return Err(source_changed_io(resync.path).into());
        }
        let mut position = AlignedPosition::new(start, slice_len, resync.facts.len());

        loop {
            let expected_block = preferred_next
                .and_then(|position| resync.ordered_full_blocks.get(position))
                .copied();
            let offset = cursor.offset();
            let selection = OrderedSelection {
                path: resync.path,
                kind: resync.kind,
                target_file_id: resync.target_file_id,
                expected_block,
                offset,
            };
            let aligned_window = position.aligned_window();
            let selected = if let Some(window_index) = aligned_window {
                self.select_ordered_match(selection, &resync.facts[window_index].matches, blocks)
            } else if self.ordered_window_selectable(
                cursor.crc(),
                expected_block,
                resync.path,
                blocks,
            ) {
                stats.windows_hashed += 1;
                let matches = self.ordered_window_md5_matches(
                    blocks.baseline(),
                    cursor.data(),
                    cursor.crc(),
                    None,
                );
                self.select_ordered_match(selection, &matches, blocks)
            } else {
                None
            };

            if let Some(selected) = selected {
                let next_preferred = ordered_preferred_after_selection(
                    resync.ordered_full_blocks,
                    selected,
                    resync.target_file_id,
                    blocks,
                );
                stats.jumps_taken += 1;
                stats.max_consecutive_steps = stats.max_consecutive_steps.max(*current_step_run);
                *current_step_run = 0;
                if let Some(window_index) = aligned_window {
                    return Ok(ResyncOutcome::Realigned {
                        next_window: window_index + 1,
                        preferred_next: next_preferred,
                    });
                }
                preferred_next = next_preferred;
                // The cursor jump recomputes a fresh window CRC, matching the
                // serial scanner's post-jump recompute.
                if !cursor.jump(slice_size)? {
                    return Ok(ResyncOutcome::End);
                }
                position.jump_slice();
                continue;
            }

            preferred_next = None;
            if !cursor.step()? {
                return Ok(ResyncOutcome::End);
            }
            position.step(slice_size);
            stats.windows_stepped += 1;
            *current_step_run += 1;
        }
    }

    #[cfg(test)]
    fn scan_file_buffered_with_target(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut [SourceBlock],
        read_target: usize,
    ) -> Result<FileScanStats> {
        self.scan_file_buffered_with_target_options(
            path,
            kind,
            SourceFileScanLookup {
                files,
                file_index_by_id,
            },
            blocks,
            read_target,
            ScanSkipOptions::disabled(),
        )
    }

    #[cfg(test)]
    fn scan_file_buffered_with_target_options(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        blocks: &mut [SourceBlock],
        read_target: usize,
        scan_options: ScanSkipOptions,
    ) -> Result<FileScanStats> {
        let baseline = blocks.to_vec();
        let mut state = ScanBlockState::new(&baseline);
        let stats = self.scan_file_buffered_with_target_state_options(
            path,
            kind,
            lookup,
            &mut state,
            read_target,
            scan_options,
        )?;
        self.relocate_open_short_blocks_in(path, kind, &mut state)?;
        state.apply_to_blocks(blocks);
        Ok(stats)
    }

    fn scan_file_buffered_with_target_state_options(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        lookup: SourceFileScanLookup<'_>,
        blocks: &mut ScanBlockState<'_>,
        read_target: usize,
        scan_options: ScanSkipOptions,
    ) -> Result<FileScanStats> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        crate::file_cache::advise_sequential(&file, path, len);
        let mut stats = FileScanStats::new(FileScanMode::RollingGeneric, len);
        if len == 0 {
            return Ok(stats);
        }

        let mut total_read = 0u64;
        let slice_size = self.table.slice_size as usize;
        if slice_size > 0 && len >= self.table.slice_size {
            let overlap = slice_size - 1;
            let fresh_read_target = slice_size.max(read_target);
            let buffer_len = overlap.checked_add(fresh_read_target).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "scanner buffer size overflow")
            })?;
            let mut buffer = vec![0u8; buffer_len];
            let mut valid_len = 0usize;
            let mut base_offset = 0u64;
            let mut next_unscanned_offset = 0u64;
            let mut scan_progress = RollingScanProgress::new(scan_options, slice_size);
            let mut scan_context = BufferedWindowScan {
                scanner: self,
                path,
                kind,
                blocks,
                scan_options,
                progress: &mut scan_progress,
                stats: &mut stats,
            };

            loop {
                if valid_len == buffer.len() {
                    let keep = overlap.min(valid_len);
                    buffer.copy_within(valid_len - keep..valid_len, 0);
                    base_offset += (valid_len - keep) as u64;
                    valid_len = keep;
                }

                let read_len = file.read(&mut buffer[valid_len..])?;
                total_read += read_len as u64;
                valid_len += read_len;

                scan_buffered_windows(
                    &mut scan_context,
                    &buffer[..valid_len],
                    base_offset,
                    &mut next_unscanned_offset,
                );

                if read_len == 0 {
                    break;
                }
            }
        }

        if !scan_options.skip_data {
            stats.max_consecutive_steps = stats.windows_stepped;
        }
        let short_result = scan_short_blocks_from_file(
            self.table,
            path,
            kind,
            lookup.files,
            lookup.file_index_by_id,
            blocks,
            len,
        );
        crate::file_cache::drop_touched_file_cache(&file, path, len, 0, total_read);
        short_result?;

        Ok(stats)
    }

    #[cfg(test)]
    fn scan_file_mmap(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut [SourceBlock],
    ) -> Result<FileScanStats> {
        self.scan_file_mmap_with_options(
            path,
            kind,
            files,
            file_index_by_id,
            blocks,
            ScanSkipOptions::disabled(),
        )
    }

    #[cfg(test)]
    fn scan_file_mmap_with_options(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut [SourceBlock],
        scan_options: ScanSkipOptions,
    ) -> Result<FileScanStats> {
        let baseline = blocks.to_vec();
        let mut state = ScanBlockState::new(&baseline);
        let stats = self.scan_file_mmap_with_state_options(
            path,
            kind,
            files,
            file_index_by_id,
            &mut state,
            scan_options,
        )?;
        self.relocate_open_short_blocks_in(path, kind, &mut state)?;
        state.apply_to_blocks(blocks);
        Ok(stats)
    }

    #[cfg(test)]
    fn scan_file_mmap_with_state_options(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut ScanBlockState<'_>,
        scan_options: ScanSkipOptions,
    ) -> Result<FileScanStats> {
        self.scan_file_mmap_state(
            path,
            kind,
            files,
            file_index_by_id,
            blocks,
            scan_options,
            None,
        )
    }

    /// The whole-file mmap scanner behind the generic entry's large-slice
    /// route.
    ///
    /// `cancel` is polled at entry, inside every whole-window hash, and once
    /// per [`SCANNER_CANCEL_CHECK_BYTES`] of rolling progress, so a
    /// byte-stepping scan over a very large candidate can be abandoned.
    #[allow(clippy::too_many_arguments)]
    fn scan_file_mmap_state(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        files: &[SourceFileEntry],
        file_index_by_id: &HashMap<FileId, usize>,
        blocks: &mut ScanBlockState<'_>,
        scan_options: ScanSkipOptions,
        cancel: Option<&CancellationToken>,
    ) -> Result<FileScanStats> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        crate::file_cache::advise_sequential(&file, path, file_len);
        let mut stats = FileScanStats::new(FileScanMode::RollingGeneric, file_len);
        if file_len == 0 {
            return Ok(stats);
        }
        check_cancel_token(cancel)?;

        let slice_size = self.table.slice_size as usize;
        // The largest request is a window and the byte a step slides in.
        let mut map = MappedFile::open(
            &file,
            file_len,
            slice_size.saturating_add(1),
            self.map_window,
        )?;
        if slice_size > 0 && file_len >= slice_size as u64 {
            let last = file_len - slice_size as u64;
            let mut offset = 0u64;
            let mut crc = 0u32;
            // The window at `offset` is hashed afresh rather than slid into.
            let mut rehash = true;
            let scan_distance = scan_options.scan_distance(slice_size);
            let scan_skip = if scan_distance > 0 {
                slice_size.saturating_sub(scan_distance)
            } else {
                0
            };
            let mut scan_progress = RollingScanProgress::new(scan_options, slice_size);
            let scanner_batch_lanes = scanner_md5_batch_lanes(slice_size);
            let mut next_cancel_offset = SCANNER_CANCEL_CHECK_BYTES as u64;
            // A batched candidate keeps the window it was read from, so a
            // move to the next window never changes when the batch is hashed.
            let mut pending: Vec<MappedMd5Check> = Vec::with_capacity(scanner_batch_lanes);
            // One run per mapped window, from `base`: the walk moves to the
            // next window when the window at `offset` or the byte it slides
            // in is past the end of this one.
            'runs: while offset <= last {
                let wanted = slice_size + usize::from(offset < last);
                let (window, base) = map.shared(offset, wanted)?;
                let run: &[u8] = &window;
                loop {
                    let at = (offset - base) as usize;
                    let wanted = slice_size + usize::from(offset < last);
                    if at + wanted > run.len() {
                        continue 'runs;
                    }
                    if rehash {
                        crc = crc32_polled(&run[at..at + slice_size], cancel)?;
                        rehash = false;
                    }
                    let mut saw_crc_candidate = false;
                    if let Some(candidates) = self.table.candidates(crc) {
                        for block_index in candidates {
                            let block = blocks.block(*block_index);
                            if block.expected_len != self.table.slice_size {
                                continue;
                            }
                            if !can_record_block_location(blocks, *block_index, path, kind) {
                                continue;
                            }
                            saw_crc_candidate = true;
                            let data = &run[at..at + slice_size];
                            if scanner_batch_lanes < 2 {
                                record_matching_md5_block(
                                    blocks,
                                    *block_index,
                                    data,
                                    path,
                                    offset,
                                    block.expected_len,
                                    kind,
                                );
                                continue;
                            }
                            pending.push(MappedMd5Check {
                                window: Arc::clone(&window),
                                at,
                                block_index: *block_index,
                                offset,
                                len: block.expected_len,
                                kind,
                            });
                            if pending.len() == scanner_batch_lanes {
                                flush_mapped_md5_checks(&mut pending, slice_size, blocks, path);
                            }
                        }
                    }
                    if offset >= last {
                        flush_mapped_md5_checks(&mut pending, slice_size, blocks, path);
                        break 'runs;
                    }
                    crc = crc_slide_char(crc, run[at + slice_size], run[at], &self.window_table);
                    offset += 1;
                    scan_progress.record_step(&mut stats);
                    if offset >= next_cancel_offset {
                        next_cancel_offset =
                            offset.saturating_add(SCANNER_CANCEL_CHECK_BYTES as u64);
                        check_cancel_token(cancel)?;
                    }

                    if scan_skip > 0 {
                        if saw_crc_candidate {
                            scan_progress.scan_offset = scan_distance / 2;
                        } else {
                            scan_progress.scan_offset = scan_progress.scan_offset.saturating_add(1);
                            if scan_progress.scan_offset >= scan_distance && offset < last {
                                scan_progress.record_jump(&mut stats);
                                scan_progress.scan_offset = 0;
                                offset = offset.saturating_add(scan_skip as u64).min(last);
                                rehash = true;
                            }
                        }
                    }
                }
            }
            stats.max_consecutive_steps = stats
                .max_consecutive_steps
                .max(scan_progress.current_step_run);
        }
        if !scan_options.skip_data {
            stats.max_consecutive_steps = stats.windows_stepped;
        }

        for block_index in &self.table.short_blocks {
            if blocks.location(*block_index).is_some() {
                continue;
            }
            let block = blocks.block(*block_index);
            let short_len = block.expected_len as usize;
            if short_len == 0 || short_len as u64 > file_len {
                continue;
            }
            if let Some(file) = file_index_by_id
                .get(&block.file_id)
                .and_then(|idx| files.get(*idx))
                && file.safe_path == path
            {
                let offset = block.local_index as u64 * self.table.slice_size;
                if offset
                    .checked_add(short_len as u64)
                    .is_some_and(|end| end <= file_len)
                    && short_block_matches(
                        &map.range(offset, short_len)?[..short_len],
                        self.table.slice_size,
                        block,
                    )
                {
                    record_block_location(
                        blocks,
                        *block_index,
                        BlockLocation {
                            source: SourceLocation::Path(path.to_path_buf()),
                            offset,
                            len: block.expected_len,
                            kind,
                        },
                    );
                    continue;
                }
            }
            let tail_offset = file_len - short_len as u64;
            if short_block_matches(
                &map.range(tail_offset, short_len)?[..short_len],
                self.table.slice_size,
                block,
            ) {
                record_block_location(
                    blocks,
                    *block_index,
                    BlockLocation {
                        source: SourceLocation::Path(path.to_path_buf()),
                        offset: tail_offset,
                        len: block.expected_len,
                        kind,
                    },
                );
            }
        }

        drop(map);
        crate::file_cache::drop_file_cache(&file, path, 0, file_len);
        Ok(stats)
    }

    /// Test-only mirror of the production two-phase shape: scan one candidate,
    /// then run the relocation search over whatever short blocks that scan left
    /// open. Production defers the same search to
    /// [`RepairState::relocate_open_short_blocks`], which runs it once over the
    /// merged state of a whole candidate batch instead of once per candidate.
    #[cfg(test)]
    fn relocate_open_short_blocks_in(
        &self,
        path: &Path,
        kind: BlockLocationKind,
        blocks: &mut ScanBlockState<'_>,
    ) -> Result<ShortRelocationStats> {
        let mut stats = ShortRelocationStats::default();
        let Ok(metadata) = fs::metadata(path) else {
            return Ok(stats);
        };
        let len = metadata.len();
        if len == 0 {
            return Ok(stats);
        }
        let open = open_short_blocks(self.table, blocks, self.table.slice_size);
        // No merged state to consult here: the whole candidate is unexplained.
        let unexplained = [(0u64, len)];
        stats.bytes_unexplained = len;
        let mut scan = ShortRelocationScan {
            table: self.table,
            path,
            kind,
            open: &open,
            unexplained: &unexplained,
            blocks,
            stats: &mut stats,
            map_window: self.map_window,
        };
        scan_shifted_short_blocks_from_file(&mut scan, len)?;
        Ok(stats)
    }
}

fn ordered_scan_force_serial() -> bool {
    static FORCE_SERIAL: LazyLock<bool> = LazyLock::new(|| {
        std::env::var(ORDERED_SCAN_SERIAL_ENV)
            .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
    });
    *FORCE_SERIAL
}

/// The parallel ordered scan is the default. Its first cut (whole-file
/// mmap + padded-lane MD5 batching) measured slower than the serial cursor
/// at 40x the memory and was made opt-in; the rework onto bounded buffered
/// reads and single-shot MD5 then passed the recorded gate on the x86 box
/// (damaged 2 GB verify: parallel 5.44 s / 81 MB max RSS vs serial 7.10 s /
/// 53 MB), flipping the default here. `RARPAR_PAR2_PARALLEL_SCAN=0`
/// disables it; `RARPAR_PAR2_SERIAL_SCAN=1` remains the hard force.
fn ordered_scan_parallel_enabled() -> bool {
    static ENABLED: LazyLock<bool> = LazyLock::new(|| {
        !std::env::var(ORDERED_SCAN_PARALLEL_ENV)
            .is_ok_and(|value| value == "0" || value.eq_ignore_ascii_case("false"))
    });
    *ENABLED
}

fn ordered_scan_segment_windows(slice_size: usize) -> usize {
    if slice_size == 0 {
        return 1;
    }
    (SCANNER_PARALLEL_SEGMENT_TARGET_BYTES / slice_size).clamp(1, 4096)
}

/// The serial scanner's post-selection `preferred_next` rule: continue the
/// chain past the selected block when it belongs to the target file, drop it
/// otherwise.
fn ordered_preferred_after_selection(
    ordered_full_blocks: &[usize],
    selected: usize,
    target_file_id: &FileId,
    blocks: &ScanBlockState<'_>,
) -> Option<usize> {
    if blocks.block(selected).file_id != *target_file_id {
        return None;
    }
    ordered_full_blocks
        .iter()
        .position(|block_index| *block_index == selected)
        .and_then(|position| ordered_full_blocks.get(position + 1).map(|_| position + 1))
}

fn ordered_match_rank(
    block_index: usize,
    expected_block: Option<usize>,
    preferred_file_id: FileId,
    blocks: &ScanBlockState<'_>,
) -> (u8, usize) {
    if Some(block_index) == expected_block {
        return (0, block_index);
    }
    if blocks.block(block_index).file_id == preferred_file_id {
        return (1, block_index);
    }
    (2, block_index)
}

fn can_select_ordered_match(
    block_index: usize,
    expected_block: Option<usize>,
    path: &Path,
    blocks: &ScanBlockState<'_>,
) -> bool {
    match blocks.location(block_index) {
        None => true,
        Some(location) if Some(block_index) == expected_block => !location.source.is_path(path),
        Some(_) => false,
    }
}

fn preferred_ordered_match(
    current: Option<usize>,
    candidate: usize,
    expected_block: Option<usize>,
    preferred_file_id: FileId,
    blocks: &ScanBlockState<'_>,
) -> bool {
    let candidate_rank = ordered_match_rank(candidate, expected_block, preferred_file_id, blocks);
    current.is_none_or(|current| {
        candidate_rank < ordered_match_rank(current, expected_block, preferred_file_id, blocks)
    })
}

fn log_file_scan(
    path: &Path,
    kind: BlockLocationKind,
    stats: FileScanStats,
    blocks_confirmed: u32,
    elapsed: Duration,
) {
    debug!(
        path = %path.display(),
        ?kind,
        scan_mode = stats.mode.as_str(),
        bytes_scanned = stats.bytes_scanned,
        windows_stepped = stats.windows_stepped,
        jumps_taken = stats.jumps_taken,
        max_consecutive_steps = stats.max_consecutive_steps,
        blocks_confirmed,
        elapsed_ms = elapsed.as_millis(),
        "completed par2 file scan"
    );

    if stats.max_consecutive_steps >= SCANNER_SLOW_WARN_STEPS
        || elapsed >= SCANNER_SLOW_WARN_DURATION
    {
        warn!(
            path = %path.display(),
            ?kind,
            scan_mode = stats.mode.as_str(),
            bytes_scanned = stats.bytes_scanned,
            windows_stepped = stats.windows_stepped,
            jumps_taken = stats.jumps_taken,
            max_consecutive_steps = stats.max_consecutive_steps,
            blocks_confirmed,
            elapsed_ms = elapsed.as_millis(),
            "slow par2 file scan"
        );
    }
}

/// One candidate's share of the deferred short-block relocation search.
///
/// The ordinary file-scan counters never see this work — it happens after the
/// scan, over a candidate the scan already read — so it gets its own record.
/// `short_lengths` is what the sweep actually looked for: one full pass over
/// the candidate per entry.
fn log_short_relocation(
    path: &Path,
    kind: BlockLocationKind,
    short_lengths: &[usize],
    stats: &ShortRelocationStats,
    elapsed: Duration,
) {
    debug!(
        path = %path.display(),
        ?kind,
        scan_mode = "short_relocation",
        short_lengths = ?short_lengths,
        short_lengths_attempted = short_lengths.len(),
        windows_stepped = stats.windows_stepped,
        bytes_reread = stats.bytes_read,
        bytes_unexplained = stats.bytes_unexplained,
        blocks_placed = stats.blocks_placed,
        elapsed_ms = elapsed.as_millis(),
        "completed par2 short-block relocation scan"
    );

    if stats.windows_stepped >= SCANNER_SLOW_WARN_STEPS || elapsed >= SCANNER_SLOW_WARN_DURATION {
        warn!(
            path = %path.display(),
            ?kind,
            scan_mode = "short_relocation",
            short_lengths = ?short_lengths,
            short_lengths_attempted = short_lengths.len(),
            windows_stepped = stats.windows_stepped,
            bytes_reread = stats.bytes_read,
            bytes_unexplained = stats.bytes_unexplained,
            blocks_placed = stats.blocks_placed,
            elapsed_ms = elapsed.as_millis(),
            "slow par2 short-block relocation scan"
        );
    }
}

fn log_short_relocation_pass(
    candidates_considered: usize,
    candidates_scanned: u32,
    candidates_skipped: u32,
    open_short_blocks: usize,
    stats: &ShortRelocationStats,
    elapsed: Duration,
) {
    debug!(
        candidates_considered,
        candidates_scanned,
        candidates_skipped,
        open_short_blocks,
        windows_stepped = stats.windows_stepped,
        bytes_reread = stats.bytes_read,
        bytes_unexplained = stats.bytes_unexplained,
        blocks_placed = stats.blocks_placed,
        elapsed_ms = elapsed.as_millis(),
        "completed par2 short-block relocation pass"
    );

    if stats.windows_stepped >= SCANNER_SLOW_WARN_STEPS || elapsed >= SCANNER_SLOW_WARN_DURATION {
        warn!(
            candidates_considered,
            candidates_scanned,
            candidates_skipped,
            open_short_blocks,
            windows_stepped = stats.windows_stepped,
            bytes_reread = stats.bytes_read,
            bytes_unexplained = stats.bytes_unexplained,
            blocks_placed = stats.blocks_placed,
            elapsed_ms = elapsed.as_millis(),
            "slow par2 short-block relocation pass"
        );
    }
}

fn scan_buffered_windows(
    scan: &mut BufferedWindowScan<'_, '_, '_>,
    buffer: &[u8],
    base_offset: u64,
    next_unscanned_offset: &mut u64,
) {
    let scanner = scan.scanner;
    let path = scan.path;
    let kind = scan.kind;
    let scan_options = scan.scan_options;
    let slice_size = scanner.table.slice_size as usize;
    if slice_size == 0 || buffer.len() < slice_size {
        return;
    }

    let last_local_offset = buffer.len() - slice_size;
    let mut local_offset = next_unscanned_offset
        .saturating_sub(base_offset)
        .min(buffer.len() as u64) as usize;
    if local_offset > last_local_offset {
        return;
    }

    let scan_distance = scan_options.scan_distance(slice_size);
    let scan_skip = if scan_distance > 0 {
        slice_size.saturating_sub(scan_distance)
    } else {
        0
    };
    let scanner_batch_lanes = scanner_md5_batch_lanes(slice_size);
    let mut pending = Vec::with_capacity(scanner_batch_lanes);
    let mut crc = checksum::crc32(&buffer[local_offset..local_offset + slice_size]);

    loop {
        let mut saw_crc_candidate = false;
        if let Some(candidates) = scanner.table.candidates(crc) {
            for block_index in candidates {
                let expected_len = scan.blocks.block(*block_index).expected_len;
                if expected_len != scanner.table.slice_size {
                    continue;
                }
                if !can_record_block_location(scan.blocks, *block_index, path, kind) {
                    continue;
                }
                saw_crc_candidate = true;
                let data = &buffer[local_offset..local_offset + slice_size];
                let absolute_offset = base_offset + local_offset as u64;
                if scanner_batch_lanes < 2 {
                    record_matching_md5_block(
                        scan.blocks,
                        *block_index,
                        data,
                        path,
                        absolute_offset,
                        expected_len,
                        kind,
                    );
                    continue;
                }
                pending.push(PendingMd5Check {
                    block_index: *block_index,
                    data,
                    offset: absolute_offset,
                    len: expected_len,
                    kind,
                });
                if pending.len() == scanner_batch_lanes {
                    flush_pending_md5_checks(&mut pending, scan.blocks, path);
                }
            }
        }

        if local_offset == last_local_offset {
            break;
        }

        crc = crc_slide_char(
            crc,
            buffer[local_offset + slice_size],
            buffer[local_offset],
            &scanner.window_table,
        );
        local_offset += 1;
        scan.progress.record_step(scan.stats);
        *next_unscanned_offset = base_offset + local_offset as u64;

        if scan_skip > 0 {
            if saw_crc_candidate {
                scan.progress.scan_offset = scan_distance / 2;
            } else {
                scan.progress.scan_offset = scan.progress.scan_offset.saturating_add(1);
                if scan.progress.scan_offset >= scan_distance && local_offset < last_local_offset {
                    let jump_offset =
                        (base_offset + local_offset as u64).saturating_add(scan_skip as u64);
                    scan.progress.record_jump(scan.stats);
                    scan.progress.scan_offset = 0;

                    if jump_offset > base_offset + last_local_offset as u64 {
                        *next_unscanned_offset = jump_offset;
                        flush_pending_md5_checks(&mut pending, scan.blocks, path);
                        scan.stats.max_consecutive_steps = scan
                            .stats
                            .max_consecutive_steps
                            .max(scan.progress.current_step_run);
                        return;
                    }

                    // Inside the buffer: at most `last_local_offset` past its start.
                    local_offset = (jump_offset - base_offset) as usize;
                    *next_unscanned_offset = jump_offset;
                    crc = checksum::crc32(&buffer[local_offset..local_offset + slice_size]);
                }
            }
        }
    }

    flush_pending_md5_checks(&mut pending, scan.blocks, path);
    *next_unscanned_offset = base_offset + (last_local_offset + 1) as u64;
    scan.stats.max_consecutive_steps = scan
        .stats
        .max_consecutive_steps
        .max(scan.progress.current_step_run);
}

fn scan_short_blocks_from_file(
    table: &VerificationHashTable,
    path: &Path,
    kind: BlockLocationKind,
    files: &[SourceFileEntry],
    file_index_by_id: &HashMap<FileId, usize>,
    blocks: &mut ScanBlockState<'_>,
    len: u64,
) -> Result<()> {
    // A short block is shorter than a slice, so its length is a buffer length.
    let max_tail_len = table
        .short_blocks
        .iter()
        .filter_map(|block_index| {
            let block = blocks.block(*block_index);
            let short_len = block.expected_len as usize;
            (blocks.location(*block_index).is_none() && short_len > 0 && short_len as u64 <= len)
                .then_some(short_len)
        })
        .max()
        .unwrap_or(0);

    let tail = if max_tail_len > 0 {
        read_exact_file_range(path, len - max_tail_len as u64, max_tail_len)?
    } else {
        Vec::new()
    };

    for block_index in &table.short_blocks {
        if blocks.location(*block_index).is_some() {
            continue;
        }
        let block = blocks.block(*block_index);
        let short_len = block.expected_len as usize;
        if short_len == 0 || short_len as u64 > len {
            continue;
        }
        if let Some(file) = file_index_by_id
            .get(&block.file_id)
            .and_then(|idx| files.get(*idx))
            && file.safe_path == path
        {
            let offset = block.local_index as u64 * table.slice_size;
            if offset
                .checked_add(short_len as u64)
                .is_some_and(|end| end <= len)
            {
                let data = read_exact_file_range(path, offset, short_len)?;
                if short_block_matches(&data, table.slice_size, block) {
                    record_block_location(
                        blocks,
                        *block_index,
                        BlockLocation {
                            source: SourceLocation::Path(path.to_path_buf()),
                            offset,
                            len: block.expected_len,
                            kind,
                        },
                    );
                    continue;
                }
            }
        }

        let tail_offset = len - short_len as u64;
        let tail_start = tail.len() - short_len;
        if short_block_matches(&tail[tail_start..], table.slice_size, block) {
            record_block_location(
                blocks,
                *block_index,
                BlockLocation {
                    source: SourceLocation::Path(path.to_path_buf()),
                    offset: tail_offset,
                    len: block.expected_len,
                    kind,
                },
            );
        }
    }

    Ok(())
}

/// Everything the exhaustive short-block relocation search works on for one
/// candidate: the table it matches against, the candidate it re-reads, the set
/// of short blocks whose placement is still open, the shared block state it
/// records into, and its own accounting.
struct ShortRelocationScan<'a, 'blocks> {
    table: &'a VerificationHashTable,
    path: &'a Path,
    kind: BlockLocationKind,
    /// Indexed by block index; `true` for a short block still worth hunting.
    open: &'a [bool],
    /// Byte ranges `[start, end)` of the candidate the merged state cannot
    /// account for: ascending, disjoint, clamped to the candidate. The sweep
    /// tests exactly the windows that cover at least one of these bytes.
    unexplained: &'a [(u64, u64)],
    blocks: &'a mut ScanBlockState<'blocks>,
    stats: &'a mut ShortRelocationStats,
    /// The window size of the mapped sweep, when set; see
    /// [`map_window_bytes`].
    map_window: Option<u64>,
}

/// The per-length constants of one relocation sweep, hoisted out of the
/// window loop.
struct ShortWindowParams<'a> {
    short_len: usize,
    targets: &'a ShortWindowTargets,
    window_table: &'a [u32; 256],
}

/// The still-open short blocks of one length, keyed by the CRC32 of their
/// *unpadded* bytes.
///
/// A short block's IFSC checksum covers the block zero-padded to the slice
/// size, while the sweep's rolling CRC covers exactly `short_len` bytes. The
/// sweep used to bridge that per window — a 32-step matrix-vector product to
/// pad the rolling CRC forward, then a hash probe of the whole-set table —
/// which put ~70 ns on every byte of candidate. Undoing the padding once per
/// block moves all of it out of the loop: the per-window cost is the CRC
/// slide and a comparison against a handful of sorted targets.
struct ShortWindowTargets {
    /// `(unpadded_crc, block_index)`, sorted by CRC.
    entries: Vec<(u32, usize)>,
}

impl ShortWindowTargets {
    fn new(
        table: &VerificationHashTable,
        blocks: &ScanBlockState<'_>,
        open: &[bool],
        short_len: usize,
    ) -> Self {
        let pad_len = table.slice_size.saturating_sub(short_len as u64);
        let zero_crc = crc32_zeros(pad_len);
        let uncombine = checksum::Crc32UncombineOp::new(pad_len);
        let mut entries: Vec<(u32, usize)> = table
            .short_blocks
            .iter()
            .copied()
            .filter(|block_index| {
                open.get(*block_index).copied().unwrap_or(false)
                    && blocks.block(*block_index).expected_len == short_len as u64
            })
            .map(|block_index| {
                let padded = blocks.block(block_index).checksum.crc32;
                (uncombine.uncombine(padded, zero_crc), block_index)
            })
            .collect();
        entries.sort_unstable();
        Self { entries }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Block indices whose unpadded CRC is `crc`, in index order.
    #[inline]
    fn candidates(&self, crc: u32) -> impl Iterator<Item = usize> + '_ {
        let start = self.entries.partition_point(|(target, _)| *target < crc);
        self.entries[start..]
            .iter()
            .take_while(move |(target, _)| *target == crc)
            .map(|(_, block_index)| *block_index)
    }
}

/// Sweep one candidate for every still-open short length that fits in it.
/// Returns the lengths it attempted, for logging.
fn scan_shifted_short_blocks_from_file(
    scan: &mut ShortRelocationScan<'_, '_>,
    len: u64,
) -> Result<Vec<usize>> {
    let lengths = open_short_lengths(scan.table, scan.blocks, scan.open, len);
    for short_len in &lengths {
        scan_shifted_short_len_from_file(scan, len, *short_len)?;
    }

    Ok(lengths)
}

/// Short block placements the relocation search is still allowed to improve.
///
/// A short block already sitting at its own slice offset is settled: whichever
/// container it was found in is a positional copy of its file — the file
/// itself, or a renamed or obfuscated copy of it — so the block is exactly
/// where it belongs and the same MD5-verified bytes found elsewhere could only
/// be an equivalent source. Hunting for it again is pure cost, and it is that
/// cost, repeated per candidate, that made a healthy multi-file set quadratic.
///
/// A placement at any other offset stays open, so a better placement can still
/// displace it exactly as it could when every candidate searched its own
/// snapshot and the merge arbitrated between them.
fn open_short_blocks(
    table: &VerificationHashTable,
    blocks: &ScanBlockState<'_>,
    slice_size: u64,
) -> Vec<bool> {
    let mut open = vec![false; blocks.baseline().len()];
    for block_index in &table.short_blocks {
        open[*block_index] = !short_block_is_settled(blocks, *block_index, slice_size);
    }
    open
}

fn short_block_is_settled(
    blocks: &ScanBlockState<'_>,
    block_index: usize,
    slice_size: u64,
) -> bool {
    let Some(location) = blocks.location(block_index) else {
        return false;
    };
    let block = blocks.block(block_index);
    location.offset == u64::from(block.local_index).saturating_mul(slice_size)
        && location.len == block.expected_len
}

/// The byte ranges `[start, end)` of a `len`-byte candidate that the located
/// `(offset, len)` spans leave uncovered: ascending, disjoint, clamped to the
/// candidate. Empty when the spans explain every byte. Sorts `spans` in place.
fn unexplained_byte_ranges(spans: &mut [(u64, u64)], len: u64) -> Vec<(u64, u64)> {
    spans.sort_unstable();
    let mut ranges = Vec::new();
    let mut reach = 0u64;
    for (offset, span_len) in spans.iter() {
        let start = (*offset).min(len);
        if start > reach {
            ranges.push((reach, start));
        }
        reach = reach.max(offset.saturating_add(*span_len).min(len));
    }
    if reach < len {
        ranges.push((reach, len));
    }
    ranges
}

/// The regions of a `len`-byte candidate one `short_len` sweep reads so that
/// every window covering at least one unexplained byte is tested, and no
/// other: each unexplained range widened by `short_len - 1` on both sides,
/// clamped to the candidate, merged where the widening makes neighbours meet,
/// and dropped when too small to hold a window. A window whose start lies in
/// a region and whose end fits inside it is exactly a window that overlaps
/// the range the region came from.
fn short_sweep_regions(unexplained: &[(u64, u64)], len: u64, short_len: usize) -> Vec<(u64, u64)> {
    let short_len = short_len as u64;
    let reach = short_len.saturating_sub(1);
    let mut regions: Vec<(u64, u64)> = Vec::new();
    for (start, end) in unexplained {
        let start = (*start).min(len);
        let end = (*end).min(len);
        if start >= end {
            continue;
        }
        let region = (
            start.saturating_sub(reach),
            end.saturating_add(reach).min(len),
        );
        match regions.last_mut() {
            Some(last) if region.0 <= last.1 => last.1 = last.1.max(region.1),
            _ => regions.push(region),
        }
    }
    regions.retain(|(start, end)| end - start >= short_len);
    regions
}

/// The distinct short lengths still worth sweeping a `len`-byte candidate for.
/// Deduping by length is what makes the sweep affordable: one pass over the
/// candidate answers every open short block of that length at once.
fn open_short_lengths(
    table: &VerificationHashTable,
    blocks: &ScanBlockState<'_>,
    open: &[bool],
    len: u64,
) -> Vec<usize> {
    // A short block is shorter than a slice, so its length is a buffer length.
    let mut lengths: Vec<usize> = table
        .short_blocks
        .iter()
        .filter_map(|block_index| {
            let block = blocks.block(*block_index);
            let short_len = block.expected_len as usize;
            (open.get(*block_index).copied().unwrap_or(false)
                && short_len > 0
                && short_len as u64 <= len)
                .then_some(short_len)
        })
        .collect();
    lengths.sort_unstable();
    lengths.dedup();
    lengths
}

fn scan_shifted_short_len_from_file(
    scan: &mut ShortRelocationScan<'_, '_>,
    len: u64,
    short_len: usize,
) -> Result<()> {
    if short_len == 0 || short_len as u64 > len {
        return Ok(());
    }
    let targets = ShortWindowTargets::new(scan.table, scan.blocks, scan.open, short_len);
    if targets.is_empty() {
        return Ok(());
    }
    let regions = short_sweep_regions(scan.unexplained, len, short_len);
    if regions.is_empty() {
        return Ok(());
    }
    let window_table = generate_window_table(short_len as u64);
    let params = ShortWindowParams {
        short_len,
        targets: &targets,
        window_table: &window_table,
    };
    let path = scan.path;

    if short_len > SCANNER_IO_TARGET_BYTES {
        let file = File::open(path)?;
        let mut map = MappedFile::open(&file, len, short_len, scan.map_window)?;
        for (start, end) in regions {
            let start = start.min(len);
            let end = end.min(len);
            if end.saturating_sub(start) < short_len as u64 {
                continue;
            }
            scan.stats.bytes_read = scan.stats.bytes_read.saturating_add(end - start);
            // One run per mapped window; each run resumes at the first window
            // the last one did not hold whole.
            let mut next_unscanned_offset = start;
            while next_unscanned_offset + short_len as u64 <= end {
                let base = next_unscanned_offset;
                if base > start {
                    // The run's first window is the step from the last
                    // window of the run before it.
                    scan.stats.windows_stepped = scan.stats.windows_stepped.saturating_add(1);
                }
                let run = map.range(base, short_len)?;
                let held =
                    usize::try_from(end - base).map_or(run.len(), |rest| rest.min(run.len()));
                let run = &run[..held];
                scan_shifted_short_windows(scan, &params, run, base, &mut next_unscanned_offset);
            }
        }
        drop(map);
        crate::file_cache::drop_file_cache(&file, path, 0, len);
        return Ok(());
    }

    let mut file = File::open(path)?;
    let overlap = short_len.saturating_sub(1);
    let fresh_read_target = SCANNER_IO_TARGET_BYTES;
    let buffer_len = overlap.checked_add(fresh_read_target).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "scanner buffer size overflow")
    })?;
    let mut buffer = vec![0u8; buffer_len];

    for (region_start, region_end) in regions {
        file.seek(SeekFrom::Start(region_start))?;
        let mut valid_len = 0usize;
        let mut base_offset = region_start;
        let mut next_unscanned_offset = region_start;
        let mut remaining = region_end - region_start;
        let mut region_read = 0u64;

        loop {
            if valid_len == buffer.len() {
                let keep = overlap.min(valid_len);
                buffer.copy_within(valid_len - keep..valid_len, 0);
                base_offset += (valid_len - keep) as u64;
                valid_len = keep;
            }

            let want = remaining.min((buffer.len() - valid_len) as u64) as usize;
            let read_len = if want == 0 {
                0
            } else {
                file.read(&mut buffer[valid_len..valid_len + want])?
            };
            remaining -= read_len as u64;
            region_read += read_len as u64;
            valid_len += read_len;
            scan.stats.bytes_read = scan.stats.bytes_read.saturating_add(read_len as u64);

            scan_shifted_short_windows(
                scan,
                &params,
                &buffer[..valid_len],
                base_offset,
                &mut next_unscanned_offset,
            );

            if read_len == 0 {
                break;
            }
        }

        crate::file_cache::drop_touched_file_cache(&file, path, len, region_start, region_read);
    }

    Ok(())
}

fn scan_shifted_short_windows(
    scan: &mut ShortRelocationScan<'_, '_>,
    params: &ShortWindowParams<'_>,
    buffer: &[u8],
    base_offset: u64,
    next_unscanned_offset: &mut u64,
) {
    let ShortWindowParams {
        short_len,
        targets,
        window_table,
    } = *params;
    let table = scan.table;
    let path = scan.path;
    let kind = scan.kind;
    if short_len == 0 || buffer.len() < short_len {
        return;
    }

    let last_local_offset = buffer.len() - short_len;
    let mut local_offset = next_unscanned_offset
        .saturating_sub(base_offset)
        .min(buffer.len() as u64) as usize;
    if local_offset > last_local_offset {
        return;
    }

    let mut crc = checksum::crc32(&buffer[local_offset..local_offset + short_len]);
    let mut windows_stepped = 0u64;
    loop {
        for block_index in targets.candidates(crc) {
            let data = &buffer[local_offset..local_offset + short_len];
            let absolute_offset = base_offset + local_offset as u64;
            // `targets` holds only open blocks of this length. Gating on the
            // recording guard as well keeps the sweep from taking a hold it is
            // not allowed to displace — an access-backed one above all — and
            // skips the MD5 confirmation for any block whose placement could
            // not have stood anyway.
            if !can_record_block_location(scan.blocks, block_index, path, kind) {
                continue;
            }
            if short_block_matches(data, table.slice_size, scan.blocks.block(block_index)) {
                scan.stats.blocks_placed = scan.stats.blocks_placed.saturating_add(1);
                record_block_location(
                    scan.blocks,
                    block_index,
                    BlockLocation {
                        source: SourceLocation::Path(path.to_path_buf()),
                        offset: absolute_offset,
                        len: short_len as u64,
                        kind,
                    },
                );
            }
        }

        if local_offset == last_local_offset {
            break;
        }

        crc = crc_slide_char(
            crc,
            buffer[local_offset + short_len],
            buffer[local_offset],
            window_table,
        );
        local_offset += 1;
        windows_stepped += 1;
    }

    scan.stats.windows_stepped = scan.stats.windows_stepped.saturating_add(windows_stepped);
    *next_unscanned_offset = base_offset + (last_local_offset + 1) as u64;
}

fn read_exact_file_range(path: &Path, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(offset))?;
    let mut data = vec![0u8; len];
    file.read_exact(&mut data)?;
    crate::file_cache::drop_touched_file_cache(&file, path, file_len, offset, len as u64);
    Ok(data)
}

/// The index of the slice holding file position `offset`. Positions inside a
/// file the set describes have a slice index that fits `usize`; a larger one
/// saturates, past every block index.
fn slice_index(offset: u64, slice_size: u64) -> usize {
    usize::try_from(offset / slice_size).unwrap_or(usize::MAX)
}

fn scanner_uses_mmap_fallback(slice_size: u64) -> bool {
    slice_size > SCANNER_MMAP_FALLBACK_SLICE_BYTES as u64
}

/// Whether the ordered canonical scanner may stage its two-window ring for
/// `slice_size` under `memory_limit`.
///
/// The slice size is read from the set's Main packet, which the parser only
/// requires to be nonzero and a multiple of 4, so it is not a size the scanner
/// may allocate from unquestioned: the ring is two full slices, and nothing
/// else in the scan bounds it. Slices up to `SCANNER_MMAP_FALLBACK_SLICE_BYTES`
/// always fit — their ring is at most 16 MiB, the ceiling the generic scanner
/// has always staged for them — so a small configured limit does not push
/// ordinary sets onto the mapped cursor. Above that the repair memory limit
/// decides: a set whose ring fits streams through it, one that does not walks
/// the same ordered scan over a mapped window source, which stages nothing
/// slice-sized.
fn ordered_scan_ring_fits(slice_size: u64, memory_limit: usize) -> bool {
    let floor = 2 * SCANNER_MMAP_FALLBACK_SLICE_BYTES as u64;
    let budget = (memory_limit as u64).max(floor);
    slice_size.checked_mul(2).is_some_and(|ring| ring <= budget)
}

fn record_block_location(
    blocks: &mut ScanBlockState<'_>,
    block_index: usize,
    location: BlockLocation,
) {
    #[cfg(test)]
    tests::RECORDED_LOCATIONS.with_borrow_mut(|log| {
        if let Some(log) = log {
            log.push((block_index, location.offset));
        }
    });
    blocks.record_location(block_index, location);
}

fn can_record_block_location(
    blocks: &ScanBlockState<'_>,
    block_index: usize,
    path: &Path,
    kind: BlockLocationKind,
) -> bool {
    blocks.location(block_index).is_none_or(|existing| {
        // Scanning only ever produces path locations, so an access-backed
        // incumbent (which scanning cannot have produced) is never displaced.
        kind < existing.kind
            || (kind == existing.kind && existing.path().is_some_and(|held| path < held))
    })
}

/// Candidate blocks batched per multi-buffer MD5 call while scanning.
///
/// The kernel width comes from the ISA ([`md5_simd::max_lanes`]: 32 on
/// AVX-512, 8 on AVX2 and AArch64, 4 on SSE2/simd128, 1 scalar); the memory
/// budget caps how many slice-sized candidates may be held at once on top of
/// that.
fn scanner_md5_batch_lanes(slice_size: usize) -> usize {
    if slice_size == 0 {
        return 1;
    }
    (SCANNER_MD5_BATCH_MEMORY_BYTES / slice_size).clamp(1, md5_simd::max_lanes())
}

fn record_matching_md5_block(
    blocks: &mut ScanBlockState<'_>,
    block_index: usize,
    data: &[u8],
    path: &Path,
    offset: u64,
    len: u64,
    kind: BlockLocationKind,
) {
    if !can_record_block_location(blocks, block_index, path, kind) {
        return;
    }
    let md5 = checksum::md5(data);
    if blocks.block(block_index).checksum.md5 == md5 {
        record_block_location(
            blocks,
            block_index,
            BlockLocation {
                source: SourceLocation::Path(path.to_path_buf()),
                offset,
                len,
                kind,
            },
        );
    }
}

/// A batched candidate of the mapped scan: the slice at `at` in `window`.
struct MappedMd5Check {
    window: Arc<MapBytes>,
    at: usize,
    block_index: usize,
    offset: u64,
    len: u64,
    kind: BlockLocationKind,
}

/// [`flush_pending_md5_checks`] over mapped candidates, which then release
/// the windows they held.
fn flush_mapped_md5_checks(
    pending: &mut Vec<MappedMd5Check>,
    slice_size: usize,
    blocks: &mut ScanBlockState<'_>,
    path: &Path,
) {
    if pending.is_empty() {
        return;
    }
    let mut checks = pending
        .iter()
        .map(|check| PendingMd5Check {
            block_index: check.block_index,
            data: &check.window[check.at..check.at + slice_size],
            offset: check.offset,
            len: check.len,
            kind: check.kind,
        })
        .collect();
    flush_pending_md5_checks(&mut checks, blocks, path);
    pending.clear();
}

fn flush_pending_md5_checks(
    pending: &mut Vec<PendingMd5Check<'_>>,
    blocks: &mut ScanBlockState<'_>,
    path: &Path,
) {
    if pending.is_empty() {
        return;
    }

    let inputs = pending.iter().map(|check| check.data).collect::<Vec<_>>();
    let md5s = md5_simd::md5_multi(&inputs, None);
    for (check, md5) in pending.iter().zip(md5s) {
        if !can_record_block_location(blocks, check.block_index, path, check.kind) {
            continue;
        }
        if blocks.block(check.block_index).checksum.md5 == md5 {
            record_block_location(
                blocks,
                check.block_index,
                BlockLocation {
                    source: SourceLocation::Path(path.to_path_buf()),
                    offset: check.offset,
                    len: check.len,
                    kind: check.kind,
                },
            );
        }
    }
    pending.clear();
}

fn short_block_matches(data: &[u8], slice_size: u64, block: &SourceBlock) -> bool {
    padded_crc(data, slice_size) == block.checksum.crc32
        && padded_md5(data, slice_size) == block.checksum.md5
}

/// Tokens a test has armed to cancel themselves at a later poll, each with
/// the polls still to pass first. A test names its own token, so tests
/// running beside it are not touched.
#[cfg(test)]
static CANCEL_AT_A_LATER_POLL: std::sync::Mutex<Vec<(usize, u32)>> =
    std::sync::Mutex::new(Vec::new());

/// Cancels `cancel` at the poll after `polls` more have passed.
#[cfg(test)]
fn cancel_after_polls(cancel: &CancellationToken, polls: u32) {
    CANCEL_AT_A_LATER_POLL
        .lock()
        .unwrap()
        .push((cancel.identity(), polls));
}

#[cfg(test)]
fn count_cancel_poll(cancel: &CancellationToken) {
    let mut armed = CANCEL_AT_A_LATER_POLL.lock().unwrap();
    let identity = cancel.identity();
    if let Some(at) = armed.iter().position(|(armed, _)| *armed == identity) {
        if armed[at].1 == 0 {
            armed.swap_remove(at);
            cancel.cancel();
        } else {
            armed[at].1 -= 1;
        }
    }
}

fn check_cancel_token(cancel: Option<&CancellationToken>) -> Result<()> {
    #[cfg(test)]
    if let Some(cancel) = cancel {
        count_cancel_poll(cancel);
    }
    match cancel {
        Some(cancel) if cancel.is_cancelled() => Err(Par2Error::Cancelled),
        _ => Ok(()),
    }
}

/// [`checksum::crc32`] that polls `cancel` once per
/// [`SCANNER_CANCEL_CHECK_BYTES`] hashed.
///
/// A scanner hashes one whole window wherever it lands — at entry, after a
/// jump, after a seek — and the window is the declared slice, which a set may
/// make as large as it likes. Polling only between steps would leave a cancel
/// that lands during that hash waiting for the whole slice.
fn crc32_polled(data: &[u8], cancel: Option<&CancellationToken>) -> Result<u32> {
    check_cancel_token(cancel)?;
    let Some(cancel) = cancel.filter(|_| data.len() > SCANNER_CANCEL_CHECK_BYTES) else {
        return Ok(checksum::crc32(data));
    };
    let mut hasher = Crc32Hasher::new();
    let mut chunks = data.chunks(SCANNER_CANCEL_CHECK_BYTES);
    if let Some(first) = chunks.next() {
        hasher.update(first);
    }
    for chunk in chunks {
        if cancel.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        hasher.update(chunk);
    }
    Ok(hasher.finalize())
}

fn check_cancel(options: &Par2RepairerOptions) -> Result<()> {
    if let Some(cancel) = options.cancel.as_ref()
        && cancel.is_cancelled()
    {
        return Err(Par2Error::Cancelled);
    }
    Ok(())
}

fn discover_adjacent_par2_files(par2_paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for path in par2_paths {
        out.extend(discover_related_par2_files(path)?);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn discover_related_par2_files(path: &Path) -> io::Result<Vec<PathBuf>> {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(stem) = par2_base_name(path) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(out);
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let candidate = entry.path();
        if candidate == path {
            continue;
        }
        if !is_par2_path(&candidate) || !related_par2_name_matches(&stem, &candidate) {
            continue;
        }
        out.push(candidate);
    }
    out.sort();
    Ok(out)
}

fn discover_source_primary_par2_file(path: &Path) -> io::Result<Option<PathBuf>> {
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(stem) = path.file_name().and_then(|name| name.to_str()) else {
        return Ok(None);
    };

    let lower = dir.join(format!("{stem}.par2"));
    if lower.is_file() {
        return Ok(Some(lower));
    }

    let upper = dir.join(format!("{stem}.PAR2"));
    if upper.is_file() {
        return Ok(Some(upper));
    }

    Ok(None)
}

fn related_par2_name_matches(stem: &str, path: &Path) -> bool {
    if stem.is_empty() {
        return true;
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let suffix = name.strip_prefix(stem).unwrap_or_default();
            suffix.starts_with('.') && suffix[1..].contains('.')
        })
}

fn par2_base_name(path: &Path) -> Option<String> {
    let mut name = path.file_name()?.to_str()?.to_owned();
    loop {
        let dot = name.rfind('.')?;
        let tail = name[dot + 1..].to_owned();
        name.truncate(dot);
        if tail.eq_ignore_ascii_case("par2") {
            break;
        }
    }

    if let Some(dot) = name.rfind('.')
        && volume_suffix_matches(&name[dot + 1..])
    {
        name.truncate(dot);
    }

    Some(name)
}

fn volume_suffix_matches(tail: &str) -> bool {
    let mut state = 0u8;
    for byte in tail.bytes() {
        match state {
            0 if byte.eq_ignore_ascii_case(&b'v') => state = 1,
            1 if byte.eq_ignore_ascii_case(&b'o') => state = 2,
            2 if byte.eq_ignore_ascii_case(&b'l') => state = 3,
            3 if byte.is_ascii_digit() => {}
            3 if byte == b'-' || byte == b'+' => state = 4,
            4 if byte.is_ascii_digit() => {}
            _ => return false,
        }
    }
    true
}

fn discover_candidate_files(base_dir: &Path) -> io::Result<Vec<PathBuf>> {
    discover_files_matching(base_dir, |path| !has_par2_marker(path))
}

fn is_par2_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext == "par2" || ext == "PAR2")
}

fn has_par2_marker(path: &Path) -> bool {
    let path = path.to_string_lossy();
    path.contains(".par2") || path.contains(".PAR2")
}

fn canonical_extra_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn discover_files_matching<F>(base_dir: &Path, mut matches: F) -> io::Result<Vec<PathBuf>>
where
    F: FnMut(&Path) -> bool,
{
    let mut out = Vec::new();
    let mut stack = vec![base_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                if !should_skip_candidate(&path) {
                    stack.push(path);
                }
            } else if file_type.is_file() && matches(&path) {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn should_skip_candidate(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_generated_par2_artifact_name)
}

/// Opens a scan candidate that a path check has just admitted as a regular
/// file, and returns it with its length.
///
/// On Unix the open is non-blocking, so a FIFO swapped in at the name after
/// that check cannot block it, and an `Extra` candidate, admitted by
/// `symlink_metadata`, is opened without following a symlink; a canonical
/// path is followed, as it deliberately is everywhere. The handle's own
/// metadata, which the read needed for the length anyway, must still be a
/// regular file. `O_NONBLOCK` changes nothing for reading a regular file;
/// the one open it refuses, `EWOULDBLOCK` for a Linux file lease another
/// process holds, is retried blocking, as `File::open` waited for it before.
fn open_scan_candidate(path: &Path, kind: BlockLocationKind) -> io::Result<(File, u64)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_NONBLOCK;
        if kind == BlockLocationKind::Extra {
            flags |= libc::O_NOFOLLOW;
        }
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
        {
            Err(error) if error.raw_os_error() == Some(libc::EWOULDBLOCK) => fs::OpenOptions::new()
                .read(true)
                .custom_flags(flags & !libc::O_NONBLOCK)
                .open(path)?,
            opened => opened?,
        }
    };
    #[cfg(not(unix))]
    let file = {
        let _ = kind;
        File::open(path)?
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "PAR2 scan candidate is no longer a regular file: {}",
                path.display()
            ),
        ));
    }
    Ok((file, metadata.len()))
}

fn read_first_16k(path: &Path, kind: BlockLocationKind) -> io::Result<Vec<u8>> {
    let (mut file, file_len) = open_scan_candidate(path, kind)?;
    let mut buf = vec![0u8; 16_384];
    // Fill, don't single-read: a short read here would silently hash fewer
    // bytes than the 16k quick hash is defined over. See `disk::read_filled`.
    let read = crate::disk::read_filled(&mut file, &mut buf)?;
    crate::file_cache::drop_touched_file_cache(&file, path, file_len, 0, read as u64);
    buf.truncate(read);
    Ok(buf)
}

fn hash_file(path: &Path, kind: BlockLocationKind) -> io::Result<[u8; 16]> {
    let (mut file, file_len) = open_scan_candidate(path, kind)?;
    crate::file_cache::advise_sequential(&file, path, file_len);
    let mut hasher = Md5State::new();
    // The 1 MiB read buffer must live on the heap on every target: wasm's shadow
    // stack is ~1 MiB total, and MSVC reserves 1 MiB for the main thread, so a
    // frame this large overflows both. `verify_or_repair` runs on the caller's
    // thread, and rayon steal-on-block can nest this frame deeper still.
    //
    // Do not regress this to a guarded stack buffer either: when this function
    // inlines, LLVM hoists its static allocas into the caller's entry block,
    // so the reservation lands in the caller's prologue no matter which branch
    // runs — a caller-side guard like `should_skip_full_hash` skips the
    // hashing work, never the stack cost.
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total_read = 0u64;
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        total_read += read as u64;
    }
    crate::file_cache::drop_touched_file_cache(&file, path, file_len, 0, total_read);
    Ok(hasher.finalize())
}

const SOURCE_CHANGED_PREFIX: &str = "PAR2 source changed: ";
const VIRTUAL_SOURCE_CHANGED_PREFIX: &str = "PAR2 virtual source changed: file ";

fn source_changed_io(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{SOURCE_CHANGED_PREFIX}{}", path.display()),
    )
}

/// Whether an error reports that a source moved out from under a read, in
/// either its path-backed or its access-backed spelling. A repair that
/// consumed a carried analysis treats this as "the carry was wrong after all"
/// and falls back to a fresh scan; nothing has been installed by the time it
/// can be raised.
fn is_source_changed_error(error: &Par2Error) -> bool {
    let Par2Error::Io(source) = error else {
        return false;
    };
    let message = source.to_string();
    message.starts_with(SOURCE_CHANGED_PREFIX) || message.starts_with(VIRTUAL_SOURCE_CHANGED_PREFIX)
}

/// The location-shaped counterpart to [`source_changed_io`]. Access-backed
/// sources have no path to name, so they report their PAR2 file identifier
/// under a distinct prefix that path-oriented callers do not misread.
fn source_location_changed_io(source: &SourceLocation) -> io::Error {
    match source {
        SourceLocation::Path(path) => source_changed_io(path),
        SourceLocation::Access(file_id) => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{VIRTUAL_SOURCE_CHANGED_PREFIX}{file_id}"),
        ),
    }
}

/// Fill `dst` from an access-backed source, refusing a short read. Access
/// implementations may return fewer bytes than requested; a source block is
/// only usable whole, so a short read is a changed source.
fn read_exact_from_access(
    access: &(dyn FileAccess + Send + Sync),
    file_id: &FileId,
    offset: u64,
    dst: &mut [u8],
) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let read =
            access.read_file_range_into(file_id, offset + filled as u64, &mut dst[filled..])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "access source ended before the requested range completed",
            ));
        }
        filled += read;
    }
    Ok(())
}

/// A forward-only reader over one clean repair source, whichever kind it is.
///
/// The staging copies below consume their source strictly in order, which is
/// the one shape both a `File` and a [`FileAccess`] handle serve equally well.
/// Keeping the two behind this reader is what lets a virtual source stage into
/// repair scratch without any code path holding a path for it.
enum SourceReader<'a> {
    File {
        file: File,
        path: &'a Path,
        source_len: u64,
    },
    Access {
        access: &'a (dyn FileAccess + Send + Sync),
        file_id: FileId,
        offset: u64,
    },
}

impl<'a> SourceReader<'a> {
    /// Open `source` for a sequential read of `len` bytes from `offset`.
    /// A path source is opened and bounds-checked here; an access source is
    /// bound to its handle, which is required to be present.
    fn open(
        source: &'a SourceLocation,
        access: Option<&'a (dyn FileAccess + Send + Sync)>,
        offset: u64,
        len: u64,
    ) -> io::Result<Self> {
        match source {
            SourceLocation::Path(path) => {
                let mut file = File::open(path).map_err(|_| source_changed_io(path))?;
                let source_len = file.metadata().map_err(|_| source_changed_io(path))?.len();
                if offset.checked_add(len).is_none_or(|end| end > source_len) {
                    return Err(source_changed_io(path));
                }
                file.seek(SeekFrom::Start(offset))
                    .map_err(|_| source_changed_io(path))?;
                Ok(Self::File {
                    file,
                    path,
                    source_len,
                })
            }
            SourceLocation::Access(file_id) => {
                let access = access.ok_or_else(|| source_location_changed_io(source))?;
                Ok(Self::Access {
                    access,
                    file_id: *file_id,
                    offset,
                })
            }
        }
    }

    /// Total length of a path source. Access sources have no such fact: their
    /// length is whatever the set says it is.
    fn source_len(&self) -> Option<u64> {
        match self {
            Self::File { source_len, .. } => Some(*source_len),
            Self::Access { .. } => None,
        }
    }

    fn read_exact(&mut self, dst: &mut [u8]) -> io::Result<()> {
        match self {
            Self::File { file, path, .. } => {
                file.read_exact(dst).map_err(|_| source_changed_io(path))
            }
            Self::Access {
                access,
                file_id,
                offset,
            } => {
                read_exact_from_access(*access, file_id, *offset, dst)
                    .map_err(|_| source_location_changed_io(&SourceLocation::Access(*file_id)))?;
                *offset += dst.len() as u64;
                Ok(())
            }
        }
    }
}

fn copy_block_range_validated(
    block: &SourceBlock,
    slice_size: u64,
    range: &BlockCopyRange,
    access: Option<&(dyn FileAccess + Send + Sync)>,
    staging: &RepairStaging,
) -> io::Result<()> {
    if range.len != block.expected_len {
        return Err(source_location_changed_io(&range.src));
    }
    let mut input = SourceReader::open(&range.src, access, range.src_offset, range.len)?;
    let mut output = staging.open_write(&range.dst)?;
    output.seek(SeekFrom::Start(range.dst_offset))?;
    let mut checksum = checksum::SliceChecksumState::new();
    let mut remaining = range.len;
    let mut buf = vec![0u8; remaining.clamp(1, 256 * 1024) as usize];
    while remaining > 0 {
        let take = remaining.min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..take])?;
        output.write_all(&buf[..take])?;
        checksum.update(&buf[..take]);
        remaining -= take as u64;
    }
    output.flush()?;
    let (crc32, md5) = checksum.finalize(Some(slice_size));
    if crc32 != block.checksum.crc32 || md5 != block.checksum.md5 {
        return Err(source_location_changed_io(&range.src));
    }
    Ok(())
}

fn copy_complete_file_validated(
    file: &SourceFileEntry,
    blocks: &[SourceBlock],
    slice_size: u64,
    src: &SourceLocation,
    access: Option<&(dyn FileAccess + Send + Sync)>,
    staging: &RepairStaging,
    dst: &Path,
) -> io::Result<()> {
    let mut input = SourceReader::open(src, access, 0, file.length)?;
    // A physical source of the wrong length is a changed source, even when its
    // leading bytes still hash correctly.
    if input.source_len().is_some_and(|len| len != file.length) {
        return Err(source_location_changed_io(src));
    }
    let mut output = staging.open_write(dst)?;
    let mut full_hash = Md5State::new();
    let mut copied = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    let block_iter: Box<dyn Iterator<Item = Option<&SourceBlock>>> = if blocks.is_empty() {
        Box::new(std::iter::once(None))
    } else {
        Box::new(blocks.iter().map(Some))
    };
    for block in block_iter {
        let expected_len = block.map_or(file.length, |block| block.expected_len);
        let mut remaining = expected_len;
        let mut slice_checksum = checksum::SliceChecksumState::new();
        while remaining > 0 {
            let take = remaining.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..take])?;
            output.write_all(&buf[..take])?;
            full_hash.update(&buf[..take]);
            slice_checksum.update(&buf[..take]);
            remaining -= take as u64;
            copied += take as u64;
        }
        if let Some(block) = block {
            let (crc32, md5) = slice_checksum.finalize(Some(slice_size));
            if crc32 != block.checksum.crc32 || md5 != block.checksum.md5 {
                return Err(source_location_changed_io(src));
            }
        }
    }
    output.flush()?;
    if copied != file.length || full_hash.finalize() != file.hash_full {
        return Err(source_location_changed_io(src));
    }
    Ok(())
}

/// Copy a clean span from either source kind into the staged file `dst`.
/// Repair outputs are always real files; only the *read* side virtualizes.
fn copy_source_range(
    src: &SourceLocation,
    access: Option<&(dyn FileAccess + Send + Sync)>,
    src_offset: u64,
    staging: &RepairStaging,
    dst: &Path,
    dst_offset: u64,
    len: u64,
) -> io::Result<()> {
    let Some(path) = src.path() else {
        let mut input = SourceReader::open(src, access, src_offset, len)?;
        let mut output = staging.open_write(dst)?;
        output.seek(SeekFrom::Start(dst_offset))?;
        let mut remaining = len;
        let mut buf = vec![0u8; remaining.clamp(1, 256 * 1024) as usize];
        while remaining > 0 {
            let take = remaining.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..take])?;
            output.write_all(&buf[..take])?;
            remaining -= take as u64;
        }
        output.flush()?;
        crate::file_cache::drop_file_cache(&output, dst, dst_offset, len);
        return Ok(());
    };
    copy_range(staging, path, src_offset, dst, dst_offset, len)
}

fn copy_range(
    staging: &RepairStaging,
    src: &Path,
    src_offset: u64,
    dst: &Path,
    dst_offset: u64,
    len: u64,
) -> io::Result<()> {
    let mut input = File::open(src)?;
    let source_len = input.metadata()?.len();
    crate::file_cache::advise_range_sequential(&input, src, src_offset, len);
    input.seek(SeekFrom::Start(src_offset))?;
    let mut output = staging.open_write(dst)?;
    output.seek(SeekFrom::Start(dst_offset))?;

    #[cfg(target_os = "linux")]
    {
        // File-to-file io::copy stays in the kernel when the filesystem
        // supports range copies; the take() bound caps the span at `len`.
        let copied = io::copy(&mut (&mut input).take(len), &mut output)?;
        if copied != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "source exhausted before the copy range completed",
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // The generic io::copy buffer is smaller than this; keep the wider
        // userspace loop where no kernel-copy path exists.
        let mut remaining = len;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let take = remaining.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..take])?;
            output.write_all(&buf[..take])?;
            remaining -= take as u64;
        }
    }
    output.flush()?;
    crate::file_cache::drop_touched_file_cache(&input, src, source_len, src_offset, len);
    // Destination advice remains opportunistic; avoid forced writeback for large repairs.
    crate::file_cache::drop_file_cache(&output, dst, dst_offset, len);
    Ok(())
}

fn push_block_copy_range(ranges: &mut Vec<BlockCopyRange>, next: BlockCopyRange) {
    if next.len == 0 {
        return;
    }
    if let Some(last) = ranges.last_mut()
        && last.can_extend(&next)
    {
        last.extend(&next);
        return;
    }
    ranges.push(next);
}

/// The permission bits a repaired file takes over from the original it
/// replaces, whose metadata the install already read. `None` where the
/// platform has none.
fn original_mode(original: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(original.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = original;
        None
    }
}

fn unique_repair_dir_name() -> String {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!(".weaver-par2-repair-{stamp}")
}

/// The first of `path.1`, `path.2`, ... with nothing at it, a link included.
fn unique_backup_path(root: &RepairRoot, path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("target");
    for index in 1u32.. {
        let candidate = path.with_file_name(format!("{name}.{index}"));
        if !root.name_taken(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no available backup suffix for {}", path.display()),
    ))
}

fn rollback_installed_files(
    root: &RepairRoot,
    installed_targets: &[PathBuf],
    backups: &[(PathBuf, PathBuf)],
) {
    for target in installed_targets.iter().rev() {
        let _ = root.remove_file(target);
        crate::file_cache::drop_path_cache(target);
    }

    for (target, backup) in backups.iter().rev() {
        let _ = root.remove_file(target);
        if root.rename(backup, target).is_ok() {
            crate::file_cache::drop_path_cache(backup);
            crate::file_cache::drop_path_cache(target);
        }
    }
}

fn purge_files_best_effort<I, P>(paths: I)
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    for path in paths {
        let path = path.as_ref();
        match fs::remove_file(path) {
            Ok(()) => crate::file_cache::drop_path_cache(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
}

pub(crate) fn padded_crc(data: &[u8], pad_to: u64) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    update_crc_zeros(&mut hasher, pad_to.saturating_sub(data.len() as u64));
    hasher.finalize()
}

fn crc32_zeros(len: u64) -> u32 {
    let mut hasher = Crc32Hasher::new();
    update_crc_zeros(&mut hasher, len);
    hasher.finalize()
}

/// MD5 of one short block, zero-padded to `pad_to`.
///
/// Deliberately the single-stream backend rather than [`md5_simd::md5_multi`]:
/// a multi-buffer kernel driven with one input leaves every other lane idle and
/// still pays the vector round latency, so it is slower here than the ordinary
/// MD5 implementation. Multi-buffer only pays off with several independent
/// messages in flight, which is what the batched scanner and verifier feed it.
fn padded_md5(data: &[u8], pad_to: u64) -> [u8; 16] {
    let mut hasher = Md5State::new();
    hasher.update(data);
    update_md5_zeros(&mut hasher, pad_to.saturating_sub(data.len() as u64));
    hasher.finalize()
}

fn update_crc_zeros(hasher: &mut Crc32Hasher, mut len: u64) {
    while len > 0 {
        let take = len.min(ZERO_PAD_CHUNK.len() as u64) as usize;
        hasher.update(&ZERO_PAD_CHUNK[..take]);
        len -= take as u64;
    }
}

fn update_md5_zeros(hasher: &mut Md5State, mut len: u64) {
    while len > 0 {
        let take = len.min(ZERO_PAD_CHUNK.len() as u64) as usize;
        hasher.update(&ZERO_PAD_CHUNK[..take]);
        len -= take as u64;
    }
}

static CRC_TABLE: LazyLock<[u32; 256]> = LazyLock::new(|| {
    let mut table = [0u32; 256];
    for i in 0..=255u32 {
        let mut crc = i;
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xEDB8_8320 } else { 0 };
        }
        table[i as usize] = crc;
    }
    table
});

static CRC_POWER: LazyLock<[u32; 32]> = LazyLock::new(|| {
    let mut power = [0u32; 32];
    let mut k = 0x8000_0000u32 >> 1;
    for i in 0..32 {
        power[(i + 32 - 3) & 31] = k;
        k = gf32_multiply(k, k, 0xEDB8_8320);
    }
    power
});

fn gf32_multiply(mut a: u32, mut b: u32, polynomial: u32) -> u32 {
    let mut product = 0u32;
    for _ in 0..31 {
        if b >> 31 != 0 {
            product ^= a;
        }
        a = (a >> 1) ^ if a & 1 != 0 { polynomial } else { 0 };
        b <<= 1;
    }
    if b >> 31 != 0 {
        product ^= a;
    }
    product
}

fn crc_exp8(mut n: u64) -> u32 {
    let mut result = 0x8000_0000u32;
    let mut power = 0usize;
    n %= 0xffff_ffff;
    while n != 0 {
        if n & 1 != 0 {
            result = gf32_multiply(result, CRC_POWER[power], 0xEDB8_8320);
        }
        n >>= 1;
        power = (power + 1) & 31;
    }
    result
}

fn generate_window_table(window: u64) -> [u32; 256] {
    let coeff = crc_exp8(window);
    let mut mask = gf32_multiply(!0, coeff, 0xEDB8_8320);
    mask = gf32_multiply(mask, 0x8080_0000, 0xEDB8_8320);
    mask ^= !0;

    let mut table = [0u32; 256];
    for i in 0..=255usize {
        table[i] = gf32_multiply(CRC_TABLE[i], coeff, 0xEDB8_8320) ^ mask;
    }
    table
}

fn crc_slide_char(crc: u32, new: u8, old: u8, window_table: &[u32; 256]) -> u32 {
    let crc = crc ^ !0;
    ((crc >> 8) & 0x00ff_ffff)
        ^ CRC_TABLE[((crc as u8) ^ new) as usize]
        ^ window_table[old as usize]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::verify_all;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use crate::checksum::SliceChecksumState;
    use crate::types::RecoverySetId;
    use tempfile::tempdir;

    #[cfg(feature = "slow-tests")]
    use std::ffi::OsStr;

    /// A scan candidate swapped for a FIFO fails its quick hash at once
    /// instead of blocking; an Extra candidate swapped for a symlink is not
    /// followed, while a canonical symlink still is; a regular file hashes
    /// as before.
    #[cfg(unix)]
    #[test]
    fn scan_candidate_open_refuses_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempdir().unwrap();
        let bytes: Vec<u8> = (0..40_000u32).map(|at| (at % 253) as u8).collect();
        let regular = dir.path().join("extra.bin");
        fs::write(&regular, &bytes).unwrap();
        for kind in [BlockLocationKind::Extra, BlockLocationKind::Canonical] {
            assert_eq!(
                read_first_16k(&regular, kind).unwrap(),
                &bytes[..16_384],
                "{kind:?}"
            );
            assert_eq!(
                hash_file(&regular, kind).unwrap(),
                checksum::md5(&bytes),
                "{kind:?}"
            );
        }

        let fifo = dir.path().join("swapped.bin");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        for kind in [BlockLocationKind::Extra, BlockLocationKind::Canonical] {
            assert!(read_first_16k(&fifo, kind).is_err(), "{kind:?}");
            assert!(hash_file(&fifo, kind).is_err(), "{kind:?}");
        }

        let link = dir.path().join("linked.bin");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(read_first_16k(&link, BlockLocationKind::Extra).is_err());
        assert_eq!(
            read_first_16k(&link, BlockLocationKind::Canonical).unwrap(),
            &bytes[..16_384]
        );
    }

    /// The staging folder `name` in `dir`, holding an empty `installed.bin`.
    fn staging_with_target(dir: &Path, name: &str) -> RepairStaging {
        let staging = RepairStaging::create(RepairRoot::open(dir).unwrap(), name).unwrap();
        staging
            .create_file(Path::new("installed.bin"), true)
            .unwrap();
        staging
    }

    fn rewrite_same_size_and_restore_mtime(path: &Path, replacement: &[u8]) {
        let modified = fs::metadata(path).unwrap().modified().unwrap();
        assert_eq!(fs::metadata(path).unwrap().len(), replacement.len() as u64);
        fs::write(path, replacement).unwrap();
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), modified);
    }

    fn validated_source_block(file_id: FileId, path: &Path, expected: &[u8]) -> SourceBlock {
        let mut state = SliceChecksumState::new();
        state.update(expected);
        let (crc32, md5) = state.finalize(Some(expected.len() as u64));
        SourceBlock {
            global_index: 0,
            file_id,
            local_index: 0,
            expected_len: expected.len() as u64,
            checksum: SliceChecksum { crc32, md5 },
            location: Some(BlockLocation {
                source: SourceLocation::Path(path.to_path_buf()),
                offset: 0,
                len: expected.len() as u64,
                kind: BlockLocationKind::Canonical,
            }),
        }
    }

    #[test]
    fn reconstruction_rejects_same_size_source_change_with_restored_mtime() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.bin");
        let expected = b"good";
        fs::write(&source, expected).unwrap();
        let snapshot = HashMap::from([(source.clone(), stat_for_carry(&source))]);
        let file_id = FileId::from_bytes([0x41; 16]);
        let block = validated_source_block(file_id, &source, expected);
        rewrite_same_size_and_restore_mtime(&source, b"evil");
        assert_eq!(stat_for_carry(&source), snapshot[&source]);
        let staging = staging_with_target(dir.path(), "staging");
        let access = RepairExecutionAccess::new(
            &staging,
            &[],
            &[block],
            &HashSet::new(),
            expected.len() as u64,
            RepairExecutionContext {
                source_snapshots: Some(snapshot),
                ..RepairExecutionContext::default()
            },
        )
        .unwrap();

        let error =
            crate::verify::FileAccess::read_file_range(&access, &file_id, 0, expected.len() as u64)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!dir.path().join("installed.bin").exists());
    }

    #[test]
    fn streaming_short_slice_pads_crc_and_accepts_one_stripe_replay() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("short.bin");
        let payload = b"tail";
        fs::write(&source, payload).unwrap();
        let file_id = FileId::from_bytes([0x44; 16]);
        let mut checksum = SliceChecksumState::new();
        checksum.update(payload);
        let (crc32, md5) = checksum.finalize(Some(8));
        let block = SourceBlock {
            global_index: 0,
            file_id,
            local_index: 0,
            expected_len: payload.len() as u64,
            checksum: SliceChecksum { crc32, md5 },
            location: Some(BlockLocation {
                source: SourceLocation::Path(source),
                offset: 0,
                len: payload.len() as u64,
                kind: BlockLocationKind::Canonical,
            }),
        };
        let staging = staging_with_target(dir.path(), "staging");
        let access = RepairExecutionAccess::new(
            &staging,
            &[],
            &[block],
            &HashSet::new(),
            8,
            RepairExecutionContext::default(),
        )
        .unwrap();

        for _ in 0..2 {
            let mut read = vec![0u8; payload.len()];
            assert_eq!(
                crate::verify::FileAccess::read_file_range_into(&access, &file_id, 0, &mut read,)
                    .unwrap(),
                payload.len()
            );
            assert_eq!(read, payload);
        }
        assert_eq!(access.validation_bytes(), payload.len() as u64);
    }

    #[test]
    fn streaming_validation_replays_only_current_outer_stripe() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("multistripe.bin");
        let payload = b"12345678";
        fs::write(&source, payload).unwrap();
        let file_id = FileId::from_bytes([0x46; 16]);
        let block = validated_source_block(file_id, &source, payload);
        let staging = staging_with_target(dir.path(), "staging");
        let access = RepairExecutionAccess::new(
            &staging,
            &[],
            &[block],
            &HashSet::new(),
            payload.len() as u64,
            RepairExecutionContext::default(),
        )
        .unwrap();

        for (offset, expected) in [(0, &payload[..4]), (4, &payload[4..])] {
            let mut read = vec![0u8; expected.len()];
            assert_eq!(
                crate::verify::FileAccess::read_file_range_into(
                    &access, &file_id, offset, &mut read,
                )
                .unwrap(),
                expected.len()
            );
            assert_eq!(read, expected);
        }
        let mut replay = vec![0u8; 4];
        assert_eq!(
            crate::verify::FileAccess::read_file_range_into(&access, &file_id, 4, &mut replay)
                .unwrap(),
            replay.len()
        );
        assert_eq!(replay, &payload[4..]);

        let mut stale = vec![0u8; 4];
        assert!(
            crate::verify::FileAccess::read_file_range_into(&access, &file_id, 0, &mut stale,)
                .is_err()
        );
        assert_eq!(access.validation_bytes(), payload.len() as u64);
    }

    #[test]
    fn reconstruction_copy_uses_read_buffer_and_cached_positional_writer() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.bin");
        let staging = staging_with_target(dir.path(), "staging");
        let target = staging.path().join("installed.bin");
        let payload = b"copy-me!";
        fs::write(&source, payload).unwrap();
        fs::write(&target, vec![0u8; payload.len()]).unwrap();

        let file_id = FileId::from_bytes([0x45; 16]);
        let block = validated_source_block(file_id, &source, payload);
        let file = SourceFileEntry {
            file_id,
            par2_name: "installed.bin".to_owned(),
            safe_path: target.clone(),
            safe_name: "installed.bin".to_owned(),
            length: payload.len() as u64,
            hash_full: [0; 16],
            hash_16k: [0; 16],
            recoverable: true,
            first_block: 0,
            expected_block_count: 1,
            block_count: 1,
            target_exists: false,
            complete_location: None,
            non_canonical_complete_source_count: 0,
        };
        let mut staged = HashSet::new();
        staged.insert(file_id);
        let access = RepairExecutionAccess::new(
            &staging,
            &[file],
            &[block],
            &staged,
            8,
            RepairExecutionContext {
                reconstruction_copy_targets: HashMap::from([(
                    (file_id, 0),
                    BlockCopyRange {
                        src: SourceLocation::Path(source),
                        src_offset: 0,
                        dst: PathBuf::from("installed.bin"),
                        dst_offset: 0,
                        len: payload.len() as u64,
                    },
                )]),
                ..RepairExecutionContext::default()
            },
        )
        .unwrap();

        let mut read = vec![0u8; payload.len()];
        assert_eq!(
            crate::verify::FileAccess::read_file_range_into(&access, &file_id, 0, &mut read)
                .unwrap(),
            payload.len()
        );
        assert_eq!(read, payload);
        assert_eq!(
            fs::read(staging.path().join(access.staged_name(&file_id).unwrap())).unwrap(),
            payload
        );
        assert_eq!(access.staged_writers.lock().unwrap().len(), 1);
    }

    #[test]
    fn whole_file_copy_rejects_same_size_source_change_and_cleans_staging() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.bin");
        let expected = b"whole-file";
        fs::write(&source, expected).unwrap();
        let file_id = FileId::from_bytes([0x42; 16]);
        let block = validated_source_block(file_id, &source, expected);
        let file = SourceFileEntry {
            file_id,
            par2_name: "installed.bin".to_owned(),
            safe_path: dir.path().join("installed.bin"),
            safe_name: "installed.bin".to_owned(),
            length: expected.len() as u64,
            hash_full: checksum::md5(expected),
            hash_16k: checksum::md5(expected),
            recoverable: true,
            first_block: 0,
            expected_block_count: 1,
            block_count: 1,
            target_exists: false,
            complete_location: None,
            non_canonical_complete_source_count: 0,
        };
        rewrite_same_size_and_restore_mtime(&source, b"changed!!!");
        let staging = staging_with_target(dir.path(), ".weaver-par2-repair-whole");
        let staging_path = staging.path().to_path_buf();

        let error = copy_complete_file_validated(
            &file,
            &[block],
            expected.len() as u64,
            &SourceLocation::Path(source),
            None,
            &staging,
            Path::new("installed.bin"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(staging);
        assert!(!staging_path.exists());
        assert!(!file.safe_path.exists());
    }

    /// Staging from a virtual source writes the served bytes and validates
    /// them, opening nothing on disk but the destination.
    #[test]
    fn whole_file_copy_stages_a_virtual_source_without_a_path() {
        let dir = tempdir().unwrap();
        let expected = b"virtual-whole-file-payload!!";
        let file_id = FileId::from_bytes([0x71; 16]);
        let mut memory = crate::verify::MemoryFileAccess::new();
        memory.add_file(file_id, expected.to_vec());
        let source = SourceLocation::Access(file_id);
        let mut blocks = Vec::new();
        for (index, chunk) in expected.chunks(8).enumerate() {
            let mut state = SliceChecksumState::new();
            state.update(chunk);
            let (crc32, md5) = state.finalize(Some(8));
            blocks.push(SourceBlock {
                global_index: index,
                file_id,
                local_index: index as u32,
                expected_len: chunk.len() as u64,
                checksum: SliceChecksum { crc32, md5 },
                location: Some(BlockLocation {
                    source: source.clone(),
                    offset: index as u64 * 8,
                    len: chunk.len() as u64,
                    kind: BlockLocationKind::Canonical,
                }),
            });
        }
        let file = SourceFileEntry {
            file_id,
            par2_name: "installed.bin".to_owned(),
            safe_path: dir.path().join("installed.bin"),
            safe_name: "installed.bin".to_owned(),
            length: expected.len() as u64,
            hash_full: checksum::md5(expected),
            hash_16k: checksum::md5(expected),
            recoverable: true,
            first_block: 0,
            expected_block_count: blocks.len(),
            block_count: blocks.len(),
            target_exists: false,
            complete_location: None,
            non_canonical_complete_source_count: 0,
        };
        let staging = staging_with_target(dir.path(), ".weaver-par2-repair-virtual");

        copy_complete_file_validated(
            &file,
            &blocks,
            8,
            &source,
            Some(&memory),
            &staging,
            Path::new("installed.bin"),
        )
        .unwrap();

        assert_eq!(
            fs::read(staging.path().join("installed.bin")).unwrap(),
            expected
        );
        // Nothing was created at the file's own path: only the read side is
        // virtual, and the write side went where it was told.
        assert!(!file.safe_path.exists());
    }

    /// A virtual source serving the wrong bytes is refused exactly as a
    /// changed file is, and names the file identity rather than a path.
    #[test]
    fn intact_block_copy_rejects_a_virtual_source_serving_wrong_bytes() {
        let dir = tempdir().unwrap();
        let expected = b"block";
        let file_id = FileId::from_bytes([0x72; 16]);
        let mut state = SliceChecksumState::new();
        state.update(expected);
        let (crc32, md5) = state.finalize(Some(expected.len() as u64));
        let block = SourceBlock {
            global_index: 0,
            file_id,
            local_index: 0,
            expected_len: expected.len() as u64,
            checksum: SliceChecksum { crc32, md5 },
            location: None,
        };
        let mut memory = crate::verify::MemoryFileAccess::new();
        memory.add_file(file_id, b"wrong".to_vec());
        let staging = staging_with_target(dir.path(), ".weaver-par2-repair-virtual-block");
        let range = BlockCopyRange {
            src: SourceLocation::Access(file_id),
            src_offset: 0,
            dst: PathBuf::from("installed.bin"),
            dst_offset: 0,
            len: expected.len() as u64,
        };

        let error = copy_block_range_validated(
            &block,
            expected.len() as u64,
            &range,
            Some(&memory),
            &staging,
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("virtual source changed"));
    }

    /// Without a handle there is nothing to read a virtual source from, and
    /// the refusal must not degrade into a filesystem lookup.
    #[test]
    fn virtual_source_without_a_handle_is_refused_not_resolved() {
        let dir = tempdir().unwrap();
        let file_id = FileId::from_bytes([0x73; 16]);
        let staging = staging_with_target(dir.path(), ".weaver-par2-repair-no-handle");
        let range = BlockCopyRange {
            src: SourceLocation::Access(file_id),
            src_offset: 0,
            dst: PathBuf::from("installed.bin"),
            dst_offset: 0,
            len: 4,
        };
        let block = SourceBlock {
            global_index: 0,
            file_id,
            local_index: 0,
            expected_len: 4,
            checksum: SliceChecksum {
                crc32: 0,
                md5: [0; 16],
            },
            location: None,
        };

        let error = copy_block_range_validated(&block, 4, &range, None, &staging).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("virtual source changed"));
    }

    #[test]
    fn intact_block_copy_rejects_same_size_source_change_and_cleans_staging() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source.bin");
        let expected = b"block";
        fs::write(&source, expected).unwrap();
        let file_id = FileId::from_bytes([0x43; 16]);
        let block = validated_source_block(file_id, &source, expected);
        rewrite_same_size_and_restore_mtime(&source, b"wrong");
        let staging = staging_with_target(dir.path(), ".weaver-par2-repair-block");
        let staging_path = staging.path().to_path_buf();
        let range = BlockCopyRange {
            src: SourceLocation::Path(source),
            src_offset: 0,
            dst: PathBuf::from("installed.bin"),
            dst_offset: 0,
            len: expected.len() as u64,
        };

        let error =
            copy_block_range_validated(&block, expected.len() as u64, &range, None, &staging)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(staging);
        assert!(!staging_path.exists());
        assert!(!dir.path().join("installed.bin").exists());
    }

    fn restore_carried_modified_time(carry: &ScanCarry, path: &Path) {
        let expected = carry
            .snapshot
            .iter()
            .find(|stat| stat.path == path)
            .expect("path is in carried stat snapshot");
        let Some(modified) = expected
            .state
            .as_ref()
            .and_then(FileStatFingerprint::modified)
        else {
            panic!("carried path exists as a regular file with a readable mtime");
        };
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        assert_eq!(
            stat_for_carry(path),
            *expected,
            "test must force the stat gate to accept stale carry"
        );
    }

    fn synthetic_set(files: &[(&str, &[u8])], slice_size: u64) -> Par2FileSet {
        let mut recovery_file_ids = Vec::new();
        let mut descriptions = HashMap::new();
        let mut slice_checksums = HashMap::new();

        for (index, (filename, bytes)) in files.iter().enumerate() {
            let mut raw_id = [0u8; 16];
            raw_id[12..].copy_from_slice(&((index as u32) + 1).to_be_bytes());
            let file_id = FileId::from_bytes(raw_id);
            recovery_file_ids.push(file_id);

            let hash_full = checksum::md5(bytes);
            let hash_16k = checksum::md5(&bytes[..bytes.len().min(16 * 1024)]);
            let mut checksums = Vec::new();
            for chunk in bytes.chunks(slice_size as usize) {
                let mut state = SliceChecksumState::new();
                state.update(chunk);
                let pad_to = ((chunk.len() as u64) < slice_size).then_some(slice_size);
                let (crc32, md5) = state.finalize(pad_to);
                checksums.push(SliceChecksum { crc32, md5 });
            }

            descriptions.insert(
                file_id,
                crate::par2_set::FileDescription {
                    file_id,
                    hash_full,
                    hash_16k,
                    length: bytes.len() as u64,
                    par2_name: (*filename).to_string(),
                    filename: (*filename).to_string(),
                },
            );
            slice_checksums.insert(file_id, checksums);
        }

        Par2FileSet {
            recovery_set_id: RecoverySetId::from_bytes([7; 16]),
            slice_size,
            recovery_file_ids,
            non_recovery_file_ids: Vec::new(),
            files: descriptions,
            slice_checksums,
            recovery_slices: BTreeMap::new(),
            creator: None,
            unicode_names: Default::default(),
            extension: Default::default(),
        }
    }

    fn write_synthetic_par2_file(
        dir: &Path,
        name: &str,
        files: &[(&str, &[u8])],
        slice_size: u64,
    ) -> PathBuf {
        let file_ids: Vec<FileId> = (0..files.len())
            .map(|index| {
                let mut raw_id = [0u8; 16];
                raw_id[12..].copy_from_slice(&((index as u32) + 1).to_be_bytes());
                FileId::from_bytes(raw_id)
            })
            .collect();

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&(files.len() as u32).to_le_bytes());
        for file_id in &file_ids {
            main_body.extend_from_slice(file_id.as_bytes());
        }
        let recovery_set_id = checksum::md5(&main_body);

        let mut stream = make_full_packet(
            crate::packet::header::TYPE_MAIN,
            &main_body,
            recovery_set_id,
        );
        for ((filename, bytes), file_id) in files.iter().zip(file_ids.iter()) {
            let mut fd_body = Vec::new();
            fd_body.extend_from_slice(file_id.as_bytes());
            fd_body.extend_from_slice(&checksum::md5(bytes));
            fd_body.extend_from_slice(&checksum::md5(&bytes[..bytes.len().min(16 * 1024)]));
            fd_body.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            fd_body.extend_from_slice(filename.as_bytes());
            while fd_body.len() % 4 != 0 {
                fd_body.push(0);
            }
            stream.extend_from_slice(&make_full_packet(
                crate::packet::header::TYPE_FILE_DESC,
                &fd_body,
                recovery_set_id,
            ));

            let mut ifsc_body = Vec::new();
            ifsc_body.extend_from_slice(file_id.as_bytes());
            for chunk in bytes.chunks(slice_size as usize) {
                let mut state = SliceChecksumState::new();
                state.update(chunk);
                let pad_to = ((chunk.len() as u64) < slice_size).then_some(slice_size);
                let (crc32, md5) = state.finalize(pad_to);
                ifsc_body.extend_from_slice(&md5);
                ifsc_body.extend_from_slice(&crc32.to_le_bytes());
            }
            stream.extend_from_slice(&make_full_packet(
                crate::packet::header::TYPE_IFSC,
                &ifsc_body,
                recovery_set_id,
            ));
        }

        let path = dir.join(name);
        fs::write(&path, stream).unwrap();
        path
    }

    fn make_full_packet(packet_type: &[u8; 16], body: &[u8], recovery_set_id: [u8; 16]) -> Vec<u8> {
        let length = (crate::packet::header::HEADER_SIZE + body.len()) as u64;
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&recovery_set_id);
        hash_input.extend_from_slice(packet_type);
        hash_input.extend_from_slice(body);
        let packet_hash = checksum::md5(&hash_input);

        let mut data = Vec::new();
        data.extend_from_slice(crate::packet::header::MAGIC);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&packet_hash);
        data.extend_from_slice(&recovery_set_id);
        data.extend_from_slice(packet_type);
        data.extend_from_slice(body);
        data
    }

    #[test]
    fn par2_base_name_strips_volume_suffix() {
        assert_eq!(
            par2_base_name(Path::new("movie.vol000+001.par2")).as_deref(),
            Some("movie")
        );
        assert_eq!(
            par2_base_name(Path::new("movie.vol000-001.PAR2")).as_deref(),
            Some("movie")
        );
        assert_eq!(
            par2_base_name(Path::new("movie.extra.par2")).as_deref(),
            Some("movie.extra")
        );
    }

    #[test]
    fn discover_adjacent_par2_files_uses_set_stem_sibling_scope() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("nested");
        fs::create_dir(&nested).unwrap();

        let main = dir.path().join("movie.par2");
        let sibling_recovery = dir.path().join("movie.vol000+001.par2");
        let sibling_upper = dir.path().join("movie.vol001+001.PAR2");
        let sibling_mixed_extension = dir.path().join("movie.vol002+001.Par2");
        let sibling_main_upper = dir.path().join("movie.PAR2");
        let unrelated = dir.path().join("other.vol000+001.par2");
        let nested_recovery = nested.join("movie.vol002+001.par2");

        for path in [
            &main,
            &sibling_recovery,
            &sibling_upper,
            &sibling_mixed_extension,
            &sibling_main_upper,
            &unrelated,
            &nested_recovery,
        ] {
            fs::write(path, b"not parsed in this test").unwrap();
        }

        let discovered = discover_adjacent_par2_files(std::slice::from_ref(&main)).unwrap();

        assert_eq!(discovered, vec![sibling_recovery, sibling_upper]);
    }

    #[test]
    fn discover_source_primary_par2_file_uses_set_stem() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("movie.mkv");
        let volume_only = dir.path().join("movie.mkv.vol000+001.par2");
        fs::write(&source, b"source").unwrap();
        fs::write(&volume_only, b"volume").unwrap();

        assert_eq!(discover_source_primary_par2_file(&source).unwrap(), None);

        let lower_primary = dir.path().join("movie.mkv.par2");
        let upper_primary = dir.path().join("movie.mkv.PAR2");
        fs::write(&upper_primary, b"primary").unwrap();
        let expected_upper_only = if lower_primary.is_file() {
            lower_primary.clone()
        } else {
            upper_primary
        };
        assert_eq!(
            discover_source_primary_par2_file(&source).unwrap(),
            Some(expected_upper_only)
        );

        fs::write(&lower_primary, b"primary").unwrap();
        assert_eq!(
            discover_source_primary_par2_file(&source).unwrap(),
            Some(lower_primary)
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_adjacent_par2_files_skips_unreadable_sibling_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let main = dir.path().join("movie.par2");
        fs::write(&main, b"not parsed in this test").unwrap();

        let original_perms = fs::metadata(dir.path()).unwrap().permissions();
        let mut closed_perms = original_perms.clone();
        closed_perms.set_mode(0o0);
        fs::set_permissions(dir.path(), closed_perms).unwrap();

        let discovered = discover_adjacent_par2_files(std::slice::from_ref(&main));

        fs::set_permissions(dir.path(), original_perms).unwrap();

        assert_eq!(discovered.unwrap(), Vec::<PathBuf>::new());
    }

    #[test]
    fn load_inventory_ignores_unusable_par2_marker_extra_paths() {
        let dir = tempdir().unwrap();
        let mut main_body = Vec::new();
        main_body.extend_from_slice(&4u64.to_le_bytes());
        main_body.extend_from_slice(&0u32.to_le_bytes());
        let rsid = checksum::md5(&main_body);
        let main_path = dir.path().join("target.par2");
        fs::write(
            &main_path,
            make_full_packet(crate::packet::header::TYPE_MAIN, &main_body, rsid),
        )
        .unwrap();

        let junk_marker_path = dir.path().join("junk.par2.bak");
        fs::write(&junk_marker_path, b"not a PAR2 packet stream").unwrap();

        let mut options =
            Par2RepairerOptions::new(dir.path().to_path_buf(), vec![main_path.clone()]);
        options
            .extra_paths
            .push(dir.path().join("missing.par2.bak"));
        options.extra_paths.push(junk_marker_path);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();

        assert_eq!(inventory.set.recovery_block_count(), 0);
        assert_eq!(inventory.diagnostics.corrupt_packets, 0);
        assert_eq!(inventory.purge_paths, vec![main_path]);
    }

    #[test]
    fn load_inventory_remembers_optional_adjacent_par2_files_for_purge() {
        let dir = tempdir().unwrap();
        let mut main_body = Vec::new();
        main_body.extend_from_slice(&4u64.to_le_bytes());
        main_body.extend_from_slice(&0u32.to_le_bytes());
        let rsid = checksum::md5(&main_body);
        let main_path = dir.path().join("target.par2");
        let corrupt_adjacent = dir.path().join("target.vol000+001.par2");
        fs::write(
            &main_path,
            make_full_packet(crate::packet::header::TYPE_MAIN, &main_body, rsid),
        )
        .unwrap();
        fs::write(&corrupt_adjacent, b"not a PAR2 packet stream").unwrap();

        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), vec![main_path.clone()]);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();

        assert_eq!(inventory.diagnostics.corrupt_packets, 0);
        assert_eq!(inventory.purge_paths, vec![main_path, corrupt_adjacent]);
    }

    #[test]
    fn load_inventory_prefers_adjacent_recovery_over_duplicate_marker_extra() {
        let dir = tempdir().unwrap();
        let mut main_body = Vec::new();
        main_body.extend_from_slice(&4u64.to_le_bytes());
        main_body.extend_from_slice(&0u32.to_le_bytes());
        let rsid = checksum::md5(&main_body);

        let main_path = dir.path().join("target.par2");
        fs::write(
            &main_path,
            make_full_packet(crate::packet::header::TYPE_MAIN, &main_body, rsid),
        )
        .unwrap();

        let mut sibling_recovery_body = Vec::new();
        sibling_recovery_body.extend_from_slice(&0u32.to_le_bytes());
        sibling_recovery_body.extend_from_slice(&[0x11; 4]);
        fs::write(
            dir.path().join("target.vol000+001.par2"),
            make_full_packet(
                crate::packet::header::TYPE_RECOVERY,
                &sibling_recovery_body,
                rsid,
            ),
        )
        .unwrap();

        let mut extra_recovery_body = Vec::new();
        extra_recovery_body.extend_from_slice(&0u32.to_le_bytes());
        extra_recovery_body.extend_from_slice(&[0x22; 4]);
        let extra_path = dir.path().join("target.par2.bak");
        fs::write(
            &extra_path,
            make_full_packet(
                crate::packet::header::TYPE_RECOVERY,
                &extra_recovery_body,
                rsid,
            ),
        )
        .unwrap();

        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), vec![main_path]);
        options.extra_paths.push(extra_path);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();

        let recovery = inventory.set.recovery_slices.get(&0).unwrap();
        assert_eq!(recovery.data.to_vec().unwrap(), vec![0x11; 4]);
    }

    #[test]
    fn load_inventory_reads_par2_marker_extra_paths_as_packets() {
        let dir = tempdir().unwrap();
        let file_id = FileId::from_bytes([1; 16]);
        let file_data = b"abcd";
        let slice_size = 4u64;

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&1u32.to_le_bytes());
        main_body.extend_from_slice(file_id.as_bytes());
        let rsid = checksum::md5(&main_body);

        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(file_id.as_bytes());
        fd_body.extend_from_slice(&checksum::md5(file_data));
        fd_body.extend_from_slice(&checksum::md5(file_data));
        fd_body.extend_from_slice(&(file_data.len() as u64).to_le_bytes());
        fd_body.extend_from_slice(b"target.bin");
        while fd_body.len() % 4 != 0 {
            fd_body.push(0);
        }

        let mut slice_state = SliceChecksumState::new();
        slice_state.update(file_data);
        let (crc32, md5) = slice_state.finalize(None);
        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(file_id.as_bytes());
        ifsc_body.extend_from_slice(&md5);
        ifsc_body.extend_from_slice(&crc32.to_le_bytes());

        let mut main_stream = Vec::new();
        main_stream.extend_from_slice(&make_full_packet(
            crate::packet::header::TYPE_MAIN,
            &main_body,
            rsid,
        ));
        main_stream.extend_from_slice(&make_full_packet(
            crate::packet::header::TYPE_FILE_DESC,
            &fd_body,
            rsid,
        ));
        main_stream.extend_from_slice(&make_full_packet(
            crate::packet::header::TYPE_IFSC,
            &ifsc_body,
            rsid,
        ));

        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes());
        recovery_body.extend_from_slice(&[0xAB; 4]);
        let mut recovery_stream = Vec::new();
        recovery_stream.extend_from_slice(&make_full_packet(
            crate::packet::header::TYPE_MAIN,
            &main_body,
            rsid,
        ));
        recovery_stream.extend_from_slice(&make_full_packet(
            crate::packet::header::TYPE_RECOVERY,
            &recovery_body,
            rsid,
        ));

        let main_path = dir.path().join("target.par2");
        let extra_recovery_path = dir.path().join("target.par2.bak");
        fs::write(&main_path, main_stream).unwrap();
        fs::write(&extra_recovery_path, recovery_stream).unwrap();

        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), vec![main_path]);
        options.extra_paths.push(extra_recovery_path);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();

        assert_eq!(inventory.set.recovery_block_count(), 1);
        assert!(inventory.set.recovery_slices.contains_key(&0));
    }

    #[test]
    fn unique_backup_path_uses_numbered_suffixes() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target.bin");
        fs::write(&target, b"target").unwrap();
        let root = RepairRoot::open(dir.path()).unwrap();

        assert_eq!(
            unique_backup_path(&root, &target).unwrap(),
            dir.path().join("target.bin.1")
        );
        fs::write(dir.path().join("target.bin.1"), b"first backup").unwrap();
        fs::write(dir.path().join("target.bin.2"), b"second backup").unwrap();

        assert_eq!(
            unique_backup_path(&root, &target).unwrap(),
            dir.path().join("target.bin.3")
        );
    }

    #[test]
    fn block_copy_ranges_coalesce_contiguous_runs() {
        let src = PathBuf::from("source.bin");
        let other_src = PathBuf::from("other-source.bin");
        let dst = PathBuf::from("target.bin");
        let other_dst = PathBuf::from("other-target.bin");
        let mut ranges = Vec::new();

        push_block_copy_range(
            &mut ranges,
            BlockCopyRange {
                src: SourceLocation::Path(src.clone()),
                src_offset: 0,
                dst: dst.clone(),
                dst_offset: 0,
                len: 1024,
            },
        );
        push_block_copy_range(
            &mut ranges,
            BlockCopyRange {
                src: SourceLocation::Path(src.clone()),
                src_offset: 1024,
                dst: dst.clone(),
                dst_offset: 1024,
                len: 1024,
            },
        );
        push_block_copy_range(
            &mut ranges,
            BlockCopyRange {
                src: SourceLocation::Path(src.clone()),
                src_offset: 4096,
                dst: dst.clone(),
                dst_offset: 4096,
                len: 1024,
            },
        );
        push_block_copy_range(
            &mut ranges,
            BlockCopyRange {
                src: SourceLocation::Path(other_src),
                src_offset: 5120,
                dst: dst.clone(),
                dst_offset: 5120,
                len: 1024,
            },
        );
        push_block_copy_range(
            &mut ranges,
            BlockCopyRange {
                src: SourceLocation::Path(src),
                src_offset: 6144,
                dst: other_dst,
                dst_offset: 6144,
                len: 1024,
            },
        );

        assert_eq!(ranges.len(), 4);
        assert_eq!(ranges[0].src_offset, 0);
        assert_eq!(ranges[0].dst_offset, 0);
        assert_eq!(ranges[0].len, 2048);
        assert_eq!(ranges[1].src_offset, 4096);
        assert_eq!(ranges[1].len, 1024);
    }

    #[test]
    fn copy_range_preserves_small_range_from_large_source() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("source.bin");
        let staging = staging_with_target(dir.path(), "staging");
        let dst = staging.path().join("installed.bin");
        let payload = b"small range from a sparse large source";
        let source_offset = 4096u64;
        let dest_offset = 128u64;

        let mut source = File::create(&src).unwrap();
        source.set_len(64 * 1024 * 1024 + 4096).unwrap();
        source.seek(SeekFrom::Start(source_offset)).unwrap();
        source.write_all(payload).unwrap();
        drop(source);

        let dest = fs::OpenOptions::new().write(true).open(&dst).unwrap();
        dest.set_len(1024).unwrap();
        drop(dest);

        copy_range(
            &staging,
            &src,
            source_offset,
            Path::new("installed.bin"),
            dest_offset,
            payload.len() as u64,
        )
        .unwrap();

        let bytes = fs::read(&dst).unwrap();
        assert_eq!(
            &bytes[..dest_offset as usize],
            vec![0u8; dest_offset as usize]
        );
        assert_eq!(
            &bytes[dest_offset as usize..dest_offset as usize + payload.len()],
            payload
        );
        assert_eq!(fs::metadata(&src).unwrap().len(), 64 * 1024 * 1024 + 4096);
    }

    #[test]
    fn preview_survives_tiny_memory_limit_via_matrix_budget_floor() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let mut set = synthetic_set(&[("data.bin", &file_data)], slice_size);
        for exponent in 0..2u32 {
            set.recovery_slices.insert(
                exponent,
                crate::par2_set::RecoverySlice {
                    exponent,
                    data: vec![0u8; slice_size as usize].into(),
                },
            );
        }

        let mut damaged = file_data.clone();
        damaged[..64].fill(0);
        damaged[64..128].fill(0);
        fs::write(dir.path().join("data.bin"), damaged).unwrap();

        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.file_set = Some(set);
        options.repair = false;
        options.memory_limit = Some(8);

        // The decode matrix no longer competes with the slice-buffer budget,
        // so a tiny configured limit still previews as repairable.
        let outcome = Par2Repairer::new(options).verify_or_repair().unwrap();
        assert_eq!(outcome.status, Par2RepairStatus::RepairPossible);
    }

    #[test]
    fn preview_reports_resource_limited_for_sets_over_total_slice_cap() {
        let dir = tempdir().unwrap();
        let slice_size = 4u64;
        // Two files of 20000 slices each: 40000 total, over the 32768 cap.
        let file_a = vec![0xA5u8; 80_000];
        let file_b = vec![0x5Au8; 80_000];
        let mut set = synthetic_set(&[("a.bin", &file_a), ("b.bin", &file_b)], slice_size);
        for exponent in 0..40_000u32 {
            set.recovery_slices.insert(
                exponent,
                crate::par2_set::RecoverySlice {
                    exponent,
                    data: vec![0u8; slice_size as usize].into(),
                },
            );
        }

        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.file_set = Some(set);
        options.repair = false;

        let outcome = Par2Repairer::new(options).verify_or_repair().unwrap();
        assert_eq!(outcome.status, Par2RepairStatus::ResourceLimited);
        assert!(matches!(
            outcome.verification.repairable,
            Repairability::ResourceLimited { .. }
        ));
    }

    #[cfg(feature = "slow-tests")]
    fn crate_fixture_dir(name: &str) -> PathBuf {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let crate_fixture = manifest_dir.join("tests/fixtures").join(name);
        if crate_fixture.is_dir() {
            return crate_fixture;
        }

        panic!(
            "missing slow-test fixture {name}; looked in {}",
            crate_fixture.display()
        );
    }

    #[cfg(feature = "slow-tests")]
    fn copy_dir_contents(src: &Path, dst: &Path) {
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                fs::create_dir_all(&dst_path).unwrap();
                copy_dir_contents(&src_path, &dst_path);
            } else {
                fs::copy(&src_path, &dst_path).unwrap();
            }
        }
    }

    #[cfg(feature = "slow-tests")]
    fn copy_fixture_dir(name: &str) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        copy_dir_contents(&crate_fixture_dir(name), dir.path());
        dir
    }

    #[cfg(feature = "slow-tests")]
    fn collect_paths(dir: &Path, prefix: &str, extension: &str) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| {
                path.extension() == Some(OsStr::new(extension))
                    && path
                        .file_name()
                        .and_then(OsStr::to_str)
                        .is_some_and(|name| name.starts_with(prefix))
            })
            .collect();
        paths.sort();
        paths
    }

    #[test]
    fn rolling_crc_matches_direct_crc() {
        let data: Vec<u8> = (0..4096u32).map(|value| (value % 251) as u8).collect();
        let window = 257usize;
        let table = generate_window_table(window as u64);
        let mut crc = checksum::crc32(&data[..window]);
        for offset in 0..=data.len() - window {
            assert_eq!(crc, checksum::crc32(&data[offset..offset + window]));
            if offset < data.len() - window {
                crc = crc_slide_char(crc, data[offset + window], data[offset], &table);
            }
        }
    }

    fn block_location_summary(blocks: &[SourceBlock]) -> BlockLocationSummary {
        blocks
            .iter()
            .map(|block| {
                block.location.as_ref().map(|location| {
                    (
                        location
                            .path()
                            .expect("scanned location is a path")
                            .to_path_buf(),
                        location.offset,
                        location.len,
                        location.kind,
                    )
                })
            })
            .collect()
    }

    type BlockLocationSummaryEntry = (PathBuf, u64, u64, BlockLocationKind);
    type BlockLocationSummary = Vec<Option<BlockLocationSummaryEntry>>;

    fn scan_with_mmap(
        state: &RepairState,
        path: &Path,
        kind: BlockLocationKind,
    ) -> BlockLocationSummary {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        scanner
            .scan_file_mmap(
                path,
                kind,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
            )
            .unwrap();
        block_location_summary(&blocks)
    }

    fn scan_with_mmap_stats(
        state: &RepairState,
        path: &Path,
        kind: BlockLocationKind,
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        let stats = scanner
            .scan_file_mmap(
                path,
                kind,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
            )
            .unwrap();
        (block_location_summary(&blocks), stats)
    }

    fn scan_with_ordered_canonical(
        state: &RepairState,
        path: &Path,
    ) -> (BlockLocationSummary, FileScanStats) {
        scan_with_ordered_canonical_options(
            state,
            path,
            ScanSkipOptions {
                skip_data: false,
                skip_leeway: ORDERED_SCAN_DEFAULT_SKIP_LEEWAY,
            },
        )
    }

    fn scan_with_ordered_canonical_options(
        state: &RepairState,
        path: &Path,
        scan_options: ScanSkipOptions,
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        let target = state
            .files
            .iter()
            .find(|file| file.safe_path == path)
            .unwrap();
        let stats = scanner
            .scan_file_ordered_canonical(
                path,
                BlockLocationKind::Canonical,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                target,
                &mut blocks,
                scan_options,
            )
            .unwrap();
        (block_location_summary(&blocks), stats)
    }

    /// Pre-locate `settled_locals` from "evidence", then run the ordered
    /// canonical scan with the skip policy either honouring them (`honour`) or
    /// ignoring them. Both arms start from the same located state, so the only
    /// difference between them is the policy.
    fn scan_with_settled_evidence(
        state: &RepairState,
        path: &Path,
        settled_locals: &[usize],
        honour: bool,
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        let target = state
            .files
            .iter()
            .find(|file| file.safe_path == path)
            .unwrap()
            .clone();
        let mut settled = vec![false; target.block_count];
        for &local in settled_locals {
            let block_index = target.first_block + local;
            blocks[block_index].location = Some(BlockLocation {
                source: SourceLocation::Path(path.to_path_buf()),
                offset: local as u64 * state.set.slice_size,
                len: blocks[block_index].expected_len,
                kind: BlockLocationKind::Canonical,
            });
            settled[local] = true;
        }
        if !honour {
            settled = vec![false; target.block_count];
        }
        let stats = scanner
            .scan_file_ordered_canonical_settled(
                path,
                BlockLocationKind::Canonical,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                &target,
                &mut blocks,
                ScanSkipOptions::disabled(),
                &settled,
            )
            .unwrap();
        (block_location_summary(&blocks), stats)
    }

    #[test]
    fn settled_byte_runs_coalesce_and_drop_ranges_past_the_file() {
        assert_eq!(settled_byte_runs(&[], 64, 384), Vec::new());
        assert_eq!(
            settled_byte_runs(&[true, true, false, true, false, true], 64, 384),
            vec![(0, 128), (192, 256), (320, 384)]
        );
        // A slice the set describes but the file on disk is too short to hold
        // is a discrepancy for the scan to find, never one to seek over.
        assert_eq!(
            settled_byte_runs(&[true, true, true], 64, 100),
            vec![(0, 64)]
        );
    }

    #[test]
    fn settled_byte_runs_keep_positions_past_four_gib() {
        let gib = 1u64 << 30;
        assert_eq!(
            settled_byte_runs(&[true; 5], gib, 5 * gib + 1),
            vec![(0, 5 * gib)]
        );
        assert_eq!(
            settled_byte_runs(&[false, false, false, false, true, true], gib, 6 * gib),
            vec![(4 * gib, 6 * gib)]
        );
        assert_eq!(
            settled_byte_runs(&[false, false, false, false, true, true], gib, 5 * gib),
            vec![(4 * gib, 5 * gib)]
        );
    }

    #[test]
    fn repair_state_refuses_a_slice_size_no_buffer_can_hold() {
        let dir = tempdir().unwrap();
        let mut set = synthetic_set(&[("a.bin", b"abcd")], 4);
        // A set built field by field skips the loader's check.
        set.slice_size = !3u64;
        assert!(matches!(
            RepairState::from_set(dir.path(), set),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn aligned_position_tracks_division_past_four_gib() {
        let slice = 4096u64;
        let start = (1u64 << 32) + 3 * slice + 7;
        let mut position = AlignedPosition::new(start, slice, 1 << 21);
        for step in 0..2 * slice {
            let offset = start + step;
            let expected = offset
                .is_multiple_of(slice)
                .then(|| usize::try_from(offset / slice).unwrap());
            assert_eq!(position.aligned_window(), expected, "offset {offset}");
            position.step(slice as usize);
        }
        let mut aligned = AlignedPosition::new(5 * (1u64 << 32), slice, 1 << 23);
        assert_eq!(aligned.aligned_window(), Some(5 << 20));
        aligned.jump_slice();
        assert_eq!(aligned.aligned_window(), Some((5 << 20) + 1));
        // A start past every window indexes none of them.
        assert_eq!(AlignedPosition::new(u64::MAX, slice, 10).window, 10);
    }

    /// A set whose one file is `hole_slices` zero slices followed by `tail`,
    /// described without reading the zeros.
    #[cfg(target_pointer_width = "32")]
    fn zero_prefixed_set(hole_slices: usize, tail: &[u8], slice_size: u64) -> Par2FileSet {
        let file_id = FileId::from_bytes([0x5a; 16]);
        let checksum_of = |chunk: &[u8]| {
            let mut state = SliceChecksumState::new();
            state.update(chunk);
            let pad_to = ((chunk.len() as u64) < slice_size).then_some(slice_size);
            let (crc32, md5) = state.finalize(pad_to);
            SliceChecksum { crc32, md5 }
        };
        let zero = checksum_of(&vec![0u8; slice_size as usize]);
        let mut checksums = vec![zero; hole_slices];
        checksums.extend(tail.chunks(slice_size as usize).map(checksum_of));
        let length = hole_slices as u64 * slice_size + tail.len() as u64;
        Par2FileSet {
            recovery_set_id: RecoverySetId::from_bytes([7; 16]),
            slice_size,
            recovery_file_ids: vec![file_id],
            non_recovery_file_ids: Vec::new(),
            files: HashMap::from([(
                file_id,
                crate::par2_set::FileDescription {
                    file_id,
                    // The block scan reads no whole-file hash.
                    hash_full: [0; 16],
                    hash_16k: [0; 16],
                    length,
                    par2_name: "target.bin".to_string(),
                    filename: "target.bin".to_string(),
                },
            )]),
            slice_checksums: HashMap::from([(file_id, checksums)]),
            recovery_slices: BTreeMap::new(),
            creator: None,
            unicode_names: Default::default(),
            extension: Default::default(),
        }
    }

    /// A file of 4 GiB and more scans at its true length on a 32-bit target:
    /// slices written past the 4 GiB mark are found where they lie.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn ordered_scan_finds_slices_past_four_gib_at_their_true_offsets() {
        let dir = tempdir().unwrap();
        let slice_size = 1024 * 1024usize;
        let hole_slices = 4096usize;
        let hole = hole_slices as u64 * slice_size as u64;
        let tail = distinct_slices(4, slice_size);
        let path = dir.path().join("target.bin");
        let file = File::create(&path).unwrap();
        file.set_len(hole + tail.len() as u64).unwrap();
        write_all_file_at(&file, &tail, hole).unwrap();
        drop(file);
        let set = zero_prefixed_set(hole_slices, &tail, slice_size as u64);
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let settled: Vec<usize> = (0..hole_slices).collect();

        let (summary, stats) = scan_with_settled_evidence(&state, &path, &settled, true);

        for index in 0..4 {
            let offset = hole + (index * slice_size) as u64;
            assert_eq!(
                summary[hole_slices + index],
                Some((
                    path.clone(),
                    offset,
                    slice_size as u64,
                    BlockLocationKind::Canonical
                )),
                "slice {index} past the 4 GiB mark"
            );
        }
        assert_eq!(stats.bytes_scanned, hole + tail.len() as u64);
        assert_eq!(stats.bytes_skipped_by_evidence, hole);
    }

    #[test]
    fn evidence_skip_leaves_the_ordered_scan_locations_unchanged() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let mut target = Vec::new();
        for block in 0..8u8 {
            target.extend(
                (0..slice_size as usize)
                    .map(|index| block.wrapping_mul(37).wrapping_add(index as u8)),
            );
        }
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[3 * slice_size as usize..4 * slice_size as usize].fill(0xEE);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let settled_locals = [0usize, 1, 2, 4, 5, 6, 7];
        let (read_in_full, full_stats) =
            scan_with_settled_evidence(&state, &candidate, &settled_locals, false);
        let (with_skips, skip_stats) =
            scan_with_settled_evidence(&state, &candidate, &settled_locals, true);

        assert_eq!(with_skips, read_in_full, "the skip must not move a block");
        assert_eq!(full_stats.slices_settled_by_evidence, 0);
        assert_eq!(full_stats.bytes_skipped_by_evidence, 0);
        assert_eq!(skip_stats.slices_settled_by_evidence, 7);
        assert!(
            skip_stats.bytes_skipped_by_evidence > 0,
            "a honoured skip must show up as bytes not read"
        );
        assert!(
            skip_stats.bytes_skipped_by_evidence < target.len() as u64,
            "the damaged slice still has to be read"
        );
        assert!(skip_stats.windows_stepped < full_stats.windows_stepped);
    }

    #[test]
    fn an_entirely_settled_file_is_not_walked_at_all() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let target: Vec<u8> = (0..4 * slice_size as usize).map(|i| i as u8).collect();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (_, stats) = scan_with_settled_evidence(&state, &candidate, &[0, 1, 2, 3], true);

        assert_eq!(stats.slices_settled_by_evidence, 4);
        assert_eq!(stats.bytes_skipped_by_evidence, target.len() as u64);
        assert_eq!(stats.windows_stepped, 0);
    }

    #[test]
    fn a_settled_slice_with_no_recorded_location_is_never_skipped() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let target: Vec<u8> = (0..4 * slice_size as usize).map(|i| i as u8).collect();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let file = state.files.first().unwrap();
        let fingerprint = stat_fingerprint(&candidate).unwrap();

        let mut trust = EvidenceScanTrust::default();
        for local in 0..4u32 {
            trust.record(file.file_id, &candidate, local, fingerprint.clone());
        }

        // Nothing is located yet, so nothing may be skipped: a skip is only
        // ever permitted over a block the state already holds.
        let blocks = ScanBlockState::new(&state.blocks);
        let settled = evidence_settled_slices(&trust, file, &candidate, &blocks, slice_size);
        assert!(settled.iter().all(|set| !*set));

        // With the locations in place the same plan settles every slice.
        let mut located = state.blocks.clone();
        for local in 0..4usize {
            located[file.first_block + local].location = Some(BlockLocation {
                source: SourceLocation::Path(candidate.clone()),
                offset: local as u64 * slice_size,
                len: slice_size,
                kind: BlockLocationKind::Canonical,
            });
        }
        let blocks = ScanBlockState::new(&located);
        let settled = evidence_settled_slices(&trust, file, &candidate, &blocks, slice_size);
        assert_eq!(settled, vec![true; 4]);

        // A stat the file no longer matches refuses every one of them, with no
        // error: the file is simply read in full.
        bump_modified_time(&candidate);
        let settled = evidence_settled_slices(&trust, file, &candidate, &blocks, slice_size);
        assert!(settled.iter().all(|set| !*set));
    }

    #[test]
    fn a_trust_plan_naming_two_paths_for_one_file_settles_nothing() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let target: Vec<u8> = (0..2 * slice_size as usize).map(|i| i as u8).collect();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let decoy = dir.path().join("elsewhere.bin");
        fs::write(&candidate, &target).unwrap();
        fs::write(&decoy, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let file = state.files.first().unwrap();
        let fingerprint = stat_fingerprint(&candidate).unwrap();

        // The conflict latches: a verdict for the canonical path arriving
        // after the decoy must not revive the entry, whichever order the map
        // hands them over in.
        for order in [[&candidate, &decoy], [&decoy, &candidate]] {
            let mut trust = EvidenceScanTrust::default();
            trust.record(file.file_id, order[0], 0, fingerprint.clone());
            trust.record(file.file_id, order[1], 1, fingerprint.clone());
            trust.record(file.file_id, order[0], 2, fingerprint.clone());

            let blocks = ScanBlockState::new(&state.blocks);
            assert!(
                evidence_settled_slices(&trust, file, &candidate, &blocks, slice_size)
                    .iter()
                    .all(|set| !*set)
            );
        }
    }

    fn scan_with_buffered(
        state: &RepairState,
        path: &Path,
        kind: BlockLocationKind,
        read_target: usize,
    ) -> Vec<Option<(PathBuf, u64, u64, BlockLocationKind)>> {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        scanner
            .scan_file_buffered_with_target(
                path,
                kind,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
                read_target,
            )
            .unwrap();
        block_location_summary(&blocks)
    }

    fn scan_with_buffered_options(
        state: &RepairState,
        path: &Path,
        kind: BlockLocationKind,
        read_target: usize,
        scan_options: ScanSkipOptions,
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        let stats = scanner
            .scan_file_buffered_with_target_options(
                path,
                kind,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                &mut blocks,
                read_target,
                scan_options,
            )
            .unwrap();
        (block_location_summary(&blocks), stats)
    }

    #[test]
    fn buffered_scan_matches_mmap_for_intact_full_blocks() {
        let dir = tempdir().unwrap();
        let target: Vec<u8> = (0..256u32).map(|value| (value % 251) as u8).collect();
        let set = synthetic_set(&[("target.bin", &target)], 64);
        let candidate = dir.path().join("candidate.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let mmap = scan_with_mmap(&state, &candidate, BlockLocationKind::Extra);
        let buffered = scan_with_buffered(&state, &candidate, BlockLocationKind::Extra, 96);

        assert_eq!(buffered, mmap);
    }

    #[test]
    fn buffered_scan_matches_mmap_for_damaged_partial_matches() {
        let dir = tempdir().unwrap();
        let target = b"aaaabbbbccccdddd".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 4);
        let candidate = dir.path().join("partial.bin");
        fs::write(&candidate, b"xxxxbbbbzzzzdddd").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let mmap = scan_with_mmap(&state, &candidate, BlockLocationKind::Extra);
        let buffered = scan_with_buffered(&state, &candidate, BlockLocationKind::Extra, 7);

        assert_eq!(buffered, mmap);
    }

    #[test]
    fn ordered_canonical_scan_matches_generic_locations_for_shifted_damage() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let mut target = Vec::new();
        let mut blocks = Vec::new();
        for block in 0..6u8 {
            let bytes = (0..slice_size as usize)
                .map(|index| block.wrapping_mul(37).wrapping_add(index as u8))
                .collect::<Vec<_>>();
            target.extend_from_slice(&bytes);
            blocks.push(bytes);
        }
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = Vec::new();
        damaged.extend_from_slice(&blocks[0]);
        damaged.extend_from_slice(&blocks[1]);
        damaged.extend_from_slice(&blocks[3]);
        damaged.extend_from_slice(&blocks[4]);
        damaged.extend_from_slice(&blocks[5]);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (generic_locations, generic_stats) =
            scan_with_mmap_stats(&state, &candidate, BlockLocationKind::Canonical);
        let (ordered_locations, ordered_stats) = scan_with_ordered_canonical(&state, &candidate);

        assert_eq!(ordered_locations, generic_locations);
        assert!(ordered_stats.jumps_taken >= 3);
        assert!(ordered_stats.windows_stepped < generic_stats.windows_stepped);
    }

    #[test]
    fn ordered_canonical_scan_preserves_mixed_block_harvesting() {
        let dir = tempdir().unwrap();
        let alpha = b"aaaabbbbccccdddd".to_vec();
        let beta = b"1111222233334444".to_vec();
        let set = synthetic_set(&[("alpha.bin", &alpha), ("beta.bin", &beta)], 4);
        let candidate = dir.path().join("alpha.bin");
        fs::write(&candidate, b"aaaa2222ccccxxxx").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (generic_locations, _) =
            scan_with_mmap_stats(&state, &candidate, BlockLocationKind::Canonical);
        let (ordered_locations, ordered_stats) = scan_with_ordered_canonical(&state, &candidate);

        assert_eq!(ordered_locations, generic_locations);
        assert_eq!(
            ordered_locations[5],
            Some((candidate.clone(), 4, 4, BlockLocationKind::Canonical))
        );
        assert!(ordered_stats.jumps_taken >= 1);
    }

    #[test]
    fn ordered_canonical_scan_ignores_already_used_duplicate_block_when_jumping() {
        let dir = tempdir().unwrap();
        let target = b"aaaabbbbaaaacccc".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 4);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, b"aaaaaaaacccc").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (ordered_locations, ordered_stats) = scan_with_ordered_canonical(&state, &candidate);

        assert_eq!(
            ordered_locations[0],
            Some((candidate.clone(), 0, 4, BlockLocationKind::Canonical))
        );
        assert_eq!(
            ordered_locations[2],
            Some((candidate.clone(), 4, 4, BlockLocationKind::Canonical))
        );
        assert!(ordered_stats.jumps_taken >= 2);
    }

    #[test]
    fn ordered_canonical_scan_checks_shifted_short_file_below_slice_size() {
        let dir = tempdir().unwrap();
        let target = b"ABCDE".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 8);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, b"xABCDEy").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (ordered_locations, ordered_stats) = scan_with_ordered_canonical(&state, &candidate);

        assert_eq!(
            ordered_locations[0],
            Some((candidate.clone(), 1, 5, BlockLocationKind::Canonical))
        );
        assert_eq!(ordered_stats.windows_stepped, 0);
    }

    #[test]
    fn shifted_large_short_block_scans_without_large_heap_buffer() {
        let dir = tempdir().unwrap();
        let short_len = SCANNER_IO_TARGET_BYTES + 1;
        let slice_size = short_len as u64 + 1024;
        let target = (0..short_len)
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(7))
            .collect::<Vec<_>>();
        let set = synthetic_set(&[("large-short.bin", &target)], slice_size);
        let candidate = dir.path().join("large-short.bin");
        let mut damaged = Vec::with_capacity(short_len + 2);
        damaged.push(0xA5);
        damaged.extend_from_slice(&target);
        damaged.push(0x5A);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (ordered_locations, _) = scan_with_ordered_canonical(&state, &candidate);

        assert_eq!(
            ordered_locations[0],
            Some((
                candidate.clone(),
                1,
                short_len as u64,
                BlockLocationKind::Canonical
            ))
        );
    }

    #[test]
    fn ordered_canonical_scan_checks_every_byte_through_long_miss_runs() {
        let dir = tempdir().unwrap();
        let slice_size = 1024u64;
        let block = |seed: u8| {
            (0..slice_size as usize)
                .map(|index| seed.wrapping_add(index as u8))
                .collect::<Vec<_>>()
        };
        let first = block(3);
        let second = block(71);
        let target = [first.as_slice(), second.as_slice()].concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = Vec::new();
        damaged.extend_from_slice(&first);
        damaged.extend(std::iter::repeat_n(0xEE, 176));
        damaged.extend_from_slice(&second);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (generic_locations, generic_stats) =
            scan_with_mmap_stats(&state, &candidate, BlockLocationKind::Canonical);
        let (ordered_locations, ordered_stats) = scan_with_ordered_canonical(&state, &candidate);

        assert_eq!(ordered_locations, generic_locations);
        assert_eq!(
            ordered_locations[1],
            Some((
                candidate.clone(),
                slice_size + 176,
                slice_size,
                BlockLocationKind::Canonical
            ))
        );
        assert!(ordered_stats.jumps_taken >= 2);
        assert!(ordered_stats.windows_stepped > 64);
        assert!(ordered_stats.windows_stepped <= generic_stats.windows_stepped);
    }

    #[test]
    fn ordered_canonical_scan_can_skip_long_in_place_miss_runs_when_enabled() {
        let dir = tempdir().unwrap();
        let slice_size = 1024u64;
        let make_block = |seed: u8| {
            (0..slice_size as usize)
                .map(|index| seed.wrapping_mul(17).wrapping_add(index as u8))
                .collect::<Vec<_>>()
        };
        let blocks = [
            make_block(3),
            make_block(31),
            make_block(71),
            make_block(109),
        ];
        let target = blocks
            .iter()
            .flat_map(|block| block.iter().copied())
            .collect::<Vec<_>>();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[slice_size as usize..(slice_size as usize * 2)].fill(0xEE);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (default_locations, default_stats) = scan_with_ordered_canonical(&state, &candidate);
        let (skip_locations, skip_stats) = scan_with_ordered_canonical_options(
            &state,
            &candidate,
            ScanSkipOptions {
                skip_data: true,
                skip_leeway: ORDERED_SCAN_DEFAULT_SKIP_LEEWAY,
            },
        );

        assert_eq!(skip_locations, default_locations);
        assert_eq!(
            skip_locations[0],
            Some((
                candidate.clone(),
                0,
                slice_size,
                BlockLocationKind::Canonical
            ))
        );
        assert_eq!(skip_locations[1], None);
        assert_eq!(
            skip_locations[2],
            Some((
                candidate.clone(),
                slice_size * 2,
                slice_size,
                BlockLocationKind::Canonical
            ))
        );
        assert_eq!(
            skip_locations[3],
            Some((
                candidate.clone(),
                slice_size * 3,
                slice_size,
                BlockLocationKind::Canonical
            ))
        );
        assert!(default_stats.windows_stepped >= slice_size);
        assert!(skip_stats.windows_stepped < default_stats.windows_stepped / 2);
        assert!(skip_stats.max_consecutive_steps <= ORDERED_SCAN_DEFAULT_SKIP_LEEWAY);
    }

    fn scan_ordered_serial_direct(
        state: &RepairState,
        path: &Path,
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        let baseline = blocks.clone();
        let mut scan_state = ScanBlockState::new(&baseline);
        let target = state
            .files
            .iter()
            .find(|file| file.safe_path == path)
            .unwrap();
        let stats = scanner
            .scan_file_ordered_canonical_serial(
                path,
                BlockLocationKind::Canonical,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                target,
                &mut scan_state,
                ScanSkipOptions::disabled(),
                &[],
                WalkCursorKind::Ring,
                None,
                None,
            )
            .unwrap();
        scan_state.apply_to_blocks(&mut blocks);
        (block_location_summary(&blocks), stats)
    }

    fn scan_ordered_parallel_direct(
        state: &RepairState,
        path: &Path,
        segment_windows: usize,
    ) -> (BlockLocationSummary, FileScanStats) {
        scan_ordered_parallel_direct_with_memory_limit(
            state,
            path,
            segment_windows,
            default_repair_memory_limit(),
        )
    }

    fn scan_ordered_parallel_direct_with_memory_limit(
        state: &RepairState,
        path: &Path,
        segment_windows: usize,
        memory_limit: usize,
    ) -> (BlockLocationSummary, FileScanStats) {
        scan_ordered_parallel_direct_with_reads(
            state,
            path,
            segment_windows,
            memory_limit,
            verify::Reads::standard(),
        )
    }

    fn scan_ordered_parallel_direct_with_reads(
        state: &RepairState,
        path: &Path,
        segment_windows: usize,
        memory_limit: usize,
        reads: verify::Reads<'_>,
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner =
            RollingBlockScanner::new(&state.hash_table, state.set.slice_size).with_reads(reads);
        let mut blocks = state.blocks.clone();
        let baseline = blocks.clone();
        let mut scan_state = ScanBlockState::new(&baseline);
        let target = state
            .files
            .iter()
            .find(|file| file.safe_path == path)
            .unwrap();
        let stats = scanner
            .scan_file_ordered_canonical_parallel(
                path,
                BlockLocationKind::Canonical,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                target,
                &mut scan_state,
                ScanSkipOptions::disabled(),
                segment_windows,
                memory_limit,
                None,
            )
            .unwrap();
        scan_state.apply_to_blocks(&mut blocks);
        (block_location_summary(&blocks), stats)
    }

    fn scan_stat_counters(stats: FileScanStats) -> (u64, u64, u64, u64) {
        (
            stats.bytes_scanned,
            stats.windows_stepped,
            stats.jumps_taken,
            stats.max_consecutive_steps,
        )
    }

    /// Runs the serial scanner and the parallel scanner (forced-tiny and
    /// default segment sizes) over the same candidate and asserts identical
    /// block locations and scan counters. Returns the serial result for
    /// fixture-specific assertions.
    fn assert_ordered_scan_parity(
        state: &RepairState,
        path: &Path,
    ) -> (BlockLocationSummary, FileScanStats) {
        let (serial_locations, serial_stats) = scan_ordered_serial_direct(state, path);
        let default_segment = ordered_scan_segment_windows(state.set.slice_size as usize);
        for segment_windows in [1usize, 2, default_segment] {
            let (parallel_locations, parallel_stats) =
                scan_ordered_parallel_direct(state, path, segment_windows);
            assert_eq!(
                parallel_locations, serial_locations,
                "locations diverged with segment_windows={segment_windows}"
            );
            assert_eq!(
                scan_stat_counters(parallel_stats),
                scan_stat_counters(serial_stats),
                "scan counters diverged with segment_windows={segment_windows}"
            );
            let diagnostics = crate::ReadDiagnostics::default();
            for strategy in [
                crate::ReadStrategy::Sequential,
                crate::ReadStrategy::Positioned { readers: 2 },
                crate::ReadStrategy::prefetch(),
                crate::ReadStrategy::Prefetch {
                    readers: 3,
                    ahead: 0,
                },
            ] {
                let (locations, stats) = scan_ordered_parallel_direct_with_reads(
                    state,
                    path,
                    segment_windows,
                    default_repair_memory_limit(),
                    verify::Reads::new(strategy, &diagnostics),
                );
                assert_eq!(locations, serial_locations, "{strategy:?}");
                assert_eq!(
                    scan_stat_counters(stats),
                    scan_stat_counters(serial_stats),
                    "{strategy:?}"
                );
            }
        }
        (serial_locations, serial_stats)
    }

    /// Prefetch advises the parallel scan's segments once each, in file
    /// order, with the locations the serial scanner finds.
    #[test]
    fn ordered_parallel_scan_prefetch_advises_each_segment_once() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let mut target = Vec::new();
        for seed in 0..40u8 {
            target.extend_from_slice(&seeded_block(seed, slice_size as usize));
        }
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let (serial_locations, _) = scan_ordered_serial_direct(&state, &candidate);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let diagnostics = crate::ReadDiagnostics::default();
        let (locations, stats) = pool.install(|| {
            scan_ordered_parallel_direct_with_reads(
                &state,
                &candidate,
                4,
                default_repair_memory_limit(),
                verify::Reads::new(crate::ReadStrategy::prefetch(), &diagnostics),
            )
        });
        assert_eq!(locations, serial_locations);
        if crate::read_strategy::ADVISES {
            assert_eq!(stats.mode, FileScanMode::OrderedCanonicalParallel);
            assert_eq!(diagnostics.source_advice(), 10);
        } else {
            // No advice: the serial scanner reads the file.
            assert_eq!(diagnostics.source_advice(), 0);
        }
    }

    fn seeded_block(seed: u8, slice_size: usize) -> Vec<u8> {
        (0..slice_size)
            .map(|index| {
                seed.wrapping_mul(37)
                    .wrapping_add((index as u8).wrapping_mul(11))
            })
            .collect()
    }

    #[test]
    fn ordered_batch_borrows_four_full_windows_and_leaves_selection_to_the_walk() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("target.bin");
        let size = 68;
        let mut data: Vec<_> = [0, 1, 1, 3, 4, 5, 6, 7]
            .into_iter()
            .flat_map(|seed| seeded_block(seed, size))
            .collect();
        data.extend_from_slice(b"tail");
        let set = synthetic_set(&[("target.bin", &data)], size as u64);
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, size as u64);
        let blocks = ScanBlockState::new(&state.blocks);

        for damaged in [false, true] {
            if damaged {
                data[2 * size + 7] ^= 0xff;
            }
            fs::write(&path, &data).unwrap();
            let mut ring =
                OrderedWindowCursor::new_at(&path, size, &scanner.window_table, 0).unwrap();
            let batch = ring.batch_digests(&[0, 1, 2, 3], &blocks, &path).unwrap();
            if damaged {
                assert!(batch.is_none(), "a CRC miss must decline the batch");
            } else {
                let expected =
                    std::array::from_fn(|i| checksum::md5(&data[i * size..(i + 1) * size]));
                assert_eq!(batch, Some(expected));
            }
            assert_eq!(ring.offset(), 0);
            assert_eq!(ring.bytes_read(), (4 * size) as u64);
            assert_ordered_scan_parity(&state, &path);
        }
    }

    #[test]
    fn ordered_batch_can_resume_sliding_from_any_lane() {
        // WASI has no std::env::temp_dir. Use the test runner's preopen.
        #[cfg(target_os = "wasi")]
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        #[cfg(not(target_os = "wasi"))]
        let dir = tempdir().unwrap();
        let path = dir.path().join("target.bin");
        let size = 68;
        let data: Vec<_> = (0..8).flat_map(|seed| seeded_block(seed, size)).collect();
        fs::write(&path, &data).unwrap();
        let set = synthetic_set(&[("target.bin", &data)], size as u64);
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, size as u64);
        let blocks = ScanBlockState::new(&state.blocks);
        for last in 1..=3 {
            let mut ring =
                OrderedWindowCursor::new_at(&path, size, &scanner.window_table, 0).unwrap();
            ring.batch_digests(&[0, 1, 2, 3], &blocks, &path)
                .unwrap()
                .unwrap();
            for lane in 1..=last {
                ring.advance_lane(blocks.block(lane).checksum.crc32);
            }
            assert_eq!(ring.bytes_read(), (4 * size) as u64);
            for offset in last * size..=data.len() - size {
                let expected = &data[offset..offset + size];
                assert_eq!(ring.offset(), offset as u64);
                assert_eq!(ring.data(), expected);
                assert_eq!(ring.crc(), checksum::crc32(expected));
                assert_eq!(ring.step().unwrap(), offset + size < data.len());
            }
            assert_eq!(ring.bytes_read(), data.len() as u64);
        }
    }

    #[test]
    fn ordered_parallel_scan_matches_serial_for_intact_file() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let mut target = Vec::new();
        for seed in 0..6u8 {
            target.extend_from_slice(&seeded_block(seed, slice_size as usize));
        }
        target.extend_from_slice(b"tail!");
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, stats) = assert_ordered_scan_parity(&state, &candidate);

        assert!(locations.iter().all(Option::is_some));
        assert_eq!(stats.windows_stepped, 0);
        assert_eq!(stats.jumps_taken, 6);
    }

    #[test]
    fn ordered_parallel_scan_matches_serial_for_deleted_full_block() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let blocks: Vec<Vec<u8>> = (0..6u8)
            .map(|seed| seeded_block(seed, slice_size as usize))
            .collect();
        let target: Vec<u8> = blocks.concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = Vec::new();
        for (index, block) in blocks.iter().enumerate() {
            if index != 2 {
                damaged.extend_from_slice(block);
            }
        }
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);
        let generic = scan_with_mmap(&state, &candidate, BlockLocationKind::Canonical);

        assert_eq!(locations, generic);
        assert_eq!(locations[2], None);
        assert_eq!(
            locations[3],
            Some((
                candidate.clone(),
                slice_size * 2,
                slice_size,
                BlockLocationKind::Canonical
            ))
        );
    }

    #[test]
    fn ordered_parallel_scan_matches_serial_for_insertion_gap() {
        let dir = tempdir().unwrap();
        let slice_size = 1024u64;
        let first = seeded_block(3, slice_size as usize);
        let second = seeded_block(71, slice_size as usize);
        let target = [first.as_slice(), second.as_slice()].concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = Vec::new();
        damaged.extend_from_slice(&first);
        damaged.extend(std::iter::repeat_n(0xEE, 176));
        damaged.extend_from_slice(&second);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, stats) = assert_ordered_scan_parity(&state, &candidate);

        assert_eq!(
            locations[1],
            Some((
                candidate.clone(),
                slice_size + 176,
                slice_size,
                BlockLocationKind::Canonical
            ))
        );
        assert!(stats.windows_stepped > 64);
    }

    #[test]
    fn ordered_parallel_scan_realigns_mid_file_after_compensating_deletion() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let blocks: Vec<Vec<u8>> = (0..6u8)
            .map(|seed| seeded_block(seed.wrapping_add(11), slice_size))
            .collect();
        let target: Vec<u8> = blocks.concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        // Insert 17 junk bytes before block 1, then replace block 2 with 47
        // junk bytes: block 1 matches unaligned, block 3 realigns exactly at
        // 3 * slice_size, so the resync must splice back into the aligned
        // merge mid-file.
        let insert_len = 17usize;
        let mut damaged = Vec::new();
        damaged.extend_from_slice(&blocks[0]);
        damaged.extend(std::iter::repeat_n(0xEE, insert_len));
        damaged.extend_from_slice(&blocks[1]);
        damaged.extend(std::iter::repeat_n(0xDD, slice_size - insert_len));
        damaged.extend_from_slice(&blocks[3]);
        damaged.extend_from_slice(&blocks[4]);
        damaged.extend_from_slice(&blocks[5]);
        assert_eq!(damaged.len(), target.len());
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, stats) = assert_ordered_scan_parity(&state, &candidate);

        let aligned = |index: u64| {
            Some((
                candidate.clone(),
                index * slice_size as u64,
                slice_size as u64,
                BlockLocationKind::Canonical,
            ))
        };
        assert_eq!(locations[0], aligned(0));
        assert_eq!(
            locations[1],
            Some((
                candidate.clone(),
                (slice_size + insert_len) as u64,
                slice_size as u64,
                BlockLocationKind::Canonical
            ))
        );
        assert_eq!(locations[2], None);
        assert_eq!(locations[3], aligned(3));
        assert_eq!(locations[4], aligned(4));
        assert_eq!(locations[5], aligned(5));
        assert_eq!(stats.jumps_taken, 5);
    }

    #[test]
    fn ordered_parallel_scan_stays_misaligned_through_unaligned_tail() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let blocks: Vec<Vec<u8>> = (0..5u8)
            .map(|seed| seeded_block(seed.wrapping_add(29), slice_size))
            .collect();
        let target: Vec<u8> = blocks.concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        // Delete 17 bytes (not a multiple of the slice size) from block 1:
        // every later block sits at an unaligned offset until EOF, so the
        // scan never realigns after the gap.
        let mut damaged = Vec::new();
        damaged.extend_from_slice(&blocks[0]);
        damaged.extend_from_slice(&blocks[1][..slice_size - 17]);
        damaged.extend_from_slice(&blocks[2]);
        damaged.extend_from_slice(&blocks[3]);
        damaged.extend_from_slice(&blocks[4]);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);
        let generic = scan_with_mmap(&state, &candidate, BlockLocationKind::Canonical);

        assert_eq!(locations, generic);
        assert_eq!(locations[1], None);
        for index in [2u64, 3, 4] {
            assert_eq!(
                locations[index as usize],
                Some((
                    candidate.clone(),
                    index * slice_size as u64 - 17,
                    slice_size as u64,
                    BlockLocationKind::Canonical
                ))
            );
        }
    }

    #[test]
    fn ordered_parallel_scan_dedupes_duplicate_blocks_across_segment_boundary() {
        let dir = tempdir().unwrap();
        let target = b"aaaabbbbaaaacccc".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 4);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, b"aaaaaaaacccc").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        // The parity helper forces one- and two-window segments, so the
        // duplicate pair lands in different Phase A tasks.
        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);

        assert_eq!(
            locations[0],
            Some((candidate.clone(), 0, 4, BlockLocationKind::Canonical))
        );
        assert_eq!(
            locations[2],
            Some((candidate.clone(), 4, 4, BlockLocationKind::Canonical))
        );
    }

    #[test]
    fn ordered_parallel_scan_prefers_target_blocks_over_cross_file_duplicates() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let shared = seeded_block(200, slice_size);
        let alpha = [
            shared.clone(),
            seeded_block(1, slice_size),
            seeded_block(2, slice_size),
            seeded_block(3, slice_size),
        ]
        .concat();
        let beta = [
            seeded_block(4, slice_size),
            shared.clone(),
            seeded_block(5, slice_size),
            seeded_block(6, slice_size),
        ]
        .concat();
        let set = synthetic_set(
            &[("alpha.bin", &alpha), ("beta.bin", &beta)],
            slice_size as u64,
        );
        let candidate = dir.path().join("alpha.bin");
        // Junk replaces alpha's first block, pushing the shared block to an
        // offset only reachable through the resync loop; the target's copy
        // (rank 1) must win over beta's identical block (rank 2).
        let mut damaged = Vec::new();
        damaged.extend(std::iter::repeat_n(0xEE, slice_size));
        damaged.extend_from_slice(&shared);
        damaged.extend_from_slice(&alpha[slice_size * 2..]);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);

        assert_eq!(
            locations[0],
            Some((
                candidate.clone(),
                slice_size as u64,
                slice_size as u64,
                BlockLocationKind::Canonical
            ))
        );
        // Beta's identical block stays unclaimed by alpha's scan.
        assert_eq!(locations[5], None);
    }

    #[test]
    fn ordered_parallel_scan_matches_serial_for_mixed_harvesting() {
        let dir = tempdir().unwrap();
        let alpha = b"aaaabbbbccccdddd".to_vec();
        let beta = b"1111222233334444".to_vec();
        let set = synthetic_set(&[("alpha.bin", &alpha), ("beta.bin", &beta)], 4);
        let candidate = dir.path().join("alpha.bin");
        fs::write(&candidate, b"aaaa2222ccccxxxx").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);

        assert_eq!(
            locations[5],
            Some((candidate.clone(), 4, 4, BlockLocationKind::Canonical))
        );
    }

    #[test]
    fn ordered_parallel_scan_matches_serial_with_segment_boundary_damage() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let blocks: Vec<Vec<u8>> = (0..8u8)
            .map(|seed| seeded_block(seed.wrapping_add(53), slice_size))
            .collect();
        let target: Vec<u8> = blocks.concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        // With two-window segments, window 1 is the last of segment 0 and
        // window 2 the first of segment 1; damaging both spans the boundary.
        let mut damaged = target.clone();
        damaged[slice_size..slice_size * 3].fill(0xEE);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);

        assert_eq!(locations[1], None);
        assert_eq!(locations[2], None);
        for index in [0usize, 3, 4, 5, 6, 7] {
            assert_eq!(
                locations[index],
                Some((
                    candidate.clone(),
                    index as u64 * slice_size as u64,
                    slice_size as u64,
                    BlockLocationKind::Canonical
                ))
            );
        }
    }

    #[test]
    fn ordered_parallel_scan_matches_serial_with_adjacent_damage_mid_segment() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let blocks: Vec<Vec<u8>> = (0..10u8)
            .map(|seed| seeded_block(seed.wrapping_add(101), slice_size))
            .collect();
        let target: Vec<u8> = blocks.concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        // Adjacent damaged windows 3 and 4 sit inside a single default-size
        // segment, so the gap resync starts and realigns without crossing a
        // segment boundary.
        let mut damaged = target.clone();
        damaged[slice_size * 3..slice_size * 5].fill(0xEE);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, _) = assert_ordered_scan_parity(&state, &candidate);

        assert_eq!(locations[3], None);
        assert_eq!(locations[4], None);
        assert!(locations.iter().filter(|entry| entry.is_some()).count() == 8);
    }

    #[test]
    fn ordered_parallel_scan_facts_allocation_is_checked() {
        let fact_size = std::mem::size_of::<AlignedWindowFacts>();
        assert_eq!(ordered_scan_facts_allocation_bytes(0), Some(0));
        assert_eq!(ordered_scan_facts_allocation_bytes(3), Some(fact_size * 3));
        assert_eq!(ordered_scan_facts_allocation_bytes(usize::MAX), None);
    }

    /// Smallest working-memory limit whose admission still leaves room for
    /// `match_bytes` of retained match entries. Searched rather than derived:
    /// the read buffers shrink as the limit does, so the match budget is not
    /// monotone in the limit and has no closed form. `match_bytes` is a sound
    /// floor for the search — the budget can never exceed the whole limit.
    fn smallest_limit_admitting_matches(
        window_count: usize,
        segment_windows: usize,
        slice_size: usize,
        max_crc_bucket: usize,
        match_bytes: usize,
        search_span: usize,
    ) -> usize {
        let workers = ordered_scan_workers(window_count, segment_windows);
        (match_bytes..=match_bytes + search_span)
            .find(|limit| {
                ordered_scan_admission(
                    window_count,
                    segment_windows,
                    slice_size,
                    max_crc_bucket,
                    workers,
                    *limit,
                )
                .is_some_and(|admission| admission.match_budget >= match_bytes)
            })
            .expect("no limit inside the search span admits the scan")
    }

    #[test]
    fn ordered_parallel_scan_falls_back_when_facts_exceed_memory_limit() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let target = seeded_block(76, slice_size);
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        let mut oversized = target.clone();
        oversized.resize(slice_size * 9, 0xEE);
        fs::write(&candidate, oversized).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let facts_bytes = ordered_scan_facts_allocation_bytes(9).unwrap();
        // Only the first window matches the set's single block.
        let retained_bytes = std::mem::size_of::<u32>();
        let admitting_limit = smallest_limit_admitting_matches(
            9,
            2,
            slice_size,
            state.hash_table.max_crc_bucket,
            retained_bytes,
            64 * 1024,
        );
        assert!(facts_bytes < admitting_limit);

        let (parallel_locations, parallel_stats) =
            scan_ordered_parallel_direct_with_memory_limit(&state, &candidate, 2, admitting_limit);
        assert_eq!(parallel_stats.mode, FileScanMode::OrderedCanonicalParallel);

        for starved_limit in [admitting_limit - 1, facts_bytes - 1] {
            let (fallback_locations, fallback_stats) =
                scan_ordered_parallel_direct_with_memory_limit(
                    &state,
                    &candidate,
                    2,
                    starved_limit,
                );
            assert_eq!(fallback_stats.mode, FileScanMode::OrderedCanonical);
            assert_eq!(fallback_locations, parallel_locations);
        }
    }

    /// The admission gap the fixed-header budget missed: Phase A retains one
    /// `Vec<u32>` of matching slice indices per aligned window, so a recovery
    /// set with many byte-identical slices multiplies retained bytes far past
    /// the header cost the old accounting checked. 256 duplicate slices over
    /// 2,048 aligned windows is 48 KiB of headers against 2 MiB of retained
    /// entries.
    #[test]
    fn ordered_parallel_scan_refuses_duplicate_slice_match_blowup() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let duplicate_count = 256usize;
        let window_count = 2048usize;
        let segment_windows = 128usize;

        let duplicate = seeded_block(211, slice_size);
        let dupes: Vec<u8> = std::iter::repeat_n(duplicate.as_slice(), duplicate_count)
            .flatten()
            .copied()
            .collect();
        // Every slice of the recorded target is unique, so the candidate's
        // windows can only match the duplicate pool.
        let mut target = Vec::with_capacity(window_count * slice_size);
        for index in 0..window_count {
            target.extend_from_slice(&(index as u32).to_le_bytes());
            target.resize((index + 1) * slice_size, 0x5A);
        }
        let set = synthetic_set(
            &[("dupes.bin", &dupes), ("target.bin", &target)],
            slice_size as u64,
        );
        let candidate = dir.path().join("target.bin");
        let damaged: Vec<u8> = std::iter::repeat_n(duplicate.as_slice(), window_count)
            .flatten()
            .copied()
            .collect();
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        assert_eq!(state.hash_table.max_crc_bucket, duplicate_count);

        let retained_bytes = window_count * duplicate_count * std::mem::size_of::<u32>();
        let facts_bytes = ordered_scan_facts_allocation_bytes(window_count).unwrap();
        assert!(facts_bytes * 16 < retained_bytes);

        let admitting_limit = smallest_limit_admitting_matches(
            window_count,
            segment_windows,
            slice_size,
            duplicate_count,
            retained_bytes,
            8 * 1024 * 1024,
        );
        // One byte short of the retained demand, yet far past what the old
        // header-only accounting checked: this is the shape that used to stay
        // in the parallel scanner while holding 2 MiB it never budgeted. The
        // one-byte gap pins the admission budget to the true retained size
        // rather than merely somewhere near it.
        let starved_limit = admitting_limit - 1;
        assert!(facts_bytes < starved_limit);
        let starved = ordered_scan_admission(
            window_count,
            segment_windows,
            slice_size,
            duplicate_count,
            ordered_scan_workers(window_count, segment_windows),
            starved_limit,
        )
        .unwrap();
        assert_eq!(starved.match_budget, retained_bytes - 1);

        let (serial_locations, serial_stats) = scan_ordered_serial_direct(&state, &candidate);

        let (parallel_locations, parallel_stats) = scan_ordered_parallel_direct_with_memory_limit(
            &state,
            &candidate,
            segment_windows,
            admitting_limit,
        );
        assert_eq!(parallel_stats.mode, FileScanMode::OrderedCanonicalParallel);
        assert_eq!(parallel_locations, serial_locations);
        assert_eq!(
            scan_stat_counters(parallel_stats),
            scan_stat_counters(serial_stats)
        );

        let (refused_locations, refused_stats) = scan_ordered_parallel_direct_with_memory_limit(
            &state,
            &candidate,
            segment_windows,
            starved_limit,
        );
        assert_eq!(refused_stats.mode, FileScanMode::OrderedCanonical);
        assert_eq!(refused_locations, serial_locations);
        assert_eq!(
            scan_stat_counters(refused_stats),
            scan_stat_counters(serial_stats)
        );
    }

    fn assert_ordered_resync_rejects_changed_extent(initial_len: usize, changed_len: usize) {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let target: Vec<_> = (0..4u8)
            .flat_map(|seed| seeded_block(seed, slice_size))
            .collect();
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, vec![0xEE; initial_len]).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let baseline = state.blocks.clone();
        let mut scan_state = ScanBlockState::new(&baseline);
        let mut facts: Vec<_> = (0..initial_len / slice_size)
            .map(|_| AlignedWindowFacts::default())
            .collect();
        let file = File::open(&candidate).unwrap();
        scanner
            .compute_aligned_window_facts(
                &file,
                &baseline,
                &mut facts,
                0,
                2,
                &mut Vec::new(),
                &mut Vec::new(),
                &OrderedScanMatchBudget::new(default_repair_memory_limit()),
                None,
            )
            .unwrap_or_else(|_| panic!("precompute the original file's windows"));
        drop(file);

        // Force the exact boundary: Phase A saw the original extent; Phase C
        // opens the changed file. No background scheduling is involved.
        fs::write(&candidate, vec![0xEE; changed_len]).unwrap();
        let ordered_full_blocks: Vec<_> = (0..state.blocks.len()).collect();
        let resync = OrderedResync {
            file_len: initial_len as u64,
            facts: &facts,
            ordered_full_blocks: &ordered_full_blocks,
            path: &candidate,
            kind: BlockLocationKind::Canonical,
            target_file_id: &state.files[0].file_id,
        };
        let mut stats =
            FileScanStats::new(FileScanMode::OrderedCanonicalParallel, initial_len as u64);
        let error = scanner
            .rolling_resync_ordered(&resync, 1, &mut scan_state, &mut stats, &mut 0)
            .err()
            .expect("changed source must return an error before consuming stale window facts");
        assert!(is_source_changed_error(&error), "{error}");
        let mut after = baseline.clone();
        scan_state.apply_to_blocks(&mut after);
        assert_eq!(
            block_location_summary(&after),
            block_location_summary(&baseline)
        );
    }

    #[test]
    fn ordered_parallel_resync_rejects_grown_source() {
        // Cross the next aligned window first: the old scanner panicked here.
        for initial_windows in [1, 2] {
            let initial_len = initial_windows * 64 + 1;
            for growth in [64, 1, 128] {
                assert_ordered_resync_rejects_changed_extent(initial_len, initial_len + growth);
            }
        }
    }

    #[test]
    fn ordered_parallel_resync_rejects_shrunken_source() {
        for changed_len in [0, 1, 32, 64, 65, 128] {
            assert_ordered_resync_rejects_changed_extent(129, changed_len);
        }
    }

    #[test]
    fn ordered_parallel_scan_propagates_source_change_before_serial_fallback() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        pool.install(|| {
            for changed_len in [0, 32, 128, 130, 193, 257] {
                let dir = tempdir().unwrap();
                let target: Vec<_> = (0..4u8).flat_map(|seed| seeded_block(seed, 64)).collect();
                let set = synthetic_set(&[("target.bin", &target)], 64);
                let candidate = dir.path().join("target.bin");
                // Select a valid first block before reaching the damaged gap.
                let mut original = target[..64].to_vec();
                original.resize(129, 0xEE);
                fs::write(&candidate, original).unwrap();
                let state = RepairState::from_set(dir.path(), set).unwrap();
                let scanner = RollingBlockScanner::new(&state.hash_table, 64);
                let changed_path = candidate.clone();
                *scanner.after_ordered_facts.lock().unwrap() = Some(Box::new(move || {
                    fs::write(changed_path, vec![0xEE; changed_len]).unwrap();
                }));
                let mut scan_state = ScanBlockState::new(&state.blocks);
                let error = scanner
                    .scan_file_ordered_canonical_state(
                        &candidate,
                        BlockLocationKind::Canonical,
                        SourceFileScanLookup {
                            files: &state.files,
                            file_index_by_id: &state.file_index_by_id,
                        },
                        &state.files[0],
                        &mut scan_state,
                        ScanSkipOptions::disabled(),
                        true,
                        default_repair_memory_limit(),
                        None,
                        &[],
                    )
                    .expect_err("changed source must not become a successful serial fallback");
                assert!(is_source_changed_error(&error), "{error}");
                assert!(scanner.after_ordered_facts.lock().unwrap().is_none());
            }
        });
    }

    #[test]
    fn ordered_parallel_scan_handles_single_window_file() {
        let dir = tempdir().unwrap();
        let slice_size = 64usize;
        let target = seeded_block(77, slice_size);
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (locations, stats) = assert_ordered_scan_parity(&state, &candidate);
        assert_eq!(
            locations[0],
            Some((
                candidate.clone(),
                0,
                slice_size as u64,
                BlockLocationKind::Canonical
            ))
        );
        assert_eq!(stats.jumps_taken, 1);
        assert_eq!(stats.windows_stepped, 0);

        // Damaged single window: the failed step off the only full window
        // must end the scan without counting a step, in both modes.
        fs::write(&candidate, vec![0xEE; slice_size]).unwrap();
        let (damaged_locations, damaged_stats) = assert_ordered_scan_parity(&state, &candidate);
        assert_eq!(damaged_locations[0], None);
        assert_eq!(damaged_stats.windows_stepped, 0);
        assert_eq!(damaged_stats.jumps_taken, 0);
    }

    #[test]
    fn full_state_scan_with_renamed_copy_matches_between_thread_pools() {
        let slice_size = 64usize;
        let blocks: Vec<Vec<u8>> = (0..6u8)
            .map(|seed| seeded_block(seed.wrapping_add(151), slice_size))
            .collect();
        let mut data: Vec<u8> = blocks.concat();
        data.extend_from_slice(b"short-tail");

        let run_scan = |threads: usize| {
            let dir = tempdir().unwrap();
            let set = synthetic_set(&[("target.bin", &data)], slice_size as u64);
            let mut damaged = data.clone();
            damaged[slice_size * 2..slice_size * 3].fill(0xEE);
            fs::write(dir.path().join("target.bin"), &damaged).unwrap();
            fs::write(dir.path().join("renamed-copy.bin"), &data).unwrap();

            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let mut state = RepairState::from_set(dir.path(), set).unwrap();
            let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
            pool.install(|| state.scan(&options)).unwrap();
            let verification = state.verification_result();
            let locations: Vec<Option<(u64, u64, BlockLocationKind, String)>> = state
                .blocks
                .iter()
                .map(|block| {
                    block.location.as_ref().map(|location| {
                        (
                            location.offset,
                            location.len,
                            location.kind,
                            location
                                .path()
                                .expect("scanned location is a path")
                                .file_name()
                                .unwrap()
                                .to_string_lossy()
                                .into_owned(),
                        )
                    })
                })
                .collect();
            let statuses: Vec<String> = verification
                .files
                .iter()
                .map(|file| match &file.status {
                    FileStatus::Renamed(path) => {
                        format!("Renamed({})", path.file_name().unwrap().to_string_lossy())
                    }
                    status => format!("{status:?}"),
                })
                .collect();
            (
                locations,
                statuses,
                verification.total_missing_blocks,
                verification
                    .files
                    .iter()
                    .map(|file| file.valid_slices.clone())
                    .collect::<Vec<_>>(),
            )
        };

        // One thread forces the serial ordered scanner through the
        // dispatcher; four threads take the parallel path.
        let serial = run_scan(1);
        let parallel = run_scan(4);
        assert_eq!(parallel.0, serial.0);
        assert_eq!(parallel.1, serial.1);
        assert_eq!(parallel.2, serial.2);
        assert_eq!(parallel.3, serial.3);
        assert_eq!(serial.2, 0, "complete renamed copy supplies every block");
    }

    struct ParityLcg(u64);

    impl ParityLcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound.max(1)
        }
    }

    #[test]
    fn ordered_parallel_scan_randomized_parity_matches_serial() {
        let slice_size = 64usize;
        let mut rng = ParityLcg(0x5EED_CAFE_F00D_D00D);

        for iteration in 0..24 {
            let dir = tempdir().unwrap();
            let block_count = 4 + rng.below(8) as usize;
            // A small seed alphabet makes duplicate block content likely.
            let mut target = Vec::new();
            for _ in 0..block_count {
                target.extend_from_slice(&seeded_block(rng.below(4) as u8, slice_size));
            }
            if rng.below(2) == 0 {
                let tail_len = 1 + rng.below(slice_size as u64 - 1) as usize;
                target.extend((0..tail_len).map(|_| rng.below(256) as u8));
            }
            let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);

            let mut damaged = target.clone();
            for _ in 0..=rng.below(3) {
                if damaged.is_empty() {
                    break;
                }
                match rng.below(4) {
                    0 => {
                        // In-place corruption.
                        let start = rng.below(damaged.len() as u64) as usize;
                        let len = (1 + rng.below(2 * slice_size as u64) as usize)
                            .min(damaged.len() - start);
                        for byte in &mut damaged[start..start + len] {
                            *byte ^= 0x5A;
                        }
                    }
                    1 => {
                        // Insertion.
                        let at = rng.below(damaged.len() as u64 + 1) as usize;
                        let len = 1 + rng.below(2 * slice_size as u64) as usize;
                        let junk: Vec<u8> = (0..len).map(|_| rng.below(256) as u8).collect();
                        damaged.splice(at..at, junk);
                    }
                    2 => {
                        // Deletion.
                        let start = rng.below(damaged.len() as u64) as usize;
                        let len = (1 + rng.below(2 * slice_size as u64) as usize)
                            .min(damaged.len() - start);
                        damaged.drain(start..start + len);
                    }
                    _ => {
                        // Duplicate a source block's content at a random spot.
                        if damaged.len() >= slice_size {
                            let source = rng.below(block_count as u64) as usize * slice_size;
                            let at = rng.below((damaged.len() - slice_size) as u64 + 1) as usize;
                            let copy = target[source..source + slice_size].to_vec();
                            damaged[at..at + slice_size].copy_from_slice(&copy);
                        }
                    }
                }
            }

            let candidate = dir.path().join("target.bin");
            fs::write(&candidate, &damaged).unwrap();
            let state = RepairState::from_set(dir.path(), set).unwrap();

            let (serial_locations, serial_stats) = scan_ordered_serial_direct(&state, &candidate);
            let default_segment = ordered_scan_segment_windows(slice_size);
            for segment_windows in [2usize, default_segment] {
                let (parallel_locations, parallel_stats) =
                    scan_ordered_parallel_direct(&state, &candidate, segment_windows);
                assert_eq!(
                    parallel_locations,
                    serial_locations,
                    "iteration {iteration}: locations diverged (segment_windows={segment_windows}, damaged_len={})",
                    damaged.len()
                );
                assert_eq!(
                    scan_stat_counters(parallel_stats),
                    scan_stat_counters(serial_stats),
                    "iteration {iteration}: counters diverged (segment_windows={segment_windows}, damaged_len={})",
                    damaged.len()
                );
            }
        }
    }

    #[test]
    fn buffered_generic_scan_can_skip_long_extra_miss_runs_when_enabled() {
        let dir = tempdir().unwrap();
        let slice_size = 128 * 1024u64;
        let target: Vec<u8> = (0..slice_size as usize)
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(7))
            .collect();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate_data = vec![0xA5; slice_size as usize * 6];
        let candidate = dir.path().join("unrelated-extra.bin");
        fs::write(&candidate, &candidate_data).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let (default_locations, default_stats) = scan_with_buffered_options(
            &state,
            &candidate,
            BlockLocationKind::Extra,
            candidate_data.len(),
            ScanSkipOptions {
                skip_data: false,
                skip_leeway: ORDERED_SCAN_DEFAULT_SKIP_LEEWAY,
            },
        );
        let (skip_locations, skip_stats) = scan_with_buffered_options(
            &state,
            &candidate,
            BlockLocationKind::Extra,
            candidate_data.len(),
            ScanSkipOptions {
                skip_data: true,
                skip_leeway: ORDERED_SCAN_DEFAULT_SKIP_LEEWAY,
            },
        );

        assert_eq!(skip_locations, default_locations);
        assert!(skip_locations.iter().all(Option::is_none));
        assert_eq!(default_stats.jumps_taken, 0);
        assert!(skip_stats.jumps_taken > 0);
        assert!(skip_stats.windows_stepped < default_stats.windows_stepped / 2);
        assert!(skip_stats.max_consecutive_steps <= ORDERED_SCAN_DEFAULT_SKIP_LEEWAY * 2);
    }

    #[test]
    fn buffered_scan_finds_block_across_refill_overlap() {
        let dir = tempdir().unwrap();
        let target: Vec<u8> = (0..64u32)
            .map(|value| (value as u8).wrapping_mul(5).wrapping_add(9))
            .collect();
        let set = synthetic_set(&[("target.bin", &target)], 64);
        let mut candidate_data = vec![0xAA; 150];
        candidate_data.extend_from_slice(&target);
        candidate_data.extend_from_slice(&[0x55; 37]);
        let candidate = dir.path().join("cross-boundary.bin");
        fs::write(&candidate, candidate_data).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();

        scanner
            .scan_file_buffered_with_target(
                &candidate,
                BlockLocationKind::Extra,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
                80,
            )
            .unwrap();

        let location = blocks[0].location.as_ref().unwrap();
        assert_eq!(location.path(), Some(candidate.as_path()));
        assert_eq!(location.offset, 150);
    }

    #[test]
    fn shifted_short_block_checks_match_mmap_and_buffered() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, b"ABCDEFGHxx12345JUNK").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let mmap = scan_with_mmap(&state, &candidate, BlockLocationKind::Canonical);
        let buffered = scan_with_buffered(&state, &candidate, BlockLocationKind::Canonical, 8);

        assert_eq!(buffered, mmap);
        assert_eq!(
            buffered[1],
            Some((candidate.clone(), 10, 5, BlockLocationKind::Canonical))
        );
    }

    #[test]
    fn large_slice_scanner_uses_mmap_fallback_and_remains_correct() {
        let dir = tempdir().unwrap();
        let slice_size = (SCANNER_MMAP_FALLBACK_SLICE_BYTES + 1) as u64;
        let data = (0..slice_size as usize)
            .map(|index| (index as u8).wrapping_mul(31).wrapping_add(1))
            .collect::<Vec<_>>();
        let set = synthetic_set(&[("large.bin", &data)], slice_size);
        let candidate = dir.path().join("large.bin");
        fs::write(&candidate, &data).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();

        assert!(scanner_uses_mmap_fallback(slice_size));
        scanner
            .scan_file(
                &candidate,
                BlockLocationKind::Canonical,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
            )
            .unwrap();

        assert!(blocks.iter().all(|block| block.location.is_some()));
    }

    #[test]
    fn ordered_scan_ring_fits_floor_then_limit() {
        let floor_slice = SCANNER_MMAP_FALLBACK_SLICE_BYTES as u64;
        // Up to the generic fallback threshold the ring always fits, whatever
        // the configured limit says.
        assert!(ordered_scan_ring_fits(floor_slice, 0));
        assert!(ordered_scan_ring_fits(floor_slice, 1));
        // Past it the limit decides, at the exact boundary of the two-slice
        // ring.
        let slice = floor_slice + 4;
        assert!(ordered_scan_ring_fits(slice, (2 * slice) as usize));
        assert!(!ordered_scan_ring_fits(slice, (2 * slice - 1) as usize));
        assert!(!ordered_scan_ring_fits(
            1 << 30,
            default_repair_memory_limit()
        ));
        assert!(ordered_scan_ring_fits(1 << 30, 1 << 31));
        // A ring that overflows never fits, however large the limit.
        assert!(!ordered_scan_ring_fits(u64::MAX, usize::MAX));
    }

    #[test]
    fn ordered_scan_keeps_its_jumps_when_the_ring_is_unaffordable() {
        let dir = tempdir().unwrap();
        let slice_size = SCANNER_MMAP_FALLBACK_SLICE_BYTES as u64 + 4;
        let mut data = seeded_block(5, slice_size as usize);
        data.extend_from_slice(&seeded_block(9, slice_size as usize));
        let set = synthetic_set(&[("large.bin", &data)], slice_size);
        let candidate = dir.path().join("large.bin");
        fs::write(&candidate, &data).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let baseline = state.blocks.clone();
        let target_file = state
            .files
            .iter()
            .find(|file| file.safe_path == candidate)
            .expect("described file");
        let ring = (2 * slice_size) as usize;

        let scan = |memory_limit: usize| {
            let mut blocks = ScanBlockState::new(&baseline);
            let stats = scanner
                .scan_file_ordered_canonical_state(
                    &candidate,
                    BlockLocationKind::Canonical,
                    SourceFileScanLookup {
                        files: &state.files,
                        file_index_by_id: &state.file_index_by_id,
                    },
                    target_file,
                    &mut blocks,
                    ScanSkipOptions::disabled(),
                    true,
                    memory_limit,
                    None,
                    &[],
                )
                .unwrap();
            assert!(
                (0..baseline.len()).all(|index| blocks.location(index).is_some()),
                "every block placed under a {memory_limit} byte limit"
            );
            stats
        };

        // One byte short of the ring: the walk runs over the mapping, and it
        // is still the ordered walk — a pristine file is two jumps, no steps.
        let mapped = scan(ring - 1);
        assert_eq!(mapped.mode, FileScanMode::OrderedCanonicalMapped);
        assert_eq!(mapped.jumps_taken, 2);
        assert_eq!(mapped.windows_stepped, 0);
        // The ring fits exactly: the ordered scan streams as before.
        let ring_stats = scan(ring);
        assert!(matches!(
            ring_stats.mode,
            FileScanMode::OrderedCanonical | FileScanMode::OrderedCanonicalParallel
        ));
    }

    fn serial_walk_with_evidence(
        state: &RepairState,
        path: &Path,
        settled_locals: &[usize],
        cursor_kind: WalkCursorKind,
    ) -> (BlockLocationSummary, FileScanStats) {
        walk_with_evidence(state, path, settled_locals, cursor_kind, None, &[])
    }

    /// [`serial_walk_with_evidence`] with the gap pre-pass on or off, and
    /// with `foreign` global blocks already located in another file, so they
    /// are selectable here only as the expected block.
    fn walk_with_evidence(
        state: &RepairState,
        path: &Path,
        settled_locals: &[usize],
        cursor_kind: WalkCursorKind,
        gap_oracle: Option<GapOracleConfig>,
        foreign: &[usize],
    ) -> (BlockLocationSummary, FileScanStats) {
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let mut blocks = state.blocks.clone();
        for &block_index in foreign {
            blocks[block_index].location = Some(BlockLocation {
                source: SourceLocation::Path(path.with_extension("elsewhere")),
                offset: 0,
                len: blocks[block_index].expected_len,
                kind: BlockLocationKind::Extra,
            });
        }
        let target = state
            .files
            .iter()
            .find(|file| file.safe_path == path)
            .unwrap()
            .clone();
        let mut settled = vec![false; target.block_count];
        for &local in settled_locals {
            let block_index = target.first_block + local;
            blocks[block_index].location = Some(BlockLocation {
                source: SourceLocation::Path(path.to_path_buf()),
                offset: local as u64 * state.set.slice_size,
                len: blocks[block_index].expected_len,
                kind: BlockLocationKind::Canonical,
            });
            settled[local] = true;
        }
        let baseline = blocks.clone();
        let mut scan_blocks = ScanBlockState::new(&baseline);
        let stats = scanner
            .scan_file_ordered_canonical_serial(
                path,
                BlockLocationKind::Canonical,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                &target,
                &mut scan_blocks,
                ScanSkipOptions::disabled(),
                &settled,
                cursor_kind,
                None,
                gap_oracle,
            )
            .unwrap();
        scan_blocks.apply_to_blocks(&mut blocks);
        (block_location_summary(&blocks), stats)
    }

    /// Every walk counter that must come out of the gap-assisted walk exactly
    /// as the plain walk reports it.
    fn walk_counters(stats: &FileScanStats) -> (FileScanMode, u64, u64, u64, u64, u32) {
        (
            stats.mode,
            stats.windows_stepped,
            stats.windows_hashed,
            stats.jumps_taken,
            stats.max_consecutive_steps,
            stats.slices_settled_by_evidence,
        )
    }

    /// Run the plain ring walk and the gap-assisted walk at each segment
    /// size over the same inputs, and require identical placements and walk
    /// counters. Returns the plain walk's result.
    fn assert_gap_oracle_matches_plain_walk(
        state: &RepairState,
        path: &Path,
        settled_locals: &[usize],
        foreign: &[usize],
        segment_sizes: &[usize],
    ) -> (BlockLocationSummary, FileScanStats) {
        let (plain_blocks, plain) = walk_with_evidence(
            state,
            path,
            settled_locals,
            WalkCursorKind::Ring,
            None,
            foreign,
        );
        for &segment_bytes in segment_sizes {
            let built = gap_oracle::ORACLES_BUILT.with(std::cell::Cell::get);
            let (blocks, stats) = walk_with_evidence(
                state,
                path,
                settled_locals,
                WalkCursorKind::Ring,
                Some(GapOracleConfig {
                    memory_limit: default_repair_memory_limit(),
                    segment_bytes,
                }),
                foreign,
            );
            assert_eq!(
                gap_oracle::ORACLES_BUILT.with(std::cell::Cell::get),
                built + 1,
                "segment {segment_bytes}: the pre-pass must actually run"
            );
            assert_eq!(
                blocks, plain_blocks,
                "segment {segment_bytes}: the pre-pass must not move a block"
            );
            assert_eq!(
                walk_counters(&stats),
                walk_counters(&plain),
                "segment {segment_bytes}: walk counters must match the plain walk"
            );
            if plain.slices_settled_by_evidence > 0 {
                assert!(stats.bytes_skipped_by_evidence > 0);
            }
        }
        (plain_blocks, plain)
    }

    /// `count` pseudo-random slices of `slice_size` bytes, no two alike.
    fn distinct_slices(count: usize, slice_size: usize) -> Vec<u8> {
        let mut state = 0x2545_f491_u32;
        (0..count * slice_size)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    const GAP_SEGMENT_SIZES: &[usize] = &[1, 7, 20, 64, 100, 8 * 1024 * 1024];

    #[test]
    fn gap_oracle_matches_the_plain_walk_over_clean_gaps() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let target = distinct_slices(16, slice);
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[3 * slice..4 * slice].fill(0xEE);
        damaged[7 * slice..8 * slice].fill(0x00);
        damaged[11 * slice + 5..11 * slice + 9].fill(0x11);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let settled: Vec<usize> = (0..16)
            .filter(|local| ![3, 7, 11].contains(local))
            .collect();
        let (_, plain) = assert_gap_oracle_matches_plain_walk(
            &state,
            &candidate,
            &settled,
            &[],
            GAP_SEGMENT_SIZES,
        );
        assert_eq!(plain.slices_settled_by_evidence, 13);
        assert!(plain.windows_stepped > 0);
    }

    #[test]
    fn gap_oracle_matches_the_plain_walk_over_a_displaced_slice() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let target = distinct_slices(16, slice);
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        // Thirteen bytes inserted ahead of slice 4: slices 4 and 5 sit at
        // unaligned offsets inside the damaged region, slice 6 loses its
        // tail, and slices 7 onward are back in place.
        let mut damaged = target[..4 * slice].to_vec();
        damaged.extend_from_slice(&[0xAB; 13]);
        damaged.extend_from_slice(&target[4 * slice..6 * slice]);
        damaged.extend_from_slice(&target[6 * slice + 13..]);
        assert_eq!(damaged.len(), target.len());
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let settled: Vec<usize> = (0..16).filter(|local| !(4..7).contains(local)).collect();
        let (blocks, plain) = assert_gap_oracle_matches_plain_walk(
            &state,
            &candidate,
            &settled,
            &[],
            GAP_SEGMENT_SIZES,
        );
        let file = &state.files[0];
        let located = |local: usize| {
            blocks[file.first_block + local]
                .as_ref()
                .map(|entry| entry.1)
        };
        assert_eq!(located(4), Some((4 * slice + 13) as u64));
        assert_eq!(located(5), Some((5 * slice + 13) as u64));
        assert_eq!(located(6), None);
        assert!(plain.windows_hashed >= 2);

        // The same, with slice 5 already held by another file: it is then
        // selectable here only as the expected block, which it is once
        // slice 4 has been placed.
        let foreign = [file.first_block + 5];
        assert_gap_oracle_matches_plain_walk(
            &state,
            &candidate,
            &settled,
            &foreign,
            GAP_SEGMENT_SIZES,
        );
    }

    #[test]
    fn gap_oracle_matches_the_plain_walk_with_duplicate_slices() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let mut target = distinct_slices(16, slice);
        // Slices 2, 9 and 13 are identical: one CRC, one MD5, three blocks.
        let repeated = target[2 * slice..3 * slice].to_vec();
        target[9 * slice..10 * slice].copy_from_slice(&repeated);
        target[13 * slice..14 * slice].copy_from_slice(&repeated);
        let other = distinct_slices(4, slice)
            .into_iter()
            .map(|byte| byte ^ 0x5A)
            .collect::<Vec<_>>();
        let set = synthetic_set(
            &[("target.bin", &target), ("other.bin", &other)],
            slice as u64,
        );
        let candidate = dir.path().join("target.bin");
        // Slices 8-10 are a damaged region holding the repeated content twice
        // at unaligned offsets, plus a displaced copy of the other file's
        // slice 1.
        let mut damaged = target.clone();
        damaged[8 * slice..11 * slice].fill(0xC3);
        damaged[8 * slice + 3..9 * slice + 3].copy_from_slice(&repeated);
        damaged[9 * slice + 9..10 * slice + 9].copy_from_slice(&repeated);
        damaged[10 * slice + 10..10 * slice + 10 + 40].copy_from_slice(&other[slice..slice + 40]);
        damaged[13 * slice..14 * slice].fill(0x00);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let settled: Vec<usize> = (0..16)
            .filter(|local| ![8, 9, 10, 13].contains(local))
            .collect();
        let (_, plain) = assert_gap_oracle_matches_plain_walk(
            &state,
            &candidate,
            &settled,
            &[],
            GAP_SEGMENT_SIZES,
        );
        assert!(plain.windows_hashed >= 2);
    }

    #[test]
    fn gap_oracle_matches_the_plain_walk_over_a_region_wider_than_a_segment() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let target = distinct_slices(24, slice);
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        // Slices 4 to 15 are damaged; slices 7 and 12 survive inside the
        // region at unaligned offsets.
        let mut damaged = target.clone();
        damaged[4 * slice..16 * slice].fill(0x77);
        damaged[6 * slice + 30..7 * slice + 30].copy_from_slice(&target[7 * slice..8 * slice]);
        damaged[12 * slice + 1..13 * slice + 1].copy_from_slice(&target[12 * slice..13 * slice]);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let settled: Vec<usize> = (0..24).filter(|local| !(4..16).contains(local)).collect();
        let (blocks, _) = assert_gap_oracle_matches_plain_walk(
            &state,
            &candidate,
            &settled,
            &[],
            GAP_SEGMENT_SIZES,
        );
        let file = &state.files[0];
        assert_eq!(
            blocks[file.first_block + 7].as_ref().map(|entry| entry.1),
            Some((6 * slice + 30) as u64)
        );
        assert_eq!(
            blocks[file.first_block + 12].as_ref().map(|entry| entry.1),
            Some((12 * slice + 1) as u64)
        );
    }

    #[test]
    fn gap_oracle_matches_the_plain_walk_when_the_last_gap_runs_to_eof() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        // Ten full slices and a 23-byte tail.
        let target = distinct_slices(11, slice)[..10 * slice + 23].to_vec();
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[7 * slice..].fill(0x42);
        // A displaced copy of slice 8 near the very end of the file.
        damaged[8 * slice + 20..9 * slice + 20].copy_from_slice(&target[8 * slice..9 * slice]);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let settled: Vec<usize> = (0..7).collect();
        let (blocks, _) = assert_gap_oracle_matches_plain_walk(
            &state,
            &candidate,
            &settled,
            &[],
            GAP_SEGMENT_SIZES,
        );
        let file = &state.files[0];
        assert_eq!(
            blocks[file.first_block + 8].as_ref().map(|entry| entry.1),
            Some((8 * slice + 20) as u64)
        );
    }

    #[test]
    fn gap_oracle_that_does_not_fit_leaves_the_plain_walk() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let target = distinct_slices(16, slice);
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[5 * slice..9 * slice].fill(0xEE);
        damaged[6 * slice + 2..7 * slice + 2].copy_from_slice(&target[6 * slice..7 * slice]);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let settled: Vec<usize> = (0..16).filter(|local| !(5..9).contains(local)).collect();

        let (plain_blocks, plain) = walk_with_evidence(
            &state,
            &candidate,
            &settled,
            WalkCursorKind::Ring,
            None,
            &[],
        );
        let built = gap_oracle::ORACLES_BUILT.with(std::cell::Cell::get);
        let (blocks, stats) = walk_with_evidence(
            &state,
            &candidate,
            &settled,
            WalkCursorKind::Ring,
            Some(GapOracleConfig {
                memory_limit: 4096,
                segment_bytes: 8 * 1024 * 1024,
            }),
            &[],
        );
        assert_eq!(
            gap_oracle::ORACLES_BUILT.with(std::cell::Cell::get),
            built,
            "a pre-pass that does not fit the limit must not run"
        );
        assert_eq!(blocks, plain_blocks);
        assert_eq!(walk_counters(&stats), walk_counters(&plain));
        // The fallback is the plain walk itself, read for read.
        assert_eq!(
            stats.bytes_skipped_by_evidence,
            plain.bytes_skipped_by_evidence
        );
    }

    #[test]
    fn gap_oracle_stops_on_cancel() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let target = distinct_slices(8, slice);
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[3 * slice..5 * slice].fill(0xEE);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let blocks = ScanBlockState::new(&state.blocks);
        let file = File::open(&candidate).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = scanner.build_gap_oracle(
            &file,
            &candidate,
            damaged.len() as u64,
            &[(0, 3 * slice as u64), (5 * slice as u64, 8 * slice as u64)],
            &blocks,
            GapOracleConfig {
                memory_limit: default_repair_memory_limit(),
                segment_bytes: 7,
            },
            Some(&cancel),
        );
        assert!(matches!(result, Err(Par2Error::Cancelled)));
    }

    // A slice-sized run of the bytes a block holds, repeated past the
    // pre-pass's per-segment cap: the segment is left to the walk, which
    // reads it itself, and the result is still the plain walk's.
    #[test]
    fn gap_oracle_leaves_a_dense_segment_to_the_walk() {
        let dir = tempdir().unwrap();
        let slice = 64usize;
        let mut target = distinct_slices(16, slice);
        target[2 * slice..3 * slice].fill(0x00);
        let set = synthetic_set(&[("target.bin", &target)], slice as u64);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        // Slices 2 to 9 all zero: slice 2 is in place and the rest is a long
        // run of windows whose CRC is slice 2's.
        damaged[2 * slice..10 * slice].fill(0x00);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let settled: Vec<usize> = (0..16).filter(|local| !(2..10).contains(local)).collect();
        assert_gap_oracle_matches_plain_walk(&state, &candidate, &settled, &[], GAP_SEGMENT_SIZES);
    }

    #[test]
    fn mapped_walk_matches_the_ring() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let mut target = Vec::new();
        for block in 0..8u8 {
            target.extend(
                (0..slice_size as usize)
                    .map(|index| block.wrapping_mul(37).wrapping_add(index as u8)),
            );
        }
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        let mut damaged = target.clone();
        damaged[3 * slice_size as usize..4 * slice_size as usize].fill(0xEE);
        fs::write(&candidate, &damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        // No evidence: both cursors step through the damaged slice and jump
        // over every other one.
        let (ring_blocks, ring_stats) =
            serial_walk_with_evidence(&state, &candidate, &[], WalkCursorKind::Ring);
        let (mapped_blocks, mapped_stats) =
            serial_walk_with_evidence(&state, &candidate, &[], WalkCursorKind::Mapped);
        assert_eq!(
            mapped_blocks, ring_blocks,
            "the cursor must not move a block"
        );
        assert_eq!(ring_stats.mode, FileScanMode::OrderedCanonical);
        assert_eq!(mapped_stats.mode, FileScanMode::OrderedCanonicalMapped);
        assert_eq!(mapped_stats.windows_stepped, ring_stats.windows_stepped);
        assert_eq!(mapped_stats.jumps_taken, ring_stats.jumps_taken);
        assert_eq!(mapped_stats.windows_stepped, slice_size);
        assert_eq!(mapped_stats.jumps_taken, 7);
        assert_eq!(mapped_stats.bytes_skipped_by_evidence, 0);

        // Seeded evidence: both enter past the leading run, step through the
        // damaged slice, and seek over the trailing run.
        let settled_locals = [0usize, 1, 2, 4, 5, 6, 7];
        let (ring_blocks, ring_stats) =
            serial_walk_with_evidence(&state, &candidate, &settled_locals, WalkCursorKind::Ring);
        let (mapped_blocks, mapped_stats) =
            serial_walk_with_evidence(&state, &candidate, &settled_locals, WalkCursorKind::Mapped);
        assert_eq!(mapped_blocks, ring_blocks, "the skip must not move a block");
        assert_eq!(mapped_stats.windows_stepped, ring_stats.windows_stepped);
        assert_eq!(mapped_stats.jumps_taken, ring_stats.jumps_taken);
        assert_eq!(mapped_stats.slices_settled_by_evidence, 7);
        assert_eq!(ring_stats.slices_settled_by_evidence, 7);
        assert_eq!(mapped_stats.jumps_taken, 1);
        // Both counters are measured. The ring streams two slices ahead of
        // the window, so the mapping, which touches only what a window
        // covers, can never report less saved than the ring does.
        assert!(mapped_stats.bytes_skipped_by_evidence >= ring_stats.bytes_skipped_by_evidence);
        assert!(mapped_stats.bytes_skipped_by_evidence > 0);
    }

    // A run of identical bytes longer than its one declared slice: every
    // window through the run has the block's CRC and MD5, and the block is
    // placed by the first. The walk steps through the rest without hashing
    // any of them, on either cursor.
    #[test]
    fn serial_walk_does_not_hash_windows_no_block_can_take() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let declared = vec![0u8; slice_size as usize];
        let set = synthetic_set(&[("zeros.bin", &declared)], slice_size);
        let candidate = dir.path().join("zeros.bin");
        fs::write(&candidate, vec![0u8; 3 * slice_size as usize]).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        for cursor_kind in [WalkCursorKind::Ring, WalkCursorKind::Mapped] {
            let (blocks, stats) = serial_walk_with_evidence(&state, &candidate, &[], cursor_kind);
            assert_eq!(stats.jumps_taken, 1, "the first window places the block");
            assert_eq!(stats.windows_stepped, slice_size);
            assert_eq!(stats.windows_hashed, 1, "only the first window is hashed");
            let (ring_blocks, _) =
                serial_walk_with_evidence(&state, &candidate, &[], WalkCursorKind::Ring);
            assert_eq!(blocks, ring_blocks);
        }
    }

    #[test]
    fn serial_walk_stops_when_cancellation_lands_mid_walk() {
        for cursor_kind in [WalkCursorKind::Ring, WalkCursorKind::Mapped] {
            let dir = tempdir().unwrap();
            let slice_size = 64u64;
            let declared = seeded_block(53, slice_size as usize);
            let set = synthetic_set(&[("rolling.bin", &declared)], slice_size);
            let candidate = dir.path().join("rolling.bin");
            // Nothing in the candidate matches, so the walk byte-steps the
            // whole file and cancellation has to be observed by the poll.
            fs::write(&candidate, vec![0x5Au8; 8 * SCANNER_CANCEL_CHECK_BYTES]).unwrap();
            let state = RepairState::from_set(dir.path(), set).unwrap();
            let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
            let target_file = state
                .files
                .iter()
                .find(|file| file.safe_path == candidate)
                .expect("described file");
            let baseline = state.blocks.clone();
            let mut blocks = ScanBlockState::new(&baseline);
            // Past the polls made before the walk, within the eight it
            // makes over the file.
            let cancel = CancellationToken::new();
            cancel_after_polls(&cancel, 4);

            let error = scanner
                .scan_file_ordered_canonical_serial(
                    &candidate,
                    BlockLocationKind::Canonical,
                    SourceFileScanLookup {
                        files: &state.files,
                        file_index_by_id: &state.file_index_by_id,
                    },
                    target_file,
                    &mut blocks,
                    ScanSkipOptions::disabled(),
                    &[],
                    cursor_kind,
                    Some(&cancel),
                    None,
                )
                .expect_err("cancellation stops a walk already under way");

            assert!(
                matches!(error, Par2Error::Cancelled),
                "{cursor_kind:?}: got {error:?}"
            );
        }
    }

    #[test]
    fn crc32_polled_hashes_like_crc32_and_stops_on_cancel() {
        let small = seeded_block(3, 4096);
        let large = seeded_block(7, 3 * SCANNER_CANCEL_CHECK_BYTES + 17);
        let live = CancellationToken::new();
        for data in [&small, &large] {
            let expected = checksum::crc32(data);
            assert_eq!(crc32_polled(data, None).unwrap(), expected);
            assert_eq!(crc32_polled(data, Some(&live)).unwrap(), expected);
        }

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        for data in [&small, &large] {
            let error = crc32_polled(data, Some(&cancelled)).expect_err("cancelled");
            assert!(matches!(error, Par2Error::Cancelled), "got {error:?}");
        }
    }

    #[test]
    fn mmap_scan_stops_on_a_cancelled_token() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let target: Vec<u8> = (0..4 * slice_size as usize).map(|i| i as u8).collect();
        let set = synthetic_set(&[("target.bin", &target)], slice_size);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, &target).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let baseline = state.blocks.clone();
        let mut blocks = ScanBlockState::new(&baseline);
        let cancel = CancellationToken::new();
        cancel.cancel();

        let error = scanner
            .scan_file_mmap_state(
                &candidate,
                BlockLocationKind::Canonical,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
                ScanSkipOptions::disabled(),
                Some(&cancel),
            )
            .expect_err("a cancelled token stops the scan at entry");

        assert!(matches!(error, Par2Error::Cancelled), "got {error:?}");
    }

    #[test]
    fn mmap_scan_stops_when_cancellation_lands_mid_scan() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let declared = seeded_block(53, slice_size as usize);
        let set = synthetic_set(&[("rolling.bin", &declared)], slice_size);
        let candidate = dir.path().join("rolling.bin");
        // Nothing in the candidate matches, so the scan byte-steps the whole
        // file and cancellation has to be observed by the periodic poll.
        fs::write(&candidate, vec![0x5Au8; 8 * SCANNER_CANCEL_CHECK_BYTES]).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let baseline = state.blocks.clone();
        let mut blocks = ScanBlockState::new(&baseline);
        // Past the polls made before the scan, within the eight it makes
        // over the file.
        let cancel = CancellationToken::new();
        cancel_after_polls(&cancel, 4);

        let error = scanner
            .scan_file_mmap_state(
                &candidate,
                BlockLocationKind::Canonical,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
                ScanSkipOptions::disabled(),
                Some(&cancel),
            )
            .expect_err("cancellation stops a scan already under way");

        assert!(matches!(error, Par2Error::Cancelled), "got {error:?}");
    }

    #[test]
    fn scan_finds_complete_renamed_file_and_copy_only_repair_installs_canonical() {
        let dir = tempdir().unwrap();
        let data = b"block-zero--block-one--tail".to_vec();
        let set = synthetic_set(&[("nested/movie.r00", &data)], 8);
        let renamed = dir.path().join("scrambled.bin");
        fs::write(&renamed, &data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        assert!(!state.files_are_canonical_complete());
        assert_eq!(
            state
                .outcome(
                    Par2RepairStatus::RepairPossible,
                    0,
                    0,
                    PacketDiagnostics::default(),
                    ScanDiagnostics::default(),
                    verification.clone(),
                )
                .files_renamed,
            1
        );

        let wrong_block_source = dir.path().join("wrong-block.bin");
        fs::write(&wrong_block_source, vec![0u8; data.len()]).unwrap();
        let file = state
            .files
            .iter()
            .find(|file| file.safe_name == "nested/movie.r00")
            .unwrap();
        state.blocks[file.first_block].location = Some(BlockLocation {
            source: SourceLocation::Path(wrong_block_source),
            offset: 0,
            len: state.blocks[file.first_block].expected_len,
            kind: BlockLocationKind::Extra,
        });

        let repair = state.repair(&options, &verification).unwrap();
        let access = DiskFileAccess::new(repair.staging.path().to_path_buf(), &state.set);
        let post = verify_all(&state.set, &access);
        assert_eq!(post.total_missing_blocks, 0);

        state.install_repaired_files(&repair, &options).unwrap();
        assert_eq!(fs::read(dir.path().join("nested/movie.r00")).unwrap(), data);
        assert!(renamed.exists());
    }

    #[test]
    fn scan_uses_partial_blocks_from_extra_file() {
        let dir = tempdir().unwrap();
        let target = b"aaaabbbbccccdddd".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 4);
        fs::write(dir.path().join("partial.bin"), b"xxxxbbbbzzzzdddd").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 2);
        assert_eq!(
            state
                .blocks
                .iter()
                .filter(|block| block.location.is_some())
                .count(),
            2
        );
    }

    #[test]
    fn scan_parallel_extra_batch_merges_partial_blocks() {
        let dir = tempdir().unwrap();
        let target = b"aaaabbbbccccdddd".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 4);
        let first = dir.path().join("first.partial");
        let second = dir.path().join("second.partial");
        fs::write(&first, b"aaaaxxxxccccyyyy").unwrap();
        fs::write(&second, b"zzzzbbbbqqqqdddd").unwrap();

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let scan = pool.install(|| state.scan(&options)).unwrap();
        let verification = state.verification_result();

        assert_eq!(scan.files_scanned, 2);
        assert_eq!(scan.blocks_found, 4);
        assert_eq!(verification.total_missing_blocks, 0);
        assert_eq!(
            state.blocks[0]
                .location
                .as_ref()
                .and_then(|location| location.path()),
            Some(first.as_path())
        );
        assert_eq!(
            state.blocks[1]
                .location
                .as_ref()
                .and_then(|location| location.path()),
            Some(second.as_path())
        );
        assert_eq!(
            state.blocks[2]
                .location
                .as_ref()
                .and_then(|location| location.path()),
            Some(first.as_path())
        );
        assert_eq!(
            state.blocks[3]
                .location
                .as_ref()
                .and_then(|location| location.path()),
            Some(second.as_path())
        );
    }

    #[test]
    fn copy_only_repair_assembles_mixed_target_from_extra_blocks() {
        let dir = tempdir().unwrap();
        let target = b"aaaabbbbccccdddd".to_vec();
        let set = synthetic_set(&[("target.bin", &target)], 4);
        fs::write(dir.path().join("target.bin"), b"aaaaxxxxccccyyyy").unwrap();
        fs::write(dir.path().join("extra.bin"), b"zzzzbbbbqqqqdddd").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        assert!(!state.files_are_canonical_complete());
        assert!(matches!(
            verification.repairable,
            Repairability::Repairable {
                blocks_needed: 0,
                ..
            }
        ));

        let repair = state.repair(&options, &verification).unwrap();
        state.install_repaired_files(&repair, &options).unwrap();
        assert_eq!(fs::read(dir.path().join("target.bin")).unwrap(), target);
    }

    #[test]
    fn copy_only_repair_corrects_swapped_complete_files() {
        let dir = tempdir().unwrap();
        let alpha = b"alpha---alpha---".to_vec();
        let beta = b"beta----beta----".to_vec();
        let set = synthetic_set(&[("alpha.bin", &alpha), ("beta.bin", &beta)], 8);
        fs::write(dir.path().join("alpha.bin"), &beta).unwrap();
        fs::write(dir.path().join("beta.bin"), &alpha).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        assert_eq!(
            state
                .files
                .iter()
                .filter(|file| file.complete_location.is_some())
                .count(),
            2
        );
        assert!(!state.files_are_canonical_complete());

        let repair = state.repair(&options, &verification).unwrap();
        state.install_repaired_files(&repair, &options).unwrap();
        assert_eq!(fs::read(dir.path().join("alpha.bin")).unwrap(), alpha);
        assert_eq!(fs::read(dir.path().join("beta.bin")).unwrap(), beta);
    }

    #[test]
    fn scan_skips_extra_candidates_when_canonical_files_are_complete() {
        let dir = tempdir().unwrap();
        let data = b"complete-target".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        fs::write(dir.path().join("target.bin"), &data).unwrap();
        fs::write(dir.path().join("aaa-extra.bin"), b"unrelated extra data").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let scan = state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(scan.files_scanned, 1);
        assert_eq!(scan.bytes_scanned, data.len() as u64);
        assert_eq!(verification.total_missing_blocks, 0);
        assert!(state.files_are_canonical_complete());
        assert!(matches!(verification.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn scan_skips_par2_marker_extra_paths() {
        let dir = tempdir().unwrap();
        let data = b"complete-target-hidden-in-par2-path".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let marker_paths = [
            dir.path().join("extra.par2"),
            dir.path().join("extra.PAR2"),
            dir.path().join("extra.par2.bak"),
        ];
        for path in &marker_paths {
            fs::write(path, &data).unwrap();
        }

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.extra_paths.extend(marker_paths.iter().cloned());
        let scan = state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(scan.files_scanned, 0);
        assert_eq!(verification.total_missing_blocks, state.blocks.len() as u32);
        assert!(state.blocks.iter().all(|block| block.location.is_none()));
    }

    #[test]
    fn scan_ignores_zero_byte_extra_as_complete_source() {
        let dir = tempdir().unwrap();
        let set = synthetic_set(&[("target.bin", b"")], 4);
        let extra = dir.path().join("renamed-empty.bin");
        fs::write(&extra, []).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.extra_paths.push(extra);
        let scan = state.scan(&options).unwrap();

        assert_eq!(scan.files_scanned, 1);
        assert!(state.files[0].complete_location.is_none());
    }

    #[test]
    fn scan_canonicalizes_explicit_extra_paths_before_deduping() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("base");
        fs::create_dir(&base).unwrap();
        let data = b"complete-target-from-extra".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let extra = dir.path().join("extra.bin");
        fs::write(&extra, &data).unwrap();
        fs::create_dir(dir.path().join("subdir")).unwrap();

        let mut state = RepairState::from_set(&base, set).unwrap();
        let mut options = Par2RepairerOptions::new(base, Vec::new());
        options.extra_paths.push(extra.clone());
        options
            .extra_paths
            .push(dir.path().join("subdir").join("..").join("extra.bin"));
        let scan = state.scan(&options).unwrap();
        let verification = state.verification_result();
        let canonical_extra = canonical_extra_path(&extra);

        assert_eq!(scan.files_scanned, 1);
        assert_eq!(verification.total_missing_blocks, 0);
        assert_eq!(
            state.blocks[0]
                .location
                .as_ref()
                .and_then(|location| location.path()),
            Some(canonical_extra.as_path())
        );
    }

    /// A directory can hold the volumes of a *different* recovery set, whose
    /// bytes cannot contain this set's slices at any offset. Naming them keeps
    /// the extra scan from reading them window by window. The first half of
    /// this test is the cost being avoided: without the exclusion the same
    /// file is read end to end.
    #[test]
    fn scan_excludes_named_paths_from_extra_candidates() {
        let dir = tempdir().unwrap();
        let data = b"complete-target-inside-a-foreign-volume".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let foreign = dir.path().join("other-set.rar");
        fs::write(&foreign, &data).unwrap();

        let mut discovered = RepairState::from_set(dir.path(), set.clone()).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let scan = discovered.scan(&options).unwrap();
        assert_eq!(scan.files_scanned, 1);
        assert_eq!(scan.bytes_scanned, data.len() as u64);

        let mut excluded = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.exclude_paths.push(foreign);
        let scan = excluded.scan(&options).unwrap();

        assert_eq!(scan.files_scanned, 0);
        assert_eq!(scan.bytes_scanned, 0);
        assert!(excluded.blocks.iter().all(|block| block.location.is_none()));
    }

    /// The exclusion is a list of paths, not a switch: an extra the caller did
    /// not name is still discovered and still scanned, which is what makes a
    /// renamed source findable.
    #[test]
    fn scan_still_reads_extras_the_exclusion_does_not_name() {
        let dir = tempdir().unwrap();
        let data = b"complete-target-beside-a-foreign-volume".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let foreign = dir.path().join("other-set.rar");
        fs::write(&foreign, b"bytes belonging to another recovery set").unwrap();
        fs::write(dir.path().join("renamed.bin"), &data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.exclude_paths.push(foreign);
        let scan = state.scan(&options).unwrap();

        assert_eq!(scan.files_scanned, 1);
        assert_eq!(scan.bytes_scanned, data.len() as u64);
        assert_eq!(state.verification_result().total_missing_blocks, 0);
    }

    /// Exclusions are matched on the canonicalised path, the same key the
    /// discovered candidates and the explicit extras are keyed by, so an
    /// exclusion spelled differently from the walk's own spelling still lands.
    #[test]
    fn scan_canonicalizes_exclusions_before_matching_candidates() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("base");
        fs::create_dir(&base).unwrap();
        fs::create_dir(base.join("subdir")).unwrap();
        let data = b"complete-target-reached-by-two-spellings".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        fs::write(base.join("other-set.rar"), &data).unwrap();

        let mut state = RepairState::from_set(&base, set).unwrap();
        let mut options = Par2RepairerOptions::new(base.clone(), Vec::new());
        options
            .exclude_paths
            .push(base.join("subdir").join("..").join("other-set.rar"));
        let scan = state.scan(&options).unwrap();

        assert_eq!(scan.files_scanned, 0);
        assert_eq!(scan.bytes_scanned, 0);
        assert!(state.blocks.iter().all(|block| block.location.is_none()));
    }

    /// With discovery off the directory walk contributes nothing, so a caller
    /// that already knows what the tree holds pays for exactly the extras it
    /// named and no others.
    #[test]
    fn scan_without_extra_discovery_reads_only_explicit_extras() {
        let dir = tempdir().unwrap();
        let data = b"complete-target-not-worth-discovering".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let undiscovered = dir.path().join("undiscovered.bin");
        fs::write(&undiscovered, &data).unwrap();

        let mut ignored = RepairState::from_set(dir.path(), set.clone()).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.discover_extras = false;
        let scan = ignored.scan(&options).unwrap();
        assert_eq!(scan.files_scanned, 0);
        assert_eq!(scan.bytes_scanned, 0);

        let mut named = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.discover_extras = false;
        options.extra_paths.push(undiscovered);
        let scan = named.scan(&options).unwrap();

        assert_eq!(scan.files_scanned, 1);
        assert_eq!(scan.bytes_scanned, data.len() as u64);
        assert_eq!(named.verification_result().total_missing_blocks, 0);
    }

    /// A carry stays usable across passes that agree on the exclusion. The
    /// excluded file contributes no snapshot entry — nothing observed it — so
    /// the gate that re-stats what the scan saw has nothing to say about it,
    /// and the carried analysis installs as it would without the exclusion.
    #[test]
    fn scan_carry_applies_across_a_shared_exclusion() {
        let dir = tempdir().unwrap();
        let slice_size = 8u64;
        let file_data = b"alpha---beta----gamma---".to_vec();
        let set = synthetic_set(&[("target.bin", &file_data)], slice_size);
        let mut damaged = file_data.clone();
        damaged[..slice_size as usize].fill(0);
        fs::write(dir.path().join("target.bin"), &damaged).unwrap();
        let foreign = dir.path().join("other-set.rar");
        fs::write(&foreign, &file_data).unwrap();

        let mut analyze = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        analyze.file_set = Some(set.clone());
        analyze.repair = false;
        analyze.exclude_paths = vec![foreign.clone()];
        let (first, carry) = Par2Repairer::new(analyze)
            .verify_or_repair_carrying()
            .unwrap();
        assert!(first.verification.total_missing_blocks > 0, "{first:#?}");
        assert_eq!(
            first.scan.bytes_scanned,
            damaged.len() as u64,
            "the excluded volume must not be read: {first:#?}"
        );
        let carry = carry.expect("an analyze pass carries its scan state");

        let mut second = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        second.file_set = Some(set);
        second.repair = false;
        second.exclude_paths = vec![foreign];
        second.scan_carry = Some(carry);
        let outcome = Par2Repairer::new(second).verify_or_repair().unwrap();

        assert!(outcome.carry.carry_attempted, "{outcome:#?}");
        assert!(outcome.carry.carry_applied, "{outcome:#?}");
        assert_eq!(
            outcome.verification.total_missing_blocks, first.verification.total_missing_blocks,
            "{outcome:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scan_does_not_follow_symlinked_extra_directories() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let base = dir.path().join("base");
        let outside = dir.path().join("outside");
        fs::create_dir(&base).unwrap();
        fs::create_dir(&outside).unwrap();

        let data = b"outside-complete-target".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        fs::write(outside.join("candidate.bin"), &data).unwrap();
        symlink(&outside, base.join("linked-outside")).unwrap();

        let mut state = RepairState::from_set(&base, set).unwrap();
        let options = Par2RepairerOptions::new(base.clone(), Vec::new());
        let scan = state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(scan.files_scanned, 0);
        assert_eq!(verification.total_missing_blocks, state.blocks.len() as u32);
        assert!(state.blocks.iter().all(|block| block.location.is_none()));
    }

    #[cfg(unix)]
    #[test]
    fn scan_does_not_follow_explicit_symlinked_extra_files() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let base = dir.path().join("base");
        fs::create_dir(&base).unwrap();
        let data = b"symlinked-complete-target".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let outside = dir.path().join("outside.bin");
        let linked = base.join("linked-extra.bin");
        fs::write(&outside, &data).unwrap();
        symlink(&outside, &linked).unwrap();

        let mut state = RepairState::from_set(&base, set).unwrap();
        let mut options = Par2RepairerOptions::new(base, Vec::new());
        options.extra_paths.push(linked);
        let scan = state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(scan.files_scanned, 0);
        assert_eq!(verification.total_missing_blocks, state.blocks.len() as u32);
        assert!(state.blocks.iter().all(|block| block.location.is_none()));
    }

    #[cfg(unix)]
    #[test]
    fn scan_skips_unreadable_extra_directories() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let base = dir.path().join("base");
        let closed = base.join("closed");
        fs::create_dir_all(&closed).unwrap();

        let data = b"visible-complete-target".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 4);
        let visible = base.join("candidate.bin");
        fs::write(&visible, &data).unwrap();

        let original_perms = fs::metadata(&closed).unwrap().permissions();
        let mut closed_perms = original_perms.clone();
        closed_perms.set_mode(0o0);
        fs::set_permissions(&closed, closed_perms).unwrap();

        let mut state = RepairState::from_set(&base, set).unwrap();
        let options = Par2RepairerOptions::new(base.clone(), Vec::new());
        let scan = state.scan(&options);

        fs::set_permissions(&closed, original_perms).unwrap();

        let scan = scan.unwrap();
        assert_eq!(scan.files_scanned, 1);
        assert_eq!(
            state.blocks[0]
                .location
                .as_ref()
                .and_then(|location| location.path()),
            Some(visible.as_path())
        );
    }

    #[test]
    fn duplicate_basenames_in_different_directories_stay_distinct() {
        let dir = tempdir().unwrap();
        let first = b"first---payload".to_vec();
        let second = b"second--payload".to_vec();
        let set = synthetic_set(
            &[
                ("season1/episode.mkv", &first),
                ("season2/episode.mkv", &second),
            ],
            8,
        );
        fs::create_dir_all(dir.path().join("season1")).unwrap();
        fs::create_dir_all(dir.path().join("season2")).unwrap();
        fs::write(dir.path().join("season1/episode.mkv"), &first).unwrap();
        fs::write(dir.path().join("season2/episode.mkv"), &second).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        assert!(state.files_are_canonical_complete());
        assert!(matches!(verification.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn recoverable_file_without_ifsc_verifies_by_full_hash() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        set.slice_checksums.clear();
        fs::write(dir.path().join("target.bin"), &data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        assert!(matches!(
            verification.files.first().map(|file| &file.status),
            Some(FileStatus::Complete)
        ));
        assert!(matches!(verification.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn large_recoverable_file_without_ifsc_does_not_skip_full_hash() {
        let dir = tempdir().unwrap();
        let data = (0..CANONICAL_COMPLETE_HASH_SKIP_BYTES + 17)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();
        let mut set = synthetic_set(&[("target.bin", &data)], 64);
        set.slice_checksums.clear();
        fs::write(dir.path().join("target.bin"), &data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(state.inconsistent_packets, 1);
        assert_eq!(state.files[0].block_count, 0);
        assert_eq!(verification.total_missing_blocks, 0);
        assert!(matches!(
            verification.files.first().map(|file| &file.status),
            Some(FileStatus::Complete)
        ));
        assert!(matches!(verification.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn recoverable_file_without_ifsc_rejects_wrong_existing_target() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        set.slice_checksums.clear();
        fs::write(dir.path().join("target.bin"), b"ccccdddd").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(state.inconsistent_packets, 1);
        assert_eq!(state.files[0].block_count, 0);
        assert_eq!(verification.total_missing_blocks, 2);
        assert!(matches!(
            verification.files.first().map(|file| &file.status),
            Some(FileStatus::Damaged(2))
        ));
        assert!(matches!(
            verification.repairable,
            Repairability::Insufficient { .. }
        ));
    }

    #[test]
    fn recoverable_file_without_ifsc_is_repairable_with_enough_parity() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        set.slice_checksums.clear();
        for exponent in 0..2u32 {
            set.recovery_slices.insert(
                exponent,
                crate::par2_set::RecoverySlice {
                    exponent,
                    data: bytes::Bytes::from(vec![0u8; 4]).into(),
                },
            );
        }
        fs::write(dir.path().join("target.bin"), b"ccccdddd").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(state.inconsistent_packets, 1);
        assert_eq!(state.files[0].block_count, 0);
        assert_eq!(verification.total_missing_blocks, 2);
        assert!(matches!(
            verification.repairable,
            Repairability::Repairable {
                blocks_needed: 2,
                blocks_available: 2
            }
        ));
    }

    #[test]
    fn recoverable_file_with_invalid_ifsc_stays_visible_but_unrepairable() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        let file_id = set.recovery_file_ids[0];
        set.slice_checksums.get_mut(&file_id).unwrap().pop();

        let state = RepairState::from_set(dir.path(), set).unwrap();
        let verification = state.verification_result();

        assert_eq!(state.inconsistent_packets, 1);
        assert_eq!(state.files[0].block_count, 0);
        assert_eq!(verification.total_missing_blocks, 2);
        assert!(matches!(
            verification.files.first().map(|file| &file.status),
            Some(FileStatus::Missing)
        ));
        assert!(matches!(
            verification.repairable,
            Repairability::Insufficient { .. }
        ));
    }

    #[test]
    fn recoverable_file_with_invalid_ifsc_verifies_by_full_hash() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        let file_id = set.recovery_file_ids[0];
        set.slice_checksums.get_mut(&file_id).unwrap().pop();
        fs::write(dir.path().join("target.bin"), &data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(state.inconsistent_packets, 1);
        assert_eq!(state.files[0].block_count, 0);
        assert_eq!(verification.total_missing_blocks, 0);
        assert!(matches!(
            verification.files.first().map(|file| &file.status),
            Some(FileStatus::Complete)
        ));
        assert!(matches!(verification.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn recoverable_file_without_description_is_discarded() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        let file_id = set.recovery_file_ids[0];
        set.files.remove(&file_id);
        set.slice_checksums.remove(&file_id);

        let state = RepairState::from_set(dir.path(), set).unwrap();
        let verification = state.verification_result();

        assert_eq!(state.inconsistent_packets, 1);
        assert_eq!(state.discarded_recoverable_files, 1);
        assert!(state.files.is_empty());
        assert_eq!(verification.files.len(), 0);
        assert_eq!(verification.total_missing_blocks, 0);
        assert!(matches!(
            verification.repairable,
            Repairability::Insufficient { .. }
        ));
        assert!(!state.files_are_canonical_complete());
    }

    #[test]
    fn recovery_packet_with_wrong_size_is_discarded_from_capacity() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        set.recovery_slices.insert(
            0,
            crate::par2_set::RecoverySlice {
                exponent: 0,
                data: crate::packet::recovery::RecoverySliceData::InMemory(
                    bytes::Bytes::from_static(b"bad"),
                ),
            },
        );

        let state = RepairState::from_set(dir.path(), set).unwrap();

        assert_eq!(state.discarded_recovery_blocks, 1);
        assert_eq!(state.set.recovery_block_count(), 0);
    }

    #[test]
    fn recoverable_file_without_ifsc_can_be_copy_only_adopted() {
        let dir = tempdir().unwrap();
        let data = b"aaaabbbb".to_vec();
        let mut set = synthetic_set(&[("target.bin", &data)], 4);
        set.slice_checksums.clear();
        fs::write(dir.path().join("renamed.bin"), &data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        assert!(matches!(
            verification.files.first().map(|file| &file.status),
            Some(FileStatus::Renamed(_))
        ));
        assert!(matches!(
            verification.repairable,
            Repairability::Repairable {
                blocks_needed: 0,
                ..
            }
        ));

        let repair = state.repair(&options, &verification).unwrap();
        state.install_repaired_files(&repair, &options).unwrap();

        assert_eq!(fs::read(dir.path().join("target.bin")).unwrap(), data);
    }

    #[test]
    fn install_repaired_files_does_not_replace_a_directory() {
        let dir = tempdir().unwrap();
        let data = b"target--target--".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        let extra = dir.path().join("target.extra");
        let target = dir.path().join("target.bin");
        fs::write(&extra, &data).unwrap();
        fs::create_dir(&target).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.extra_paths = vec![extra.clone()];
        state.scan(&options).unwrap();
        let verification = state.verification_result();
        let repair = state.repair(&options, &verification).unwrap();
        let error = state
            .install_repaired_files(&repair, &options)
            .expect_err("a repair must not replace an existing directory");

        assert!(matches!(error, Par2Error::Io(_)));
        assert!(target.is_dir());
        assert_eq!(fs::read(extra).unwrap(), data);
    }

    #[cfg(unix)]
    #[test]
    fn install_refuses_a_swapped_staging_entry_without_touching_its_target() {
        use std::os::unix::fs::PermissionsExt;
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Swap {
            Folder,
            Symlink,
            HardLink,
            OtherFile,
            SecondLink,
        }
        let data = b"target--target--".to_vec();
        for (swap, target_exists) in [
            Swap::Folder,
            Swap::Symlink,
            Swap::HardLink,
            Swap::OtherFile,
            Swap::SecondLink,
        ]
        .into_iter()
        .flat_map(|swap| [(swap, true), (swap, false)])
        {
            let case = format!("{swap:?}, target exists: {target_exists}");
            // One temporary folder, so a hard link never crosses filesystems.
            let parent = tempdir().unwrap();
            let dir = parent.path().join("job");
            let outside = parent.path().join("outside");
            fs::create_dir(&dir).unwrap();
            fs::create_dir(&outside).unwrap();
            let victim = outside.join("target.bin");
            fs::write(&victim, b"outside").unwrap();
            fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
            let set = synthetic_set(&[("target.bin", &data)], 8);
            let extra = dir.join("target.extra");
            let target = dir.join("target.bin");
            fs::write(&extra, &data).unwrap();
            if target_exists {
                fs::write(&target, b"damaged-target--").unwrap();
                fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
            }

            let mut state = RepairState::from_set(&dir, set).unwrap();
            let mut options = Par2RepairerOptions::new(dir.clone(), Vec::new());
            options.extra_paths = vec![extra];
            state.scan(&options).unwrap();
            let verification = state.verification_result();
            let repair = state.repair(&options, &verification).unwrap();
            let staged = repair.staging.path().join("target.bin");
            match swap {
                Swap::Folder => {
                    fs::rename(repair.staging.path(), dir.join("moved")).unwrap();
                    std::os::unix::fs::symlink(&outside, repair.staging.path()).unwrap();
                }
                Swap::Symlink => {
                    fs::remove_file(&staged).unwrap();
                    std::os::unix::fs::symlink(&victim, &staged).unwrap();
                }
                Swap::HardLink => {
                    fs::remove_file(&staged).unwrap();
                    fs::hard_link(&victim, &staged).unwrap();
                }
                Swap::OtherFile => {
                    // Not detected: only what the install may touch is checked.
                    let other = outside.join("other.bin");
                    fs::write(&other, b"other--other--!!").unwrap();
                    fs::rename(&other, &staged).unwrap();
                }
                Swap::SecondLink => fs::hard_link(&staged, outside.join("kept.bin")).unwrap(),
            }

            let installed = state.install_repaired_files(&repair, &options);
            assert_eq!(fs::read(&victim).unwrap(), b"outside", "{case}");
            assert_eq!(
                fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
                0o600,
                "{case}"
            );
            if swap == Swap::Folder {
                // The install acts on the folder the repair staged into.
                installed.unwrap();
                assert_eq!(fs::read(&target).unwrap(), data, "{case}");
                continue;
            }
            if swap == Swap::OtherFile {
                let mut left = fs::read_dir(&outside).unwrap();
                assert_eq!(left.next().unwrap().unwrap().path(), victim, "{case}");
                assert!(left.next().is_none(), "{case}");
                continue;
            }
            assert!(installed.is_err(), "{case}: a swapped entry was installed");
            if target_exists {
                assert_eq!(fs::read(&target).unwrap(), b"damaged-target--", "{case}");
            } else {
                assert!(!target.exists(), "{case}");
            }
            assert!(!dir.join("target.bin.1").exists(), "{case}: a backup");
        }
    }

    #[cfg(unix)]
    #[test]
    fn install_repaired_files_rolls_back_previous_targets_on_later_error() {
        let dir = tempdir().unwrap();
        let first = b"first---first---".to_vec();
        let second = b"second--second--".to_vec();
        let first_damaged = b"damaged-first---".to_vec();
        let set = synthetic_set(&[("first.bin", &first), ("second.bin", &second)], 8);
        let first_extra = dir.path().join("first.extra");
        let second_extra = dir.path().join("second.extra");
        let dangling_target = dir.path().join("missing-link-target.bin");

        fs::write(dir.path().join("first.bin"), &first_damaged).unwrap();
        fs::write(&first_extra, &first).unwrap();
        fs::write(&second_extra, &second).unwrap();
        std::os::unix::fs::symlink(&dangling_target, dir.path().join("second.bin")).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let mut options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        options.extra_paths = vec![first_extra, second_extra];
        state.scan(&options).unwrap();
        let verification = state.verification_result();

        assert_eq!(verification.total_missing_blocks, 0);
        let repair = state.repair(&options, &verification).unwrap();
        let error = state
            .install_repaired_files(&repair, &options)
            .expect_err("dangling second symlink target should fail install");

        assert!(matches!(error, Par2Error::Io(_)));
        assert_eq!(
            fs::read(dir.path().join("first.bin")).unwrap(),
            first_damaged
        );
        assert!(
            fs::symlink_metadata(dir.path().join("second.bin"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|entry| entry.ok())
                .all(|entry| !entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".weaver-par2-backup."))
        );
    }

    #[test]
    fn short_block_scan_matches_canonical_offset_with_trailing_garbage() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        fs::write(dir.path().join("target.bin"), b"ABCDEFGH12345JUNK").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();

        let file = state
            .files
            .iter()
            .find(|file| file.safe_name == "target.bin")
            .unwrap();
        let last_block = &state.blocks[file.first_block + file.block_count - 1];
        let location = last_block.location.as_ref().unwrap();
        assert_eq!(
            location.path(),
            Some(dir.path().join("target.bin").as_path())
        );
        assert_eq!(location.offset, 8);
    }

    #[test]
    fn short_block_scan_matches_shifted_extra_file_data() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        fs::write(dir.path().join("interior.bin"), b"xxxx12345yyyy").unwrap();
        fs::write(dir.path().join("tail.bin"), b"zzzz12345").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        state.scan(&options).unwrap();

        let file = state
            .files
            .iter()
            .find(|file| file.safe_name == "target.bin")
            .unwrap();
        let last_block = &state.blocks[file.first_block + file.block_count - 1];
        let location = last_block.location.as_ref().unwrap();
        assert_eq!(
            location.path(),
            Some(dir.path().join("interior.bin").as_path())
        );
        assert_eq!(location.offset, 4);
    }

    /// Distinct pseudo-random bytes per seed, so no two synthetic files ever
    /// share block content by accident.
    fn relocation_filler(seed: u64, len: usize) -> Vec<u8> {
        let mut value = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                value ^= value << 13;
                value ^= value >> 7;
                value ^= value << 17;
                (value & 0xFF) as u8
            })
            .collect()
    }

    /// A set of `count` files, each `full_slices` whole slices plus a terminal
    /// short slice of `short_len` bytes, written to disk under their canonical
    /// names with one whole slice corrupted so no whole-file hash match can
    /// short-circuit the block scan.
    fn damaged_canonical_short_block_set(
        dir: &Path,
        slice_size: u64,
        full_slices: usize,
        tails: &[usize],
    ) -> Par2FileSet {
        let sources = tails
            .iter()
            .enumerate()
            .map(|(index, tail)| {
                (
                    format!("part{index}.bin"),
                    relocation_filler(index as u64 + 1, full_slices * slice_size as usize + tail),
                )
            })
            .collect::<Vec<_>>();
        let described = sources
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect::<Vec<_>>();
        let set = synthetic_set(&described, slice_size);
        for (name, data) in &sources {
            let mut damaged = data.clone();
            damaged[slice_size as usize..2 * slice_size as usize].fill(0xEE);
            fs::write(dir.join(name), damaged).unwrap();
        }
        set
    }

    fn short_block_of<'a>(state: &'a RepairState, safe_name: &str) -> &'a SourceBlock {
        let file = state
            .files
            .iter()
            .find(|file| file.safe_name == safe_name)
            .expect("described file");
        &state.blocks[file.first_block + file.block_count - 1]
    }

    fn distinct_short_lengths(state: &RepairState) -> Vec<u64> {
        let mut lengths = state
            .hash_table
            .short_blocks
            .iter()
            .map(|index| state.blocks[*index].expected_len)
            .collect::<Vec<_>>();
        lengths.sort_unstable();
        lengths.dedup();
        lengths
    }

    /// The common case, and the shape that used to be quadratic: every file
    /// carries a terminal short block at its own slice offset, so the targeted
    /// checks place all of them and the exhaustive relocation search is never
    /// entered — even though every candidate is damaged elsewhere and so still
    /// holds unexplained bytes.
    #[test]
    fn canonical_terminal_short_blocks_never_enter_the_relocation_search() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let set = damaged_canonical_short_block_set(dir.path(), slice_size, 3, &[21, 21, 21, 21]);

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        assert_eq!(distinct_short_lengths(&state), vec![21]);
        for index in 0..4 {
            let block = short_block_of(&state, &format!("part{index}.bin"));
            let location = block
                .location
                .as_ref()
                .expect("terminal short block placed");
            assert_eq!(location.offset, 3 * slice_size);
            assert_eq!(
                location.path(),
                Some(dir.path().join(format!("part{index}.bin")).as_path())
            );
        }
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 0);
        assert_eq!(diagnostics.short_relocation_windows_stepped, 0);
        assert_eq!(diagnostics.short_relocation_bytes_read, 0);
    }

    /// The measured production shape: many files sharing one short length plus
    /// a final file with a different one. Two distinct lengths used to mean two
    /// whole-file sweeps *per candidate*; now they mean none.
    #[test]
    fn two_distinct_short_lengths_never_enter_the_relocation_search() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let set = damaged_canonical_short_block_set(dir.path(), slice_size, 3, &[21, 21, 21, 37]);

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        assert_eq!(distinct_short_lengths(&state), vec![21, 37]);
        for index in 0..4 {
            let block = short_block_of(&state, &format!("part{index}.bin"));
            let location = block
                .location
                .as_ref()
                .expect("terminal short block placed");
            assert_eq!(location.offset, 3 * slice_size);
        }
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 0);
        assert_eq!(diagnostics.short_relocation_windows_stepped, 0);
    }

    /// A fully obfuscated download: no canonical name exists, so every file is
    /// an extra candidate and every short block is unplaced when the candidate
    /// scan starts. The tail check still places each one at its own slice
    /// offset inside its renamed container, so the merged state closes them all
    /// and no candidate is swept. This is the second-pass blow-up case.
    #[test]
    fn an_all_obfuscated_set_never_enters_the_relocation_search() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let sources = (0..4u64)
            .map(|index| {
                (
                    format!("part{index}.bin"),
                    relocation_filler(index + 1, 3 * slice_size as usize + 21),
                )
            })
            .collect::<Vec<_>>();
        let described = sources
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect::<Vec<_>>();
        let set = synthetic_set(&described, slice_size);
        for (index, (_, data)) in sources.iter().enumerate() {
            let mut damaged = data.clone();
            damaged[slice_size as usize..2 * slice_size as usize].fill(0xEE);
            fs::write(dir.path().join(format!("{index:02}.obfuscated")), damaged).unwrap();
        }

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        for index in 0..4 {
            let block = short_block_of(&state, &format!("part{index}.bin"));
            let location = block
                .location
                .as_ref()
                .expect("terminal short block placed");
            assert_eq!(location.offset, 3 * slice_size);
            assert_eq!(
                location.path(),
                Some(dir.path().join(format!("{index:02}.obfuscated")).as_path())
            );
            assert_eq!(location.kind, BlockLocationKind::Extra);
        }
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 0);
        assert_eq!(diagnostics.short_relocation_windows_stepped, 0);
    }

    /// The structural guard behind every counter assertion above: none of the
    /// per-candidate scan entry points runs the exhaustive relocation search
    /// itself. Each one scans a private pre-merge snapshot, so a search there
    /// cannot see what other candidates already placed — which is exactly how
    /// it became quadratic. A displaced short block must therefore survive the
    /// scan phase unplaced, and be found only when the deferred pass asks.
    #[test]
    fn the_candidate_scan_phase_defers_the_relocation_search() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, b"ABCDEFGHxx12345JUNK").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        let baseline = state.blocks.clone();
        let lookup = SourceFileScanLookup {
            files: &state.files,
            file_index_by_id: &state.file_index_by_id,
        };
        let target_file = state
            .files
            .iter()
            .find(|file| file.safe_path == candidate)
            .expect("described file");

        let mut generic = ScanBlockState::new(&baseline);
        scanner
            .scan_file_with_state_options(
                &candidate,
                BlockLocationKind::Canonical,
                &state.files,
                &state.file_index_by_id,
                &mut generic,
                ScanSkipOptions::disabled(),
                None,
            )
            .unwrap();
        let mut ordered = ScanBlockState::new(&baseline);
        scanner
            .scan_file_ordered_canonical_state(
                &candidate,
                BlockLocationKind::Canonical,
                lookup,
                target_file,
                &mut ordered,
                ScanSkipOptions::disabled(),
                true,
                default_repair_memory_limit(),
                None,
                &[],
            )
            .unwrap();
        let mut mapped = ScanBlockState::new(&baseline);
        scanner
            .scan_file_mmap_with_state_options(
                &candidate,
                BlockLocationKind::Canonical,
                &state.files,
                &state.file_index_by_id,
                &mut mapped,
                ScanSkipOptions::disabled(),
            )
            .unwrap();

        for scanned in [&generic, &ordered, &mapped] {
            assert!(scanned.location(0).is_some(), "aligned block still placed");
            assert!(
                scanned.location(1).is_none(),
                "scan phase must not relocate short blocks"
            );
        }

        let stats = scanner
            .relocate_open_short_blocks_in(&candidate, BlockLocationKind::Canonical, &mut generic)
            .unwrap();

        assert_eq!(stats.blocks_placed, 1);
        assert!(stats.windows_stepped > 0);
        assert!(stats.bytes_read > 0);
        assert_eq!(
            generic.location(1).map(|location| location.offset),
            Some(10)
        );
    }

    /// Scanning only ever produces path locations, so an access-backed hold —
    /// evidence no scan could have made — must survive a scan match rather
    /// than lose to one. The relocation sweep is the one recording site that
    /// could break that: "open" means only that a hold is not at the block's
    /// own slice offset, and an access-backed hold at any other offset is
    /// open. The sweep must decline it even with matching bytes in hand.
    #[test]
    fn relocation_never_displaces_an_access_backed_incumbent() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        let candidate = dir.path().join("target.bin");
        fs::write(&candidate, b"ABCDEFGHxx12345JUNK").unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        let scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);

        let mut baseline = state.blocks.clone();
        let held = BlockLocation {
            source: SourceLocation::Access(baseline[1].file_id),
            offset: 3,
            len: baseline[1].expected_len,
            kind: BlockLocationKind::Canonical,
        };
        assert_ne!(
            held.offset,
            u64::from(baseline[1].local_index) * state.set.slice_size,
            "the hold must not be at the block's own slice offset"
        );
        baseline[1].location = Some(held.clone());

        let mut blocks = ScanBlockState::new(&baseline);
        assert!(
            open_short_blocks(&state.hash_table, &blocks, state.set.slice_size)[1],
            "a hold away from the block's slice offset leaves it open"
        );

        let stats = scanner
            .relocate_open_short_blocks_in(&candidate, BlockLocationKind::Canonical, &mut blocks)
            .unwrap();

        assert!(
            stats.windows_stepped > 0,
            "the candidate carrying the matching bytes really was swept"
        );
        assert_eq!(stats.blocks_placed, 0);
        assert_eq!(blocks.location(1), Some(&held));
    }

    /// The regression a plain "canonical candidates skip the search" gate would
    /// cause: the short block really is displaced inside its own canonically
    /// named file, so neither the owner-offset check nor the tail check reaches
    /// it and only the deferred search can.
    #[test]
    fn a_shifted_short_block_inside_a_canonical_file_is_still_found() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        fs::write(dir.path().join("target.bin"), b"ABCDEFGHxx12345JUNK").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        let location = short_block_of(&state, "target.bin")
            .location
            .as_ref()
            .expect("displaced short block placed");
        assert_eq!(
            location.path(),
            Some(dir.path().join("target.bin").as_path())
        );
        assert_eq!(location.offset, 10);
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 1);
        assert_eq!(diagnostics.short_relocation_blocks_placed, 1);
        assert!(diagnostics.short_relocation_windows_stepped > 0);
        assert!(diagnostics.short_relocation_bytes_read > 0);
    }

    /// The same displacement in an obfuscated extra file: the owning file is
    /// gone and the copy carries a trailing suffix, so the short block sits at
    /// neither the owner offset nor the candidate tail.
    #[test]
    fn a_shifted_short_block_inside_an_extra_file_is_still_found() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        fs::write(dir.path().join("obfuscated.dat"), b"xxABCDEFGH12345TRAILER").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        let location = short_block_of(&state, "target.bin")
            .location
            .as_ref()
            .expect("displaced short block placed");
        assert_eq!(
            location.path(),
            Some(dir.path().join("obfuscated.dat").as_path())
        );
        assert_eq!(location.offset, 10);
        assert_eq!(location.kind, BlockLocationKind::Extra);
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 1);
        assert_eq!(diagnostics.short_relocation_blocks_placed, 1);
    }

    /// Two equally valid copies: the search runs in candidate order and stops
    /// as soon as the block is settled, so the first candidate wins and the
    /// second is never swept.
    #[test]
    fn relocation_settles_on_the_first_candidate_that_carries_the_block() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEFGH12345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        fs::write(dir.path().join("aaa.dat"), b"ABCDEFGH12345TRAILER").unwrap();
        fs::write(dir.path().join("zzz.dat"), b"ABCDEFGH12345TRAILER").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        let location = short_block_of(&state, "target.bin")
            .location
            .as_ref()
            .expect("displaced short block placed");
        assert_eq!(location.path(), Some(dir.path().join("aaa.dat").as_path()));
        assert_eq!(location.offset, 8);
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 1);
    }

    /// A short block whose owner is missing outright stays unplaced, and the
    /// one candidate the pass could have swept is skipped because the merged
    /// state already accounts for every byte of it. This is the guard: an
    /// unresolvable short block must not turn intact candidates into work.
    #[test]
    fn an_explained_candidate_is_never_swept_for_a_missing_short_block() {
        let dir = tempdir().unwrap();
        // Large enough that the canonical whole-file hash check is skipped, so
        // the intact file really does reach the block scan and become a
        // relocation target rather than an early complete-file match.
        let slice_size = 256 * 1024u64;
        let present = relocation_filler(1, 4 * slice_size as usize + 1000);
        let absent = relocation_filler(2, slice_size as usize + 77);
        let set = synthetic_set(
            &[("present.bin", &present), ("absent.bin", &absent)],
            slice_size,
        );
        fs::write(dir.path().join("present.bin"), &present).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        assert_eq!(
            short_block_of(&state, "present.bin")
                .location
                .as_ref()
                .map(|location| location.offset),
            Some(4 * slice_size)
        );
        assert!(short_block_of(&state, "absent.bin").location.is_none());
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 0);
        assert_eq!(diagnostics.short_relocation_candidates_skipped, 1);
        assert_eq!(diagnostics.short_relocation_windows_stepped, 0);
    }

    /// The shape that made a damaged volume pay for its whole length: a
    /// canonical file whose tail is damaged. Its short block stays open — the
    /// owner-offset and tail checks both fail on the damaged bytes — but every
    /// intact slice is placed, so the sweep may read only the damaged tail plus
    /// one window of lead-in. Before, it re-read and stepped the entire file
    /// once per open short length, at ~70 ns a byte.
    #[test]
    fn the_relocation_sweep_reads_only_a_candidates_unexplained_bytes() {
        let dir = tempdir().unwrap();
        let slice_size = 4096u64;
        let full_slices = 64usize;
        let tail = 1000usize;
        let data = relocation_filler(7, full_slices * slice_size as usize + tail);
        let set = synthetic_set(&[("part.bin", &data)], slice_size);
        let damaged_from = (full_slices - 2) * slice_size as usize;
        let mut damaged = data.clone();
        damaged[damaged_from..].fill(0xEE);
        fs::write(dir.path().join("part.bin"), &damaged).unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        assert!(short_block_of(&state, "part.bin").location.is_none());
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 1);
        assert_eq!(diagnostics.short_relocation_blocks_placed, 0);
        let unexplained = (data.len() - damaged_from) as u64;
        let lead_in = (tail - 1) as u64;
        assert!(
            diagnostics.short_relocation_windows_stepped > 0,
            "the damaged tail really was swept"
        );
        assert!(
            diagnostics.short_relocation_bytes_read <= unexplained + lead_in,
            "read {} of a {}-byte file for {unexplained} unexplained bytes",
            diagnostics.short_relocation_bytes_read,
            data.len()
        );
        assert!(
            diagnostics.short_relocation_windows_stepped <= unexplained,
            "stepped {} windows for {unexplained} unexplained bytes",
            diagnostics.short_relocation_windows_stepped
        );
    }

    /// The lead-in exists for this: a short block whose first bytes are
    /// duplicated at the end of an already-placed slice, so the window that
    /// matches it starts inside explained bytes and only its tail is
    /// unexplained. A sweep of the unexplained range alone would start too
    /// late; widening it by one window catches the block.
    #[test]
    fn a_short_block_straddling_the_explained_boundary_is_still_found() {
        let dir = tempdir().unwrap();
        let data = b"ABCDEF1212345".to_vec();
        let set = synthetic_set(&[("target.bin", &data)], 8);
        fs::write(dir.path().join("target.bin"), b"ABCDEF12345JUNK").unwrap();

        let mut state = RepairState::from_set(dir.path(), set).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();

        assert_eq!(
            state.blocks[0]
                .location
                .as_ref()
                .map(|location| location.offset),
            Some(0),
            "the full slice is placed and explains bytes 0..8"
        );
        let location = short_block_of(&state, "target.bin")
            .location
            .as_ref()
            .expect("straddling short block placed");
        assert_eq!(location.offset, 6);
        assert_eq!(diagnostics.short_relocation_candidates_scanned, 1);
        assert_eq!(diagnostics.short_relocation_blocks_placed, 1);
    }

    #[test]
    fn unexplained_byte_ranges_are_the_complement_of_the_located_spans() {
        assert_eq!(unexplained_byte_ranges(&mut [], 10), vec![(0, 10)]);
        assert_eq!(unexplained_byte_ranges(&mut [(0, 10)], 10), Vec::new());
        assert_eq!(
            unexplained_byte_ranges(&mut [(8, 4), (0, 4)], 20),
            vec![(4, 8), (12, 20)]
        );
        // Overlapping and nested spans merge; spans past the end are clamped.
        assert_eq!(
            unexplained_byte_ranges(&mut [(0, 6), (2, 2), (4, 4), (15, 100)], 20),
            vec![(8, 15)]
        );
    }

    #[test]
    fn short_sweep_regions_cover_exactly_the_windows_touching_unexplained_bytes() {
        // Widened by short_len - 1 on both sides, clamped to the file.
        assert_eq!(short_sweep_regions(&[(10, 20)], 100, 5), vec![(6, 24)]);
        assert_eq!(
            short_sweep_regions(&[(0, 3), (97, 100)], 100, 5),
            vec![(0, 7), (93, 100)]
        );
        // Neighbours whose widening meets become one read.
        assert_eq!(
            short_sweep_regions(&[(10, 12), (14, 16)], 100, 5),
            vec![(6, 20)]
        );
        // A region too small to hold a window is not read at all.
        assert_eq!(short_sweep_regions(&[(2, 3)], 3, 5), Vec::new());
        // Ranges past 4 GiB keep their true positions.
        let four_gib = 1u64 << 32;
        assert_eq!(
            short_sweep_regions(&[(four_gib + 10, four_gib + 20)], 2 * four_gib, 5),
            vec![(four_gib + 6, four_gib + 24)]
        );
        assert_eq!(
            short_sweep_regions(&[(four_gib - 2, four_gib)], four_gib, 5),
            vec![(four_gib - 6, four_gib)]
        );
        // Every window in a region overlaps the range it came from, and every
        // window overlapping the range lies in the region.
        let (start, end) = short_sweep_regions(&[(10, 20)], 100, 5)[0];
        for window_start in 0..=95u64 {
            let overlaps = window_start < 20 && window_start + 5 > 10;
            let in_region = window_start >= start && window_start + 5 <= end;
            assert_eq!(overlaps, in_region, "window at {window_start}");
        }
    }

    /// The identity the sweep's per-length target table rests on: undoing the
    /// zero padding of a short block's IFSC CRC yields the CRC of its bytes,
    /// so a rolling CRC over exactly `short_len` bytes can be compared
    /// directly, with no per-window padding step.
    #[test]
    fn unpadded_short_block_crc_is_recovered_from_the_padded_checksum() {
        for (slice_size, short_len) in [(8u64, 5usize), (64, 21), (4096, 1000), (1 << 20, 12268)] {
            let data = relocation_filler(short_len as u64, short_len);
            let pad_len = slice_size - short_len as u64;
            let padded = padded_crc(&data, slice_size);
            let uncombine = checksum::Crc32UncombineOp::new(pad_len);
            assert_eq!(
                uncombine.uncombine(padded, crc32_zeros(pad_len)),
                checksum::crc32(&data),
                "slice {slice_size} short {short_len}"
            );
        }
    }

    #[test]
    fn inventory_discards_conflicting_recovery_only_packets() {
        let dir = tempdir().unwrap();
        let main_body = {
            let mut body = Vec::new();
            body.extend_from_slice(&4u64.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body
        };
        let active_set_id = checksum::md5(&main_body);
        fs::write(
            dir.path().join("active.par2"),
            make_full_packet(crate::packet::header::TYPE_MAIN, &main_body, active_set_id),
        )
        .unwrap();

        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes());
        recovery_body.extend_from_slice(&[0xAA; 4]);
        let conflicting_recovery = dir.path().join("other.vol00+01.par2");
        fs::write(
            &conflicting_recovery,
            make_full_packet(
                crate::packet::header::TYPE_RECOVERY,
                &recovery_body,
                [9; 16],
            ),
        )
        .unwrap();

        let mut options = Par2RepairerOptions::new(
            dir.path().to_path_buf(),
            vec![dir.path().join("active.par2")],
        );
        options.recovery_paths.push(conflicting_recovery);
        let repairer = Par2Repairer::new(options);
        let inventory = repairer.load_inventory().unwrap();

        assert_eq!(inventory.set.recovery_block_count(), 0);
        assert_eq!(inventory.diagnostics.conflicting_packets, 1);
    }

    #[test]
    fn inventory_counts_duplicate_packets_without_changing_first_wins() {
        let dir = tempdir().unwrap();
        let main_body = {
            let mut body = Vec::new();
            body.extend_from_slice(&4u64.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body
        };
        let active_set_id = checksum::md5(&main_body);
        let main_packet =
            make_full_packet(crate::packet::header::TYPE_MAIN, &main_body, active_set_id);
        let mut par2_file = Vec::new();
        par2_file.extend_from_slice(&main_packet);
        par2_file.extend_from_slice(&main_packet);
        fs::write(dir.path().join("active.par2"), par2_file).unwrap();

        let repairer = Par2Repairer::new(Par2RepairerOptions::new(
            dir.path().to_path_buf(),
            vec![dir.path().join("active.par2")],
        ));
        let inventory = repairer.load_inventory().unwrap();

        assert_eq!(inventory.diagnostics.packets_loaded, 2);
        assert_eq!(inventory.diagnostics.duplicate_packets, 1);
        assert_eq!(inventory.set.recovery_file_ids.len(), 0);
    }

    /// One Main packet with `slice_size`, no files.
    fn empty_main_packet(slice_size: u64) -> (Vec<u8>, [u8; 16]) {
        let mut body = Vec::new();
        body.extend_from_slice(&slice_size.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        let rsid = checksum::md5(&body);
        (
            make_full_packet(crate::packet::header::TYPE_MAIN, &body, rsid),
            rsid,
        )
    }

    fn recovery_packet(exponent: u32, payload: &[u8], rsid: [u8; 16]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&exponent.to_le_bytes());
        body.extend_from_slice(payload);
        make_full_packet(crate::packet::header::TYPE_RECOVERY, &body, rsid)
    }

    /// A `.par2` file holding one Main packet followed by `count` minimal
    /// recovery packets with consecutive exponents.
    fn write_recovery_run(path: &Path, exponents: std::ops::Range<u32>) -> [u8; 16] {
        let (main, rsid) = empty_main_packet(4);
        let mut stream = main;
        stream.reserve(exponents.len() * 72);
        for exponent in exponents {
            stream.extend_from_slice(&recovery_packet(exponent, &[0xAB; 4], rsid));
        }
        fs::write(path, &stream).unwrap();
        rsid
    }

    fn repairer_for(dir: &Path, par2: Vec<PathBuf>) -> Par2RepairerOptions {
        Par2RepairerOptions::new(dir.to_path_buf(), par2)
    }

    /// The reported amplification: a ~4.5 MiB file of 65,537 minimal recovery
    /// packets. It must load under the default budget, keep exactly the usable
    /// exponents, and refuse the one packet whose exponent is outside the GF
    /// domain — without ever materialising the packet stream.
    #[test]
    fn inventory_loads_a_sixty_five_thousand_packet_recovery_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("amplify.par2");
        // 0..=65_535 are usable; 65_536 is one past the domain, which is what
        // makes this 65,537 packets rather than 65,536.
        write_recovery_run(&path, 0..65_537);
        assert!(fs::metadata(&path).unwrap().len() > 4 * 1024 * 1024);

        let inventory = Par2Repairer::new(repairer_for(dir.path(), vec![path]))
            .load_inventory()
            .unwrap();

        assert_eq!(
            inventory.set.recovery_block_count(),
            crate::packet::RECOVERY_EXPONENT_DOMAIN as u32
        );
        assert!(
            inventory
                .set
                .recovery_slices
                .contains_key(&crate::packet::MAX_RECOVERY_EXPONENT)
        );
        assert!(
            !inventory
                .set
                .recovery_slices
                .contains_key(&(crate::packet::MAX_RECOVERY_EXPONENT + 1))
        );
        // Main plus every packet the file held, out-of-domain one included.
        assert_eq!(inventory.diagnostics.packets_loaded, 65_538);
        assert_eq!(inventory.diagnostics.duplicate_packets, 0);
        assert_eq!(inventory.diagnostics.conflicting_packets, 0);
    }

    /// The same file, one packet over a configured retained-packet limit.
    #[test]
    fn inventory_refuses_one_packet_past_the_configured_retained_limit() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("run.par2");
        write_recovery_run(&path, 0..64);

        // Main plus 64 recovery blocks is 65 retained packets.
        let mut options = repairer_for(dir.path(), vec![path.clone()]);
        options.packet_scan_limits = PacketScanLimits::default().with_max_retained_packets(65);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();
        assert_eq!(inventory.set.recovery_block_count(), 64);

        let mut options = repairer_for(dir.path(), vec![path]);
        options.packet_scan_limits = PacketScanLimits::default().with_max_retained_packets(64);
        let error = Par2Repairer::new(options).load_inventory().unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    /// Two `.par2` inputs that each fit on their own but do not fit together.
    /// One budget spans the load, so the second file is what trips it.
    #[test]
    fn inventory_budget_is_shared_across_every_par2_input() {
        let dir = tempdir().unwrap();
        let first = dir.path().join("first.par2");
        let second = dir.path().join("second.par2");
        write_recovery_run(&first, 0..32);
        write_recovery_run(&second, 32..64);

        let limits = PacketScanLimits::default().with_max_retained_packets(40);
        let mut options = repairer_for(dir.path(), vec![first.clone()]);
        options.packet_scan_limits = limits;
        assert_eq!(
            Par2Repairer::new(options)
                .load_inventory()
                .unwrap()
                .set
                .recovery_block_count(),
            32
        );

        let mut options = repairer_for(dir.path(), vec![first.clone(), second.clone()]);
        options.packet_scan_limits = limits;
        let error = Par2Repairer::new(options).load_inventory().unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));

        // No partial inventory is reachable: the load either returns a complete
        // Par2FileSet or it returns an error carrying none.
        let mut options = repairer_for(dir.path(), vec![first, second]);
        options.packet_scan_limits = PacketScanLimits::default().with_max_retained_packets(65);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();
        assert_eq!(inventory.set.recovery_block_count(), 64);
    }

    /// Duplicates are scan work, not retention: a set replicated many times
    /// over must still fit a budget sized for its logical inventory.
    #[test]
    fn inventory_duplicates_spend_work_budget_but_not_retention_budget() {
        let dir = tempdir().unwrap();
        let (main, rsid) = empty_main_packet(4);
        let recovery = recovery_packet(0, &[0xAB; 4], rsid);
        let mut stream = main.clone();
        for _ in 0..500 {
            stream.extend_from_slice(&main);
            stream.extend_from_slice(&recovery);
        }
        let path = dir.path().join("redundant.par2");
        fs::write(&path, &stream).unwrap();

        let mut options = repairer_for(dir.path(), vec![path]);
        // Exactly the logical inventory: one Main and one recovery block.
        options.packet_scan_limits = PacketScanLimits::default().with_max_retained_packets(2);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();

        assert_eq!(inventory.set.recovery_block_count(), 1);
        assert_eq!(inventory.diagnostics.packets_loaded, 1_001);
        assert_eq!(inventory.diagnostics.duplicate_packets, 999);
    }

    /// The examined meter counts packets the inventory never keeps, so a stream
    /// that is nothing but redundancy still has a ceiling.
    #[test]
    fn inventory_examined_meter_bounds_pure_redundancy() {
        let dir = tempdir().unwrap();
        let (main, rsid) = empty_main_packet(4);
        let recovery = recovery_packet(0, &[0xAB; 4], rsid);
        let mut stream = main;
        for _ in 0..64 {
            stream.extend_from_slice(&recovery);
        }
        let path = dir.path().join("redundant.par2");
        fs::write(&path, &stream).unwrap();

        let mut options = repairer_for(dir.path(), vec![path]);
        options.packet_scan_limits = PacketScanLimits::default().with_max_examined_packets(16);
        let error = Par2Repairer::new(options).load_inventory().unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    /// An input with no Main packet anywhere leaves every packet staged. The
    /// stage still has to be flushed so the load reports the real reason.
    #[test]
    fn inventory_without_a_main_packet_reports_the_missing_main() {
        let dir = tempdir().unwrap();
        let mut stream = Vec::new();
        for exponent in 0..8u32 {
            stream.extend_from_slice(&recovery_packet(exponent, &[0xAB; 4], [0x5C; 16]));
        }
        let path = dir.path().join("mainless.par2");
        fs::write(&path, &stream).unwrap();

        let error = Par2Repairer::new(repairer_for(dir.path(), vec![path]))
            .load_inventory()
            .unwrap_err();
        assert!(matches!(error, Par2Error::NoMainPacket));
    }

    /// Packets that precede the first Main packet cannot be filtered yet, so
    /// they are staged. Staging is budgeted like anything else.
    #[test]
    fn packets_staged_before_the_first_main_are_charged_to_the_budget() {
        let dir = tempdir().unwrap();
        let (main, rsid) = empty_main_packet(4);
        // Recovery packets first, then the Main packet: the layout par2cmdline
        // actually writes for a volume file.
        let mut stream = Vec::new();
        for exponent in 0..32u32 {
            stream.extend_from_slice(&recovery_packet(exponent, &[0xAB; 4], rsid));
        }
        stream.extend_from_slice(&main);
        let path = dir.path().join("recovery-first.par2");
        fs::write(&path, &stream).unwrap();

        let mut options = repairer_for(dir.path(), vec![path.clone()]);
        options.packet_scan_limits = PacketScanLimits::default().with_max_retained_packets(33);
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();
        assert_eq!(inventory.set.recovery_block_count(), 32);
        assert_eq!(inventory.diagnostics.packets_loaded, 33);

        let mut options = repairer_for(dir.path(), vec![path]);
        options.packet_scan_limits = PacketScanLimits::default().with_max_retained_packets(16);
        let error = Par2Repairer::new(options).load_inventory().unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    /// Every packet of a conflicting volume is counted and discarded, and the
    /// volume contributes nothing, so it is not offered for purge.
    #[test]
    fn inventory_discards_a_whole_conflicting_volume_and_leaves_it_unpurged() {
        let dir = tempdir().unwrap();
        let active = dir.path().join("active.par2");
        write_recovery_run(&active, 0..4);

        let mut foreign_body = Vec::new();
        foreign_body.extend_from_slice(&8u64.to_le_bytes());
        foreign_body.extend_from_slice(&0u32.to_le_bytes());
        let foreign_rsid = checksum::md5(&foreign_body);
        let mut foreign = make_full_packet(
            crate::packet::header::TYPE_MAIN,
            &foreign_body,
            foreign_rsid,
        );
        for exponent in 0..4u32 {
            foreign.extend_from_slice(&recovery_packet(exponent, &[0xCD; 8], foreign_rsid));
        }
        let foreign_path = dir.path().join("foreign.par2");
        fs::write(&foreign_path, &foreign).unwrap();

        let mut options = repairer_for(dir.path(), vec![active.clone()]);
        options.recovery_paths.push(foreign_path.clone());
        let inventory = Par2Repairer::new(options).load_inventory().unwrap();

        assert_eq!(inventory.set.recovery_block_count(), 4);
        assert_eq!(inventory.diagnostics.conflicting_packets, 5);
        assert_eq!(inventory.diagnostics.packets_loaded, 5);
        // The conflicting volume is a `.par2` path, so it stays purgeable by
        // name exactly as before, while contributing nothing.
        assert_eq!(inventory.purge_paths, vec![active, foreign_path]);
    }

    #[test]
    fn inventory_scanning_stops_when_cancelled() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("run.par2");
        write_recovery_run(&path, 0..256);

        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut options = repairer_for(dir.path(), vec![path]);
        options.cancel = Some(cancel);
        let error = Par2Repairer::new(options).load_inventory().unwrap_err();
        assert!(matches!(error, Par2Error::Cancelled));
    }

    /// Cancellation asserted after the last packet is read still has to be
    /// observed, before the set is assembled and handed back.
    #[test]
    fn inventory_construction_observes_cancellation_after_the_last_packet() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("run.par2");
        write_recovery_run(&path, 0..8);

        let cancel = CancellationToken::new();
        let budget =
            PacketScanBudget::with_cancellation(PacketScanLimits::default(), Some(cancel.clone()));
        let mut loader = InventoryLoader::new(&budget);
        loader.begin_file(path.clone(), true);
        scan_packets_from_path_bounded(&path, &budget, &mut loader).unwrap();
        loader.end_file(false);

        cancel.cancel();
        assert!(matches!(loader.finish(), Err(Par2Error::Cancelled)));
    }

    /// The inventory keeps recovery payloads file-backed, and the deferred
    /// packet-hash check still works against the interned volume path.
    #[test]
    fn inventory_recovery_payloads_stay_file_backed_and_still_validate() {
        let dir = tempdir().unwrap();
        let (main, rsid) = empty_main_packet(8);
        let mut stream = main;
        for exponent in 0..4u32 {
            stream.extend_from_slice(&recovery_packet(exponent, &[0xC3; 8], rsid));
        }
        let path = dir.path().join("volume.par2");
        fs::write(&path, &stream).unwrap();

        let inventory = Par2Repairer::new(repairer_for(dir.path(), vec![path]))
            .load_inventory()
            .unwrap();

        assert_eq!(inventory.set.recovery_block_count(), 4);
        for (exponent, slice) in &inventory.set.recovery_slices {
            assert!(slice.data.as_bytes().is_none(), "payload stays on disk");
            assert_eq!(slice.data.to_vec().unwrap(), vec![0xC3; 8]);
            assert!(slice.data.validate_packet_hash(&rsid, *exponent).unwrap());
        }
    }

    #[cfg(feature = "slow-tests")]
    #[test]
    fn crate_fixture_missing_volume_repairs_and_reverifies_clean() {
        let temp = copy_fixture_dir("rar5_lz_plain");
        fs::remove_file(temp.path().join("fixture_rar5_lz_plain.part4.rar")).unwrap();

        let par2_paths = collect_paths(temp.path(), "fixture_rar5_lz_plain_repair", "par2");
        let mut preview = Par2RepairerOptions::new(temp.path().to_path_buf(), par2_paths.clone());
        preview.repair = false;
        let preview_outcome = Par2Repairer::new(preview).verify_or_repair().unwrap();
        assert_eq!(preview_outcome.status, Par2RepairStatus::RepairPossible);
        assert!(preview_outcome.verification.total_missing_blocks > 0);

        let outcome = Par2Repairer::new(Par2RepairerOptions::new(
            temp.path().to_path_buf(),
            par2_paths.clone(),
        ))
        .verify_or_repair()
        .unwrap();

        assert_eq!(outcome.status, Par2RepairStatus::Repaired);
        assert_eq!(outcome.verification.total_missing_blocks, 0);

        let mut reverify = Par2RepairerOptions::new(temp.path().to_path_buf(), par2_paths);
        reverify.repair = false;
        let clean = Par2Repairer::new(reverify).verify_or_repair().unwrap();
        assert_eq!(clean.status, Par2RepairStatus::Verified, "{clean:#?}");
        assert_eq!(clean.verification.total_missing_blocks, 0, "{clean:#?}");
    }

    #[test]
    fn scan_carry_applies_when_disk_unchanged_and_refuses_on_drift() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let set = synthetic_set(&[("data.bin", &file_data)], slice_size);
        fs::write(dir.path().join("data.bin"), &file_data).unwrap();

        let mut state = RepairState::from_set(dir.path(), set.clone()).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();
        let carry = state.scan_carry(&diagnostics);
        let baseline = format!("{:?}", state.verification_result());

        let mut fresh = RepairState::from_set(dir.path(), set.clone()).unwrap();
        let applied = fresh.try_apply_carry(&carry);
        assert!(applied.is_some(), "carry must apply to an unchanged tree");
        assert_eq!(
            format!("{:?}", fresh.verification_result()),
            baseline,
            "carried state must reproduce the scanned verification"
        );

        // Rewriting a file with identical content still changes its mtime;
        // any observed drift must refuse the carry.
        let reference = fs::read(dir.path().join("data.bin")).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        fs::write(dir.path().join("data.bin"), &reference).unwrap();
        let mut drifted = RepairState::from_set(dir.path(), set).unwrap();
        assert!(
            drifted.try_apply_carry(&carry).is_none(),
            "mtime drift must invalidate the carry"
        );
    }

    #[test]
    fn stale_scan_carry_falls_back_to_fresh_scan() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..1024u32).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let set = synthetic_set(&[("data.bin", &file_data)], slice_size);
        let data_path = dir.path().join("data.bin");

        let mut damaged = file_data.clone();
        damaged[..64].fill(0);
        fs::write(&data_path, &damaged).unwrap();

        let mut analyze = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        analyze.file_set = Some(set.clone());
        analyze.repair = false;
        let (analyze_outcome, carry) = Par2Repairer::new(analyze)
            .verify_or_repair_carrying()
            .unwrap();
        assert!(analyze_outcome.verification.total_missing_blocks > 0);
        let carry = carry.expect("carrying pass returns scan state");

        // The damage is healed out-of-band with the same file length. Some
        // filesystems can leave the stat snapshot indistinguishable, so an
        // execute pass may apply the carry first. It must still fresh-retry
        // before returning stale terminal state.
        fs::write(&data_path, &file_data).unwrap();
        restore_carried_modified_time(&carry, &data_path);
        let mut execute = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        execute.file_set = Some(set);
        execute.repair = true;
        execute.scan_carry = Some(carry);
        let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();
        assert_eq!(outcome.status, Par2RepairStatus::Verified, "{outcome:#?}");
        assert!(outcome.carry.carry_attempted);
        assert!(outcome.carry.carry_applied);
        assert!(outcome.carry.carry_retried_fresh);
        assert_eq!(
            outcome.carry.carry_retry_reason,
            Some(CarryRetryReason::RepairRequested)
        );
    }

    #[test]
    fn stale_verified_scan_carry_retries_before_reporting_success() {
        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..1024u32).map(|i| ((i * 11 + 5) % 251) as u8).collect();
        let par2_path = write_synthetic_par2_file(
            dir.path(),
            "data.par2",
            &[("data.bin", &file_data)],
            slice_size,
        );
        let data_path = dir.path().join("data.bin");
        fs::write(&data_path, &file_data).unwrap();

        let mut analyze =
            Par2RepairerOptions::new(dir.path().to_path_buf(), vec![par2_path.clone()]);
        analyze.repair = false;
        let (analyze_outcome, carry) = Par2Repairer::new(analyze)
            .verify_or_repair_carrying()
            .unwrap();
        assert_eq!(analyze_outcome.status, Par2RepairStatus::Verified);
        let carry = carry.expect("carrying pass returns scan state");

        let mut damaged = file_data;
        damaged[..64].fill(0);
        fs::write(&data_path, &damaged).unwrap();
        restore_carried_modified_time(&carry, &data_path);

        let mut execute =
            Par2RepairerOptions::new(dir.path().to_path_buf(), vec![par2_path.clone()]);
        execute.repair = true;
        execute.purge = true;
        execute.scan_carry = Some(carry);
        let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();
        assert_eq!(
            outcome.status,
            Par2RepairStatus::Insufficient,
            "{outcome:#?}"
        );
        assert_eq!(outcome.verification.total_missing_blocks, 1);
        assert!(outcome.carry.carry_attempted);
        assert!(outcome.carry.carry_applied);
        assert!(outcome.carry.carry_retried_fresh);
        assert_eq!(
            outcome.carry.carry_retry_reason,
            Some(CarryRetryReason::RepairRequested)
        );
        assert!(
            par2_path.exists(),
            "speculative carried Verified must not purge PAR2 files before fresh verification fails"
        );
    }

    /// A carried copy-only repair whose source was rewritten to the same
    /// length *and* had its mtime restored is exactly the change a stat
    /// fingerprint cannot see. The pre-mutation gate accepts it — correctly,
    /// on the evidence available to it — and the validated read that a
    /// consumed carry always takes then catches it on the bytes, before
    /// anything is installed. The retry reason therefore names the changed
    /// input rather than the bare repair request.
    #[test]
    fn carried_repair_request_fresh_scans_before_mutation() {
        let dir = tempdir().unwrap();
        let slice_size = 8u64;
        let file_data = b"alpha---beta----".to_vec();
        let set = synthetic_set(&[("target.bin", &file_data)], slice_size);
        let extra_path = dir.path().join("renamed.bin");
        fs::write(&extra_path, &file_data).unwrap();

        let mut analyze = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        analyze.file_set = Some(set.clone());
        analyze.repair = false;
        analyze.extra_paths = vec![extra_path.clone()];
        let (preview, carry) = Par2Repairer::new(analyze)
            .verify_or_repair_carrying()
            .unwrap();
        assert_eq!(preview.status, Par2RepairStatus::RepairPossible);
        assert_eq!(preview.verification.total_missing_blocks, 0);
        let carry = carry.expect("analyze pass carries renamed source state");

        let stale_source = b"wrong---blocks--".to_vec();
        assert_eq!(stale_source.len(), file_data.len());
        fs::write(&extra_path, stale_source).unwrap();
        restore_carried_modified_time(&carry, &canonical_extra_path(&extra_path));

        let mut execute = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        execute.file_set = Some(set);
        execute.extra_paths = vec![extra_path];
        execute.scan_carry = Some(carry);
        let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();

        assert_eq!(
            outcome.status,
            Par2RepairStatus::Insufficient,
            "{outcome:#?}"
        );
        assert!(
            !dir.path().join("target.bin").exists(),
            "stale carried copy-only source must not be installed before a fresh scan"
        );
        assert!(outcome.carry.carry_attempted);
        assert!(outcome.carry.carry_applied);
        assert!(outcome.carry.carry_retried_fresh);
        assert!(!outcome.carry.carry_consumed_for_repair);
        assert_eq!(
            outcome.carry.carry_retry_reason,
            Some(CarryRetryReason::RepairInputChanged)
        );
    }

    /// A small real PAR2 set with real recovery volumes, so repairs against it
    /// are genuine Reed-Solomon reconstructions rather than whole-file copies.
    fn create_recoverable_set(dir: &Path, files: &[(&str, &[u8])]) {
        let sources: Vec<PathBuf> = files
            .iter()
            .map(|(name, bytes)| {
                let path = dir.join(name);
                fs::write(&path, bytes).unwrap();
                path
            })
            .collect();
        let mut options = crate::create::Par2CreatorOptions::with_output(
            dir.join("set"),
            Some(dir.to_path_buf()),
            sources,
        );
        options.block_sizing = crate::create::BlockSizing::Bytes(64);
        options.recovery_amount = crate::create::RecoveryAmount::Count(16);
        let creator = crate::create::Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        creator.create(&plan).unwrap();
    }

    fn par2_paths_in(dir: &Path) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let path = entry.unwrap().path();
                is_par2_path(&path).then_some(path)
            })
            .collect();
        paths.sort();
        paths
    }

    fn copy_flat_dir(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
            }
        }
    }

    fn damage_first_slice(path: &Path) {
        let mut bytes = fs::read(path).unwrap();
        bytes[..64].fill(0);
        fs::write(path, bytes).unwrap();
    }

    fn bump_modified_time(path: &Path) {
        let modified = fs::metadata(path).unwrap().modified().unwrap();
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(modified + Duration::from_secs(1)))
            .unwrap();
    }

    fn set_modified_time(path: &Path, modified: std::time::SystemTime) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
    }

    /// Flip the first byte of every recovery payload in place while keeping
    /// each volume's length, inode and mtime: damage only a read can see.
    fn corrupt_recovery_payloads_keeping_stat(set: &Par2FileSet) {
        use std::io::{Read, Seek, SeekFrom, Write};
        assert!(!set.recovery_slices.is_empty());
        for slice in set.recovery_slices.values() {
            let (path, offset, _) = slice.data.file_span().expect("file-backed payload");
            let modified = fs::metadata(path).unwrap().modified().unwrap();
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap();
            let mut byte = [0u8; 1];
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.read_exact(&mut byte).unwrap();
            byte[0] ^= 0xFF;
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(&byte).unwrap();
            file.set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();
        }
    }

    /// Planning takes the scan's authentication of each recovery payload
    /// while its volume still fingerprints as it did then, so it reads none of
    /// them: the payloads below are corrupted behind an unchanged stat, and a
    /// plan that re-hashed even one would have rejected it. Once a volume's
    /// stat moves, planning reads and hashes the payloads again and rejects
    /// every one.
    #[test]
    fn plan_trusts_payloads_a_scan_authenticated_until_the_volume_changes() {
        let dir = tempdir().unwrap();
        let data = (0..640u32).map(|i| (i % 251) as u8 + 1).collect::<Vec<_>>();
        create_recoverable_set(dir.path(), &[("invented.bin", &data)]);
        let par2_paths = par2_paths_in(dir.path());
        let settled = std::time::SystemTime::now() - Duration::from_secs(3600);
        for path in &par2_paths {
            set_modified_time(path, settled);
        }
        let set = Par2FileSet::from_paths(&par2_paths).unwrap();
        damage_first_slice(&dir.path().join("invented.bin"));
        let access = crate::disk::DiskFileAccess::new(dir.path().to_path_buf(), &set);
        let verification = verify_all(&set, &access);
        assert_eq!(verification.total_missing_blocks, 1);

        corrupt_recovery_payloads_keeping_stat(&set);
        let plan = crate::repair::plan_repair_with_memory_limit(&set, &verification, None)
            .expect("the scan's authentication stands while the stat is unchanged");
        assert_eq!(plan.recovery_exponents.len(), 1);

        for path in &par2_paths {
            bump_modified_time(path);
        }
        assert!(matches!(
            crate::repair::plan_repair_with_memory_limit(&set, &verification, None),
            Err(Par2Error::InsufficientRecoveryData { .. })
        ));
    }

    /// One way a repair input can change, named for assertion messages.
    type InputMutation = (&'static str, fn(&Path));

    /// Every way a repair input can change that a `stat` call can see. Each
    /// entry mutates the file at the given path.
    fn stat_visible_input_mutations() -> Vec<InputMutation> {
        vec![
            ("mtime bump", bump_modified_time),
            ("same-length content change", |path| {
                let len = fs::metadata(path).unwrap().len() as usize;
                fs::write(path, vec![0xA5u8; len]).unwrap();
                // A write's automatic mtime update is not portable enough to
                // make this same-length rewrite stat-visible on its own.
                bump_modified_time(path);
            }),
            ("truncate", |path| {
                let len = fs::metadata(path).unwrap().len();
                fs::OpenOptions::new()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_len(len / 2)
                    .unwrap();
            }),
            ("append", |path| {
                let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
                file.write_all(&[0x5Au8; 64]).unwrap();
            }),
            ("rename away", |path| {
                fs::rename(path, path.with_file_name("moved-aside.dat")).unwrap();
            }),
            ("delete", |path| {
                fs::remove_file(path).unwrap();
            }),
        ]
    }

    fn scanned_state_with_carry(dir: &Path, set: &Par2FileSet) -> (RepairState, ScanCarry) {
        let mut state = RepairState::from_set(dir, set.clone()).unwrap();
        let options = Par2RepairerOptions::new(dir.to_path_buf(), Vec::new());
        let diagnostics = state.scan(&options).unwrap();
        let carry = state.scan_carry(&diagnostics);
        (state, carry)
    }

    /// The carry exists so the execute pass costs nothing. On an unchanged
    /// tree it must repair on the analysis it was handed rather than reading
    /// the whole set a second time, and the bytes it writes must be exactly
    /// the bytes the two-scan path writes.
    ///
    /// `carry_applied` says this pass installed carried state — which is the
    /// arm that excludes running `scan` at all — and `!carry_retried_fresh`
    /// says no second pass ran either, so between them no scan happened here.
    #[test]
    fn carried_repair_consumes_the_analysis_without_a_second_scan() {
        let alpha: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        let beta: Vec<u8> = (0..512u32).map(|i| ((i * 7 + 11) % 241) as u8).collect();

        let carried_dir = tempdir().unwrap();
        let fresh_dir = tempdir().unwrap();
        create_recoverable_set(
            carried_dir.path(),
            &[("alpha.bin", &alpha), ("beta.bin", &beta)],
        );
        copy_flat_dir(carried_dir.path(), fresh_dir.path());
        for dir in [carried_dir.path(), fresh_dir.path()] {
            damage_first_slice(&dir.join("alpha.bin"));
        }

        let par2 = par2_paths_in(carried_dir.path());
        let mut analyze = Par2RepairerOptions::new(carried_dir.path().to_path_buf(), par2.clone());
        analyze.repair = false;
        let (preview, carry) = Par2Repairer::new(analyze)
            .verify_or_repair_carrying()
            .unwrap();
        assert_eq!(preview.status, Par2RepairStatus::RepairPossible);
        assert!(preview.verification.total_missing_blocks > 0);
        assert!(!preview.scan.carried, "the analyze pass scans for real");
        let carry = carry.expect("analyze pass carries scan state");

        let mut execute = Par2RepairerOptions::new(carried_dir.path().to_path_buf(), par2);
        execute.scan_carry = Some(carry);
        let carried_outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();

        assert_eq!(
            carried_outcome.status,
            Par2RepairStatus::Repaired,
            "{carried_outcome:#?}"
        );
        assert!(carried_outcome.carry.carry_applied);
        assert!(carried_outcome.carry.carry_consumed_for_repair);
        assert!(
            !carried_outcome.carry.carry_retried_fresh,
            "consuming the carry means no second scan: {carried_outcome:#?}"
        );
        assert_eq!(carried_outcome.carry.carry_retry_reason, None);
        assert!(
            carried_outcome.scan.carried,
            "the reported scan counters belong to the analyze pass"
        );

        let fresh_outcome = Par2Repairer::new(Par2RepairerOptions::new(
            fresh_dir.path().to_path_buf(),
            par2_paths_in(fresh_dir.path()),
        ))
        .verify_or_repair()
        .unwrap();
        assert_eq!(fresh_outcome.status, Par2RepairStatus::Repaired);
        assert!(!fresh_outcome.carry.carry_attempted);

        for (name, original) in [("alpha.bin", &alpha), ("beta.bin", &beta)] {
            let carried_bytes = fs::read(carried_dir.path().join(name)).unwrap();
            let fresh_bytes = fs::read(fresh_dir.path().join(name)).unwrap();
            assert_eq!(carried_bytes, *original, "{name} must be restored");
            assert_eq!(
                carried_bytes, fresh_bytes,
                "{name} must be byte-identical across the carried and fresh repair paths"
            );
        }
    }

    /// A repair input that changed visibly between the two passes must send
    /// the execute pass back to a real scan, and must still repair correctly
    /// from what it finds there. The carry never applies in these cases: the
    /// snapshot check at the top of the pass already refuses, which is why the
    /// outcome records no retry — one pass, one honest scan.
    #[test]
    fn stat_visible_input_change_between_passes_falls_back_to_a_fresh_scan() {
        let alpha: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        let beta: Vec<u8> = (0..512u32).map(|i| ((i * 7 + 11) % 241) as u8).collect();

        let master = tempdir().unwrap();
        create_recoverable_set(master.path(), &[("alpha.bin", &alpha), ("beta.bin", &beta)]);

        for (label, mutate) in stat_visible_input_mutations() {
            let dir = tempdir().unwrap();
            copy_flat_dir(master.path(), dir.path());
            damage_first_slice(&dir.path().join("alpha.bin"));

            let par2 = par2_paths_in(dir.path());
            let mut analyze = Par2RepairerOptions::new(dir.path().to_path_buf(), par2.clone());
            analyze.repair = false;
            let (preview, carry) = Par2Repairer::new(analyze)
                .verify_or_repair_carrying()
                .unwrap();
            assert_eq!(preview.status, Par2RepairStatus::RepairPossible, "{label}");
            let carry = carry.expect("analyze pass carries scan state");

            mutate(&dir.path().join("beta.bin"));

            let mut execute = Par2RepairerOptions::new(dir.path().to_path_buf(), par2);
            execute.scan_carry = Some(carry);
            let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();

            assert_eq!(
                outcome.status,
                Par2RepairStatus::Repaired,
                "{label} must still repair: {outcome:#?}"
            );
            assert!(outcome.carry.carry_attempted, "{label}");
            assert!(
                !outcome.carry.carry_applied,
                "{label}: visible drift must refuse the carry outright"
            );
            assert!(!outcome.carry.carry_consumed_for_repair, "{label}");
            assert!(
                !outcome.scan.carried,
                "{label}: the pass must report its own scan"
            );
            assert_eq!(
                fs::read(dir.path().join("alpha.bin")).unwrap(),
                alpha,
                "{label}"
            );
            assert_eq!(
                fs::read(dir.path().join("beta.bin")).unwrap(),
                beta,
                "{label}"
            );
        }
    }

    /// The pre-mutation gate itself, exercised directly: it runs immediately
    /// before repair mutates anything, and it is the check that licenses
    /// skipping the scan. Reaching its refusal arms end-to-end is not possible
    /// through the public entry point — the snapshot check at the top of the
    /// pass sees the same drift first — so the arms are pinned here.
    #[test]
    fn carry_repair_gate_refuses_every_stat_visible_change_to_an_input() {
        let file_data: Vec<u8> = (0..1024u32).map(|i| ((i * 3 + 1) % 251) as u8).collect();

        for (label, mutate) in stat_visible_input_mutations() {
            let dir = tempdir().unwrap();
            let data_path = dir.path().join("data.bin");
            fs::write(&data_path, &file_data).unwrap();
            let set = synthetic_set(&[("data.bin", &file_data)], 64);

            let (state, carry) = scanned_state_with_carry(dir.path(), &set);
            assert_eq!(
                state.carry_repair_inputs_unchanged(&carry),
                Ok(()),
                "{label}: an untouched tree must pass the gate"
            );

            mutate(&data_path);
            assert_eq!(
                state.carry_repair_inputs_unchanged(&carry),
                Err(CarryRetryReason::RepairInputChanged),
                "{label} must refuse the carry before mutation"
            );
        }
    }

    /// An access-backed input has no filesystem identity to re-stat, and a
    /// carry records no serving-handle generation, so there is no honest
    /// signal that the bytes behind it are still the ones the scan read. The
    /// gate refuses rather than guessing, whatever the path-backed inputs say.
    #[test]
    fn carry_repair_gate_refuses_an_access_backed_input() {
        let dir = tempdir().unwrap();
        let file_data: Vec<u8> = (0..1024u32).map(|i| ((i * 5 + 9) % 251) as u8).collect();
        fs::write(dir.path().join("data.bin"), &file_data).unwrap();
        let set = synthetic_set(&[("data.bin", &file_data)], 64);

        let (mut state, carry) = scanned_state_with_carry(dir.path(), &set);
        assert_eq!(state.carry_repair_inputs_unchanged(&carry), Ok(()));

        let file_id = state.files[0].file_id;
        let block = state.blocks.last_mut().expect("scanned block");
        block
            .location
            .as_mut()
            .expect("block resolved to the canonical file")
            .source = SourceLocation::Access(file_id);

        assert_eq!(
            state.carry_repair_inputs_unchanged(&carry),
            Err(CarryRetryReason::RepairInputNotFingerprinted)
        );
    }

    /// The whole point of the carry on a real set: the execute pass reads no
    /// source bytes to analyse, repairs on the analysis it was handed, and
    /// still re-verifies clean afterwards.
    #[cfg(feature = "slow-tests")]
    #[test]
    fn carried_scan_execute_repairs_and_reverifies_clean() {
        let temp = copy_fixture_dir("rar5_lz_plain");
        fs::remove_file(temp.path().join("fixture_rar5_lz_plain.part4.rar")).unwrap();
        let par2_paths = collect_paths(temp.path(), "fixture_rar5_lz_plain_repair", "par2");

        let mut analyze = Par2RepairerOptions::new(temp.path().to_path_buf(), par2_paths.clone());
        analyze.repair = false;
        let (preview, carry) = Par2Repairer::new(analyze)
            .verify_or_repair_carrying()
            .unwrap();
        assert_eq!(preview.status, Par2RepairStatus::RepairPossible);
        let carry = carry.expect("analyze pass carries scan state");

        let mut execute = Par2RepairerOptions::new(temp.path().to_path_buf(), par2_paths.clone());
        execute.scan_carry = Some(carry);
        let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();
        assert_eq!(outcome.status, Par2RepairStatus::Repaired);
        assert_eq!(outcome.verification.total_missing_blocks, 0);
        assert!(outcome.carry.carry_attempted);
        assert!(outcome.carry.carry_applied);
        assert!(
            outcome.carry.carry_consumed_for_repair,
            "an unchanged tree must repair on the carried analysis"
        );
        assert!(
            !outcome.carry.carry_retried_fresh,
            "consuming the carry means no second scan: {outcome:#?}"
        );
        assert_eq!(outcome.carry.carry_retry_reason, None);
        assert!(
            outcome.scan.carried,
            "the reported scan counters belong to the analyze pass"
        );

        let mut reverify = Par2RepairerOptions::new(temp.path().to_path_buf(), par2_paths);
        reverify.repair = false;
        let clean = Par2Repairer::new(reverify).verify_or_repair().unwrap();
        assert_eq!(clean.status, Par2RepairStatus::Verified, "{clean:#?}");
        assert_eq!(clean.verification.total_missing_blocks, 0, "{clean:#?}");
    }

    // --- Externally-constructed carries -----------------------------------

    /// The set the repairer itself would load from `par2_paths`, so a carry
    /// built against it is built against the same layout the repair will use.
    fn loaded_set(dir: &Path, par2_paths: &[PathBuf]) -> Par2FileSet {
        let options = Par2RepairerOptions::new(dir.to_path_buf(), par2_paths.to_vec());
        Par2Repairer::new(options)
            .load_inventory()
            .expect("load PAR2 inventory")
            .set
    }

    /// A host's own verification of `set` under `dir`, plus the stat
    /// fingerprints captured for it — the two inputs
    /// [`ScanCarry::from_verification`] takes.
    ///
    /// The fingerprints are captured after the read, which is the honest
    /// order: a file that changed *during* the read ends up with a fingerprint
    /// that no longer matches what the read saw only if it changed again, and
    /// a file that changed after it is exactly what the gate exists to catch.
    fn host_verification(
        dir: &Path,
        set: &Par2FileSet,
    ) -> (VerificationResult, HashMap<FileId, FileStatFingerprint>) {
        let access = DiskFileAccess::new(dir.to_path_buf(), set);
        let verification = verify::verify_selected_file_ids(set, &access, &set.recovery_file_ids);
        let fingerprints = set
            .recovery_file_ids
            .iter()
            .filter_map(|file_id| {
                let desc = set.files.get(file_id)?;
                let fingerprint = FileStatFingerprint::capture_path(dir.join(&desc.filename))?;
                Some((*file_id, fingerprint))
            })
            .collect();
        (verification, fingerprints)
    }

    fn external_carry(dir: &Path, set: &Par2FileSet) -> ScanCarry {
        let (verification, fingerprints) = host_verification(dir, set);
        ScanCarry::from_verification(dir, set, &verification, &fingerprints)
            .expect("host verification builds a carry")
    }

    /// The point of the whole feature: a host that already read the payload
    /// hands its verification across the boundary, and the repair runs on it
    /// without reading the set a second time. `carry_consumed_for_repair`
    /// with no `carry_retried_fresh` is the single-read shape, and the bytes
    /// written must be the bytes the ordinary two-pass path writes.
    #[test]
    fn external_carry_repairs_on_the_host_analysis_without_a_scan() {
        let alpha: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        let beta: Vec<u8> = (0..512u32).map(|i| ((i * 7 + 11) % 241) as u8).collect();

        let carried_dir = tempdir().unwrap();
        let fresh_dir = tempdir().unwrap();
        create_recoverable_set(
            carried_dir.path(),
            &[("alpha.bin", &alpha), ("beta.bin", &beta)],
        );
        copy_flat_dir(carried_dir.path(), fresh_dir.path());
        for dir in [carried_dir.path(), fresh_dir.path()] {
            damage_first_slice(&dir.join("alpha.bin"));
        }

        let par2 = par2_paths_in(carried_dir.path());
        let set = loaded_set(carried_dir.path(), &par2);
        let (verification, fingerprints) = host_verification(carried_dir.path(), &set);
        assert!(
            verification.total_missing_blocks > 0,
            "the host's own pass must see the damage: {verification:#?}"
        );
        let carry =
            ScanCarry::from_verification(carried_dir.path(), &set, &verification, &fingerprints)
                .expect("host verification builds a carry");
        assert_eq!(
            carry.diagnostics.bytes_scanned, 0,
            "this crate read nothing to build the carry"
        );
        assert!(
            carry.diagnostics.bytes_skipped_by_evidence > 0,
            "the bytes behind the carried verdicts are disclosed as unread"
        );

        let mut execute = Par2RepairerOptions::new(carried_dir.path().to_path_buf(), par2);
        execute.scan_carry = Some(Arc::new(carry));
        let carried_outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();

        assert_eq!(
            carried_outcome.status,
            Par2RepairStatus::Repaired,
            "{carried_outcome:#?}"
        );
        assert!(carried_outcome.carry.carry_applied);
        assert!(
            carried_outcome.carry.carry_consumed_for_repair,
            "an unchanged tree must repair on the host's analysis: {carried_outcome:#?}"
        );
        assert!(
            !carried_outcome.carry.carry_retried_fresh,
            "consuming the carry means no scan happened here: {carried_outcome:#?}"
        );
        assert!(carried_outcome.scan.carried);

        let fresh_outcome = Par2Repairer::new(Par2RepairerOptions::new(
            fresh_dir.path().to_path_buf(),
            par2_paths_in(fresh_dir.path()),
        ))
        .verify_or_repair()
        .unwrap();
        assert_eq!(fresh_outcome.status, Par2RepairStatus::Repaired);

        for (name, original) in [("alpha.bin", &alpha), ("beta.bin", &beta)] {
            let carried_bytes = fs::read(carried_dir.path().join(name)).unwrap();
            assert_eq!(carried_bytes, *original, "{name} must be restored");
            assert_eq!(
                carried_bytes,
                fs::read(fresh_dir.path().join(name)).unwrap(),
                "{name} must be byte-identical across the external-carry and fresh paths"
            );
        }
    }

    /// The trust contract's first defence. The host attested that `beta.bin`
    /// was intact and fingerprinted it; the file then changed at the same
    /// length with a moved mtime. `stat` can see that, so the snapshot gate
    /// refuses the carry outright and the pass scans for real — the
    /// attestation costs the scan it was meant to save and nothing else.
    #[test]
    fn external_carry_with_a_stat_visible_change_falls_back_to_a_fresh_scan() {
        let alpha: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        let beta: Vec<u8> = (0..512u32).map(|i| ((i * 7 + 11) % 241) as u8).collect();

        let dir = tempdir().unwrap();
        create_recoverable_set(dir.path(), &[("alpha.bin", &alpha), ("beta.bin", &beta)]);
        damage_first_slice(&dir.path().join("alpha.bin"));

        let par2 = par2_paths_in(dir.path());
        let set = loaded_set(dir.path(), &par2);
        let carry = external_carry(dir.path(), &set);

        // Same length, moved mtime: the change a stat call can see.
        bump_modified_time(&dir.path().join("beta.bin"));

        let mut execute = Par2RepairerOptions::new(dir.path().to_path_buf(), par2);
        execute.scan_carry = Some(Arc::new(carry));
        let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();

        assert_eq!(outcome.status, Par2RepairStatus::Repaired, "{outcome:#?}");
        assert!(outcome.carry.carry_attempted);
        assert!(
            !outcome.carry.carry_applied,
            "a fingerprint that no longer matches must refuse the carry outright: {outcome:#?}"
        );
        assert!(!outcome.carry.carry_consumed_for_repair);
        assert!(
            !outcome.scan.carried,
            "the pass must report the scan it actually ran"
        );
        assert_eq!(fs::read(dir.path().join("alpha.bin")).unwrap(), alpha);
        assert_eq!(fs::read(dir.path().join("beta.bin")).unwrap(), beta);
    }

    /// The trust contract's last defence, and the one that makes a false
    /// attestation harmless rather than merely unlikely to be believed.
    ///
    /// Here the host attested `beta.bin` intact, its bytes were then replaced
    /// at the same length, and its mtime was restored — the one drift a stat
    /// fingerprint provably cannot see. Both stat gates therefore accept, on
    /// the evidence available to them, and the repair proceeds on the carried
    /// analysis. The validated read that a consumed carry always takes then
    /// catches the change on the bytes, against `beta.bin`'s own IFSC
    /// checksums, before anything is installed: the pass retries from a fresh
    /// scan naming the changed input, and the output is correct.
    #[test]
    fn external_carry_validated_read_catches_a_stat_invisible_byte_flip() {
        let alpha: Vec<u8> = (0..512u32).map(|i| (i % 251) as u8).collect();
        let beta: Vec<u8> = (0..512u32).map(|i| ((i * 7 + 11) % 241) as u8).collect();

        let dir = tempdir().unwrap();
        create_recoverable_set(dir.path(), &[("alpha.bin", &alpha), ("beta.bin", &beta)]);
        damage_first_slice(&dir.path().join("alpha.bin"));

        let par2 = par2_paths_in(dir.path());
        let set = loaded_set(dir.path(), &par2);
        let carry = external_carry(dir.path(), &set);

        let beta_path = dir.path().join("beta.bin");
        let mut flipped = beta.clone();
        flipped[100] ^= 0xFF;
        fs::write(&beta_path, &flipped).unwrap();
        restore_carried_modified_time(&carry, &beta_path);

        let mut execute = Par2RepairerOptions::new(dir.path().to_path_buf(), par2);
        execute.scan_carry = Some(Arc::new(carry));
        let outcome = Par2Repairer::new(execute).verify_or_repair().unwrap();

        assert!(outcome.carry.carry_applied, "{outcome:#?}");
        assert!(
            outcome.carry.carry_retried_fresh,
            "the validated read must send the pass back to a real scan: {outcome:#?}"
        );
        assert_eq!(
            outcome.carry.carry_retry_reason,
            Some(CarryRetryReason::RepairInputChanged),
            "{outcome:#?}"
        );
        assert!(
            !outcome.carry.carry_consumed_for_repair,
            "a repair that read a changed source did not consume the carry"
        );
        // Whatever the retried pass could make of the tree, the one thing that
        // must never happen is a file written from bytes nothing checked.
        assert_ne!(
            fs::read(&beta_path).unwrap(),
            flipped,
            "the corrupted source must not survive as the installed file"
        );
    }

    /// A carry built from a host verification must place missing and damaged
    /// files in exactly the internal states a real scan of the same tree
    /// produces, or repair would treat a target as an input. Comparing the
    /// two verification results end to end is the check: they are what every
    /// downstream decision reads.
    #[test]
    fn external_carry_reproduces_a_native_scan_for_missing_and_damaged_files() {
        let intact: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let damaged_source: Vec<u8> = (0..1024u32).map(|i| ((i * 3 + 1) % 251) as u8).collect();
        let gone: Vec<u8> = (0..1024u32).map(|i| ((i * 5 + 2) % 251) as u8).collect();

        let dir = tempdir().unwrap();
        let slice_size = 64u64;
        let set = synthetic_set(
            &[
                ("intact.bin", &intact),
                ("damaged.bin", &damaged_source),
                ("gone.bin", &gone),
            ],
            slice_size,
        );
        fs::write(dir.path().join("intact.bin"), &intact).unwrap();
        let mut damaged = damaged_source.clone();
        damaged[128..192].fill(0);
        fs::write(dir.path().join("damaged.bin"), &damaged).unwrap();
        // `gone.bin` is never written.

        let mut scanned = RepairState::from_set(dir.path(), set.clone()).unwrap();
        let options = Par2RepairerOptions::new(dir.path().to_path_buf(), Vec::new());
        scanned.scan(&options).unwrap();
        let native = format!("{:?}", scanned.verification_result());

        let carry = external_carry(dir.path(), &set);
        let mut carried = RepairState::from_set(dir.path(), set).unwrap();
        assert!(
            carried.try_apply_carry(&carry).is_some(),
            "a carry built from an unchanged tree must apply"
        );
        assert_eq!(
            format!("{:?}", carried.verification_result()),
            native,
            "an external carry must reproduce the scan's verdicts exactly"
        );
    }

    /// An attestation that contradicts itself, or the set it claims to
    /// describe, is a caller bug and is refused rather than absorbed: a carry
    /// this crate could not make sense of is the one thing that must never
    /// reach a repair.
    #[test]
    fn external_carry_refuses_inconsistent_attestations() {
        let data: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let dir = tempdir().unwrap();
        let set = synthetic_set(&[("data.bin", &data)], 64);
        fs::write(dir.path().join("data.bin"), &data).unwrap();
        let (verification, fingerprints) = host_verification(dir.path(), &set);
        assert!(matches!(verification.files[0].status, FileStatus::Complete));

        let build = |verification: &VerificationResult,
                     fingerprints: &HashMap<FileId, FileStatFingerprint>| {
            ScanCarry::from_verification(dir.path(), &set, verification, fingerprints)
        };

        assert!(
            build(&verification, &fingerprints).is_ok(),
            "the consistent attestation must build"
        );

        let mut short = verification.clone();
        short.files[0].valid_slices.pop();
        assert!(matches!(
            build(&short, &fingerprints),
            Err(ExternalCarryError::SliceCountMismatch { .. })
        ));

        let mut miscounted = verification.clone();
        miscounted.files[0].missing_slice_count = 1;
        assert!(matches!(
            build(&miscounted, &fingerprints),
            Err(ExternalCarryError::DamagedCountMismatch { .. })
        ));

        let mut lying_complete = verification.clone();
        lying_complete.files[0].valid_slices[0] = false;
        lying_complete.files[0].missing_slice_count = 1;
        assert!(matches!(
            build(&lying_complete, &fingerprints),
            Err(ExternalCarryError::IncompleteCompleteFile { .. })
        ));

        let mut renamed = verification.clone();
        renamed.files[0].status = FileStatus::Renamed(dir.path().join("elsewhere.bin"));
        assert!(matches!(
            build(&renamed, &fingerprints),
            Err(ExternalCarryError::RelocatedFile { .. })
        ));

        let mut missing_with_content = verification.clone();
        missing_with_content.files[0].status = FileStatus::Missing;
        assert!(matches!(
            build(&missing_with_content, &fingerprints),
            Err(ExternalCarryError::MissingFileWithContent { .. })
        ));

        assert!(
            matches!(
                build(&verification, &HashMap::new()),
                Err(ExternalCarryError::UnfingerprintedFile { .. })
            ),
            "a present file with no fingerprint has nothing for the gate to check"
        );

        let mut uncovered = verification.clone();
        uncovered.files.clear();
        assert!(matches!(
            build(&uncovered, &fingerprints),
            Err(ExternalCarryError::UncoveredFile { .. })
        ));

        let mut unknown = verification.clone();
        let mut stranger = unknown.files[0].clone();
        stranger.file_id = FileId::from_bytes([0xEE; 16]);
        unknown.files.push(stranger);
        assert!(matches!(
            build(&unknown, &fingerprints),
            Err(ExternalCarryError::UnknownFile { .. })
        ));

        let mut duplicated = verification.clone();
        duplicated.files.push(duplicated.files[0].clone());
        assert!(matches!(
            build(&duplicated, &fingerprints),
            Err(ExternalCarryError::DuplicateFile { .. })
        ));
    }

    /// The carried files and blocks replace the receiving state's own, so a
    /// carry laid out from a different set must never be installed. File IDs
    /// nearly settle it; the recovery set ID and slice size close what they
    /// leave open.
    #[test]
    fn external_carry_from_another_set_is_refused() {
        let data: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("data.bin"), &data).unwrap();

        let coarse = synthetic_set(&[("data.bin", &data)], 128);
        let carry = external_carry(dir.path(), &coarse);

        let mut fine_set = synthetic_set(&[("data.bin", &data)], 64);
        fine_set.recovery_set_id = RecoverySetId::from_bytes([9; 16]);
        let mut fine = RepairState::from_set(dir.path(), fine_set).unwrap();
        assert!(
            fine.try_apply_carry(&carry).is_none(),
            "a carry from another set must not be installed"
        );
    }

    std::thread_local! {
        /// Every `(block, offset)` the scan records on this thread, in order,
        /// while a test holds `Some`.
        pub(super) static RECORDED_LOCATIONS: std::cell::RefCell<Option<Vec<(usize, u64)>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Run `scan` and return what it recorded, in order.
    fn recording<T>(scan: impl FnOnce() -> T) -> (T, Vec<(usize, u64)>) {
        RECORDED_LOCATIONS.set(Some(Vec::new()));
        let result = scan();
        (result, RECORDED_LOCATIONS.take().unwrap_or_default())
    }

    /// A set whose slices repeat one slice's bytes, and a candidate holding
    /// it with extra copies of that slice, so one window is a CRC candidate
    /// for many blocks and batched candidates straddle window boundaries.
    #[test]
    fn mapped_rolling_scan_in_small_windows_records_duplicates_as_the_whole_file_map() {
        let dir = tempdir().unwrap();
        let slice_size = 40_000usize;
        let repeated = noise(11, slice_size);
        let mut target = Vec::new();
        for index in 0..30u64 {
            if index % 3 == 0 {
                target.extend_from_slice(&repeated);
            } else {
                target.extend_from_slice(&noise(100 + index, slice_size));
            }
        }
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        let mut damaged = noise(12, 10);
        damaged.extend_from_slice(&target[..12 * slice_size]);
        damaged.extend_from_slice(&repeated);
        damaged.extend_from_slice(&noise(13, 3));
        damaged.extend_from_slice(&repeated);
        damaged.extend_from_slice(&target[12 * slice_size..]);
        damaged.extend_from_slice(&repeated);
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();
        assert!(scanner_md5_batch_lanes(slice_size) >= 2 || md5_simd::max_lanes() == 1);

        assert_rolling_scan_windows_record_as_the_whole_file_map(&state, &candidate);
        // Every repeated block is placed, at a copy of the repeated bytes.
        let (whole, _) =
            mmap_scan_in_windows(&state, &candidate, ScanSkipOptions::disabled(), None);
        for index in (0..30).step_by(3) {
            assert!(whole[index].is_some(), "block {index}");
        }
    }

    /// Sampling reaches a second copy of a slice whose first copy is still
    /// batched, in a later window. The batch must not be hashed early because
    /// the window moved: the copy then still counts as a candidate, and the
    /// sampling phase, and so every later window the scan reads, stays the
    /// whole-file map's.
    #[test]
    fn mapped_sampling_scan_keeps_a_batched_candidate_across_a_window_move() {
        let dir = tempdir().unwrap();
        let slice_size = 40_000usize;
        let first = noise(21, slice_size);
        let target = [first.clone(), noise(22, slice_size)].concat();
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.path().join("target.bin");
        // Sampling lands at 79,937 and checks 128 windows from there; the
        // copy is the last of them, in the second 64 KiB window.
        let mut damaged = first.clone();
        damaged.extend_from_slice(&noise(23, 80_064 - slice_size));
        damaged.extend_from_slice(&first);
        damaged.extend_from_slice(&noise(24, 50_000));
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        assert_rolling_scan_windows_record_as_the_whole_file_map(&state, &candidate);
    }

    fn assert_rolling_scan_windows_record_as_the_whole_file_map(
        state: &RepairState,
        candidate: &Path,
    ) {
        for options in [
            ScanSkipOptions::disabled(),
            ScanSkipOptions {
                skip_data: true,
                skip_leeway: 64,
            },
        ] {
            let ((whole, whole_stats), whole_log) =
                recording(|| mmap_scan_in_windows(state, candidate, options, None));
            let ((windowed, windowed_stats), windowed_log) =
                recording(|| mmap_scan_in_windows(state, candidate, options, Some(64 << 10)));
            assert!(!whole_log.is_empty());
            assert_eq!(windowed_log, whole_log, "{options:?}");
            assert_eq!(windowed, whole, "{options:?}");
            assert_eq!(
                scan_stat_fields(&windowed_stats),
                scan_stat_fields(&whole_stats),
                "{options:?}"
            );
        }
    }

    /// Bytes no slice of another seed can match by chance.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// A set of 60 slices of 40,000 bytes and a short last slice, and a
    /// candidate holding them shifted, with one slice lost and junk between,
    /// so slices straddle 64 KiB window boundaries and the file ends in a
    /// partial window.
    fn windowed_scan_fixture(dir: &Path) -> (RepairState, PathBuf) {
        let slice_size = 40_000usize;
        let target = noise(1, slice_size * 60 + 12_345);
        let set = synthetic_set(&[("target.bin", &target)], slice_size as u64);
        let candidate = dir.join("target.bin");
        let mut damaged = noise(2, 777);
        damaged.extend_from_slice(&target[..20 * slice_size]);
        damaged.extend_from_slice(&noise(3, 5_000));
        damaged.extend_from_slice(&target[21 * slice_size..]);
        damaged.extend_from_slice(&noise(4, 3_001));
        fs::write(&candidate, damaged).unwrap();
        (RepairState::from_set(dir, set).unwrap(), candidate)
    }

    fn mmap_scan_in_windows(
        state: &RepairState,
        path: &Path,
        options: ScanSkipOptions,
        window: Option<u64>,
    ) -> (BlockLocationSummary, FileScanStats) {
        let mut scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        if let Some(window) = window {
            scanner = scanner.with_map_window(window);
        }
        let mut blocks = state.blocks.clone();
        let stats = scanner
            .scan_file_mmap_with_options(
                path,
                BlockLocationKind::Canonical,
                &state.files,
                &state.file_index_by_id,
                &mut blocks,
                options,
            )
            .unwrap();
        (block_location_summary(&blocks), stats)
    }

    fn mapped_walk_in_windows(
        state: &RepairState,
        path: &Path,
        window: Option<u64>,
    ) -> (BlockLocationSummary, FileScanStats) {
        let mut scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
        if let Some(window) = window {
            scanner = scanner.with_map_window(window);
        }
        let baseline = state.blocks.clone();
        let mut blocks = baseline.clone();
        let target = state
            .files
            .iter()
            .find(|file| file.safe_path == path)
            .unwrap()
            .clone();
        let settled = vec![false; target.block_count];
        let mut scan_blocks = ScanBlockState::new(&baseline);
        let stats = scanner
            .scan_file_ordered_canonical_serial(
                path,
                BlockLocationKind::Canonical,
                SourceFileScanLookup {
                    files: &state.files,
                    file_index_by_id: &state.file_index_by_id,
                },
                &target,
                &mut scan_blocks,
                ScanSkipOptions::disabled(),
                &settled,
                WalkCursorKind::Mapped,
                None,
                None,
            )
            .unwrap();
        scan_blocks.apply_to_blocks(&mut blocks);
        (block_location_summary(&blocks), stats)
    }

    fn scan_stat_fields(stats: &FileScanStats) -> [u64; 7] {
        [
            stats.bytes_scanned,
            stats.windows_stepped,
            stats.windows_hashed,
            stats.jumps_taken,
            stats.max_consecutive_steps,
            stats.bytes_skipped_by_evidence,
            u64::from(stats.slices_settled_by_evidence),
        ]
    }

    #[test]
    fn mapped_rolling_scan_in_small_windows_matches_the_whole_file_map() {
        let dir = tempdir().unwrap();
        let (state, candidate) = windowed_scan_fixture(dir.path());
        for options in [
            ScanSkipOptions::disabled(),
            ScanSkipOptions {
                skip_data: true,
                skip_leeway: 64,
            },
        ] {
            let (whole, whole_stats) = mmap_scan_in_windows(&state, &candidate, options, None);
            let (windowed, windowed_stats) =
                mmap_scan_in_windows(&state, &candidate, options, Some(64 << 10));
            let (buffered, _) = scan_with_buffered_options(
                &state,
                &candidate,
                BlockLocationKind::Canonical,
                SCANNER_IO_TARGET_BYTES,
                options,
            );
            assert_eq!(windowed, whole);
            assert_eq!(whole, buffered, "{options:?}");
            assert_eq!(
                scan_stat_fields(&windowed_stats),
                scan_stat_fields(&whole_stats)
            );
            // Sampling jumps over the shifted slices; only the short last
            // slice, which the scan checks directly, is placed.
            let full_slices_placed = whole[..60].iter().filter(|l| l.is_some()).count();
            assert_eq!(full_slices_placed, if options.skip_data { 0 } else { 59 });
            if !options.skip_data {
                assert_eq!(
                    whole[0],
                    Some((candidate.clone(), 777, 40_000, BlockLocationKind::Canonical))
                );
                assert!(whole[20].is_none());
                assert_eq!(whole_stats.windows_stepped, 2_341_123);
            } else {
                assert_eq!(whole_stats.jumps_taken, 59);
            }
            // The short last slice, found at its shifted offset.
            assert_eq!(
                whole[60],
                Some((
                    candidate.clone(),
                    777 + 59 * 40_000 + 5_000,
                    12_345,
                    BlockLocationKind::Canonical
                ))
            );
        }
    }

    #[test]
    fn mapped_ordered_walk_in_small_windows_matches_the_whole_file_map() {
        let dir = tempdir().unwrap();
        let (state, candidate) = windowed_scan_fixture(dir.path());
        let (whole, whole_stats) = mapped_walk_in_windows(&state, &candidate, None);
        let (windowed, windowed_stats) = mapped_walk_in_windows(&state, &candidate, Some(64 << 10));
        let (ring, _) = serial_walk_with_evidence(&state, &candidate, &[], WalkCursorKind::Ring);
        assert_eq!(windowed, whole);
        assert_eq!(whole, ring);
        assert_eq!(
            scan_stat_fields(&windowed_stats),
            scan_stat_fields(&whole_stats)
        );
        assert_eq!(
            whole[59],
            Some((
                candidate.clone(),
                777 + 58 * 40_000 + 5_000,
                40_000,
                BlockLocationKind::Canonical
            ))
        );
    }

    #[test]
    fn mapped_short_sweep_in_small_windows_matches_the_whole_file_map() {
        let dir = tempdir().unwrap();
        let short_len = SCANNER_IO_TARGET_BYTES + 1;
        let target = noise(5, short_len);
        let set = synthetic_set(&[("large-short.bin", &target)], short_len as u64 + 1024);
        let candidate = dir.path().join("large-short.bin");
        let at = (3 << 20) + 4_321;
        let mut damaged = noise(6, at);
        damaged.extend_from_slice(&target);
        damaged.extend_from_slice(&noise(7, (2 << 20) + 17));
        fs::write(&candidate, damaged).unwrap();
        let state = RepairState::from_set(dir.path(), set).unwrap();

        let sweep = |window: Option<u64>| {
            let mut scanner = RollingBlockScanner::new(&state.hash_table, state.set.slice_size);
            if let Some(window) = window {
                scanner = scanner.with_map_window(window);
            }
            let baseline = state.blocks.clone();
            let mut blocks = ScanBlockState::new(&baseline);
            let stats = scanner
                .relocate_open_short_blocks_in(
                    &candidate,
                    BlockLocationKind::Canonical,
                    &mut blocks,
                )
                .unwrap();
            let mut placed = baseline.clone();
            blocks.apply_to_blocks(&mut placed);
            (block_location_summary(&placed), stats)
        };
        let (whole, whole_stats) = sweep(None);
        let (windowed, windowed_stats) = sweep(Some(64 << 10));
        assert_eq!(windowed, whole);
        assert_eq!(
            [
                windowed_stats.windows_stepped,
                windowed_stats.bytes_read,
                windowed_stats.bytes_unexplained,
                windowed_stats.blocks_placed,
            ],
            [
                whole_stats.windows_stepped,
                whole_stats.bytes_read,
                whole_stats.bytes_unexplained,
                whole_stats.blocks_placed,
            ]
        );
        assert_eq!(
            whole[0],
            Some((
                candidate.clone(),
                at as u64,
                short_len as u64,
                BlockLocationKind::Canonical
            ))
        );
    }

    #[test]
    fn mapped_file_moves_its_window_and_refuses_a_request_past_it() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("file.bin");
        let bytes = noise(8, (1 << 20) + 999);
        fs::write(&path, &bytes).unwrap();
        let file = File::open(&path).unwrap();
        let len = bytes.len() as u64;

        let mut whole = MappedFile::open(&file, len, 1, None).unwrap();
        assert_eq!(whole.bytes(), &bytes[..]);

        let mut map = MappedFile::open(&file, len, 1_000, Some(64 << 10)).unwrap();
        for pos in [0u64, 65_535, 65_536, 300_001, len - 1_000, 7] {
            let run = map.range(pos, 1_000).unwrap();
            assert!(run.len() >= 1_000);
            assert_eq!(run, &bytes[pos as usize..pos as usize + run.len()]);
            assert_eq!(map.base() % MAP_WINDOW_ALIGN, 0);
            assert_eq!(whole.range(pos, 1_000).unwrap(), &bytes[pos as usize..]);
        }
        // The last window ends at the end of the file.
        let run = map.range(len - 1, 1).unwrap();
        assert_eq!(run, &bytes[bytes.len() - 1..]);
        let too_large = map.range(0, (128 << 10) + 1).unwrap_err();
        assert_eq!(too_large.kind(), io::ErrorKind::InvalidInput);
        let past_end = map.range(len - 1, 2).unwrap_err();
        assert_eq!(past_end.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// A file past 4 GiB is scanned through the mapping on a 32-bit target,
    /// and a slice written past the 4 GiB mark is found at its full offset.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn mapped_scan_finds_slices_past_four_gib_on_32_bit() {
        let dir = tempdir().unwrap();
        let slice_size = 1usize << 20;
        let short_len = SCANNER_IO_TARGET_BYTES + 1;
        let full = noise(9, slice_size);
        let short = noise(10, short_len);
        let full_set = synthetic_set(&[("full.bin", &full)], slice_size as u64);
        let short_set = synthetic_set(&[("short.bin", &short)], short_len as u64 + 1024);
        let candidate = dir.path().join("sparse.bin");
        let full_at = (4u64 << 30) + 4_097;
        let short_at = full_at + slice_size as u64 + 12_345;
        {
            let mut file = File::create(&candidate).unwrap();
            file.seek(SeekFrom::Start(full_at)).unwrap();
            file.write_all(&full).unwrap();
            file.seek(SeekFrom::Start(short_at)).unwrap();
            file.write_all(&short).unwrap();
            file.write_all(&[0u8; 4_096]).unwrap();
        }
        let len = fs::metadata(&candidate).unwrap().len();
        assert!(len > u32::MAX as u64);

        // The ordered walk's mapped cursor, started past 4 GiB.
        let state = RepairState::from_set(dir.path(), full_set).unwrap();
        let window_table = generate_window_table(slice_size as u64);
        let mut cursor = MappedWindowCursor::new_at(
            &candidate,
            slice_size,
            &window_table,
            full_at - 3,
            None,
            None,
        )
        .unwrap();
        for _ in 0..3 {
            assert!(cursor.step().unwrap());
        }
        assert_eq!(cursor.offset(), full_at);
        assert_eq!(cursor.data(), &full[..]);
        assert_eq!(cursor.crc(), state.blocks[0].checksum.crc32);

        // The mapped short sweep over a region past 4 GiB.
        let state = RepairState::from_set(dir.path(), short_set).unwrap();
        let baseline = state.blocks.clone();
        let mut blocks = ScanBlockState::new(&baseline);
        let open = open_short_blocks(&state.hash_table, &blocks, state.set.slice_size);
        let unexplained = [(full_at, len)];
        let mut stats = ShortRelocationStats::default();
        let mut scan = ShortRelocationScan {
            table: &state.hash_table,
            path: &candidate,
            kind: BlockLocationKind::Canonical,
            open: &open,
            unexplained: &unexplained,
            blocks: &mut blocks,
            stats: &mut stats,
            map_window: None,
        };
        scan_shifted_short_blocks_from_file(&mut scan, len).unwrap();
        assert_eq!(stats.blocks_placed, 1);
        assert_eq!(
            blocks.location(0).map(|location| location.offset),
            Some(short_at)
        );
    }
}
