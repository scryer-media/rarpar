//! `rarpar par3 archive`: write a 7z or ZIP archive and protect it with PAR3
//! in the same pass.
//!
//! sevenz-turbo or the zip crate writes the archive through [`Tee`], which
//! hands every byte to [`Protect`] in file order as it reaches the disk. The 7z
//! start header is the one exception: the writer leaves its 32 bytes for last,
//! so they are fed as zeros and patched in when the writer goes back for them.
//! The ZIP writer streams, with data descriptors, and never goes back.
//!
//! A ZIP set inside the archive follows par3cmdline: the end records (the
//! footer) form their own chunk, the packets follow them, and a copy of the
//! footer ends the file so that it is still a ZIP. The footer is only known at
//! the end, so with a set inside a ZIP the lanes trail the archive by the most
//! a footer can take.
//!
//! The set's geometry depends on the archive's final length, which is only
//! known once the end header is written. Small archives are held in memory
//! and computed exactly at the end. Larger ones start one lane per block size
//! the final length could still choose, each coding in every field it could
//! still need, and drop lanes as the remaining input narrows the length down.
//! If the final geometry was nonetheless not among them, the archive is read
//! back once; a bound that tight on the encoder's output makes that a
//! fallback, not a path.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use par3_rs::hash::QUICK_HASH_LEN;
use par3_rs::packet::{CreatorPacket, GaloisField};
use rarpar::cli::{ArchiveFilter, ArchiveFormat, Cli, Par3ArchiveArgs, SidecarFormat};
use serde_json::{Value, json};
use sevenz_turbo::encoder_options::{EncoderOptions, Lzma2Options};
use sevenz_turbo::{
    ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod, NtTime, SourceReader,
};

#[cfg(unix)]
use crate::compat_7z::Dir;
use crate::compat_7z::local_civil_at;
use crate::error::RarparError;
use crate::par3::{parent, reject_symlinks};
use crate::par3_inside::name_key;
use crate::par3_stream::{
    self, Coding, Durability, FileDigest, InsideParams, InsideShape, Lane, RecoveryChoice, SetSpec,
    block_count, build_set, inside_geometry, inside_size, reference_field, sibling_geometry,
    write_inside, write_sibling,
};
use crate::sidecar::{Sidecar, SidecarPlan, output_exists, preflight_set};

const MIB: u64 = 1 << 20;

/// How far back from the end par3cmdline looks for a ZIP's end records, and so
/// how far the lanes trail a ZIP that takes a set inside.
const ZIP_SEARCH: usize = 1024;

/// The end records the zip crate writes without a comment: the end of central
/// directory record, or that with the ZIP64 record and locator before it.
const ZIP_FOOTERS: &[u64] = &[22, 98];

/// How the set is laid out.
#[derive(Clone, Copy)]
enum Plan {
    /// Beside the archive, as `par3 c -s<block> -c<n>|-r<n>` lays it out.
    Sibling {
        block_size: u64,
        choice: RecoveryChoice,
    },
    /// After the end header, as `par3 i -r<n>` lays it out. `footers` are
    /// the footer lengths the finished archive may end with, until
    /// `params.footer` is set to the one it does.
    Inside {
        params: InsideParams,
        footers: &'static [u64],
    },
}

/// The geometry the finished archive settles on.
struct Geometry {
    block_size: u64,
    galois: GaloisField,
    rows: u64,
    blocks: u64,
    inside: Option<InsideShape>,
}

impl Plan {
    fn inside_params(params: &InsideParams, size: u64) -> InsideParams {
        InsideParams {
            file_size: size,
            footer: params.footer.min(size),
            ..*params
        }
    }

    fn with_footer(self, footer: u64) -> Plan {
        match self {
            Plan::Inside { params, footers } => Plan::Inside {
                params: InsideParams { footer, ..params },
                footers,
            },
            sibling => sibling,
        }
    }

    fn geometry(&self, size: u64) -> Geometry {
        match *self {
            Plan::Sibling { block_size, choice } => {
                let geometry = sibling_geometry(size, Some(block_size), choice);
                Geometry {
                    block_size: geometry.block_size,
                    galois: geometry.galois,
                    rows: geometry.recovery,
                    blocks: geometry.blocks,
                    inside: None,
                }
            }
            Plan::Inside { params, .. } => {
                let shape = inside_geometry(&Self::inside_params(&params, size));
                Geometry {
                    block_size: shape.block_size,
                    galois: reference_field(shape.blocks, 0, shape.recovery, shape.recovery),
                    rows: shape.recovery,
                    blocks: shape.blocks,
                    inside: Some(shape),
                }
            }
        }
    }

    /// Every block size a final length in `[low, high]` could choose, with
    /// the fields it could code in and the most rows it could need.
    fn candidates(&self, low: u64, high: u64) -> Vec<Candidate> {
        match *self {
            Plan::Sibling { block_size, choice } => {
                let block_size = sibling_geometry(0, Some(block_size), choice).block_size;
                let field = |size: u64| {
                    let blocks = block_count(size, block_size);
                    reference_field(blocks, 0, choice.rows(blocks), 0)
                };
                let mut fields = vec![field(low)];
                if field(high) != fields[0] {
                    fields.push(field(high));
                }
                vec![Candidate {
                    block_size,
                    fields,
                    rows: choice.rows(block_count(high, block_size)),
                }]
            }
            Plan::Inside { params, footers } => {
                let mut merged: Vec<Candidate> = Vec::new();
                for &footer in footers {
                    let params = InsideParams { footer, ..params };
                    for candidate in Self::inside_candidates(&params, low, high) {
                        match merged
                            .iter_mut()
                            .find(|known| known.block_size == candidate.block_size)
                        {
                            Some(known) => {
                                for field in candidate.fields {
                                    if !known.fields.contains(&field) {
                                        known.fields.push(field);
                                    }
                                }
                                known.rows = known.rows.max(candidate.rows);
                            }
                            None => merged.push(candidate),
                        }
                    }
                }
                merged
            }
        }
    }

    fn inside_candidates(params: &InsideParams, low: u64, high: u64) -> Vec<Candidate> {
        let params = *params;
        let mut sizes: Vec<u64> = Vec::new();
        const POINTS: u64 = 4096;
        if high - low <= POINTS {
            sizes.extend(low..=high);
        } else {
            // Even steps and geometric steps, so that both a narrow
            // window and a wide one are sampled densely near `low`.
            let ratio = (high as f64 / low.max(1) as f64).powf(1.0 / POINTS as f64);
            let mut at = low.max(1) as f64;
            for step in 0..=POINTS {
                sizes.push(low + (high - low) / POINTS * step);
                sizes.push((at as u64).clamp(low, high));
                at *= ratio;
            }
            sizes.push(high);
        }
        let mut chosen: Vec<u64> = sizes
            .iter()
            .map(|&size| inside_geometry(&Self::inside_params(&params, size)).block_size)
            .collect();
        chosen.sort_unstable();
        chosen.dedup();
        // The ladder par3cmdline steps through: 40, 64, 128, 256, ...
        let below = |size: u64| match size {
            0..=40 => None,
            41..=64 => Some(40),
            _ => Some(size / 2),
        };
        let above = |size: u64| if size <= 40 { 64 } else { size * 2 };
        let mut block_sizes = Vec::new();
        for size in chosen {
            block_sizes.extend(below(size));
            block_sizes.push(size);
            block_sizes.push(above(size));
        }
        block_sizes.sort_unstable();
        block_sizes.dedup();
        block_sizes
            .into_iter()
            .map(|block_size| {
                let field = |size: u64| {
                    let shape = inside_size(&Self::inside_params(&params, size), block_size);
                    reference_field(shape.blocks, 0, shape.recovery, shape.recovery)
                };
                let mut fields = vec![field(low)];
                if field(high) != fields[0] {
                    fields.push(field(high));
                }
                Candidate {
                    block_size,
                    fields,
                    rows: inside_size(&Self::inside_params(&params, high), block_size).recovery,
                }
            })
            .collect()
    }
}

struct Candidate {
    block_size: u64,
    fields: Vec<GaloisField>,
    rows: u64,
}

impl Candidate {
    /// Memory this lane needs over an archive of up to `length` bytes: its
    /// recovery rows, and the state it keeps for every input block.
    fn bytes(&self, length: u64) -> u64 {
        let rows = par3_stream::coding_bytes(self.block_size, self.rows)
            .saturating_mul(self.fields.len() as u64);
        let blocks = length.div_ceil(self.block_size.max(1)).saturating_add(1);
        rows.saturating_add(blocks.saturating_mul(par3_stream::LANE_BYTES_PER_BLOCK))
    }
}

/// What the encoder still has to emit, for bounding the archive's length.
struct Outlook {
    /// Input bytes the encoder has taken.
    consumed: Arc<AtomicU64>,
    /// Input bytes it will take in all.
    total: u64,
    /// Input the encoder may hold without having written it out yet.
    in_flight: u64,
    /// The most the end header can take.
    header: u64,
    /// The most output one input byte can become, in thousandths.
    expansion: u64,
}

impl Outlook {
    fn high(&self, written: u64) -> u64 {
        let consumed = self.consumed.load(Ordering::Relaxed);
        let pending = self.total.saturating_sub(consumed) + consumed.min(self.in_flight);
        written
            .saturating_add(pending.saturating_mul(self.expansion).div_ceil(1000))
            .saturating_add(64 << 10)
            .saturating_add(self.header)
    }
}

/// PAR3 state fed with the archive's bytes in order.
struct Protect {
    plan: Plan,
    outlook: Outlook,
    budget: u64,
    head: Vec<u8>,
    head_cap: u64,
    buffering: bool,
    lanes: Vec<Lane>,
    /// How many of the latest bytes the lanes trail by.
    hold: usize,
    /// The bytes the lanes have not been fed yet, at most `hold`.
    held: Vec<u8>,
    digest: FileDigest,
    len: u64,
    next_prune: u64,
    /// The reason a write was refused, for the report: the 7z writer that
    /// saw the refusal owns this state and drops it on error.
    failure: Arc<Mutex<Option<RarparError>>>,
}

impl Protect {
    fn fail(&mut self, error: RarparError) -> io::Error {
        let message = error.to_string();
        *self
            .failure
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(error);
        io::Error::other(message)
    }

    fn feed(&mut self, data: &[u8]) -> io::Result<()> {
        self.digest.update(data, true);
        self.len += data.len() as u64;
        if self.buffering {
            self.head.extend_from_slice(data);
            if self.head.len() as u64 > self.head_cap {
                self.start_lanes()?;
            }
            return Ok(());
        }
        if self.hold == 0 {
            self.feed_lanes(data)?;
        } else {
            let total = self.held.len() + data.len();
            if total <= self.hold {
                self.held.extend_from_slice(data);
            } else {
                let release = total - self.hold;
                let mut held = std::mem::take(&mut self.held);
                let from_held = release.min(held.len());
                self.feed_lanes(&held[..from_held])?;
                self.feed_lanes(&data[..release - from_held])?;
                held.drain(..from_held);
                held.extend_from_slice(&data[release - from_held..]);
                self.held = held;
            }
        }
        if self.len >= self.next_prune {
            self.prune();
        }
        Ok(())
    }

    fn feed_lanes(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        for lane in &mut self.lanes {
            if let Err(error) = lane.feed(data) {
                return Err(self.fail(RarparError::Data(error)));
            }
        }
        Ok(())
    }

    fn patch(&mut self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.digest.patch(at as usize, bytes);
        if self.buffering {
            let at = at as usize;
            self.head[at..at + bytes.len()].copy_from_slice(bytes);
            return Ok(());
        }
        for lane in &mut self.lanes {
            if let Err(error) = lane.patch(at, bytes) {
                return Err(self.fail(RarparError::Data(error)));
            }
        }
        Ok(())
    }

    fn start_lanes(&mut self) -> io::Result<()> {
        let low = self.len;
        let high = self.outlook.high(self.len).max(low);
        let candidates = self.plan.candidates(low, high);
        let needed: u64 = candidates
            .iter()
            .map(|candidate| candidate.bytes(high))
            .fold(0, u64::saturating_add);
        // The buffered archive stays live until every lane has been fed it,
        // so it shares the budget with the lanes.
        let peak = needed.saturating_add(self.retained());
        if peak > self.budget {
            return Err(self.fail(memory_error(peak, self.budget)));
        }
        let fed = self.head.len() - self.hold.min(self.head.len());
        let mut lanes = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            let mut lane = Lane::new(candidate.block_size, true, true);
            for &field in &candidate.fields {
                match Coding::new(field, 0, candidate.rows, candidate.block_size) {
                    Ok(coding) => lane.add_coding(coding),
                    Err(error) => return Err(self.fail(RarparError::Data(error))),
                }
            }
            lane.begin_chunk();
            if let Err(error) = lane.feed(&self.head[..fed]) {
                return Err(self.fail(RarparError::Data(error)));
            }
            lanes.push(lane);
        }
        self.lanes = lanes;
        self.held = self.head[fed..].to_vec();
        self.head = Vec::new();
        self.buffering = false;
        self.schedule_prune();
        Ok(())
    }

    /// Bytes of the archive held while the lanes start: the buffered head,
    /// and the copy of its tail the lanes trail by.
    fn retained(&self) -> u64 {
        (self.head.len() + self.hold.min(self.head.len())) as u64
    }

    fn schedule_prune(&mut self) {
        self.next_prune = self.len + (16 * MIB).max(self.len / 64);
    }

    /// Drop the lanes, fields and rows the narrowed length range rules out.
    fn prune(&mut self) {
        let low = self.len;
        let high = self.outlook.high(self.len).max(low);
        let candidates = self.plan.candidates(low, high);
        self.lanes.retain_mut(|lane| {
            let Some(candidate) = candidates
                .iter()
                .find(|candidate| candidate.block_size == lane.block_size())
            else {
                return false;
            };
            let codings = lane.codings_mut();
            codings.retain(|coding| candidate.fields.contains(&coding.galois()));
            for coding in codings.iter_mut() {
                coding.truncate(candidate.rows);
            }
            !codings.is_empty()
        });
        self.schedule_prune();
    }

    /// Take the lane that matches `geometry`, with only the coding it needs.
    fn take_lane(&mut self, geometry: &Geometry) -> Option<Lane> {
        let position = self.lanes.iter().position(|lane| {
            lane.block_size() == geometry.block_size
                && lane.codings().iter().any(|coding| {
                    coding.galois() == geometry.galois
                        && coding.rows().len() as u64 >= geometry.rows
                })
        })?;
        let mut lane = self.lanes.swap_remove(position);
        let codings = lane.codings_mut();
        codings.retain(|coding| coding.galois() == geometry.galois);
        codings.truncate(1);
        codings[0].truncate(geometry.rows);
        Some(lane)
    }
}

fn memory_error(needed: u64, budget: u64) -> RarparError {
    RarparError::Resource(format!(
        "one-pass recovery data needs {} MiB of memory, more than --par3-memory-mib allows ({} MiB)",
        needed.div_ceil(MIB),
        budget / MIB
    ))
}

/// What the archive's bytes are fed to as they are written.
enum Guard {
    /// The PAR3 set, inside or beside the archive, whose geometry follows
    /// the archive's final length.
    Par3(Box<Protect>),
    /// A sidecar set of fixed geometry, which sees each byte once, in order.
    Sidecar(Box<Sidecar>),
}

impl Guard {
    fn feed(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Guard::Par3(protect) => protect.feed(data),
            Guard::Sidecar(sidecar) => sidecar.feed(data).map_err(io::Error::other),
        }
    }

    fn patch(&mut self, at: u64, bytes: &[u8]) -> io::Result<()> {
        match self {
            Guard::Par3(protect) => protect.patch(at, bytes),
            // Only the 7z writer goes back, and a 7z archive never takes this
            // set; a writer that did would have its set describe other bytes.
            Guard::Sidecar(_) => Err(io::Error::other(format!(
                "the archive writer rewrote {} bytes at {at}, which a one-pass sidecar cannot follow",
                bytes.len()
            ))),
        }
    }
}

/// The archive file, seen by the 7z writer, with every byte also fed to
/// [`Guard`].
struct Tee {
    file: BufWriter<File>,
    position: u64,
    end: u64,
    protect: Guard,
}

impl Write for Tee {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let written = self.file.write(data)?;
        let data = &data[..written];
        let overlap = (self.end - self.position).min(data.len() as u64) as usize;
        if overlap > 0 {
            self.protect.patch(self.position, &data[..overlap])?;
        }
        if overlap < data.len() {
            self.protect.feed(&data[overlap..])?;
        }
        self.position += written as u64;
        self.end = self.end.max(self.position);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for Tee {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(delta) => {
                self.position.checked_add_signed(delta).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "seek before the start")
                })?
            }
            SeekFrom::End(delta) => self.end.checked_add_signed(delta).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "seek before the start")
            })?,
        };
        if target == self.position {
            return Ok(target);
        }
        if target > self.end {
            // The writer reserves the start header by seeking past it; those
            // bytes are zeros until it comes back for them.
            self.file.seek(SeekFrom::Start(self.end))?;
            self.position = self.end;
            let zeros = vec![0u8; (target - self.end) as usize];
            self.write_all(&zeros)?;
            return Ok(target);
        }
        self.file.seek(SeekFrom::Start(target))?;
        self.position = target;
        Ok(target)
    }
}

/// An input file opened on first read, counting what the encoder takes.
struct Input {
    source: Arc<Source>,
    path: PathBuf,
    file: Option<File>,
    done: bool,
    consumed: Arc<AtomicU64>,
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        if self.file.is_none() {
            self.file = Some(self.source.open(&self.path)?);
        }
        let read = self.file.as_mut().expect("opened above").read(buf)?;
        if read == 0 {
            self.file = None;
            self.done = true;
        }
        self.consumed.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

/// The `--base-path` tree the members' files and metadata are read from.
struct Source {
    base: PathBuf,
    /// The base folder, opened once and held for the run.
    #[cfg(unix)]
    root: Dir,
    /// The folder of the last member opened or looked up, below the base, so
    /// that members in one folder walk down to it once.
    #[cfg(unix)]
    recent: Mutex<Option<(PathBuf, Dir)>>,
}

impl Source {
    /// `base` is canonical.
    fn new(base: &Path) -> io::Result<Self> {
        Ok(Self {
            base: base.to_owned(),
            #[cfg(unix)]
            root: Dir::open_lookup(base)?,
            #[cfg(unix)]
            recent: Mutex::new(None),
        })
    }

    /// Open a member's file to read it into the archive.
    ///
    /// `path` is the canonical path `collect` checked under `--base-path`: no
    /// component of it was a symlink then. Another process writing to the
    /// source tree can still change it before this open.
    ///
    /// On Unix the file is reached from the base folder's own handle, one
    /// component at a time, following no symlink at any of them, so a member
    /// or any folder between it and the base swapped for a link fails the run
    /// instead of pulling a file from elsewhere into the archive. What the
    /// base's own path leads to after the handle was opened does not matter.
    /// [`Source::metadata`] looks a member's times and mode up the same way.
    ///
    /// Elsewhere the file is opened by its path, and a link put at any
    /// component since the check is followed. Windows keeps that plain open
    /// because `FILE_FLAG_OPEN_REPARSE_POINT` would also open a OneDrive
    /// placeholder or a deduplicated file as its reparse stub rather than its
    /// content, which `collect` admits as ordinary files.
    ///
    /// On every platform what was opened must be a regular file.
    fn open(&self, path: &Path) -> io::Result<File> {
        let file = self.open_unchecked(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is no longer a regular file", path.display()),
            ));
        }
        Ok(file)
    }

    /// What the archive records about a member besides its content, in one
    /// lookup that does not open the member.
    ///
    /// On Unix it is reached as [`Source::open`] reaches the content: from the
    /// base folder's own handle, following no symlink at any component, the
    /// last included. Elsewhere it is looked up by path, and a link put at any
    /// component since `collect` checked is followed.
    ///
    /// On every platform a member must still be the regular file or the
    /// directory it was when it was collected.
    fn metadata(&self, member: &Member) -> io::Result<MemberMeta> {
        let shown = member.path.display();
        let (meta, same) = self
            .metadata_unchecked(member)
            .map_err(|error| io::Error::new(error.kind(), format!("{shown}: {error}")))?;
        if !same {
            let kind = if member.directory {
                "directory"
            } else {
                "regular file"
            };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{shown} is no longer a {kind}"),
            ));
        }
        Ok(meta)
    }

    /// The metadata, and whether it is of what `member` was collected as.
    #[cfg(unix)]
    fn metadata_unchecked(&self, member: &Member) -> io::Result<(MemberMeta, bool)> {
        let stat = self.in_folder(&member.path, |dir, name| dir.stat_name(name))?;
        let expected = if member.directory {
            libc::S_IFDIR
        } else {
            libc::S_IFREG
        };
        // The stat field types differ between targets.
        #[allow(clippy::unnecessary_cast)]
        let meta = MemberMeta {
            len: stat.st_size as u64,
            modified: system_time(stat.st_mtime as i64, stat.st_mtime_nsec as u32),
            mode: stat.st_mode as u32,
        };
        Ok((meta, stat.st_mode & libc::S_IFMT == expected))
    }

    #[cfg(not(unix))]
    fn metadata_unchecked(&self, member: &Member) -> io::Result<(MemberMeta, bool)> {
        let found = std::fs::metadata(&member.path)?;
        let same = if member.directory {
            found.is_dir()
        } else {
            found.is_file()
        };
        let meta = MemberMeta {
            len: found.len(),
            modified: found.modified().ok(),
        };
        Ok((meta, same))
    }

    #[cfg(unix)]
    fn open_unchecked(&self, path: &Path) -> io::Result<File> {
        self.in_folder(path, |dir, name| dir.open_existing(name))
    }

    /// Runs `act` on the folder `path` is directly in and its name there,
    /// walking down from the base folder's handle without following a link.
    #[cfg(unix)]
    fn in_folder<T>(
        &self,
        path: &Path,
        act: impl FnOnce(&Dir, &str) -> io::Result<T>,
    ) -> io::Result<T> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not under {}", path.display(), self.base.display()),
            )
        };
        let plain = |component: Option<std::path::Component<'_>>| match component {
            Some(std::path::Component::Normal(name)) => {
                name.to_str().map(str::to_owned).ok_or_else(invalid)
            }
            _ => Err(invalid()),
        };
        let relative = path.strip_prefix(&self.base).map_err(|_| invalid())?;
        let name = plain(relative.components().next_back())?;
        let folder = relative.parent().unwrap_or(Path::new(""));
        let mut recent = self
            .recent
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if recent.as_ref().is_none_or(|(at, _)| at != folder) {
            *recent = None;
            let mut dir: Option<Dir> = None;
            for part in folder.components() {
                let next = dir
                    .as_ref()
                    .unwrap_or(&self.root)
                    .lookup_child(&plain(Some(part))?)?;
                dir = Some(next);
            }
            *recent = dir.map(|dir| (folder.to_owned(), dir));
        }
        act(recent.as_ref().map_or(&self.root, |(_, dir)| dir), &name)
    }

    #[cfg(not(unix))]
    fn open_unchecked(&self, path: &Path) -> io::Result<File> {
        debug_assert!(path.starts_with(&self.base));
        File::open(path)
    }
}

/// What [`Source::metadata`] found.
struct MemberMeta {
    len: u64,
    modified: Option<SystemTime>,
    /// The whole `st_mode`, file type included.
    #[cfg(unix)]
    mode: u32,
}

/// `secs` and `nanos` since the Unix epoch, `secs` negative before it.
#[cfg(unix)]
fn system_time(secs: i64, nanos: u32) -> Option<SystemTime> {
    use std::time::Duration;
    let whole = Duration::from_secs(secs.unsigned_abs());
    let base = if secs < 0 {
        UNIX_EPOCH.checked_sub(whole)
    } else {
        UNIX_EPOCH.checked_add(whole)
    };
    base?.checked_add(Duration::from_nanos(u64::from(nanos)))
}

/// One archive member.
struct Member {
    path: PathBuf,
    name: String,
    directory: bool,
    size: u64,
    /// Named on the command line, rather than found under a named directory.
    requested: bool,
}

/// Every member the inputs name, refusing as soon as the members found plus
/// those still to visit pass `max_files`, before the walk takes more.
fn collect(base: &Path, inputs: &[PathBuf], max_files: usize) -> Result<Vec<Member>, RarparError> {
    let too_many = || RarparError::Resource("archiving exceeded --max-files".into());
    let mut members = Vec::new();
    let mut pending: Vec<(PathBuf, bool)> = inputs
        .iter()
        .map(|path| {
            if path.is_absolute() {
                (path.clone(), true)
            } else {
                (base.join(path), true)
            }
        })
        .collect();
    pending.reverse();
    if pending.len() > max_files {
        return Err(too_many());
    }
    while let Some((path, requested)) = pending.pop() {
        reject_symlinks(&path)?;
        let meta = std::fs::metadata(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                RarparError::MissingInput(path.clone())
            } else {
                error.into()
            }
        })?;
        let canonical = path.canonicalize()?;
        let relative = canonical.strip_prefix(base).map_err(|_| {
            RarparError::Usage(format!(
                "input {} is outside --base-path {}",
                path.display(),
                base.display()
            ))
        })?;
        let name = relative
            .to_str()
            .ok_or_else(|| RarparError::Usage("archive member names must be UTF-8".into()))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        if name.is_empty() {
            return Err(RarparError::Usage(
                "an input names the base path itself; name its contents instead".into(),
            ));
        }
        if meta.is_dir() {
            let mut children: Vec<PathBuf> = Vec::new();
            for entry in std::fs::read_dir(&canonical)? {
                children.push(entry?.path());
                // This folder, what came before, and what waits.
                if members.len() + 1 + pending.len() + children.len() > max_files {
                    return Err(too_many());
                }
            }
            children.sort();
            members.push(Member {
                path: canonical,
                name,
                directory: true,
                size: 0,
                requested,
            });
            pending.extend(children.into_iter().rev().map(|child| (child, false)));
        } else if meta.is_file() {
            members.push(Member {
                path: canonical,
                name,
                directory: false,
                size: meta.len(),
                requested,
            });
        } else {
            return Err(RarparError::Usage(format!(
                "{} is neither a file nor a directory",
                path.display()
            )));
        }
    }
    if members.len() > max_files {
        return Err(too_many());
    }
    let mut seen = std::collections::BTreeSet::new();
    for member in &members {
        if !seen.insert(member.name.as_str()) {
            return Err(RarparError::Usage(format!(
                "{} is named more than once",
                member.name
            )));
        }
    }
    Ok(members)
}

fn filter_method(filter: ArchiveFilter) -> Option<EncoderMethod> {
    Some(match filter {
        ArchiveFilter::None => return None,
        ArchiveFilter::X86 => EncoderMethod::BCJ_X86_FILTER,
        ArchiveFilter::Arm => EncoderMethod::BCJ_ARM_FILTER,
        ArchiveFilter::ArmThumb => EncoderMethod::BCJ_ARM_THUMB_FILTER,
        ArchiveFilter::Arm64 => EncoderMethod::BCJ_ARM64_FILTER,
        ArchiveFilter::Ia64 => EncoderMethod::BCJ_IA64_FILTER,
        ArchiveFilter::Sparc => EncoderMethod::BCJ_SPARC_FILTER,
        ArchiveFilter::Ppc => EncoderMethod::BCJ_PPC_FILTER,
        ArchiveFilter::Riscv => EncoderMethod::BCJ_RISCV_FILTER,
    })
}

/// The coder chain, outermost first, and the input the coder may hold back.
fn methods(args: &Par3ArchiveArgs, threads: u32) -> (Vec<EncoderConfiguration>, u64) {
    let mut methods = Vec::new();
    let in_flight = if args.level == 0 {
        methods.push(EncoderConfiguration::new(EncoderMethod::COPY));
        MIB
    } else {
        let options = if threads > 1 {
            Lzma2Options::from_level_mt(args.level, threads, 0)
        } else {
            Lzma2Options::from_level(args.level)
        };
        let options = EncoderOptions::from(options);
        let dictionary = u64::from(options.get_lzma_dict_size());
        methods.push(EncoderConfiguration::new(EncoderMethod::LZMA2).with_options(options));
        (u64::from(threads) + 1) * dictionary.max(MIB) * 2 + 4 * MIB
    };
    methods.extend(filter_method(args.filter).map(EncoderConfiguration::new));
    (methods, in_flight)
}

/// Refuse a plan whose outputs name one file twice, as an archive called
/// `set.par3` would with its own index: the second write would truncate the
/// first after it was reported made. Names are compared without ASCII case,
/// since a case-insensitive volume holds `SET.PAR3` and `set.par3` as one.
fn refuse_aliases(paths: &[PathBuf]) -> Result<(), RarparError> {
    for (at, first) in paths.iter().enumerate() {
        for second in &paths[at + 1..] {
            let same_name = match (first.file_name(), second.file_name()) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            };
            if same_name && parent(first) == parent(second) {
                return Err(RarparError::Usage(format!(
                    "the archive and its PAR3 set would both be written to {}; \
                     give the archive a name that does not end in .par3",
                    second.display()
                )));
            }
        }
    }
    Ok(())
}

/// Drop from `members` the outputs of a previous run this one replaces (with
/// `--overwrite`, under an input directory): the archive, the index, and,
/// for a sibling set, recovery volumes of the index's name whatever their row
/// count. A previous output is never packed into its own replacement. A file
/// named on the command line is an input the operator asked for, not a
/// leftover: one that this run would write over is refused, as installing
/// the set would replace it after it was read.
fn exclude_outputs(
    members: &mut Vec<Member>,
    outputs: &[PathBuf],
    index: Option<&Path>,
) -> Result<(), RarparError> {
    let mut existing = Vec::new();
    for path in outputs {
        if path.try_exists()? {
            existing.push(path.canonicalize()?);
        }
    }
    let mut volumes = None;
    if let Some(index) = index
        && let Some(base) = index
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".par3"))
        && parent(index).try_exists()?
    {
        // Names compare as the platform's file names do: on a volume that
        // ignores case, `set.vol0+1.par3` is a volume of `SET.par3`.
        volumes = Some((
            parent(index).canonicalize()?,
            name_key(&format!("{base}.vol")),
            name_key(".par3"),
        ));
    }
    let is_volume = |path: &Path| {
        let Some((directory, base, suffix)) = &volumes else {
            return false;
        };
        let Some(name) = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(name_key)
        else {
            return false;
        };
        let Some(rest) = name
            .strip_prefix(base.as_str())
            .and_then(|rest| rest.strip_suffix(suffix.as_str()))
        else {
            return false;
        };
        let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        path.parent() == Some(directory.as_path())
            && rest
                .split_once('+')
                .is_some_and(|(start, count)| digits(start) && digits(count))
    };
    let is_output = |member: &Member| {
        !member.directory && (existing.contains(&member.path) || is_volume(&member.path))
    };
    if let Some(member) = members
        .iter()
        .find(|member| member.requested && is_output(member))
    {
        return Err(RarparError::Unsafe(format!(
            "input {} is an output of this run and would be written over; give the archive another name",
            member.path.display()
        )));
    }
    members.retain(|member| !is_output(member));
    Ok(())
}

pub fn run(cli: &Cli, args: &Par3ArchiveArgs) -> Result<(bool, Value), RarparError> {
    // An odd block size rounds up to even; the largest odd size has no even
    // size above it.
    let block_size = args.block_size.checked_next_multiple_of(2).ok_or_else(|| {
        RarparError::Usage(format!(
            "--block-size {} cannot be rounded up to an even size",
            args.block_size
        ))
    })?;
    let base = args.base_path.clone().unwrap_or(std::env::current_dir()?);
    reject_symlinks(&base)?;
    let base = base.canonicalize()?;
    let source = Arc::new(Source::new(&base)?);
    let mut members = collect(&base, &args.inputs, cli.max_files)?;

    // A relative OUTPUT lands under the global -o directory; the inputs are
    // still found from --base-path (or the current directory).
    let output = &cli.place_output(&args.output);
    reject_symlinks(output)?;
    let name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| RarparError::Usage("the archive path must end in a UTF-8 file name".into()))?
        .to_owned();
    let directory = parent(output);
    let creator = par3_stream::creator_text();
    let zip = args.format == ArchiveFormat::Zip;
    if zip && (args.filter != ArchiveFilter::None || args.no_solid) {
        return Err(RarparError::Usage(
            "--filter and --no-solid are for 7z archives; a ZIP compresses each file on its own"
                .into(),
        ));
    }
    let plan = if args.inside {
        let redundancy = args.recovery_percent.unwrap_or(0);
        if redundancy > 250 {
            return Err(RarparError::Usage(
                "--inside takes a recovery percentage from 0 to 250".into(),
            ));
        }
        Plan::Inside {
            params: InsideParams {
                file_size: 0,
                footer: 0,
                name_len: name.len() as u64,
                creator_packet_size: 48 + CreatorPacket::new(&creator).to_body_bytes().len() as u64,
                redundancy: u64::from(redundancy),
                repetition_limit: 0,
            },
            footers: if zip { ZIP_FOOTERS } else { &[0] },
        }
    } else {
        Plan::Sibling {
            block_size,
            choice: match args.recovery_percent {
                Some(percent) => RecoveryChoice::Percent(u64::from(percent)),
                None => RecoveryChoice::Count(args.recovery_count.unwrap_or(1)),
            },
        }
    };
    let par2 = par2_sidecar(args, zip)?;
    if let Some(sidecar) = &par2 {
        sidecar.check_budget(cli.par3_create_memory_mib())?;
    }
    let stem = output.with_extension("");
    let mut outputs = vec![output.clone()];
    if let Some(sidecar) = &par2 {
        // A fixed recovery count names every volume now, so the set gets the
        // streamed sets' preflight, obsolete volumes of an earlier set
        // included, before the archive is built.
        outputs.extend(preflight_set(cli, sidecar, &stem)?);
        refuse_aliases(&outputs)?;
    } else if !args.inside {
        // The volume names depend on the row count, so list the index only.
        outputs.push(par3_stream::sibling_paths(&stem, 0).0);
        refuse_aliases(&outputs)?;
    }
    for path in &outputs {
        reject_symlinks(path)?;
        if output_exists(path)? && !cli.overwrite {
            return Err(RarparError::Unsafe(format!(
                "output exists: {}",
                path.display()
            )));
        }
    }
    exclude_outputs(&mut members, &outputs, outputs.get(1).map(PathBuf::as_path))?;
    let input_bytes: u64 = members.iter().map(|member| member.size).sum();
    if cli.dry_run {
        return Ok((
            true,
            json!({"operation":"par3_archive","success":true,"dry_run":true,
                "archive":output,"format":format_name(args.format),"mode":if args.inside {"inside"} else {"sibling"},
                "set_format":if par2.is_some() {"par2"} else {"par3"},
                "outputs":outputs,"members":members.len(),"input_bytes":input_bytes}),
        ));
    }

    let threads = cli
        .par3_workers
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from))
        .clamp(1, 64) as u32;
    let (methods, in_flight) = if zip {
        // The deflate stream holds back little more than its window.
        (Vec::new(), MIB)
    } else {
        methods(args, threads)
    };
    let header: u64 = if zip {
        // Local header, ZIP64 fields, data descriptor and central header.
        members
            .iter()
            .map(|member| member.name.len() as u64 * 2 + 200)
            .sum::<u64>()
            + 4096
    } else {
        members
            .iter()
            .map(|member| member.name.encode_utf16().count() as u64 * 2 + 128)
            .sum::<u64>()
            .saturating_mul(102)
            / 100
            + 4096
    };
    let consumed = Arc::new(AtomicU64::new(0));
    let failure = Arc::new(Mutex::new(None));
    let budget = (cli.par3_create_memory_mib() as u64).saturating_mul(MIB);
    let protect = Protect {
        plan,
        outlook: Outlook {
            consumed: consumed.clone(),
            total: input_bytes,
            in_flight,
            header,
            expansion: if args.level == 0 { 1000 } else { 1002 },
        },
        budget,
        head: Vec::new(),
        head_cap: budget / 2,
        buffering: true,
        lanes: Vec::new(),
        hold: if zip && args.inside { ZIP_SEARCH } else { 0 },
        held: Vec::new(),
        digest: FileDigest::new(),
        len: 0,
        next_prune: 0,
        failure: failure.clone(),
    };

    std::fs::create_dir_all(&directory)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".rarpar-archive-");
    // The archive is an ordinary output file, not a private temporary.
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
    let staged = builder.tempfile_in(&directory)?;
    let file = staged.reopen()?;
    let tee = Tee {
        file: BufWriter::with_capacity(MIB as usize, file),
        position: 0,
        end: 0,
        protect: match &par2 {
            Some(sidecar) => Guard::Sidecar(Box::new(sidecar.start()?)),
            None => Guard::Par3(Box::new(protect)),
        },
    };
    let written = if zip {
        write_zip(tee, &source, &members, args.level, &consumed)
    } else {
        write_archive(tee, &source, &members, methods, args.no_solid, &consumed)
    };
    let tee = match written {
        Ok(tee) => tee,
        Err(error) => {
            let refused = failure
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .take();
            return Err(refused.unwrap_or(error));
        }
    };
    let Tee {
        file,
        protect,
        end: size,
        ..
    } = tee;
    let mut file = file.into_inner().map_err(|error| error.into_error())?;
    let mut protect = match protect {
        Guard::Par3(protect) => *protect,
        Guard::Sidecar(sidecar) => {
            file.sync_all()?;
            drop(file);
            let finished = sidecar.finish(cli, &name, &stem, Durability::Sync)?;
            let mut set = finished.report.clone();
            // The set is staged beside its names before the archive is
            // installed, and installed after it, as a PAR3 sibling is.
            install_archive(staged, output, cli.overwrite)?;
            let (written, sizes) = finished.install()?;
            set["outputs"] = json!(written);
            set["output_sizes"] = json!(sizes);
            let mut outputs = vec![output.clone()];
            outputs.extend(written);
            return Ok((
                true,
                json!({"operation":"par3_archive","success":true,"dry_run":false,
                    "archive":output,"format":format_name(args.format),
                    "mode":"sibling","set_format":"par2","outputs":outputs,
                    "members":members.len(),"input_bytes":input_bytes,
                    "archive_bytes":size,"protected_bytes":size,"set_id":set["set_id"],
                    "block_size":set["block_size"],"blocks":set["blocks"],
                    "recovery_blocks":set["recovery_blocks"],"field_bytes":set["field_bytes"],
                    "sidecar":set,"read_back":false}),
            ));
        }
    };

    // The footer of a ZIP that takes the set inside, found as par3cmdline
    // finds it, among the bytes the lanes have not been fed.
    let (footer, plan) = if zip && args.inside {
        let tail: &[u8] = if protect.buffering {
            &protect.head
        } else {
            &protect.held
        };
        let tail = &tail[tail.len().saturating_sub(ZIP_SEARCH)..];
        let footer = zip_footer(tail, size).ok_or_else(|| {
            RarparError::Data("the ZIP writer's end records were not where par3 looks".into())
        })?;
        (
            tail[tail.len() - footer as usize..].to_vec(),
            plan.with_footer(footer),
        )
    } else {
        (Vec::new(), plan)
    };
    let data_end = size - footer.len() as u64;
    let geometry = plan.geometry(size);
    if geometry.blocks == 0 {
        return Err(RarparError::Usage(
            "the archive is too small to hold an input block".into(),
        ));
    }
    let needed = par3_stream::coding_bytes(geometry.block_size, geometry.rows);
    let mut reread = false;
    let mut lane = if protect.buffering {
        let peak = needed.saturating_add(protect.head.len() as u64);
        if peak > budget {
            return Err(memory_error(peak, budget));
        }
        exact_lane(&geometry, |lane| {
            lane.feed(&protect.head[..data_end as usize])
        })?
    } else if let Some(mut lane) = protect.take_lane(&geometry) {
        protect.lanes.clear();
        let held = &protect.held[..protect.held.len() - footer.len()];
        lane.feed(held).map_err(RarparError::Data)?;
        lane
    } else {
        protect.lanes.clear();
        if needed > budget {
            return Err(memory_error(needed, budget));
        }
        reread = true;
        file.flush()?;
        let mut source = File::open(staged.path())?.take(data_end);
        let mut buffer = vec![0u8; MIB as usize];
        exact_lane(&geometry, |lane| {
            loop {
                let read = source
                    .read(&mut buffer)
                    .map_err(|error| error.to_string())?;
                if read == 0 {
                    return Ok(());
                }
                lane.feed(&buffer[..read])?;
            }
        })?
    };
    protect.head = Vec::new();
    protect.held = Vec::new();
    lane.end_chunk().map_err(RarparError::Data)?;
    let footer_chunk = if footer.is_empty() {
        None
    } else {
        lane.begin_chunk();
        lane.feed(&footer).map_err(RarparError::Data)?;
        Some(lane.end_chunk().map_err(RarparError::Data)?)
    };
    if let Some(shape) = geometry.inside {
        lane.unprotected(shape.total_packet_size);
    }
    if let Some(chunk) = &footer_chunk {
        // The copy after the packets is protected too, by the same blocks.
        lane.repeat_chunk(chunk);
        protect.digest.update(&footer, false);
    }
    lane.finish().map_err(RarparError::Data)?;
    if lane.block_count() != geometry.blocks {
        return Err(RarparError::Data(format!(
            "the set has {} input blocks where its geometry expects {}",
            lane.block_count(),
            geometry.blocks
        )));
    }
    if lane.codings().len() != 1 {
        return Err(RarparError::Data(
            "the set's field cannot hold its input blocks".into(),
        ));
    }
    let runs = lane.checksum_runs();
    let quick_hash = match geometry.inside {
        Some(_) if size < QUICK_HASH_LEN as u64 => 0,
        _ => protect.digest.quick_hash(),
    };
    let spec = SetSpec {
        id_name: &name,
        name: &name,
        file_size: size,
        block_size: geometry.block_size,
        galois: geometry.galois,
        matrix_hint: Some(if geometry.inside.is_some() {
            geometry.rows
        } else {
            0
        }),
        quick_hash,
        fingerprint: protect.digest.fingerprint(),
        chunks: lane.chunks(),
        runs: &runs,
        block_count: lane.block_count(),
        creator: &creator,
    };
    let set = build_set(&spec);
    let rows = lane.codings()[0].rows();

    let mut written = vec![output.clone()];
    if let Some(shape) = geometry.inside {
        file.seek(SeekFrom::End(0))?;
        let mut out = BufWriter::new(&mut file);
        let packets = write_inside(&mut out, &set, rows, 0, shape.repeat)?;
        if packets != shape.total_packet_size {
            // par3cmdline sizes the run before writing it; a run that
            // differs would leave the chunk lengths describing other bytes.
            return Err(RarparError::Data(format!(
                "the packets take {packets} bytes where par3 reserves {}",
                shape.total_packet_size
            )));
        }
        out.write_all(&footer)?;
        out.flush()?;
        drop(out);
    }
    file.sync_all()?;
    drop(file);
    let archive_bytes = std::fs::metadata(staged.path())?.len();
    if geometry.inside.is_none() {
        // The volume names are known now: check them all before the
        // archive is installed, so a collision leaves nothing half made.
        //
        // Unlike a streamed set (`sidecar::preflight_set`), this set is not
        // checked for obsolete volumes of an earlier one. Its row count, and
        // so its volume names, follow from the archive's size, which is only
        // known here after the archive is built; the only check possible
        // before the build would compare against the index name alone and
        // refuse every rerun that has volumes. Refusing here instead would
        // throw away the whole build for a check the operator could not
        // have satisfied up front.
        let (index, volumes) = par3_stream::sibling_paths(&stem, rows.len() as u64);
        let mut planned = vec![output.clone(), index];
        planned.extend(volumes.iter().map(|(_, _, path)| path.clone()));
        refuse_aliases(&planned)?;
        for (_, _, path) in &volumes {
            reject_symlinks(path)?;
            if output_exists(path)? && !cli.overwrite {
                return Err(RarparError::Unsafe(format!(
                    "output exists: {}",
                    path.display()
                )));
            }
        }
    }
    // The index and volumes are written and synced beside their names before
    // the archive is installed, so a failed write replaces nothing.
    let sibling = if geometry.inside.is_none() {
        Some(write_sibling(
            &stem,
            &set,
            rows,
            cli.overwrite,
            Durability::Sync,
        )?)
    } else {
        None
    };
    install_archive(staged, output, cli.overwrite)?;
    if let Some(sibling) = sibling {
        written.extend(sibling.install()?);
    }
    Ok((
        true,
        json!({"operation":"par3_archive","success":true,"dry_run":false,
            "archive":output,"format":format_name(args.format),
            "mode":if args.inside {"inside"} else {"sibling"},"set_format":"par3",
            "outputs":written,"members":members.len(),"input_bytes":input_bytes,
            "archive_bytes":archive_bytes,"protected_bytes":size,
            "set_id":set.set_id.to_string(),"block_size":geometry.block_size,
            "blocks":geometry.blocks,"recovery_blocks":geometry.rows,
            "field_bytes":geometry.galois.size,"read_back":reread}),
    ))
}

/// Without `--overwrite` the install refuses, atomically, an archive that
/// appeared at the output name during the build; the preflight only saw the
/// name before the build began.
fn install_archive(
    staged: tempfile::NamedTempFile,
    output: &Path,
    overwrite: bool,
) -> Result<(), RarparError> {
    if overwrite {
        staged.persist(output)
    } else {
        staged.persist_noclobber(output)
    }
    .map_err(|error| match error.error.kind() {
        std::io::ErrorKind::AlreadyExists if !overwrite => {
            RarparError::Unsafe(format!("output exists: {}", output.display()))
        }
        _ => RarparError::Io(error.error),
    })?;
    Ok(())
}

/// The PAR2 sidecar `--sidecar par2` asks for. Its block count is fixed
/// before the archive's first byte: PAR2 hashes the whole file in order, so
/// only a writer that never goes back over its bytes can feed it, and the
/// recovery count must be given, not a share of a length not yet known.
fn par2_sidecar(args: &Par3ArchiveArgs, zip: bool) -> Result<Option<SidecarPlan>, RarparError> {
    if args.sidecar != Some(SidecarFormat::Par2) {
        return Ok(None);
    }
    if !zip {
        return Err(RarparError::Usage(
            "--sidecar par2 needs --format zip: the 7z writer writes its start header last, \
             over bytes PAR2's whole-file MD5 has already taken; use --sidecar par3, or write \
             the 7z first and run `par create` over it"
                .into(),
        ));
    }
    if args.recovery_percent.is_some() {
        return Err(RarparError::Usage(
            "--sidecar par2 takes -c/--recovery-count: the archive's length, which a percentage \
             needs, is known only once it is written"
                .into(),
        ));
    }
    SidecarPlan::new(
        SidecarFormat::Par2,
        args.block_size,
        args.recovery_count.unwrap_or(1),
    )
    .map(Some)
}

fn format_name(format: ArchiveFormat) -> &'static str {
    match format {
        ArchiveFormat::SevenZ => "7z",
        ArchiveFormat::Zip => "zip",
    }
}

/// par3cmdline's `check_outside_format` for ZIP: the length of the end
/// records, found by scanning `tail`, the last bytes of a `size`-byte file,
/// backwards for an end of central directory record (or its ZIP64 form) that
/// accounts for the file's end.
fn zip_footer(tail: &[u8], size: u64) -> Option<u64> {
    let u32_at =
        |at: usize| u32::from_le_bytes([tail[at], tail[at + 1], tail[at + 2], tail[at + 3]]);
    let u64_at = |at: usize| {
        let bytes = tail.get(at..at + 8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    };
    let len = tail.len() as i64;
    let mut offset = len - 22;
    while offset >= 0 {
        let at = offset as usize;
        let records = (len - offset) as u64;
        match u32_at(at) {
            0x0605_4b50 => {
                let directory = u64::from(u32_at(at + 12));
                let start = u64::from(u32_at(at + 16));
                if start + directory + records == size {
                    return Some(records);
                } else if directory == 0xFFFF_FFFF || start == 0xFFFF_FFFF {
                    offset -= 19;
                } else if start + directory + records < size {
                    return None;
                }
            }
            0x0606_4b50 => {
                let end = u64_at(at + 40)
                    .zip(u64_at(at + 48))
                    .and_then(|(directory, start)| start.checked_add(directory))
                    .and_then(|end| end.checked_add(records));
                match end {
                    Some(end) if end == size => return Some(records),
                    Some(end) if end < size => return None,
                    _ => {}
                }
            }
            _ => {}
        }
        offset -= 1;
    }
    None
}

/// A lane for exactly `geometry`, fed by `feed`.
fn exact_lane(
    geometry: &Geometry,
    feed: impl FnOnce(&mut Lane) -> Result<(), String>,
) -> Result<Lane, RarparError> {
    let mut lane = Lane::new(geometry.block_size, false, true);
    lane.add_coding(
        Coding::new(geometry.galois, 0, geometry.rows, geometry.block_size)
            .map_err(RarparError::Data)?,
    );
    lane.begin_chunk();
    feed(&mut lane).map_err(RarparError::Data)?;
    Ok(lane)
}

/// A member's 7z entry: what `ArchiveEntry::from_path` makes of the same
/// metadata, less the access and creation times.
///
/// As 7-Zip stores by default: the modification time only. Reading a file
/// moves its access time, so storing that would make the same inputs give a
/// different archive every time.
fn archive_entry(member: &Member, meta: &MemberMeta) -> ArchiveEntry {
    let mut entry = if member.directory {
        ArchiveEntry::new_directory(&member.name)
    } else {
        ArchiveEntry::new_file(&member.name)
    };
    if !member.directory {
        entry.size = meta.len;
        #[cfg(unix)]
        {
            // The mode in the high half, as p7zip marks it, beside the
            // Windows attributes it stands in for.
            const UNIX_EXTENSION: u32 = 0x8000;
            const ARCHIVE: u32 = 0x20;
            const READ_ONLY: u32 = 0x01;
            entry.windows_attributes = (meta.mode << 16) | UNIX_EXTENSION | ARCHIVE;
            if meta.mode & 0o222 == 0 {
                entry.windows_attributes |= READ_ONLY;
            }
            entry.has_windows_attributes = true;
        }
    }
    if let Some(date) = meta.modified.and_then(|time| NtTime::try_from(time).ok()) {
        entry.last_modified_date = date;
        entry.has_last_modified_date = u64::from(date) > 0;
    }
    entry
}

fn write_archive(
    tee: Tee,
    source: &Arc<Source>,
    members: &[Member],
    methods: Vec<EncoderConfiguration>,
    no_solid: bool,
    consumed: &Arc<AtomicU64>,
) -> Result<Tee, RarparError> {
    let mut writer = ArchiveWriter::new(tee).map_err(archive_error)?;
    writer.set_content_methods(methods);
    let input = |member: &Member| Input {
        source: source.clone(),
        path: member.path.clone(),
        file: None,
        done: false,
        consumed: consumed.clone(),
    };
    let mut result = Ok(());
    let mut solid_entries = Vec::new();
    let mut solid_readers = Vec::new();
    for member in members {
        let entry = archive_entry(member, &source.metadata(member)?);
        if member.directory || member.size == 0 {
            result = writer.push_archive_entry::<Input>(entry, None).map(|_| ());
        } else if no_solid {
            result = writer
                .push_archive_entry(entry, Some(input(member)))
                .map(|_| ());
        } else {
            solid_entries.push(entry);
            solid_readers.push(SourceReader::new(input(member)));
        }
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() && !solid_entries.is_empty() {
        result = writer
            .push_archive_entries(solid_entries, solid_readers)
            .map(|_| ());
    }
    result.map_err(archive_error)?;
    let mut tee = writer.finish()?;
    tee.flush()?;
    Ok(tee)
}

/// Members this large get ZIP64 sizes from the start: the writer streams, so
/// the local header cannot be widened once the sizes are known, and deflate
/// can grow incompressible input a little.
const ZIP64_MEMBER: u64 = 0xFFFF_FFFF - (0xFFFF_FFFF >> 8);

fn write_zip(
    tee: Tee,
    source: &Arc<Source>,
    members: &[Member],
    level: u32,
    consumed: &Arc<AtomicU64>,
) -> Result<Tee, RarparError> {
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    // Each member's metadata once, so the special bits patched into the
    // central directory are the ones its options were built from.
    let metas = members
        .iter()
        .map(|member| source.metadata(member))
        .collect::<io::Result<Vec<_>>>()?;
    #[cfg(unix)]
    let special = metas
        .iter()
        .map(|meta| ((meta.mode >> 8) & 0o16) as u8)
        .collect();
    #[cfg(not(unix))]
    let special = vec![0; metas.len()];
    let active = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut writer = ZipWriter::new_stream(SpecialBits::new(tee, special, active.clone()));
    let mut buffer = vec![0u8; 256 << 10];
    for (member, meta) in members.iter().zip(&metas) {
        let mut options = SimpleFileOptions::default()
            .last_modified_time(dos_time(meta.modified))
            .large_file(member.size >= ZIP64_MEMBER);
        options = if level == 0 || member.directory {
            options.compression_method(CompressionMethod::Stored)
        } else {
            options
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(i64::from(level)))
        };
        #[cfg(unix)]
        {
            options = options.unix_permissions(meta.mode & 0o7777);
        }
        if member.directory {
            writer
                .add_directory(member.name.as_str(), options)
                .map_err(zip_error)?;
            continue;
        }
        writer
            .start_file(member.name.as_str(), options)
            .map_err(zip_error)?;
        let mut input = Input {
            source: source.clone(),
            path: member.path.clone(),
            file: None,
            done: false,
            consumed: consumed.clone(),
        };
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            writer.write_all(&buffer[..read])?;
        }
    }
    // Only the central directory follows; its headers get the special bits.
    active.set(true);
    let mut tee = writer.finish().map_err(zip_error)?.into_inner().finish()?;
    tee.flush()?;
    Ok(tee)
}

/// The setuid, setgid and sticky bits, put back into each central directory
/// header's external attributes: the zip crate masks a mode to its
/// permission bits. Bytes pass straight through until `active` is set, just
/// before `finish`; what follows (the last member's tail, the central
/// directory and the end records) is held, patched, then passed on.
struct SpecialBits<W> {
    inner: W,
    /// Per member, in order: the bits to OR into the attributes' top byte.
    bits: Vec<u8>,
    active: std::rc::Rc<std::cell::Cell<bool>>,
    tail: Vec<u8>,
}

impl<W: Write> SpecialBits<W> {
    fn new(inner: W, bits: Vec<u8>, active: std::rc::Rc<std::cell::Cell<bool>>) -> Self {
        Self {
            inner,
            bits,
            active,
            tail: Vec::new(),
        }
    }

    /// Patch the held tail and pass it on.
    fn finish(mut self) -> Result<W, RarparError> {
        patch_special_bits(&mut self.tail, &self.bits).ok_or_else(|| {
            RarparError::Data("ZIP writer: unexpected central directory layout".into())
        })?;
        self.inner.write_all(&self.tail)?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for SpecialBits<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.active.get() {
            self.tail.extend_from_slice(data);
            return Ok(data.len());
        }
        self.inner.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// OR `bits[i]` into the top byte of the i-th central directory header's
/// external attributes. `tail` ends with the end records the zip crate
/// writes (no comment); the central directory sits just before them. `None`
/// when the layout is not that, or the header count differs from `bits`.
fn patch_special_bits(tail: &mut [u8], bits: &[u8]) -> Option<()> {
    const END: usize = 22;
    const ZIP64_LOCATOR: usize = 20;
    const ZIP64_END: usize = 56;
    const CENTRAL_FIXED: usize = 46;
    let u16_at = |data: &[u8], at: usize| {
        u64::from(u16::from_le_bytes(data[at..at + 2].try_into().unwrap()))
    };
    let u32_at = |data: &[u8], at: usize| {
        u64::from(u32::from_le_bytes(data[at..at + 4].try_into().unwrap()))
    };
    let end = tail.len().checked_sub(END)?;
    if u32_at(tail, end) != 0x0605_4b50 {
        return None;
    }
    let mut records = END;
    let mut size = u32_at(tail, end + 12);
    if size == u64::from(u32::MAX) || u16_at(tail, end + 10) == u64::from(u16::MAX) {
        let zip64 = end.checked_sub(ZIP64_LOCATOR + ZIP64_END)?;
        if u32_at(tail, zip64) != 0x0606_4b50 || u32_at(tail, end - ZIP64_LOCATOR) != 0x0706_4b50 {
            return None;
        }
        size = u64::from_le_bytes(tail[zip64 + 40..zip64 + 48].try_into().unwrap());
        records += ZIP64_LOCATOR + ZIP64_END;
    }
    let stop = tail.len() - records;
    let mut at = stop.checked_sub(usize::try_from(size).ok()?)?;
    let mut member = 0;
    while at < stop {
        if at + CENTRAL_FIXED > stop || u32_at(tail, at) != 0x0201_4b50 {
            return None;
        }
        tail[at + 41] |= *bits.get(member)?;
        member += 1;
        let names = u16_at(tail, at + 28) + u16_at(tail, at + 30) + u16_at(tail, at + 32);
        at += CENTRAL_FIXED + usize::try_from(names).ok()?;
    }
    (at == stop && member == bits.len()).then_some(())
}

/// A file's modification time as a ZIP stores it: local time, clamped to the
/// years the format holds.
fn dos_time(modified: Option<SystemTime>) -> zip::DateTime {
    let secs = modified
        .and_then(|time| {
            time.duration_since(UNIX_EPOCH)
                .map(|since| since.as_secs() as i64)
                .ok()
        })
        .unwrap_or(0);
    let [year, month, day, hour, minute, second] = local_civil_at(secs);
    if year < 1980 {
        return zip::DateTime::default();
    }
    if year > 2107 {
        return zip::DateTime::from_date_and_time(2107, 12, 31, 23, 59, 58).unwrap_or_default();
    }
    zip::DateTime::from_date_and_time(
        year as u16,
        month as u8,
        day as u8,
        hour as u8,
        minute as u8,
        second as u8,
    )
    .unwrap_or_default()
}

fn zip_error(error: zip::result::ZipError) -> RarparError {
    RarparError::Data(format!("ZIP writer: {error}"))
}

fn archive_error(error: sevenz_turbo::Error) -> RarparError {
    RarparError::Data(format!("7z writer: {error}"))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn input_at(source: &Arc<Source>, path: &Path) -> Input {
        Input {
            source: source.clone(),
            path: path.to_path_buf(),
            file: None,
            done: false,
            consumed: Arc::new(AtomicU64::new(0)),
        }
    }

    #[test]
    fn member_input_reads_a_collected_file_whole() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let bytes: Vec<u8> = (0..3 * 1024 * 1024 + 4093u32)
            .map(|index| (index % 251) as u8)
            .collect();
        std::fs::write(base.join("member.bin"), &bytes).unwrap();
        let source = Arc::new(Source::new(&base).unwrap());
        let members = collect(&base, &[PathBuf::from("member.bin")], 10).unwrap();

        let mut input = input_at(&source, &members[0].path);
        let mut read = Vec::new();
        input.read_to_end(&mut read).unwrap();
        assert_eq!(read, bytes);
        assert_eq!(input.consumed.load(Ordering::Relaxed), bytes.len() as u64);
    }

    #[cfg(unix)]
    #[test]
    fn member_swapped_for_a_symlink_after_collection_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let private = outside.path().join("private");
        std::fs::write(&private, b"outside --base-path").unwrap();
        std::fs::write(base.join("member.bin"), b"checked").unwrap();
        let source = Arc::new(Source::new(&base).unwrap());
        let members = collect(&base, &[PathBuf::from("member.bin")], 10).unwrap();

        std::fs::remove_file(base.join("member.bin")).unwrap();
        std::os::unix::fs::symlink(&private, base.join("member.bin")).unwrap();

        let mut input = input_at(&source, &members[0].path);
        let mut read = Vec::new();
        input.read_to_end(&mut read).unwrap_err();
        assert!(read.is_empty());
    }

    /// A folder above a member swapped for a link to an outside folder that
    /// holds a file of the same name: the read fails, whether or not the link
    /// is the folder the file is directly in.
    #[cfg(unix)]
    #[test]
    fn folder_swapped_for_a_symlink_after_collection_is_not_followed() {
        for swapped in ["shelf", "shelf/box"] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().canonicalize().unwrap();
            let outside = tempfile::tempdir().unwrap();
            for root in [&base, &outside.path().to_owned()] {
                std::fs::create_dir_all(root.join("shelf/box")).unwrap();
            }
            std::fs::write(base.join("shelf/box/member.bin"), b"checked").unwrap();
            std::fs::write(
                outside.path().join("shelf/box/member.bin"),
                b"outside --base-path",
            )
            .unwrap();
            let source = Arc::new(Source::new(&base).unwrap());
            let members = collect(&base, &[PathBuf::from("shelf/box/member.bin")], 10).unwrap();

            std::fs::rename(base.join(swapped), base.join("moved")).unwrap();
            std::os::unix::fs::symlink(outside.path().join(swapped), base.join(swapped)).unwrap();
            assert_eq!(
                std::fs::read(&members[0].path).unwrap(),
                b"outside --base-path"
            );

            let mut read = Vec::new();
            input_at(&source, &members[0].path)
                .read_to_end(&mut read)
                .unwrap_err();
            assert!(read.is_empty(), "{swapped}");
        }
    }

    /// A folder above a member swapped for a link to an outside folder that
    /// holds a file and a folder of the same names, with another mode and
    /// time: the lookup fails instead of reporting the outside ones.
    #[cfg(unix)]
    #[test]
    fn metadata_is_not_read_through_a_folder_swapped_for_a_symlink() {
        use std::os::unix::fs::PermissionsExt;
        for swapped in ["shelf", "shelf/box"] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().canonicalize().unwrap();
            let outside = tempfile::tempdir().unwrap();
            for (root, mode, secs) in [
                (base.as_path(), 0o640, 1_600_000_000),
                (outside.path(), 0o600, 1_700_000_000),
            ] {
                std::fs::create_dir_all(root.join("shelf/box/inner")).unwrap();
                let path = root.join("shelf/box/member.bin");
                let file = File::create(&path).unwrap();
                file.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
                    .unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            let source = Source::new(&base).unwrap();
            let inputs = ["shelf/box/member.bin", "shelf/box/inner"].map(PathBuf::from);
            let members = collect(&base, &inputs, 10).unwrap();
            let meta = source.metadata(&members[0]).unwrap();
            assert_eq!(meta.mode & 0o7777, 0o640);
            assert_eq!(meta.modified, system_time(1_600_000_000, 0));

            std::fs::rename(base.join(swapped), base.join("moved")).unwrap();
            std::os::unix::fs::symlink(outside.path().join(swapped), base.join(swapped)).unwrap();
            let by_path = std::fs::metadata(&members[0].path).unwrap();
            assert_eq!(by_path.permissions().mode() & 0o7777, 0o600);

            // A new source, as the first still holds the folder it walked to.
            let source = Source::new(&base).unwrap();
            for member in &members {
                assert!(source.metadata(member).is_err(), "{swapped}");
            }
        }
    }

    /// A member replaced by something of another type, a link included, is
    /// refused by name.
    #[test]
    fn metadata_of_a_member_that_changed_type_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        std::fs::write(base.join("file"), b"checked").unwrap();
        std::fs::create_dir(base.join("folder")).unwrap();
        let members = collect(&base, &["file", "folder"].map(PathBuf::from), 10).unwrap();
        let source = Source::new(&base).unwrap();
        let refused = |member: &Member, kind: &str| {
            let error = source.metadata(member).err().expect("refused");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                format!("{} is no longer a {kind}", member.path.display())
            );
        };
        std::fs::remove_file(base.join("file")).unwrap();
        std::fs::remove_dir(base.join("folder")).unwrap();
        std::fs::create_dir(base.join("file")).unwrap();
        std::fs::write(base.join("folder"), b"file").unwrap();
        refused(&members[0], "regular file");
        refused(&members[1], "directory");
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("file"), b"outside").unwrap();
            std::fs::remove_dir(base.join("file")).unwrap();
            std::fs::remove_file(base.join("folder")).unwrap();
            std::os::unix::fs::symlink(outside.path().join("file"), base.join("file")).unwrap();
            std::os::unix::fs::symlink(outside.path(), base.join("folder")).unwrap();
            refused(&members[0], "regular file");
            refused(&members[1], "directory");
        }
    }

    /// On a tree nothing touched, an entry holds what
    /// `ArchiveEntry::from_path` gives, less the two times never stored.
    #[test]
    fn entries_match_the_writers_own_path_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("folder/inner")).unwrap();
        let times = [
            // Before 1970, with a fraction, and whole.
            ("old.bin", UNIX_EPOCH - Duration::from_millis(86_400_250)),
            ("empty.bin", UNIX_EPOCH + Duration::from_secs(1_600_000_000)),
            (
                "folder/run.sh",
                UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700),
            ),
            ("folder/fixed.txt", UNIX_EPOCH + Duration::from_secs(1)),
        ];
        for (index, (name, time)) in times.iter().enumerate() {
            let file = File::create(base.join(name)).unwrap();
            if *name != "empty.bin" {
                (&file).write_all(&vec![7; 100 + index]).unwrap();
            }
            file.set_modified(*time).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for (name, mode) in [
                ("folder/run.sh", 0o4755),
                ("folder/fixed.txt", 0o444),
                ("folder/inner", 0o1750),
            ] {
                std::fs::set_permissions(base.join(name), std::fs::Permissions::from_mode(mode))
                    .unwrap();
            }
        }
        let inputs = ["old.bin", "empty.bin", "folder"].map(PathBuf::from);
        let members = collect(&base, &inputs, 10).unwrap();
        assert_eq!(members.len(), 6);
        let source = Source::new(&base).unwrap();
        for member in &members {
            let made = archive_entry(member, &source.metadata(member).unwrap());
            let mut expected = ArchiveEntry::from_path(&member.path, member.name.clone());
            assert!(expected.has_last_modified_date, "{}", member.name);
            expected.has_access_date = false;
            expected.access_date = NtTime::default();
            expected.has_creation_date = false;
            expected.creation_date = NtTime::default();
            // Every field, as the entry prints them all.
            assert_eq!(format!("{made:?}"), format!("{expected:?}"));
        }
    }

    /// Members in the base, in one folder and in another each read their own
    /// file, whichever folder was opened last.
    #[test]
    fn members_in_different_folders_each_read_their_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let names = ["a/x/one", "a/x/two", "a/y/one", "b/one", "one"];
        for name in names {
            let path = base.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, name).unwrap();
        }
        let source = Arc::new(Source::new(&base).unwrap());
        let members = collect(&base, &names.map(PathBuf::from), 10).unwrap();
        assert_eq!(members.len(), names.len());
        for member in members.iter().chain(members.iter().rev()) {
            let mut read = String::new();
            input_at(&source, &member.path)
                .read_to_string(&mut read)
                .unwrap();
            assert_eq!(read, member.name);
        }
    }

    /// Whatever replaced a member must still be a regular file: a FIFO there
    /// fails at once instead of waiting for a writer.
    #[cfg(unix)]
    #[test]
    fn member_replaced_by_a_fifo_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let path = base.join("member.bin");
        std::fs::write(&path, b"checked").unwrap();
        let source = Source::new(&base).unwrap();
        std::fs::remove_file(&path).unwrap();
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let error = source.open(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }

    #[test]
    fn collection_stops_at_max_files_before_walking_on() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        std::fs::create_dir(base.join("crate")).unwrap();
        for index in 0..50 {
            std::fs::write(base.join(format!("crate/slip-{index}.txt")), b"x").unwrap();
        }
        let inputs = [PathBuf::from("crate")];
        assert_eq!(collect(&base, &inputs, 51).unwrap().len(), 51);
        let error = collect(&base, &inputs, 50).err().expect("over the limit");
        assert!(matches!(error, RarparError::Resource(_)), "{error}");
        assert!(collect(&base, &inputs, 3).is_err());
    }

    /// Four million 40-byte rows are 160 MB of row bytes, but each row is its
    /// own allocation: the estimate counts that too, so the default 256 MiB
    /// budget refuses the lane before it is allocated.
    #[test]
    fn lane_budgets_count_each_recovery_row_allocation() {
        let candidate = Candidate {
            block_size: 40,
            fields: vec![reference_field(1, 0, 1, 0)],
            rows: 4_000_000,
        };
        assert!(candidate.bytes(0) > 256 * MIB, "{}", candidate.bytes(0));
        assert!(par3_stream::coding_bytes(40, 4_000_000) > 256 * MIB);
    }

    #[test]
    fn lane_budgets_count_the_state_kept_per_block() {
        let candidate = Candidate {
            block_size: 40,
            fields: vec![reference_field(1, 0, 1, 0)],
            rows: 1,
        };
        // One recovery row is 40 bytes; the per-block state of a 1 GiB
        // archive in 40-byte blocks is hundreds of MiB.
        let needed = candidate.bytes(1 << 30);
        assert!(needed > 500 * MIB, "{needed}");
        assert!(candidate.bytes(0) < 1024);
    }

    fn inside(redundancy: u64, footers: &'static [u64]) -> Plan {
        Plan::Inside {
            params: InsideParams {
                file_size: 0,
                footer: 0,
                name_len: 9,
                creator_packet_size: 120,
                redundancy,
                repetition_limit: 0,
            },
            footers,
        }
    }

    /// Every length in a window, including the block sizes where the
    /// geometry jumps back down, is covered by that window's candidates.
    #[test]
    fn candidates_cover_every_length_in_their_window() {
        let plans = [0, 1, 10, 40, 250]
            .map(|redundancy| (redundancy, &[0u64][..]))
            .into_iter()
            .chain([0, 10, 250].map(|redundancy| (redundancy, ZIP_FOOTERS)));
        for (redundancy, footers) in plans {
            let plan = inside(redundancy, footers);
            let mut low = 1u64 << 12;
            while low < 1 << 34 {
                for spread in [0u64, 1, 37, 4096, low / 100, low / 3, low] {
                    let high = low + spread;
                    let candidates = plan.candidates(low, high);
                    for size in [low, low + spread / 3, low + spread / 2, high] {
                        for &footer in footers {
                            let geometry = plan.with_footer(footer).geometry(size);
                            let candidate = candidates
                                .iter()
                                .find(|candidate| candidate.block_size == geometry.block_size)
                                .unwrap_or_else(|| {
                                    panic!(
                                        "-r{redundancy} footer {footer} [{low}, {high}] misses {size}"
                                    )
                                });
                            assert!(candidate.fields.contains(&geometry.galois));
                            assert!(candidate.rows >= geometry.rows);
                        }
                    }
                }
                low = low * 3 / 2 + 7;
            }
        }
        let sibling = Plan::Sibling {
            block_size: 4095,
            choice: RecoveryChoice::Percent(30),
        };
        for (low, high) in [(1000, 2000), (100_000, 2_000_000), (600_000, 40_000_000)] {
            let candidates = sibling.candidates(low, high);
            for size in [low, (low + high) / 2, high] {
                let geometry = sibling.geometry(size);
                let candidate = &candidates[0];
                assert_eq!(candidate.block_size, geometry.block_size);
                assert!(candidate.fields.contains(&geometry.galois));
                assert!(candidate.rows >= geometry.rows);
            }
        }
    }

    /// A length outside the window the lanes were started for finds no lane,
    /// which sends the archive to the read-back path instead of a wrong set.
    #[test]
    fn a_length_the_lanes_ruled_out_finds_no_lane() {
        let plan = Plan::Sibling {
            block_size: 4096,
            choice: RecoveryChoice::Percent(10),
        };
        let mut protect = Protect {
            plan,
            outlook: Outlook {
                consumed: Arc::new(AtomicU64::new(0)),
                // An encoder that writes far more than it promised.
                total: 0,
                in_flight: 0,
                header: 0,
                expansion: 1000,
            },
            budget: 64 * MIB,
            head: Vec::new(),
            head_cap: 4096,
            buffering: true,
            lanes: Vec::new(),
            hold: 0,
            held: Vec::new(),
            digest: FileDigest::new(),
            len: 0,
            next_prune: 0,
            failure: Arc::new(Mutex::new(None)),
        };
        let data = vec![7u8; 1 << 20];
        protect.feed(&data[..8192]).unwrap();
        assert!(!protect.buffering);
        for _ in 0..4 {
            protect.feed(&data).unwrap();
        }
        let geometry = plan.geometry(protect.len);
        assert!(protect.take_lane(&geometry).is_none());
    }

    /// An archive that outgrows the buffer starts its lanes while the
    /// buffered head is still live, so the lanes and that head together must
    /// fit the budget.
    #[test]
    fn started_lanes_and_the_buffered_head_fit_the_budget() {
        let budget = 2 * MIB;
        let (mut refused, mut started) = (0, 0);
        for rows in [1u64, 64, 160, 240, 320, 400] {
            let plan = Plan::Sibling {
                block_size: 4096,
                choice: RecoveryChoice::Count(rows),
            };
            let outlook = Outlook {
                consumed: Arc::new(AtomicU64::new(0)),
                total: 0,
                in_flight: 0,
                header: 0,
                expansion: 1000,
            };
            let failure = Arc::new(Mutex::new(None));
            let mut protect = Protect {
                plan,
                outlook,
                budget,
                head: Vec::new(),
                head_cap: budget / 2,
                buffering: true,
                lanes: Vec::new(),
                hold: 0,
                held: Vec::new(),
                digest: FileDigest::new(),
                len: 0,
                next_prune: 0,
                failure: failure.clone(),
            };
            let data = vec![3u8; (budget / 2) as usize + 1];
            let len = data.len() as u64;
            let high = protect.outlook.high(len);
            let lanes: u64 = plan
                .candidates(len, high)
                .iter()
                .map(|candidate| candidate.bytes(high))
                .sum();
            let retained = len;
            match protect.feed(&data) {
                Ok(()) => {
                    started += 1;
                    assert!(!protect.buffering, "rows {rows}");
                    assert!(
                        lanes + retained <= budget,
                        "rows {rows}: {lanes} + {retained}"
                    );
                }
                Err(_) => {
                    refused += 1;
                    assert!(
                        lanes + retained > budget,
                        "rows {rows}: {lanes} + {retained}"
                    );
                    let error = failure.lock().unwrap().take().expect("a recorded refusal");
                    assert!(matches!(error, RarparError::Resource(_)), "{error}");
                }
            }
        }
        assert!(
            started > 0 && refused > 0,
            "{started} started, {refused} refused"
        );
    }
}
