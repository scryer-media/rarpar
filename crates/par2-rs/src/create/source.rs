use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::checksum::{self, FileHashState, Md5State, SliceChecksumState};
use crate::error::{Par2Error, Result};
use crate::md5_simd;
use crate::path::translate_par2_name_to_relative;
use crate::types::{
    CancellationToken, FileId, MAX_FILES_PER_SET, MAX_SLICES_PER_FILE, MAX_TOTAL_INPUT_SLICES,
    ProgressCallback, ProgressStage, SliceChecksum,
};

use super::access::{
    CreationSourceAccess, CreationSourceId, CreationSourceSnapshot, CreatorSources,
    DiskCreationAccess, ForwardReader, OpenSource, disk_snapshot,
};
use super::encode::{ForwardSourceObserver, ForwardSourceProvider};

pub(crate) const FIRST_HASH_BYTES: u64 = 16 * 1024;
const MAX_PAR2_NAME_BYTES: usize = 100_000;
/// Staging budget for one file's multi-buffer slice-hash batch.
///
/// Matches the verifier's and the repair scanner's equivalent budgets so the
/// three hashing paths admit the same per-task working set. `plan.rs` accounts
/// this exact number, so the two must move together.
pub(crate) const CREATE_MD5_BATCH_MEMORY_BYTES: usize = 4 * 1024 * 1024;

/// Smallest positional read a sequential source-hashing sweep issues while
/// whole slices remain, so a sweep over many small slices is a few large reads
/// rather than one read per slice.
pub(crate) const CREATE_READ_WINDOW_BYTES: usize = 1024 * 1024;

/// Bytes one sequential source-hashing task stages per read: whole slices, at
/// least one multi-buffer lane batch and at least [`CREATE_READ_WINDOW_BYTES`]
/// when the block allows lanes; one `CREATE_READ_WINDOW_BYTES` chunk (or one
/// block, when smaller) for the streaming scan. `plan.rs` accounts this exact
/// number per hashing task.
pub(crate) fn create_hash_window_bytes(block_size: usize) -> usize {
    if block_size == 0 {
        return CREATE_READ_WINDOW_BYTES;
    }
    if create_md5_batch_lanes(block_size) >= 2 {
        (CREATE_READ_WINDOW_BYTES / block_size).max(create_md5_batch_lanes(block_size)) * block_size
    } else {
        block_size.min(CREATE_READ_WINDOW_BYTES)
    }
}

/// How many consecutive slices of one file to hash per multi-buffer MD5 call.
///
/// Consecutive slices are independent messages, so they lane directly. The
/// width is the narrower of what the kernel offers ([`md5_simd::max_lanes`]:
/// 32 on AVX-512, 8 on AVX2 and AArch64, 4 on SSE2/simd128, 1 scalar) and what
/// the staging budget affords. A block size large enough to leave only one
/// lane falls back to the streaming scan, which needs just one
/// [`create_hash_window_bytes`] chunk.
pub(crate) fn create_md5_batch_lanes(block_size: usize) -> usize {
    if block_size == 0 {
        return 1;
    }
    (CREATE_MD5_BATCH_MEMORY_BYTES / block_size).clamp(1, md5_simd::max_lanes())
}

/// The read window one sequential source-hashing task stages: whole slices
/// for the multi-buffer slice-hash kernel (`batched`), or a chunk of one slice
/// at a time for the streaming scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HashWindow {
    pub(crate) bytes: usize,
    pub(crate) batched: bool,
}

impl HashWindow {
    /// The window every hashing pass stages by default; see
    /// [`create_hash_window_bytes`].
    pub(crate) fn for_block(block_size: usize) -> Self {
        Self {
            bytes: create_hash_window_bytes(block_size),
            batched: create_md5_batch_lanes(block_size) >= 2,
        }
    }

    /// A streaming window of at most `bytes`, never longer than a slice.
    fn streaming(block_size: usize, bytes: usize) -> Self {
        Self {
            bytes: block_size.min(bytes).max(1),
            batched: false,
        }
    }
}

/// How a file-order hashing read is staged: `tasks` files at once, each with
/// one `window`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HashReads {
    pub(crate) tasks: usize,
    pub(crate) window: HashWindow,
}

impl HashReads {
    /// Bytes the read windows hold while the read runs.
    pub(crate) fn window_bytes(self) -> usize {
        self.tasks.saturating_mul(self.window.bytes)
    }
}

/// Smallest streaming window a hashing read beside the encode is cut to.
const BESIDE_HASH_MIN_WINDOW_BYTES: usize = 64 * 1024;

/// The shapes a file-order hashing read beside a multi-pass encode may take,
/// largest first: the default width and window, one file at a time, then one
/// streaming window of a read window and of 64 KiB. Creation takes the first
/// one that leaves the encoder a plan within the memory limit, so the windows
/// shrink before the encoder is refused.
pub(crate) fn beside_hash_ladder(input_count: usize, block_size: usize) -> Vec<HashReads> {
    let default = HashWindow::for_block(block_size);
    let mut ladder: Vec<HashReads> = Vec::with_capacity(4);
    for reads in [
        HashReads {
            tasks: concurrent_hash_reads(input_count),
            window: default,
        },
        HashReads {
            tasks: 1,
            window: default,
        },
        HashReads {
            tasks: 1,
            window: HashWindow::streaming(block_size, CREATE_READ_WINDOW_BYTES),
        },
        HashReads {
            tasks: 1,
            window: HashWindow::streaming(block_size, BESIDE_HASH_MIN_WINDOW_BYTES),
        },
    ] {
        if ladder
            .last()
            .is_none_or(|last| reads.window_bytes() < last.window_bytes())
        {
            ladder.push(reads);
        }
    }
    ladder
}

/// A validated explicit source file and the metadata needed by critical PAR2
/// packets.
///
/// # What a planned source has, and what only a created one has
///
/// Planning needs a file's identity — path, PAR2 name, length, the 16 KiB
/// digest, the [`FileId`] derived from them, and how many slices the file
/// occupies. It does not need the file's *contents*: `hash_full` and the
/// per-slice checksums are read by exactly one place, the FileDesc and IFSC
/// bodies in `output.rs`, and those are only written when outputs are.
///
/// Planning fills only the identity, leaving `hash_full` zero
/// and one zeroed [`SliceChecksum`] per slice — correctly *sized*, so every
/// quantity derived from a source (packet lengths, the memory plan, the
/// staged packet layout) is already final at planning time — and creation
/// fills the content hashes from the encoder's input feed where possible,
/// avoiding a separate hashing pass. Other paths read the source to compute
/// the hashes before writing the final packets.
///
/// A source held by a [`Par2CreatePlan`](super::plan::Par2CreatePlan)
/// therefore carries placeholder content hashes; the sources handed to
/// packet building never do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationSource {
    /// Canonical path read during creation. For a source read through a
    /// [`CreationSourceAccess`] it is the name the caller gave it.
    pub path: PathBuf,
    /// Safe path recorded in PAR2 packets, using `/` separators.
    pub par2_name: String,
    /// PAR2 file identifier.
    pub file_id: FileId,
    /// Source length in bytes.
    pub file_length: u64,
    /// MD5 of the complete source file. Zero until creation fills it; see the
    /// type's note on planned versus created sources.
    pub hash_full: [u8; 16],
    /// MD5 of the first 16KiB, or the complete file when shorter.
    pub hash_16k: [u8; 16],
    /// Zero-padded per-slice CRC32 and MD5 pairs. One entry per slice from
    /// planning onward; the entries are zero until creation fills them.
    pub slice_checksums: Vec<SliceChecksum>,
}

/// The placeholder a planned source carries until creation hashes the bytes.
const DEFERRED_SLICE_CHECKSUM: SliceChecksum = SliceChecksum {
    crc32: 0,
    md5: [0; 16],
};

impl CreationSource {
    /// Number of source slices represented by this source.
    pub fn slice_count(&self) -> u32 {
        self.slice_checksums.len() as u32
    }

    /// A source whose bytes a caller streams rather than a file on disk. The
    /// name doubles as the path in error messages. `hash_16k` may be zero
    /// until the bytes are seen; [`Self::refresh_file_id`] then derives the
    /// identifier.
    pub(crate) fn streamed(
        par2_name: String,
        file_length: u64,
        hash_16k: [u8; 16],
        block_size: u64,
    ) -> Result<Self> {
        let slices = usize::try_from(file_length.div_ceil(block_size)).map_err(|_| {
            Par2Error::ResourceLimitExceeded {
                reason: "source slice count exceeds addressable memory".to_string(),
            }
        })?;
        let mut source = Self {
            path: PathBuf::from(&par2_name),
            par2_name,
            file_id: FileId::from_bytes([0; 16]),
            file_length,
            hash_full: [0; 16],
            hash_16k,
            slice_checksums: vec![DEFERRED_SLICE_CHECKSUM; slices],
        };
        source.refresh_file_id();
        Ok(source)
    }

    /// Derive the PAR2 file identifier from the 16 KiB digest, length and name.
    pub(crate) fn refresh_file_id(&mut self) {
        let mut file_id_hash = Md5State::new();
        file_id_hash.update(&self.hash_16k);
        file_id_hash.update(&self.file_length.to_le_bytes());
        file_id_hash.update(self.par2_name.as_bytes());
        self.file_id = FileId::from_bytes(file_id_hash.finalize());
    }
}

#[derive(Debug, Clone)]
pub(crate) struct InputLength {
    pub length: u64,
}

/// Per-creator memo of the source scan, so one `Par2Creator` reads and hashes
/// its inputs once instead of once per `build_plan` call.
///
/// `Par2Creator::create` rebuilds the plan from the current inputs and compares
/// it with the caller's, which means the whole input set is otherwise scanned
/// twice for one creation: once in `plan()` and once in `create()`. An entry is
/// only reused when a fresh snapshot of the same source still yields the
/// identical [`CreationSourceSnapshot`] (for a local file its length, mtime,
/// and on unix device+inode) *and* the same block size, so what changes is which read the hashes come
/// from, not whether the inputs are re-validated. A file that moved, was
/// replaced, was rewritten in place, or whose length changed misses the memo
/// and is rehashed exactly as before.
///
/// Entries are removed as they are used: the memory plan admits two live copies
/// of the source metadata (`source_metadata_bytes * 2`) for the create phase,
/// and draining is what keeps that true while the rebuilt plan is assembled.
pub(crate) struct SourceScanCache {
    entries: std::sync::Mutex<Vec<CachedScan>>,
}

struct CachedScan {
    fingerprint: CreationSourceSnapshot,
    block_size: u64,
    source: CreationSource,
}

impl SourceScanCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn take(
        &self,
        path: &Path,
        par2_name: &str,
        fingerprint: &CreationSourceSnapshot,
        block_size: u64,
    ) -> Option<CreationSource> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = entries.iter().position(|entry| {
            entry.block_size == block_size
                && entry.fingerprint == *fingerprint
                && entry.source.path == path
                && entry.source.par2_name == par2_name
        })?;
        Some(entries.swap_remove(index).source)
    }

    fn store(&self, fingerprint: CreationSourceSnapshot, block_size: u64, source: &CreationSource) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|entry| entry.source.path != source.path);
        entries.push(CachedScan {
            fingerprint,
            block_size,
            source: source.clone(),
        });
    }
}

/// Sources that will be protected, and the inputs that will not be.
///
/// A PAR2 set cannot describe a zero-length file: the format protects slices,
/// an empty file has none, and its FileDescription packet would claim a slice
/// range no recovery packet covers. The reference encoder resolves this by
/// dropping such inputs from the set (`commandline.cpp`, "Ignore all 0 byte
/// files") and telling the operator it did, on every noise level. Dropping them
/// silently is the one part of that this crate used to leave out, which meant a
/// set could protect fewer files than the caller listed with nothing to say so.
pub(crate) struct CollectedSources {
    pub(crate) sources: Vec<CreationSource>,
    /// Inputs excluded because they are zero-length, in the order given, spelled
    /// the way the caller spelled them rather than canonicalized — this is
    /// destined for a human who is looking for the name they typed.
    pub(crate) skipped_empty: Vec<PathBuf>,
    /// What the identity scan saw of each source.
    pub(crate) identities: SourceIdentities,
}

/// The access every source is read through, and the snapshot the identity scan
/// took of each source, by [`FileId`].
///
/// Every later open of a source for its bytes compares the opened source's own
/// snapshot against this, so a file swapped for another of the same length
/// after the scan is refused with [`Par2Error::CreationSourceChanged`] rather
/// than protected in the original's place. It is kept beside the plan rather
/// than in [`CreationSource`], whose fields are public, so the public type's
/// shape does not change.
#[derive(Clone)]
pub(crate) struct SourceIdentities {
    access: Arc<dyn CreationSourceAccess>,
    seen: std::collections::HashMap<FileId, (CreationSourceId, CreationSourceSnapshot)>,
    /// The indexes of the zero-length inputs, which the set leaves out.
    pub(crate) skipped_empty: Vec<usize>,
}

fn source_changed(source: &CreationSource) -> Par2Error {
    Par2Error::CreationSourceChanged {
        path: source.path.display().to_string(),
    }
}

impl SourceIdentities {
    /// Opens `source` for its bytes. Refuses it unless the opened source's own
    /// snapshot has the planned length and matches the identity scan's.
    fn open(&self, source: &CreationSource) -> Result<OpenSource<'_>> {
        let (id, seen) = self
            .seen
            .get(&source.file_id)
            .ok_or_else(|| source_changed(source))?;
        let opened = OpenSource::open(self.access.as_ref(), *id).map_err(Par2Error::Io)?;
        let now = opened.snapshot().map_err(Par2Error::Io)?;
        if seen.len != source.file_length || now.as_ref() != Some(seen) {
            return Err(source_changed(source));
        }
        Ok(opened)
    }

    /// Refuses `source` unless it still is what the identity scan saw.
    pub(crate) fn verify_unchanged(&self, source: &CreationSource) -> Result<()> {
        let (id, seen) = self
            .seen
            .get(&source.file_id)
            .ok_or_else(|| source_changed(source))?;
        if self.access.snapshot(*id).map_err(Par2Error::Io)?.as_ref() != Some(seen) {
            return Err(source_changed(source));
        }
        Ok(())
    }
}

/// The inputs of one plan build, by input index.
pub(crate) enum SourceInputs<'a> {
    /// Local paths, each recorded under its path below `base` or, when
    /// given, under its entry in `names`.
    Paths {
        base: PathBuf,
        inputs: &'a [PathBuf],
        names: Option<&'a Vec<String>>,
    },
    /// Sources of a caller's access.
    Access(&'a super::access::AccessSources),
}

/// One input found readable, with the name it is recorded under before PAR2
/// name translation.
struct ResolvedInput {
    path: PathBuf,
    name: String,
    snapshot: CreationSourceSnapshot,
}

fn no_inputs() -> Par2Error {
    Par2Error::InvalidCreationOptions {
        reason: "at least one source file is required".to_string(),
    }
}

impl<'a> SourceInputs<'a> {
    /// The inputs of a creator with `options`, whose paths are resolved
    /// against `base_path`.
    pub(crate) fn new(
        options: &'a super::Par2CreatorOptions,
        sources: &'a CreatorSources,
        base_path: &Path,
    ) -> Result<Self> {
        match sources {
            CreatorSources::Paths { names } => {
                Self::paths(base_path, &options.inputs, names.as_ref())
            }
            CreatorSources::Access(sources) => {
                if !options.inputs.is_empty() || options.base_path.is_some() {
                    return Err(Par2Error::InvalidCreationOptions {
                        reason: "sources read through an access take no input paths and no base \
                                 path"
                            .to_string(),
                    });
                }
                if sources.ids.is_empty() {
                    return Err(no_inputs());
                }
                Ok(Self::Access(sources))
            }
        }
    }

    /// `names`, when given, holds the name each input is recorded under, by
    /// input index; see [`check_source_names`].
    pub(crate) fn paths(
        base_path: &Path,
        inputs: &'a [PathBuf],
        names: Option<&'a Vec<String>>,
    ) -> Result<Self> {
        if inputs.is_empty() {
            return Err(no_inputs());
        }
        let base = fs::canonicalize(base_path).map_err(Par2Error::Io)?;
        let metadata = fs::metadata(&base).map_err(Par2Error::Io)?;
        if !metadata.is_dir() {
            return Err(Par2Error::UnsafeCreationSource {
                path: base.display().to_string(),
                reason: "base path is not a directory".to_string(),
            });
        }
        check_source_names(inputs, names)?;
        Ok(Self::Paths {
            base,
            inputs,
            names,
        })
    }

    fn len(&self) -> usize {
        match self {
            Self::Paths { inputs, .. } => inputs.len(),
            Self::Access(sources) => sources.ids.len(),
        }
    }

    /// The input as the caller spelled it.
    fn label(&self, index: usize) -> &'a Path {
        match self {
            Self::Paths { inputs, .. } => &inputs[index],
            Self::Access(sources) => Path::new(&sources.names[index]),
        }
    }

    fn id(&self, index: usize) -> CreationSourceId {
        match self {
            Self::Paths { .. } => CreationSourceId(index as u64),
            Self::Access(sources) => sources.ids[index],
        }
    }

    /// The refusal of an input with no snapshot.
    fn unreadable(&self, index: usize) -> Par2Error {
        Par2Error::UnsafeCreationSource {
            path: self.label(index).display().to_string(),
            reason: match self {
                Self::Paths { .. } => "source is not a regular file",
                Self::Access(_) => "source is absent or is not a readable file",
            }
            .to_string(),
        }
    }

    fn resolve(&self, index: usize) -> Result<ResolvedInput> {
        let label = self.label(index);
        let (path, snapshot, base, name) = match self {
            Self::Paths { base, names, .. } => {
                let path = resolve_input_path(base, label)?;
                let snapshot = disk_snapshot(&path).map_err(Par2Error::Io)?;
                let name = names.map(|names| names[index].as_str());
                (path, snapshot, base.as_path(), name)
            }
            Self::Access(sources) => (
                match &sources.inputs {
                    Some(inputs) => inputs.resolve(index)?,
                    None => label.to_path_buf(),
                },
                sources
                    .access
                    .snapshot(sources.ids[index])
                    .map_err(Par2Error::Io)?,
                Path::new(""),
                Some(sources.names[index].as_str()),
            ),
        };
        let snapshot = snapshot.ok_or_else(|| self.unreadable(index))?;
        let name = source_relative_name(base, &path, label, name)?.into_owned();
        Ok(ResolvedInput {
            path,
            name,
            snapshot,
        })
    }

    /// The access the resolved inputs are read through.
    fn access(&self, resolved: &[ResolvedInput]) -> Arc<dyn CreationSourceAccess> {
        match self {
            Self::Paths { .. } => Arc::new(DiskCreationAccess {
                paths: resolved.iter().map(|input| input.path.clone()).collect(),
            }),
            Self::Access(sources) => Arc::clone(&sources.access),
        }
    }
}

/// Resolve and validate explicit source files in input order, reading each
/// file's identity (length, 16 KiB digest, [`FileId`], slice count).
///
/// The whole-file digest and the per-slice checksums are deliberately NOT read
/// here — see [`CreationSource`] for what a planned source carries and who
/// fills the rest in.
pub(crate) fn collect_sources(
    inputs: &SourceInputs<'_>,
    block_size: u64,
    cancellation: &CancellationToken,
    progress: Option<&ProgressCallback>,
    total_bytes: u64,
    cache: Option<&SourceScanCache>,
) -> Result<CollectedSources> {
    let mut resolved = Vec::with_capacity(inputs.len());
    let mut active_inputs = Vec::with_capacity(inputs.len());
    let mut skipped_empty = Vec::new();
    let mut skipped_indexes = Vec::new();
    for index in 0..inputs.len() {
        if cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        let input = inputs.resolve(index)?;
        if input.snapshot.len > 0 {
            active_inputs.push(index);
        } else {
            // Validated exactly like a protected input above — a zero-length
            // file that is outside the base path or is not a regular file is
            // still an error, not a skip — and only then set aside.
            skipped_empty.push(inputs.label(index).to_path_buf());
            skipped_indexes.push(index);
        }
        resolved.push(input);
    }
    if active_inputs.is_empty() {
        return Err(Par2Error::InvalidCreationOptions {
            reason: "at least one non-empty source file is required".to_string(),
        });
    }
    validate_main_file_count(active_inputs.len())?;

    let mut names = HashSet::with_capacity(active_inputs.len());
    let mut ids = HashSet::with_capacity(active_inputs.len());
    let bytes_processed = AtomicU64::new(0);
    let file_total =
        u32::try_from(active_inputs.len()).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "source file count exceeds the supported progress range".to_string(),
        })?;
    let mut total_slices = 0usize;
    let access = inputs.access(&resolved);

    let hash_one = |(position, &index): (usize, &usize)| {
        if cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        resolve_source_identity(
            inputs,
            index,
            &resolved[index],
            access.as_ref(),
            block_size,
            cancellation,
            ScanProgress {
                progress,
                file_index: position as u32,
                file_total,
                bytes_processed: &bytes_processed,
                total_bytes,
            },
            cache,
        )
    };
    // Hash one file per rayon task; each file's scan is independent. The
    // shared byte counter is monotonic, but callbacks fire concurrently, so
    // DELIVERY to the progress callback is not ordered. The sequential arm
    // is the single-threaded-wasm path (no worker pool, matching the crate's
    // other guards; `wasm32-wasip1-threads` probes `true` and hashes in
    // parallel like native)
    // and the RARPAR_PAR2_CREATE_THREADS=1 pre-banding escape hatch.
    let width = concurrent_hash_reads(active_inputs.len());
    let scanned: Vec<(CreationSource, CreationSourceSnapshot)> =
        if reedsolomon_rs::threading::parallel_enabled() && width > 1 {
            // Collect every per-file Result, then surface the FIRST error by
            // input order: rayon's Result collection reports an arbitrary
            // racer's error, which would let a concurrent I/O error mask
            // `Cancelled` (or make the reported path vary run to run). The
            // deliberate cost is losing error short-circuiting — in-flight
            // files hash to completion before the error surfaces.
            map_bounded(active_inputs.iter().enumerate().collect(), width, hash_one)
                .into_iter()
                .collect::<Result<Vec<_>>>()?
        } else {
            active_inputs
                .iter()
                .enumerate()
                .map(hash_one)
                .collect::<Result<Vec<_>>>()?
        };
    // The creation memory plan accounts this vector by LENGTH (plan.rs passes
    // `sources.len()` into `estimate_source_metadata_bytes`), so a collect
    // through a Result adapter cannot skew the estimate. The exact-capacity
    // rebuild stays so the allocation itself matches what the plan admits.
    let mut sources = Vec::with_capacity(active_inputs.len());
    let mut seen = std::collections::HashMap::with_capacity(active_inputs.len());
    for ((source, fingerprint), &index) in scanned.into_iter().zip(&active_inputs) {
        seen.insert(source.file_id, (inputs.id(index), fingerprint));
        sources.push(source);
    }

    for (source, &index) in sources.iter().zip(&active_inputs) {
        let input = inputs.label(index);
        if !names.insert(source.par2_name.clone()) {
            return Err(Par2Error::UnsafeCreationSource {
                path: input.display().to_string(),
                reason: "duplicate relative PAR2 name".to_string(),
            });
        }
        if !ids.insert(source.file_id) {
            return Err(Par2Error::UnsafeCreationSource {
                path: input.display().to_string(),
                reason: "duplicate PAR2 file identifier".to_string(),
            });
        }
        total_slices = total_slices
            .checked_add(source.slice_checksums.len())
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "total source slice count overflows".to_string(),
            })?;
        if total_slices > MAX_TOTAL_INPUT_SLICES {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!(
                    "total source slice count {total_slices} exceeds {MAX_TOTAL_INPUT_SLICES}"
                ),
            });
        }
    }
    // A name may not also be a folder of another name: `a` and `a/b.bin`
    // cannot both be laid out.
    for (source, &index) in sources.iter().zip(&active_inputs) {
        let input = inputs.label(index);
        let name = source.par2_name.as_str();
        if name
            .match_indices('/')
            .any(|(at, _)| names.contains(&name[..at]))
        {
            return Err(Par2Error::UnsafeCreationSource {
                path: input.display().to_string(),
                reason: "PAR2 name lies below another source's name".to_string(),
            });
        }
    }
    Ok(CollectedSources {
        sources,
        skipped_empty,
        identities: SourceIdentities {
            access,
            seen,
            skipped_empty: skipped_indexes,
        },
    })
}

/// Resolve explicit inputs and collect their lengths before selecting a slice size.
pub(crate) fn collect_input_lengths(
    inputs: &SourceInputs<'_>,
    cancellation: &CancellationToken,
) -> Result<Vec<InputLength>> {
    let mut lengths = Vec::with_capacity(inputs.len());
    for index in 0..inputs.len() {
        if cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        let length = inputs.resolve(index)?.snapshot.len;
        if length > 0 {
            lengths.push(InputLength { length });
        }
    }
    validate_main_file_count(lengths.len())?;
    Ok(lengths)
}

fn validate_main_file_count(file_count: usize) -> Result<()> {
    if file_count > MAX_FILES_PER_SET {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!(
                "source file count {file_count} exceeds the Main packet limit of {MAX_FILES_PER_SET}"
            ),
        });
    }
    Ok(())
}

/// Positional reads of source slices for one forward-encoding pass.
pub(crate) struct SourceProvider<'a> {
    sources: &'a [CreationSource],
    identities: &'a SourceIdentities,
    files: Vec<OpenSource<'a>>,
    slice_starts: Vec<usize>,
    slice_size: usize,
    cancellation: &'a CancellationToken,
    /// Whether the first transform band should come from a sequential
    /// hashing sweep of every file; see [`Self::hash_during_first_band`].
    hash_first_band: bool,
    /// What that sweep produced, once it has run.
    content_hashes: Option<FusedSourceHashes>,
    observer: Option<&'a dyn super::CreateByteObserver>,
    /// Whether the encoder reads every file once, in order, so that an
    /// access's forward reader serves it; see [`Self::read_in_order`].
    in_order: bool,
    /// The forward reader of one file, by file index.
    forward: Option<(usize, ForwardReader)>,
}

type FileBand<'a> = (usize, &'a mut [u8], &'a mut [usize]);

impl<'a> SourceProvider<'a> {
    /// Opens every source for the encoder. Each is checked through the
    /// source just opened, against the identity scan's snapshot in
    /// `identities`, so the bytes read are the file the plan describes.
    pub(crate) fn open(
        sources: &'a [CreationSource],
        identities: &'a SourceIdentities,
        slice_size: usize,
        cancellation: &'a CancellationToken,
    ) -> Result<Self> {
        if slice_size == 0 {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "source provider slice size is zero".to_string(),
            });
        }
        let mut files = Vec::with_capacity(sources.len());
        let mut slice_starts = Vec::with_capacity(sources.len());
        let mut next_start = 0usize;
        for source in sources {
            if cancellation.is_cancelled() {
                return Err(Par2Error::Cancelled);
            }
            let file = identities.open(source)?;
            let slice_count = source.slice_checksums.len();
            slice_starts.push(next_start);
            next_start = next_start.checked_add(slice_count).ok_or_else(|| {
                Par2Error::ResourceLimitExceeded {
                    reason: "source slice provider index overflows".to_string(),
                }
            })?;
            files.push(file);
        }
        Ok(Self {
            sources,
            identities,
            files,
            slice_starts,
            slice_size,
            cancellation,
            hash_first_band: false,
            content_hashes: None,
            observer: None,
            in_order: false,
            forward: None,
        })
    }

    /// Declare that the encoder reads every file once, front to back. Files
    /// whose access has a forward reader are then read through it.
    pub(crate) fn read_in_order(&mut self) {
        self.in_order = true;
    }

    /// Serve the first band of a transform from one sequential,
    /// file-order read of every source that also produces the deferred content
    /// hashes, instead of a strided band read followed by a separate hashing
    /// read of every file.
    ///
    /// A whole-file MD5 is serial within one file, so parallel file tasks hash
    /// each source in order while slice checksums use independent lanes. This
    /// first read also feeds the transform's first band. The
    /// sweep keeps the hashing fallback's own per-task staging (see
    /// [`create_hash_window_bytes`]) and its per-file parallel split.
    pub(crate) fn hash_during_first_band(
        &mut self,
        observer: Option<&'a dyn super::CreateByteObserver>,
    ) {
        self.hash_first_band = true;
        self.observer = observer;
    }

    /// The content hashes the first-band sweep produced, when it ran.
    pub(crate) fn take_content_hashes(&mut self) -> Option<FusedSourceHashes> {
        self.content_hashes.take()
    }

    fn file_bands<'b>(
        &self,
        arena: &'b mut [u8],
        band_lens: &'b mut [usize],
        band: usize,
    ) -> Result<Vec<FileBand<'b>>> {
        let mut tasks = Vec::with_capacity(self.sources.len());
        let mut arena_rest = arena;
        let mut lens_rest = band_lens;
        for (file_index, source) in self.sources.iter().enumerate() {
            let count = source.slice_checksums.len();
            let slot_bytes = count
                .checked_mul(band)
                .filter(|&bytes| bytes <= arena_rest.len() && count <= lens_rest.len())
                .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                    reason: "transform band does not cover the source set".to_string(),
                })?;
            let (slots, rest) = std::mem::take(&mut arena_rest).split_at_mut(slot_bytes);
            arena_rest = rest;
            let (lens, rest) = std::mem::take(&mut lens_rest).split_at_mut(count);
            lens_rest = rest;
            tasks.push((file_index, slots, lens));
        }
        Ok(tasks)
    }

    fn sweep_first_band(
        &mut self,
        arena: &mut [u8],
        band_lens: &mut [usize],
        band: usize,
        band_len: usize,
    ) -> Result<()> {
        #[cfg(test)]
        test_probe::record_sweep();
        let sources = self.sources;
        let files = &self.files;
        let slice_starts = &self.slice_starts;
        let observer = self.observer;
        let cancellation = self.cancellation;
        let block_size = self.slice_size;
        let tasks = self.file_bands(arena, band_lens, band)?;
        // Same split, and the same first-error-by-input-order rule, as
        // `hydrate_source_hashes`.
        let width = concurrent_hash_reads(sources.len());
        let sweep_one = |(file_index, slots, lens): (usize, &mut [u8], &mut [usize])| {
            let source = &sources[file_index];
            let mut remaining = source.file_length;
            for len in lens.iter_mut() {
                let slice = remaining.min(block_size as u64);
                remaining -= slice;
                *len = (slice as usize).min(band_len);
            }
            let hashes = hash_source_contents(
                &files[file_index],
                &source.path,
                source.file_length,
                block_size as u64,
                lens.len(),
                None,
                cancellation,
                observer
                    .map(|observer| ScanObserver::new(observer, slice_starts[file_index], width)),
                |slice, at, bytes| {
                    if at < band_len {
                        let take = bytes.len().min(band_len - at);
                        let start = slice * band + at;
                        slots[start..start + take].copy_from_slice(&bytes[..take]);
                    }
                    Ok(())
                },
            )?;
            for (slot, &len) in slots.chunks_mut(band).zip(lens.iter()) {
                slot[len..].fill(0);
            }
            if hashes.hash_16k != source.hash_16k {
                return Err(Par2Error::CreationSourceChanged {
                    path: source.path.display().to_string(),
                });
            }
            Ok(hashes)
        };
        let results: Vec<Result<SourceContentHashes>> =
            if reedsolomon_rs::threading::parallel_enabled() && width > 1 {
                map_bounded(tasks, width, sweep_one)
            } else {
                tasks.into_iter().map(sweep_one).collect()
            };
        let mut hash_full = Vec::with_capacity(sources.len());
        let mut slice_checksums = Vec::with_capacity(sources.len());
        for result in results {
            let hashes = result?;
            hash_full.push(hashes.hash_full);
            slice_checksums.push(hashes.slice_checksums);
        }
        self.content_hashes = Some(FusedSourceHashes {
            hash_full,
            slice_checksums,
        });
        Ok(())
    }

    pub(crate) fn verify_unchanged(&self) -> Result<()> {
        self.sources
            .iter()
            .try_for_each(|source| self.identities.verify_unchanged(source))
    }

    /// Where `offset` of a slice lies: its file, the byte offset there and
    /// how many of `wanted` bytes the slice holds from it.
    fn chunk_at(
        &self,
        source_index: usize,
        offset: usize,
        wanted: usize,
    ) -> Result<(usize, u64, usize)> {
        if self.cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        let (file_index, local_index) = self.source_location(source_index)?;
        let slice_len = self.source_slice_len(source_index)?;
        let start = offset.min(slice_len);
        let take = wanted.min(slice_len.saturating_sub(start));
        let file_offset = (local_index as u64)
            .checked_mul(self.slice_size as u64)
            .and_then(|value| value.checked_add(start as u64))
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "source read offset overflows".to_string(),
            })?;
        Ok((file_index, file_offset, take))
    }

    /// Read the next range of a file the encoder walks in order through the
    /// access's forward reader. `false` when there is none for this range.
    fn read_forward(
        &mut self,
        file_index: usize,
        offset: u64,
        destination: &mut [u8],
    ) -> Result<bool> {
        if offset == 0 {
            self.forward = self.files[file_index]
                .forward()?
                .map(|reader| (file_index, reader));
        }
        match &mut self.forward {
            Some((at, reader)) if *at == file_index && reader.position() == offset => {
                reader.read_exact(destination, &self.sources[file_index].path)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// A positional read of one slice range, for several threads at once.
    fn read_chunk_at(
        &self,
        source_index: usize,
        offset: usize,
        destination: &mut [u8],
    ) -> Result<usize> {
        let (file_index, file_offset, take) =
            self.chunk_at(source_index, offset, destination.len())?;
        if take > 0 {
            self.files[file_index].read_exact_at(
                &mut destination[..take],
                file_offset,
                &self.sources[file_index].path,
            )?;
        }
        Ok(take)
    }

    fn source_location(&self, source_index: usize) -> Result<(usize, usize)> {
        let file_index = self
            .slice_starts
            .partition_point(|&start| start <= source_index)
            .checked_sub(1)
            .ok_or_else(|| Par2Error::CreationSourceChanged {
                path: "source slice index is out of range".to_string(),
            })?;
        let local_index = source_index
            .checked_sub(self.slice_starts[file_index])
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "source slice index underflows".to_string(),
            })?;
        if local_index >= self.sources[file_index].slice_checksums.len() {
            return Err(Par2Error::CreationSourceChanged {
                path: self.sources[file_index].path.display().to_string(),
            });
        }
        Ok((file_index, local_index))
    }
}

impl ForwardSourceProvider for SourceProvider<'_> {
    fn source_count(&self) -> usize {
        self.sources
            .iter()
            .map(|source| source.slice_checksums.len())
            .sum()
    }

    fn source_slice_len(&self, source_index: usize) -> Result<usize> {
        let (file_index, local_index) = self.source_location(source_index)?;
        let offset = (local_index as u64)
            .checked_mul(self.slice_size as u64)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "source slice offset overflows".to_string(),
            })?;
        usize::try_from(
            self.sources[file_index]
                .file_length
                .saturating_sub(offset)
                .min(self.slice_size as u64),
        )
        .map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "source slice length exceeds addressable memory".to_string(),
        })
    }

    fn read_source_chunk(
        &mut self,
        source_index: usize,
        offset: usize,
        destination: &mut [u8],
    ) -> Result<usize> {
        let (file_index, file_offset, take) =
            self.chunk_at(source_index, offset, destination.len())?;
        let range = &mut destination[..take];
        if take > 0 && !(self.in_order && self.read_forward(file_index, file_offset, range)?) {
            let label = &self.sources[file_index].path;
            self.files[file_index].read_exact_at(range, file_offset, label)?;
        }
        Ok(take)
    }

    fn fill_band(
        &mut self,
        arena: &mut [u8],
        band_lens: &mut [usize],
        band: usize,
        offset: usize,
        band_len: usize,
    ) -> Result<()> {
        if offset == 0 && self.hash_first_band && self.content_hashes.is_none() {
            if self.cancellation.is_cancelled() {
                return Err(Par2Error::Cancelled);
            }
            self.sweep_first_band(arena, band_lens, band, band_len)?;
            return Ok(());
        }
        if cfg!(windows)
            && reedsolomon_rs::threading::parallel_enabled()
            && concurrent_hash_reads(self.sources.len()) > 1
        {
            let tasks = self.file_bands(arena, band_lens, band)?;
            let width = concurrent_hash_reads(tasks.len());
            let reads = map_bounded(tasks, width, |(file_index, slots, lens)| {
                let first = self.slice_starts[file_index];
                for (i, (slot, len)) in slots.chunks_exact_mut(band).zip(lens).enumerate() {
                    *len = self.read_chunk_at(first + i, offset, &mut slot[..band_len])?;
                    slot[*len..].fill(0);
                }
                Ok(())
            });
            return reads.into_iter().collect();
        }
        super::encode::fill_band_by_chunks(self, arena, band_lens, band, offset, band_len)
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_source_identity(
    inputs: &SourceInputs<'_>,
    index: usize,
    resolved: &ResolvedInput,
    access: &dyn CreationSourceAccess,
    block_size: u64,
    cancellation: &CancellationToken,
    progress: ScanProgress<'_>,
    cache: Option<&SourceScanCache>,
) -> Result<(CreationSource, CreationSourceSnapshot)> {
    if block_size == 0 || !block_size.is_multiple_of(4) {
        return Err(Par2Error::InvalidCreationOptions {
            reason: format!("source block size {block_size} is not a positive multiple of four"),
        });
    }
    let input = inputs.label(index);
    let id = inputs.id(index);
    let fingerprint = access
        .snapshot(id)
        .map_err(Par2Error::Io)?
        .ok_or_else(|| inputs.unreadable(index))?;
    let par2_name = resolved.name.replace('\\', "/");
    let par2_name = translate_par2_name_to_relative(&par2_name).map_err(|error| {
        Par2Error::UnsafeCreationSource {
            path: input.display().to_string(),
            reason: error.to_string(),
        }
    })?;
    if par2_name.is_empty()
        || par2_name.len() > MAX_PAR2_NAME_BYTES
        || par2_name.as_bytes().contains(&0)
    {
        return Err(Par2Error::UnsafeCreationSource {
            path: input.display().to_string(),
            reason: "PAR2 name is empty, contains NUL, or exceeds 100000 bytes".to_string(),
        });
    }

    // Memo hit: this exact path, at this exact fingerprint and block size, was
    // already read and hashed by this creator, and the `stat` above is the
    // guard that says so. The bytes are not read again; progress is still
    // reported one slice at a time, with the same byte steps a real scan of
    // this file would produce, so the callback stream a caller sees does not
    // depend on which read the hashes came from.
    if let Some(source) =
        cache.and_then(|cache| cache.take(&resolved.path, &par2_name, &fingerprint, block_size))
    {
        report_scan_progress(
            progress,
            fingerprint.len,
            block_size,
            source.slice_checksums.len(),
            cancellation,
        )?;
        return Ok((source, fingerprint));
    }

    let source = OpenSource::open(access, id).map_err(Par2Error::Io)?;
    let slice_count = if fingerprint.len == 0 {
        0
    } else {
        fingerprint.len.checked_add(block_size - 1).ok_or_else(|| {
            Par2Error::ResourceLimitExceeded {
                reason: "source slice count overflows".to_string(),
            }
        })? / block_size
    };
    if slice_count > MAX_SLICES_PER_FILE as u64 {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!("source slice count {slice_count} exceeds {MAX_SLICES_PER_FILE}"),
        });
    }
    let slice_count_usize =
        usize::try_from(slice_count).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "source slice count exceeds addressable memory".to_string(),
        })?;

    // Identity only: the first 16 KiB (or the whole file when shorter) is
    // what the FileId is derived from, and the FileId is what planning needs.
    // The rest of the file is read exactly once, by the encoder, and hashed
    // there — see `CreationSource`.
    let head_len = usize::try_from(FIRST_HASH_BYTES.min(fingerprint.len)).map_err(|_| {
        Par2Error::ResourceLimitExceeded {
            reason: "source head length exceeds addressable memory".to_string(),
        }
    })?;
    let mut head = vec![0u8; head_len];
    source.read_exact_at(&mut head, 0, input)?;
    let mut first_hash = Md5State::new();
    first_hash.update(&head);
    drop(head);

    drop(source);

    if access.snapshot(id).map_err(Par2Error::Io)? != Some(fingerprint) {
        return Err(Par2Error::CreationSourceChanged {
            path: input.display().to_string(),
        });
    }

    let hash_16k = first_hash.finalize();
    let mut file_id_hash = Md5State::new();
    file_id_hash.update(&hash_16k);
    file_id_hash.update(&fingerprint.len.to_le_bytes());
    file_id_hash.update(par2_name.as_bytes());
    let file_id = FileId::from_bytes(file_id_hash.finalize());
    // The same per-slice byte steps a content scan of this file would emit, so
    // the callback stream a caller sees does not depend on which pass the
    // hashes come from (the memo-hit arm above reports identically).
    report_scan_progress(
        progress,
        fingerprint.len,
        block_size,
        slice_count_usize,
        cancellation,
    )?;

    let source = CreationSource {
        path: resolved.path.clone(),
        par2_name,
        file_id,
        file_length: fingerprint.len,
        hash_full: [0; 16],
        hash_16k,
        slice_checksums: vec![DEFERRED_SLICE_CHECKSUM; slice_count_usize],
    };
    if let Some(cache) = cache {
        cache.store(fingerprint, block_size, &source);
    }
    Ok((source, fingerprint))
}

fn resolve_input_path(base: &Path, input: &Path) -> Result<PathBuf> {
    if input.is_absolute() {
        return fs::canonicalize(input).map_err(Par2Error::Io);
    }

    fs::canonicalize(base.join(input)).map_err(Par2Error::Io)
}

/// Refuses a list of source names that does not name every input once.
//
// The list travels as `Option<&Vec<_>>`, one word that is null when absent,
// so no test of it reads a length that was never written.
fn check_source_names(inputs: &[PathBuf], names: Option<&Vec<String>>) -> Result<()> {
    match names {
        Some(names) if names.len() != inputs.len() => Err(Par2Error::InvalidCreationOptions {
            reason: format!(
                "{} source names were given for {} source files",
                names.len(),
                inputs.len()
            ),
        }),
        _ => Ok(()),
    }
}

/// The relative name a source is recorded under, before PAR2 name
/// translation: `name` when the caller gave one, else the source's path below
/// `base`. Either must be a safe relative path: not empty, not absolute, and
/// without a `..` part. A derived name must also lie below `base` and be
/// valid UTF-8; a given name is read from wherever `path` is.
fn source_relative_name<'a>(
    base: &Path,
    path: &'a Path,
    input: &Path,
    name: Option<&'a str>,
) -> Result<Cow<'a, str>> {
    if let Some(name) = name {
        // A given name is recorded without its `.` and empty parts, as a
        // derived name is, so `a.bin` and `./a.bin` are one name.
        let slashed = name.replace('\\', "/");
        validate_relative_path(Path::new(&slashed), input)?;
        let plain = slashed
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect::<Vec<_>>()
            .join("/");
        validate_relative_path(Path::new(&plain), input)?;
        return Ok(Cow::Owned(plain));
    }
    let relative = path
        .strip_prefix(base)
        .map_err(|_| Par2Error::UnsafeCreationSource {
            path: input.display().to_string(),
            reason: "source is outside the base directory".to_string(),
        })?;
    validate_relative_path(relative, input)?;
    relative
        .to_str()
        .map(Cow::Borrowed)
        .ok_or_else(|| Par2Error::UnsafeCreationSource {
            path: input.display().to_string(),
            reason: "source filename is not valid UTF-8".to_string(),
        })
}

fn validate_relative_path(relative: &Path, input: &Path) -> Result<()> {
    if relative.as_os_str().is_empty()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(Par2Error::UnsafeCreationSource {
            path: input.display().to_string(),
            reason: "source does not have a safe relative path".to_string(),
        });
    }
    Ok(())
}

/// The progress-reporting context of one source-scan task.
struct ScanProgress<'a> {
    progress: Option<&'a ProgressCallback>,
    file_index: u32,
    file_total: u32,
    bytes_processed: &'a AtomicU64,
    total_bytes: u64,
}

/// Emit one source-scan progress step per slice of one file.
fn report_scan_progress(
    context: ScanProgress<'_>,
    file_length: u64,
    block_size: u64,
    slice_count: usize,
    cancellation: &CancellationToken,
) -> Result<()> {
    let mut remaining = file_length;
    for _ in 0..slice_count {
        if cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        let step = remaining.min(block_size);
        remaining -= step;
        let processed_total = context
            .bytes_processed
            .fetch_add(step, Ordering::Relaxed)
            .saturating_add(step);
        report_progress(
            context.progress,
            context.file_index,
            context.file_total,
            processed_total,
            context.total_bytes,
        );
    }
    Ok(())
}

/// The content hashes of one source file: what [`CreationSource`] leaves
/// deferred until creation.
pub(crate) struct SourceContentHashes {
    pub(crate) hash_full: [u8; 16],
    pub(crate) hash_16k: [u8; 16],
    pub(crate) slice_checksums: Vec<SliceChecksum>,
}

/// The byte observer (the BLAKE3 index digests) of one source scan: `first`
/// is the file's first slice in encoder source order. With `beside` set, the
/// scan hands each read window to it on a helper thread while the ordered
/// MD5 and CRC chain runs over the same window, so its digests add no time
/// to that chain.
#[derive(Clone, Copy)]
pub(super) struct ScanObserver<'a> {
    observer: &'a dyn super::CreateByteObserver,
    first: usize,
    beside: bool,
}

impl<'a> ScanObserver<'a> {
    /// `beside` when the scan is one of `tasks` running at once and the
    /// create width leaves a thread for each one's helper.
    pub(super) fn new(
        observer: &'a dyn super::CreateByteObserver,
        first: usize,
        tasks: usize,
    ) -> Self {
        Self {
            observer,
            first,
            beside: reedsolomon_rs::threading::parallel_enabled()
                && tasks.saturating_mul(2) <= hashing_threads(),
        }
    }

    fn observe(&self, slice: usize, offset: usize, bytes: &[u8]) -> Result<()> {
        self.observer
            .source_bytes(self.first + slice, offset, bytes)
    }
}

/// One read window lent to the observer helper: `(slice, offset in slice,
/// window range)` for each piece of it the observer takes.
struct LentWindow {
    window: std::sync::Arc<Vec<u8>>,
    pieces: Vec<(usize, usize, std::ops::Range<usize>)>,
}

/// The helper thread of a [`ScanObserver`] with `beside` set. Windows are
/// lent one at a time and in file order, so the observer sees exactly the
/// calls an inline scan would make, in the same order; the window comes back
/// before the next read, so the scan stages no extra memory.
struct ObserverHelper {
    lend: std::sync::mpsc::Sender<LentWindow>,
    done: std::sync::mpsc::Receiver<Result<()>>,
}

impl ObserverHelper {
    fn spawn<'scope>(
        scope: &'scope std::thread::Scope<'scope, '_>,
        observer: ScanObserver<'scope>,
    ) -> Self {
        let (lend, lent) = std::sync::mpsc::channel::<LentWindow>();
        let (finished, done) = std::sync::mpsc::channel();
        scope.spawn(move || {
            for job in lent {
                let result = job.pieces.iter().try_for_each(|(slice, offset, range)| {
                    observer.observe(*slice, *offset, &job.window[range.clone()])
                });
                // The window goes back to the scan only once this thread no
                // longer holds it.
                drop(job);
                if finished.send(result).is_err() {
                    break;
                }
            }
        });
        Self { lend, done }
    }

    /// Lend `window` for `pieces`; the scan reads it through the returned
    /// handle until [`Self::reclaim`].
    fn lend(
        &self,
        window: &mut Vec<u8>,
        pieces: Vec<(usize, usize, std::ops::Range<usize>)>,
    ) -> Result<std::sync::Arc<Vec<u8>>> {
        let window = std::sync::Arc::new(std::mem::take(window));
        self.lend
            .send(LentWindow {
                window: window.clone(),
                pieces,
            })
            .map_err(|_| helper_stopped())?;
        Ok(window)
    }

    /// Wait for the observer to finish the lent window and take it back.
    fn reclaim(&self, lent: std::sync::Arc<Vec<u8>>, window: &mut Vec<u8>) -> Result<()> {
        let result = self.done.recv().map_err(|_| helper_stopped())?;
        *window = std::sync::Arc::try_unwrap(lent).map_err(|_| helper_stopped())?;
        result
    }
}

fn helper_stopped() -> Par2Error {
    Par2Error::InvalidCreationOptions {
        reason: "source digest helper stopped".to_string(),
    }
}

/// Read one source file end to end, in file order, and produce its content
/// hashes, handing every byte range read to `on_bytes(slice, offset_in_slice,
/// bytes)` and to `observer` as it goes.
///
/// A separate source scan uses this when the encoder cannot supply hashes in
/// file order. The transform also uses it to fill its first band from the
/// same read through `on_bytes`.
#[allow(clippy::too_many_arguments)]
fn hash_source_contents(
    source: &OpenSource<'_>,
    input: &Path,
    file_length: u64,
    block_size: u64,
    slice_count: usize,
    window: Option<HashWindow>,
    cancellation: &CancellationToken,
    observer: Option<ScanObserver<'_>>,
    on_bytes: impl FnMut(usize, usize, &[u8]) -> Result<()>,
) -> Result<SourceContentHashes> {
    // A scope that spawns nothing costs nothing; the helper, when there is
    // one, is joined when its queue closes at the end of the scan.
    std::thread::scope(|scope| {
        let helper;
        let observing = match observer {
            Some(scan) if scan.beside => {
                helper = ObserverHelper::spawn(scope, scan);
                Observing::Beside(&helper)
            }
            Some(scan) => Observing::Inline(scan),
            None => Observing::None,
        };
        scan_source_contents(
            source,
            input,
            file_length,
            block_size,
            slice_count,
            window,
            cancellation,
            observing,
            on_bytes,
        )
    })
}

#[derive(Clone, Copy)]
enum Observing<'a, 'o> {
    None,
    Inline(ScanObserver<'o>),
    Beside(&'a ObserverHelper),
}

#[allow(clippy::too_many_arguments)]
fn scan_source_contents(
    source: &OpenSource<'_>,
    input: &Path,
    file_length: u64,
    block_size: u64,
    slice_count: usize,
    window: Option<HashWindow>,
    cancellation: &CancellationToken,
    observing: Observing<'_, '_>,
    mut on_bytes: impl FnMut(usize, usize, &[u8]) -> Result<()>,
) -> Result<SourceContentHashes> {
    let block_size_usize =
        usize::try_from(block_size).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: format!("source block size {block_size} exceeds addressable memory"),
        })?;
    let window = window.unwrap_or_else(|| HashWindow::for_block(block_size_usize));
    let mut forward = source.forward()?;
    let mut read_next = |buffer: &mut [u8], offset: u64| match &mut forward {
        Some(reader) => reader.read_exact(buffer, input),
        None => source.read_exact_at(buffer, offset, input),
    };
    // One read window is staged for the whole scan, whichever arm runs.
    #[cfg(test)]
    let _window = test_probe::window_staged(input);
    let mut full_hash = FileHashState::new();
    let mut first_hash = Md5State::new();
    let mut first_bytes = 0u64;
    let mut checksums = Vec::with_capacity(slice_count);

    // Per-slice length: every slice is a full block except the file's last,
    // which is short and zero-padded to the block size for checksum purposes.
    let slice_len = |slice_index: usize| -> Result<usize> {
        let offset = (slice_index as u64)
            .checked_mul(block_size)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "source slice offset overflows".to_string(),
            })?;
        usize::try_from(file_length.saturating_sub(offset).min(block_size)).map_err(|_| {
            Par2Error::ResourceLimitExceeded {
                reason: "source slice length exceeds addressable memory".to_string(),
            }
        })
    };

    let lanes = create_md5_batch_lanes(block_size_usize);
    let window_bytes = window.bytes;
    if window.batched && lanes >= 2 {
        // Batched scan. One positional read fills a window of whole slices
        // (at least `CREATE_READ_WINDOW_BYTES`, at least one lane batch), and
        // the window is hashed one lane batch at a time: consecutive slices are
        // independent MD5 messages, so a batch of them goes through the
        // multi-buffer kernel in one pass. The whole-file MD5 stays a single
        // serial stream over the same bytes: it is a different message and
        // cannot be laned within one file (see the module note on why it is
        // also not laned *across* files). When the block keeps that stream on
        // 64-byte boundaries, each slice digest instead rides the file chain
        // through the paired kernel, and the multi-buffer pass is skipped.
        let window_slices = window_bytes / block_size_usize;
        let mut window = vec![0u8; window_slices * block_size_usize];
        #[cfg(test)]
        let _phase = super::encode::phase_probe::Held::new(window.len());
        let mut digests = vec![[0u8; 16]; lanes];
        let md5_paired = checksum::paired_slice_md5(block_size);
        let mut lens = vec![0usize; lanes];
        let mut crcs = vec![0u32; lanes];
        let mut slice_index = 0usize;
        let mut file_offset = 0u64;

        while slice_index < slice_count {
            if cancellation.is_cancelled() {
                return Err(Par2Error::Cancelled);
            }
            let window_count = window_slices.min(slice_count - slice_index);
            let window_len = usize::try_from(
                file_length
                    .saturating_sub(file_offset)
                    .min((window_count * block_size_usize) as u64),
            )
            .map_err(|_| Par2Error::ResourceLimitExceeded {
                reason: "source read window exceeds addressable memory".to_string(),
            })?;
            read_next(&mut window[..window_len], file_offset)?;

            // The observer takes each slice whole, so a digest of its own can
            // spread a large slice across the pool; beside, it does so on the
            // helper while this thread runs the chain over the same window.
            let lent = match observing {
                Observing::Beside(helper) => {
                    let pieces = (0..window_count)
                        .map(|at| {
                            let start = at * block_size_usize;
                            Ok((
                                slice_index + at,
                                0,
                                start..start + slice_len(slice_index + at)?,
                            ))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    Some(helper.lend(&mut window, pieces)?)
                }
                _ => None,
            };
            let view: &[u8] = lent.as_ref().map_or(&window[..], |lent| &lent[..]);
            let chained = (|| -> Result<()> {
                let mut batch_first = 0usize;
                while batch_first < window_count {
                    let batch_slices = lanes.min(window_count - batch_first);
                    for lane in 0..batch_slices {
                        let at = batch_first + lane;
                        let actual_len = slice_len(slice_index + at)?;
                        let start = at * block_size_usize;
                        // Both single-stream digests run here, while this
                        // slice is still in the cache, instead of after a
                        // second walk. Only the file's final slice can be
                        // short, so slice order within a window is file order.
                        let slice = &view[start..start + actual_len];
                        // The CRC advances with the file chain, chunk by chunk.
                        let each = |_: usize, _: &[u8]| Ok::<(), Par2Error>(());
                        if md5_paired {
                            (crcs[lane], digests[lane]) =
                                full_hash.update_with_slice_checksum(slice, block_size, each)?;
                        } else {
                            crcs[lane] =
                                full_hash.update_with_slice_crc(slice, block_size, each)?;
                        }
                        if let Observing::Inline(scan) = observing {
                            scan.observe(slice_index + at, 0, slice)?;
                        }
                        on_bytes(slice_index + at, 0, slice)?;
                        absorb_prefix(&mut first_hash, &mut first_bytes, slice);
                        lens[lane] = actual_len;
                    }

                    if !md5_paired {
                        let inputs = (0..batch_slices)
                            .map(|lane| {
                                let start = (batch_first + lane) * block_size_usize;
                                &view[start..start + lens[lane]]
                            })
                            .collect::<Vec<_>>();
                        md5_simd::md5_multi_into(
                            &inputs,
                            Some(block_size),
                            &mut digests[..batch_slices],
                        );
                    }

                    for lane in 0..batch_slices {
                        checksums.push(SliceChecksum {
                            crc32: crcs[lane],
                            md5: digests[lane],
                        });
                    }
                    batch_first += batch_slices;
                }
                Ok(())
            })();
            if let (Some(lent), Observing::Beside(helper)) = (lent, observing) {
                let observed = helper.reclaim(lent, &mut window);
                chained?;
                observed?;
            } else {
                chained?;
            }

            slice_index += window_count;
            file_offset += window_len as u64;
        }
    } else {
        // Streaming scan: one slice at a time through a single read window.
        // Selected when one block already fills the staging budget, so there
        // is no second lane to fill anyway.
        let mut buffer = vec![0u8; window_bytes.max(1)];
        #[cfg(test)]
        let _phase = super::encode::phase_probe::Held::new(buffer.len());
        let mut file_offset = 0u64;
        for slice_index in 0..slice_count {
            let actual_len = slice_len(slice_index)?;
            let mut done = 0usize;
            let mut slice_hash = SliceChecksumState::new();
            while done < actual_len {
                if cancellation.is_cancelled() {
                    return Err(Par2Error::Cancelled);
                }
                let take = (actual_len - done).min(buffer.len());
                read_next(&mut buffer[..take], file_offset)?;
                let lent = match observing {
                    Observing::Beside(helper) => {
                        Some(helper.lend(&mut buffer, vec![(slice_index, done, 0..take)])?)
                    }
                    _ => None,
                };
                let chunk: &[u8] = &lent.as_ref().map_or(&buffer[..], |lent| &lent[..])[..take];
                let chained =
                    slice_hash.update_with_file_hash(&mut full_hash, chunk, |offset, part| {
                        if let Observing::Inline(scan) = observing {
                            scan.observe(slice_index, done + offset, part)?;
                        }
                        on_bytes(slice_index, done + offset, part)
                    });
                absorb_prefix(&mut first_hash, &mut first_bytes, chunk);
                if let (Some(lent), Observing::Beside(helper)) = (lent, observing) {
                    let observed = helper.reclaim(lent, &mut buffer);
                    chained?;
                    observed?;
                } else {
                    chained?;
                }
                done += take;
                file_offset += take as u64;
            }
            let pad_to = ((actual_len as u64) < block_size).then_some(block_size);
            let (crc32, md5) = slice_hash.finalize(pad_to);
            checksums.push(SliceChecksum { crc32, md5 });
        }
    }

    if full_hash.bytes_fed() != file_length {
        return Err(Par2Error::CreationSourceChanged {
            path: input.display().to_string(),
        });
    }
    Ok(SourceContentHashes {
        hash_full: full_hash.finalize(),
        hash_16k: first_hash.finalize(),
        slice_checksums: checksums,
    })
}

/// Fill in the deferred content hashes of already-identified sources by
/// reading them.
///
/// Creation's fallback when the encoder feed cannot serve them; see
/// [`CreationSource`]. Every file is re-validated against the identity the
/// plan was built on, so a file that changed between planning and creation is
/// rejected here rather than silently written into a packet.
/// How many per-file hashing tasks run at once, each staging one read window
/// of [`create_hash_window_bytes`]: the configured create width, never more
/// than there are files. The plan accounts exactly this many windows
/// (`estimate_source_hash_workspace`), and every parallel hashing pass —
/// the identity scan, the hydrating read and the first-band sweep — runs at
/// most this many through [`map_bounded`].
pub(crate) fn concurrent_hash_reads(input_count: usize) -> usize {
    let threads = hashing_threads();
    if threads <= 1 || input_count <= 1 {
        1
    } else {
        input_count.min(threads)
    }
}

fn hashing_threads() -> usize {
    #[cfg(test)]
    if let Some(width) = test_probe::width() {
        return width;
    }
    super::encode::configured_create_threads()
}

/// `task` over every item, results in item order, with at most `width` items
/// in flight. The work runs on rayon's global pool, which this neither
/// resizes nor replaces: `width` tasks (the caller's share included) pull
/// the next item until none is left, so a pool wider than `width` cannot
/// stage more than `width` read windows.
fn map_bounded<T: Send, R: Send>(
    items: Vec<T>,
    width: usize,
    task: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Mutex, PoisonError};

    let len = items.len();
    let width = width.clamp(1, len.max(1));
    let queue: Vec<Mutex<Option<T>>> = items
        .into_iter()
        .map(|item| Mutex::new(Some(item)))
        .collect();
    let results: Vec<Mutex<Option<R>>> = (0..len).map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let work = || {
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            if at >= len {
                break;
            }
            let item = queue[at]
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(item) = item {
                let produced = task(item);
                *results[at].lock().unwrap_or_else(PoisonError::into_inner) = Some(produced);
            }
        }
    };
    rayon::scope(|scope| {
        for _ in 1..width {
            scope.spawn(|_| work());
        }
        work();
    });
    results
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .expect("every item is taken by exactly one task")
        })
        .collect()
}

pub(super) fn hash_identified_source(
    source: &CreationSource,
    identities: &SourceIdentities,
    block_size: u64,
    window: Option<HashWindow>,
    cancellation: &CancellationToken,
    observer: Option<ScanObserver<'_>>,
) -> Result<SourceContentHashes> {
    if cancellation.is_cancelled() {
        return Err(Par2Error::Cancelled);
    }
    let file = identities.open(source)?;
    let hashes = hash_source_contents(
        &file,
        &source.path,
        source.file_length,
        block_size,
        source.slice_checksums.len(),
        window,
        cancellation,
        observer,
        |_, _, _| Ok(()),
    )?;
    if hashes.hash_16k != source.hash_16k {
        return Err(Par2Error::CreationSourceChanged {
            path: source.path.display().to_string(),
        });
    }
    Ok(hashes)
}

/// Reads every source for its content hashes, checking each through the
/// source just opened against the identity scan's snapshot.
pub(crate) fn hydrate_source_hashes(
    sources: &mut [CreationSource],
    identities: &SourceIdentities,
    block_size: u64,
    cancellation: &CancellationToken,
    observer: Option<&dyn super::CreateByteObserver>,
) -> Result<()> {
    #[cfg(test)]
    test_probe::record_hydrate();
    // Same split, and the same first-error-by-input-order rule, as the
    // identity scan above.
    let width = concurrent_hash_reads(sources.len());
    let hash_one = |(source, first): (&mut CreationSource, usize)| -> Result<()> {
        let hashes = hash_identified_source(
            source,
            identities,
            block_size,
            None,
            cancellation,
            observer.map(|observer| ScanObserver::new(observer, first, width)),
        )?;
        source.hash_full = hashes.hash_full;
        source.slice_checksums = hashes.slice_checksums;
        Ok(())
    };
    let tasks = sources.iter_mut().scan(0, |first, source| {
        let start = *first;
        *first += source.slice_checksums.len();
        Some((source, start))
    });
    if reedsolomon_rs::threading::parallel_enabled() && width > 1 {
        map_bounded(tasks.collect(), width, hash_one)
            .into_iter()
            .collect::<Result<Vec<()>>>()?;
    } else {
        for task in tasks {
            hash_one(task)?;
        }
    }
    Ok(())
}

/// Reads every source for its content hashes, as [`hydrate_source_hashes`]
/// does, but hands them back instead of storing them, so the read can run
/// beside an encode that still borrows the sources, staged as `reads` says.
pub(crate) fn hash_identified_sources(
    sources: &[CreationSource],
    identities: &SourceIdentities,
    block_size: u64,
    reads: HashReads,
    cancellation: &CancellationToken,
    observer: Option<&dyn super::CreateByteObserver>,
) -> Result<FusedSourceHashes> {
    let width = reads.tasks.min(sources.len()).max(1);
    let hash_one = |(source, first): (&CreationSource, usize)| {
        hash_identified_source(
            source,
            identities,
            block_size,
            Some(reads.window),
            cancellation,
            observer.map(|observer| ScanObserver::new(observer, first, width)),
        )
    };
    let tasks = sources.iter().scan(0, |first, source| {
        let start = *first;
        *first += source.slice_checksums.len();
        Some((source, start))
    });
    let hashes = if reedsolomon_rs::threading::parallel_enabled() && width > 1 {
        map_bounded(tasks.collect(), width, hash_one)
            .into_iter()
            .collect::<Result<Vec<_>>>()?
    } else {
        tasks.map(hash_one).collect::<Result<Vec<_>>>()?
    };
    let (hash_full, slice_checksums) = hashes
        .into_iter()
        .map(|hashes| (hashes.hash_full, hashes.slice_checksums))
        .unzip();
    Ok(FusedSourceHashes {
        hash_full,
        slice_checksums,
    })
}

/// Counts of the two source-reading hashing paths creation can take, so tests
/// can pin which one served a create.
#[cfg(test)]
pub(crate) mod test_probe {
    use std::cell::Cell;

    thread_local! {
        static HYDRATES: Cell<usize> = const { Cell::new(0) };
        static SWEEPS: Cell<usize> = const { Cell::new(0) };
    }

    /// Run `body` with both counters reset and hand back what it produced,
    /// the number of first-band sweeps, and the number of hydrating reads.
    pub(crate) fn counted<T>(body: impl FnOnce() -> T) -> (T, usize, usize) {
        HYDRATES.with(|count| count.set(0));
        SWEEPS.with(|count| count.set(0));
        let produced = body();
        (produced, SWEEPS.with(Cell::get), HYDRATES.with(Cell::get))
    }

    pub(super) fn record_hydrate() {
        HYDRATES.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn record_sweep() {
        SWEEPS.with(|count| count.set(count.get() + 1));
    }

    thread_local! {
        static WIDTH: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Run `body` with the hashing width (`concurrent_hash_reads`) pinned to
    /// `width` on this thread, where the plan and the passes read it.
    pub(crate) fn with_width<T>(width: usize, body: impl FnOnce() -> T) -> T {
        let previous = WIDTH.with(|cell| cell.replace(Some(width)));
        let produced = body();
        WIDTH.with(|cell| cell.set(previous));
        produced
    }

    pub(super) fn width() -> Option<usize> {
        WIDTH.with(Cell::get)
    }

    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};

    /// Windows are counted only for sources under this directory, so tests
    /// running beside the probe do not disturb its counts.
    static PROBED: Mutex<Option<PathBuf>> = Mutex::new(None);
    static PROBE_LOCK: Mutex<()> = Mutex::new(());
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);

    /// Run `body` and hand back the most read windows that sources under
    /// `dir` ever had staged at once.
    pub(crate) fn peak_windows_under<T>(dir: &Path, body: impl FnOnce() -> T) -> (T, usize) {
        let _serial = PROBE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        LIVE.store(0, Ordering::SeqCst);
        PEAK.store(0, Ordering::SeqCst);
        *PROBED.lock().unwrap_or_else(PoisonError::into_inner) = Some(dir.to_path_buf());
        let produced = body();
        *PROBED.lock().unwrap_or_else(PoisonError::into_inner) = None;
        (produced, PEAK.load(Ordering::SeqCst))
    }

    pub(super) struct WindowGuard(bool);

    pub(super) fn window_staged(input: &Path) -> WindowGuard {
        let probed = PROBED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|dir| input.starts_with(dir));
        if probed {
            let live = LIVE.fetch_add(1, Ordering::SeqCst) + 1;
            PEAK.fetch_max(live, Ordering::SeqCst);
        }
        WindowGuard(probed)
    }

    impl Drop for WindowGuard {
        fn drop(&mut self) {
            if self.0 {
                LIVE.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// The deferred content hashes of a whole recovery set, ready to be applied.
pub(crate) struct FusedSourceHashes {
    hash_full: Vec<[u8; 16]>,
    slice_checksums: Vec<Vec<SliceChecksum>>,
}

impl From<SourceContentHashes> for FusedSourceHashes {
    fn from(source: SourceContentHashes) -> Self {
        Self {
            hash_full: vec![source.hash_full],
            slice_checksums: vec![source.slice_checksums],
        }
    }
}

impl FusedSourceHashes {
    /// Move the hashes onto the sources they were computed from.
    pub(crate) fn apply(self, sources: &mut [CreationSource]) -> Result<()> {
        if self.hash_full.len() != sources.len() || self.slice_checksums.len() != sources.len() {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "fused source hashes do not cover the recovery set".to_string(),
            });
        }
        for ((source, hash_full), checksums) in sources
            .iter_mut()
            .zip(self.hash_full)
            .zip(self.slice_checksums)
        {
            if checksums.len() != source.slice_checksums.len() {
                return Err(Par2Error::CreationSourceChanged {
                    path: source.path.display().to_string(),
                });
            }
            source.hash_full = hash_full;
            source.slice_checksums = checksums;
        }
        Ok(())
    }
}

/// Drives a recovery set's deferred content hashes from the encoder's own
/// source feed, so the bytes are hashed while they are still in the cache the
/// arithmetic just pulled them into and are never read a second time.
///
/// Correct only while the feed is single-stripe: the whole-file MD5 is one
/// serial message over a file's bytes in file order, and a stripe-major feed
/// does not deliver them that way. The caller decides; this type refuses an
/// out-of-order feed rather than producing a wrong digest, and cross-checks
/// each file's length and 16 KiB digest against the identity the plan was
/// built on, so a source that changed between planning and creation is
/// rejected instead of silently written into a packet.
pub(crate) struct FusedSourceHasher<'a> {
    files: FileStreamHasher<'a>,
    slices: InputSliceHasher<'a>,
}

struct FileStreamHasher<'a> {
    sources: &'a [CreationSource],
    /// Exclusive end of each file's slice range in encoder source order.
    slice_ends: Vec<usize>,
    next_source_index: usize,
    file_index: usize,
    full_hash: FileHashState,
    first_hash: Md5State,
    first_bytes: u64,
    hash_full: Vec<[u8; 16]>,
    /// Every finished file's 16 KiB digest, in source order.
    hash_16k: Vec<[u8; 16]>,
    /// Whether each 16 KiB digest must equal the source's planned one; off
    /// for a streamed file whose prefix was not declared.
    check_prefix: bool,
    /// Set when the slice MD5s ride the file chain through the paired kernel
    /// ([`checksum::paired_slice_md5`]); the slice digests in source order.
    paired_slice_md5: Option<Vec<[u8; 16]>>,
    /// Every slice's CRC-32 in source order: it advances with the file chain.
    slice_crc32: Vec<u32>,
    block_size: u64,
}

struct InputSliceHasher<'a> {
    sources: &'a [CreationSource],
    block_size: u64,
    /// The file half computes the slice MD5s; this half then only keeps count.
    md5_paired: bool,
    file_index: usize,
    next_source_index: usize,
    slice_checksums: Vec<Vec<SliceChecksum>>,
    digests: Vec<[u8; 16]>,
    observer: Option<&'a dyn super::CreateByteObserver>,
}

impl<'a> FusedSourceHasher<'a> {
    pub(crate) fn new(sources: &'a [CreationSource], block_size: u64) -> Result<Self> {
        if block_size == 0 {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "fused source hashing needs a positive block size".to_string(),
            });
        }
        let mut slice_ends = Vec::with_capacity(sources.len());
        let mut end = 0usize;
        for source in sources {
            end = end
                .checked_add(source.slice_checksums.len())
                .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                    reason: "source slice index overflows".to_string(),
                })?;
            slice_ends.push(end);
        }
        let md5_paired = checksum::paired_slice_md5(block_size);
        Ok(Self {
            files: FileStreamHasher {
                sources,
                slice_ends,
                next_source_index: 0,
                file_index: 0,
                full_hash: FileHashState::new(),
                first_hash: Md5State::new(),
                first_bytes: 0,
                hash_full: Vec::with_capacity(sources.len()),
                hash_16k: Vec::with_capacity(sources.len()),
                check_prefix: true,
                paired_slice_md5: md5_paired.then(|| Vec::with_capacity(end)),
                slice_crc32: Vec::with_capacity(end),
                block_size,
            },
            slices: InputSliceHasher {
                sources,
                block_size,
                md5_paired,
                file_index: 0,
                next_source_index: 0,
                slice_checksums: sources
                    .iter()
                    .map(|source| Vec::with_capacity(source.slice_checksums.len()))
                    .collect(),
                digests: Vec::new(),
                observer: None,
            },
        })
    }

    pub(super) fn observe_bytes(&mut self, observer: Option<&'a dyn super::CreateByteObserver>) {
        self.slices.observer = observer;
    }

    /// Each half consumes the same ordered feed and owns its digest state.
    pub(super) fn split(
        &mut self,
    ) -> (
        &mut dyn ForwardSourceObserver,
        &mut dyn ForwardSourceObserver,
    ) {
        (&mut self.files, &mut self.slices)
    }

    /// Record each file's 16 KiB digest instead of checking it against the
    /// source's: a streamed file has no planned digest.
    pub(crate) fn learn_prefixes(&mut self) {
        self.files.check_prefix = false;
    }

    pub(crate) fn finish(mut self) -> Result<FusedSourceHashes> {
        self.take_hashes().map(|(hashes, _)| hashes)
    }

    /// [`Self::finish`] in place, also returning every file's 16 KiB digest.
    /// The hasher is spent afterwards.
    pub(crate) fn take_hashes(&mut self) -> Result<(FusedSourceHashes, Vec<[u8; 16]>)> {
        while self.files.file_index < self.files.sources.len() {
            self.files.finish_file()?;
        }
        if self.files.next_source_index != self.files.slice_ends.last().copied().unwrap_or(0) {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "fused source hashing did not see every source slice".to_string(),
            });
        }
        let missing = || Par2Error::InvalidCreationOptions {
            reason: "fused source hashing did not see every source slice".to_string(),
        };
        let mut crcs = std::mem::take(&mut self.files.slice_crc32).into_iter();
        for checksum in self.slices.slice_checksums.iter_mut().flatten() {
            checksum.crc32 = crcs.next().ok_or_else(missing)?;
        }
        if let Some(digests) = self.files.paired_slice_md5.take() {
            let mut digests = digests.into_iter();
            for checksum in self.slices.slice_checksums.iter_mut().flatten() {
                checksum.md5 = digests.next().ok_or_else(missing)?;
            }
        }
        Ok((
            FusedSourceHashes {
                hash_full: std::mem::take(&mut self.files.hash_full),
                slice_checksums: std::mem::take(&mut self.slices.slice_checksums),
            },
            std::mem::take(&mut self.files.hash_16k),
        ))
    }
}

impl FileStreamHasher<'_> {
    fn finish_file(&mut self) -> Result<()> {
        let source =
            self.sources
                .get(self.file_index)
                .ok_or_else(|| Par2Error::InvalidCreationOptions {
                    reason: "fused source hashing ran past the recovery set".to_string(),
                })?;
        if self.full_hash.bytes_fed() != source.file_length {
            return Err(Par2Error::CreationSourceChanged {
                path: source.path.display().to_string(),
            });
        }
        let hash_16k = std::mem::replace(&mut self.first_hash, Md5State::new()).finalize();
        if self.check_prefix && hash_16k != source.hash_16k {
            return Err(Par2Error::CreationSourceChanged {
                path: source.path.display().to_string(),
            });
        }
        self.hash_16k.push(hash_16k);
        self.hash_full
            .push(std::mem::take(&mut self.full_hash).finalize());
        self.first_bytes = 0;
        self.file_index += 1;
        Ok(())
    }
}

impl ForwardSourceObserver for FusedSourceHasher<'_> {
    fn observe_slices(&mut self, first: usize, slices: &[&[u8]]) -> Result<()> {
        self.files.observe_slices(first, slices)?;
        self.slices.observe_slices(first, slices)
    }
}

impl ForwardSourceObserver for FileStreamHasher<'_> {
    fn observe_slices(&mut self, first_source_index: usize, slices: &[&[u8]]) -> Result<()> {
        if first_source_index != self.next_source_index {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "fused source hashing needs the feed in source order".to_string(),
            });
        }
        for (offset, bytes) in slices.iter().enumerate() {
            let index = first_source_index + offset;
            while self
                .slice_ends
                .get(self.file_index)
                .is_some_and(|&end| index >= end)
            {
                self.finish_file()?;
            }
            if self.file_index >= self.sources.len() {
                return Err(Par2Error::InvalidCreationOptions {
                    reason: "fused source hashing ran past the recovery set".to_string(),
                });
            }
            // The observer's digests stay with the producer half: they need
            // no file order, so they run beside this ordered chain, not on it.
            let each = |_: usize, _: &[u8]| Ok::<(), Par2Error>(());
            let crc = match self.paired_slice_md5.as_mut() {
                Some(digests) => {
                    let (crc, md5) =
                        self.full_hash
                            .update_with_slice_checksum(bytes, self.block_size, each)?;
                    digests.push(md5);
                    crc
                }
                None => self
                    .full_hash
                    .update_with_slice_crc(bytes, self.block_size, each)?,
            };
            self.slice_crc32.push(crc);
            absorb_prefix(&mut self.first_hash, &mut self.first_bytes, bytes);
        }
        self.next_source_index = first_source_index + slices.len();
        Ok(())
    }
}

impl ForwardSourceObserver for InputSliceHasher<'_> {
    fn observe_slices(&mut self, first: usize, slices: &[&[u8]]) -> Result<()> {
        if first != self.next_source_index {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "slice hashing needs the feed in source order".to_string(),
            });
        }
        self.digests.clear();
        self.digests.resize(slices.len(), [0; 16]);
        if !self.md5_paired {
            md5_simd::md5_multi_into(slices, Some(self.block_size), &mut self.digests);
        }
        if let Some(observer) = self.observer {
            for (index, bytes) in slices.iter().enumerate() {
                observer.source_bytes(first + index, 0, bytes)?;
            }
        }
        for &md5 in &self.digests {
            while let Some(source) = self.sources.get(self.file_index) {
                if self.slice_checksums[self.file_index].len() < source.slice_checksums.len() {
                    break;
                }
                self.file_index += 1;
            }
            let output = self
                .slice_checksums
                .get_mut(self.file_index)
                .ok_or_else(|| Par2Error::InvalidCreationOptions {
                    reason: "slice hashing ran past the recovery set".to_string(),
                })?;
            // The file half fills in the CRC.
            output.push(SliceChecksum { md5, crc32: 0 });
        }
        self.next_source_index += slices.len();
        Ok(())
    }
}

/// Advance the MD5 of the first 16 KiB.
fn absorb_prefix(first_hash: &mut Md5State, first_bytes: &mut u64, chunk: &[u8]) {
    if *first_bytes < FIRST_HASH_BYTES {
        let take = (FIRST_HASH_BYTES - *first_bytes).min(chunk.len() as u64) as usize;
        first_hash.update(&chunk[..take]);
        *first_bytes += take as u64;
    }
}

fn report_progress(
    progress: Option<&ProgressCallback>,
    current: u32,
    total: u32,
    bytes_processed: u64,
    total_bytes: u64,
) {
    if let Some(progress) = progress {
        progress(crate::types::ProgressUpdate {
            stage: ProgressStage::Creating,
            current,
            total,
            bytes_processed,
            total_bytes: Some(total_bytes),
            phase: crate::types::ProgressPhase::SourceScan,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planned_source(
        par2_name: &str,
        file_length: u64,
        block_size: u64,
        head: &[u8],
    ) -> CreationSource {
        let mut first = Md5State::new();
        first.update(head);
        let hash_16k = first.finalize();
        let mut file_id_hash = Md5State::new();
        file_id_hash.update(&hash_16k);
        file_id_hash.update(&file_length.to_le_bytes());
        file_id_hash.update(par2_name.as_bytes());
        let slice_count = usize::try_from(file_length.div_ceil(block_size)).unwrap();
        CreationSource {
            path: PathBuf::from(par2_name),
            par2_name: par2_name.to_string(),
            file_id: FileId::from_bytes(file_id_hash.finalize()),
            file_length,
            hash_full: [0; 16],
            hash_16k,
            slice_checksums: vec![DEFERRED_SLICE_CHECKSUM; slice_count],
        }
    }

    /// The whole-file digest is a serial message over a file's bytes in file
    /// order, so a feed that skips or reorders sources must be refused rather
    /// than producing a digest of the wrong byte sequence.
    #[test]
    fn the_fused_hasher_refuses_a_feed_that_is_not_in_source_order() {
        let payload = [7u8; 16];
        let sources = [planned_source("a.bin", 16, 8, &payload)];
        let mut hasher = FusedSourceHasher::new(&sources, 8).unwrap();
        assert!(matches!(
            hasher.observe_slices(1, &[&payload[8..]]),
            Err(Par2Error::InvalidCreationOptions { .. })
        ));
    }

    /// The feed's bytes are cross-checked against the identity the plan was
    /// built on, so a source that changed between planning and creation is
    /// rejected instead of being written into a packet.
    #[test]
    fn the_fused_hasher_rejects_bytes_that_differ_from_the_planned_identity() {
        let payload = [7u8; 16];
        let sources = [planned_source("a.bin", 16, 8, &payload)];
        let mut hasher = FusedSourceHasher::new(&sources, 8).unwrap();
        let changed = [9u8; 16];
        hasher
            .observe_slices(0, &[&changed[..8], &changed[8..]])
            .unwrap();
        assert!(matches!(
            hasher.finish(),
            Err(Par2Error::CreationSourceChanged { .. })
        ));
    }

    /// An unchanged feed produces exactly the digests a separate read does.
    #[test]
    fn the_fused_hasher_matches_a_direct_read_of_the_same_bytes() {
        let payload: Vec<u8> = (0..20u8).collect();
        let sources = [planned_source("a.bin", payload.len() as u64, 8, &payload)];
        let mut hasher = FusedSourceHasher::new(&sources, 8).unwrap();
        hasher
            .observe_slices(0, &[&payload[0..8], &payload[8..16], &payload[16..20]])
            .unwrap();
        let mut hydrated = sources.to_vec();
        hasher.finish().unwrap().apply(&mut hydrated).unwrap();
        assert_eq!(hydrated[0].hash_full, checksum::md5(&payload));
        assert_eq!(hydrated[0].slice_checksums.len(), 3);
        assert_eq!(
            hydrated[0].slice_checksums[2].md5,
            md5_simd::md5_multi(&[&payload[16..20]], Some(8))[0]
        );
        assert_eq!(
            hydrated[0].slice_checksums[2].crc32,
            checksum::crc32_padded(&payload[16..20], 8)
        );
    }

    /// With a 64-byte-multiple block the slice digests ride the file chain
    /// through the paired kernel; split feeds across files must still produce
    /// the multi-buffer kernel's digests and the plain whole-file digest.
    #[test]
    fn the_paired_fused_hasher_matches_independent_digests() {
        const BLOCK: usize = 192;
        assert!(checksum::paired_slice_md5(BLOCK as u64) == cfg!(par2_md5_asm));
        let a: Vec<u8> = (0..BLOCK * 3 + 70).map(|i| (i * 7 + 3) as u8).collect();
        let b: Vec<u8> = (0..BLOCK * 2).map(|i| (i * 13 + 1) as u8).collect();
        let sources = [
            planned_source("a.bin", a.len() as u64, BLOCK as u64, &a),
            planned_source("b.bin", b.len() as u64, BLOCK as u64, &b),
        ];
        let slices: Vec<&[u8]> = a.chunks(BLOCK).chain(b.chunks(BLOCK)).collect();
        let mut hasher = FusedSourceHasher::new(&sources, BLOCK as u64).unwrap();
        {
            let (files, slice_half) = hasher.split();
            slice_half.observe_slices(0, &slices).unwrap();
            files.observe_slices(0, &slices[..3]).unwrap();
            files.observe_slices(3, &slices[3..]).unwrap();
        }
        let mut hydrated = sources.to_vec();
        hasher.finish().unwrap().apply(&mut hydrated).unwrap();
        assert_eq!(hydrated[0].hash_full, checksum::md5(&a));
        assert_eq!(hydrated[1].hash_full, checksum::md5(&b));
        let expected = md5_simd::md5_multi(&slices, Some(BLOCK as u64));
        let got: Vec<[u8; 16]> = hydrated
            .iter()
            .flat_map(|source| source.slice_checksums.iter().map(|c| c.md5))
            .collect();
        assert_eq!(got, expected);
        let crcs: Vec<u32> = hydrated
            .iter()
            .flat_map(|source| source.slice_checksums.iter().map(|c| c.crc32))
            .collect();
        let expected_crcs: Vec<u32> = slices
            .iter()
            .map(|slice| checksum::crc32_padded(slice, BLOCK as u64))
            .collect();
        assert_eq!(crcs, expected_crcs);
    }

    #[test]
    fn independent_hash_feeds_keep_partial_slices_with_their_files() {
        let a = b"123456789";
        let b = b"second";
        let sources = [planned_source("a", 9, 8, a), planned_source("b", 6, 8, b)];
        let mut hasher = FusedSourceHasher::new(&sources, 8).unwrap();
        let (files, slices) = hasher.split();
        assert!(slices.observe_slices(1, &[b]).is_err());
        slices.observe_slices(0, &[&a[..8], &a[8..], b]).unwrap();
        files.observe_slices(0, &[&a[..8]]).unwrap();
        files.observe_slices(1, &[&a[8..], b]).unwrap();
        let hashes = hasher.finish().unwrap();
        assert_eq!(hashes.hash_full, [checksum::md5(a), checksum::md5(b)]);
        for (checksums, payload) in hashes.slice_checksums.iter().zip([&a[..], &b[..]]) {
            assert_eq!(checksums.len(), payload.len().div_ceil(8));
            for (slice, sum) in payload.chunks(8).zip(checksums) {
                let mut padded = [0; 8];
                padded[..slice.len()].copy_from_slice(slice);
                assert_eq!(sum.md5, checksum::md5(&padded));
                assert_eq!(sum.crc32, checksum::crc32_padded(slice, 8));
            }
        }
    }

    /// A source swapped after the identity scan for another file of the same
    /// length, and even the same bytes, is refused by both reopens: the
    /// provider that feeds the encoder and the hydrate read. The handle's own
    /// metadata is what is compared, so the swap cannot hide behind the path.
    #[cfg(unix)]
    #[test]
    fn a_source_swapped_for_a_same_length_file_is_refused_on_every_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bin");
        let payload: Vec<u8> = (0..64u8).collect();
        fs::write(&path, &payload).unwrap();
        let cancellation = CancellationToken::new();
        let collected = collect_sources(
            &SourceInputs::paths(dir.path(), std::slice::from_ref(&path), None).unwrap(),
            16,
            &cancellation,
            None,
            payload.len() as u64,
            None,
        )
        .unwrap();
        let mut sources = collected.sources;
        let identities = collected.identities;

        // Unswapped, both reopens accept the source.
        assert!(SourceProvider::open(&sources, &identities, 16, &cancellation).is_ok());
        hydrate_source_hashes(&mut sources.clone(), &identities, 16, &cancellation, None).unwrap();

        let swapped = dir.path().join("swap.bin");
        fs::write(&swapped, &payload).unwrap();
        fs::rename(&swapped, &path).unwrap();

        assert!(matches!(
            SourceProvider::open(&sources, &identities, 16, &cancellation),
            Err(Par2Error::CreationSourceChanged { .. })
        ));
        assert!(matches!(
            hydrate_source_hashes(&mut sources, &identities, 16, &cancellation, None),
            Err(Par2Error::CreationSourceChanged { .. })
        ));
    }

    /// One observed call: source, offset, the bytes and the thread it ran on.
    type ObservedCall = (usize, usize, Vec<u8>, std::thread::ThreadId);

    /// Records every observed byte range and the thread it ran on; fails or
    /// cancels at a chosen call.
    #[derive(Default)]
    struct ProbeObserver {
        calls: std::sync::Mutex<Vec<ObservedCall>>,
        fail_at: Option<usize>,
        cancel_at: Option<(usize, CancellationToken)>,
    }

    impl super::super::CreateByteObserver for ProbeObserver {
        fn begin_attempt(&self) -> Result<()> {
            Ok(())
        }

        fn source_bytes(&self, source: usize, offset: usize, bytes: &[u8]) -> Result<()> {
            let mut calls = self.calls.lock().unwrap();
            let call = calls.len();
            calls.push((source, offset, bytes.to_vec(), std::thread::current().id()));
            if let Some((at, token)) = &self.cancel_at
                && *at == call
            {
                token.cancel();
            }
            if self.fail_at == Some(call) {
                return Err(Par2Error::InvalidCreationOptions {
                    reason: "probe observer failed".to_string(),
                });
            }
            Ok(())
        }

        fn recovery_bytes(&self, _: u32, _: u64, _: &[u8]) -> Result<()> {
            Ok(())
        }

        fn recovery_header(&self, _: u32, _: [u8; 16]) -> Result<()> {
            Ok(())
        }

        fn finish_attempt(&self, _: &mut dyn Iterator<Item = &[u8]>) -> Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }

    /// Scan `path`, declared as `length` bytes, with `observer` first at
    /// slice 3, beside the chain or inline.
    fn scan_with(
        path: &Path,
        length: u64,
        block: u64,
        window: Option<HashWindow>,
        cancellation: &CancellationToken,
        observer: &ProbeObserver,
        beside: bool,
    ) -> Result<SourceContentHashes> {
        let access = DiskCreationAccess {
            paths: vec![path.to_path_buf()],
        };
        let source = OpenSource::open(&access, CreationSourceId(0)).unwrap();
        let mut band = Vec::new();
        hash_source_contents(
            &source,
            path,
            length,
            block,
            usize::try_from(length.div_ceil(block)).unwrap(),
            window,
            cancellation,
            Some(ScanObserver {
                observer,
                first: 3,
                beside,
            }),
            |slice, offset, bytes| {
                band.push((slice, offset, bytes.len()));
                Ok(())
            },
        )
    }

    /// Beside the chain, the observer sees the same bytes in the same order
    /// as inline, on another thread, and the content hashes do not change;
    /// both the batched and the streaming scan.
    #[test]
    fn the_observer_beside_the_chain_sees_what_an_inline_one_does() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bin");
        let payload: Vec<u8> = (0..192 * 40 + 70).map(|i| (i * 31 + 7) as u8).collect();
        fs::write(&path, &payload).unwrap();
        let cancellation = CancellationToken::new();
        let length = payload.len() as u64;
        for window in [
            Some(HashWindow {
                bytes: 192 * 8,
                batched: true,
            }),
            Some(HashWindow::streaming(192, 100)),
        ] {
            let inline = ProbeObserver::default();
            let beside = ProbeObserver::default();
            let a = scan_with(&path, length, 192, window, &cancellation, &inline, false).unwrap();
            let b = scan_with(&path, length, 192, window, &cancellation, &beside, true).unwrap();
            assert_eq!(a.hash_full, b.hash_full);
            assert_eq!(a.hash_16k, b.hash_16k);
            assert_eq!(a.slice_checksums, b.slice_checksums);
            assert_eq!(a.hash_full, checksum::md5(&payload));
            let flatten = |probe: &ProbeObserver| {
                let calls = probe.calls.lock().unwrap();
                let mut bytes = Vec::new();
                let mut next = (3usize, 0usize);
                for (slice, offset, chunk, _) in calls.iter() {
                    if (*slice, *offset) != next {
                        assert_eq!((*slice, *offset), (next.0 + 1, 0));
                    }
                    next = (*slice, offset + chunk.len());
                    bytes.extend_from_slice(chunk);
                }
                bytes
            };
            assert_eq!(flatten(&inline), payload);
            assert_eq!(flatten(&beside), payload);
            let here = std::thread::current().id();
            assert!(
                inline
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|call| call.3 == here)
            );
            assert!(
                beside
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|call| call.3 != here)
            );
        }
    }

    /// An observer error on the helper thread fails the scan with that
    /// error, and cancellation and a short source stop it, without leaving
    /// the helper behind.
    #[test]
    fn a_failing_or_cancelled_scan_beside_the_observer_stops_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bin");
        let payload: Vec<u8> = (0..192 * 40).map(|i| (i * 17 + 1) as u8).collect();
        fs::write(&path, &payload).unwrap();
        let length = payload.len() as u64;
        for window in [
            Some(HashWindow {
                bytes: 192 * 8,
                batched: true,
            }),
            Some(HashWindow::streaming(192, 100)),
        ] {
            let failing = ProbeObserver {
                fail_at: Some(9),
                ..ProbeObserver::default()
            };
            let cancellation = CancellationToken::new();
            assert!(matches!(
                scan_with(&path, length, 192, window, &cancellation, &failing, true),
                Err(Par2Error::InvalidCreationOptions { reason }) if reason == "probe observer failed"
            ));

            let cancellation = CancellationToken::new();
            let cancelling = ProbeObserver {
                cancel_at: Some((2, cancellation.clone())),
                ..ProbeObserver::default()
            };
            assert!(matches!(
                scan_with(&path, length, 192, window, &cancellation, &cancelling, true),
                Err(Par2Error::Cancelled)
            ));

            // Declared longer than the file: the read past its end fails.
            let cancellation = CancellationToken::new();
            let short = ProbeObserver::default();
            assert!(matches!(
                scan_with(
                    &path,
                    length + 192 * 3,
                    192,
                    window,
                    &cancellation,
                    &short,
                    true
                ),
                Err(Par2Error::CreationSourceChanged { .. })
            ));
        }
    }

    #[test]
    fn main_file_count_boundary_matches_parser_limit() {
        assert!(validate_main_file_count(MAX_FILES_PER_SET).is_ok());
        assert!(matches!(
            validate_main_file_count(MAX_FILES_PER_SET + 1),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::map_bounded;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn map_bounded_keeps_order_and_never_exceeds_its_width() {
        let live = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let produced = map_bounded((0..64).collect(), 3, |item: usize| {
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(1));
            live.fetch_sub(1, Ordering::SeqCst);
            item * 2
        });
        assert_eq!(produced, (0..64).map(|item| item * 2).collect::<Vec<_>>());
        assert!((1..=3).contains(&peak.load(Ordering::SeqCst)));
    }
}
