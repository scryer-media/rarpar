use std::collections::HashMap;
use std::io::{self, Read, Seek};
use std::path::PathBuf;

use crate::checksum;
use crate::md5_simd;
use crate::par2_set::Par2FileSet;
use crate::read_strategy::{Prefetcher, ReadDiagnostics, ReadStrategy};
use crate::types::{
    CancellationToken, FileId, MAX_SLICES_PER_FILE, ProgressCallback, ProgressPhase, ProgressStage,
    ProgressUpdate, SliceChecksum,
};

const VERIFY_SLICE_CHUNK_BYTES: usize = 64 * 1024;
const VERIFY_SIMD_BATCH_MEMORY_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on the multi-buffer MD5 kernel width, used only to size stack
/// arrays. The width actually driven is [`md5_simd::max_lanes`], which selects
/// by ISA (32 on AVX-512, 8 on AVX2 and AArch64, 4 on SSE2/simd128, 1
/// scalar) and never exceeds this.
const VERIFY_SIMD_MAX_LANES: usize = 32;
const QUICK_CHECK_16K_BYTES: usize = 16 * 1024;
const VERIFY_FULL_HASH_CHUNK_BYTES: usize = 1024 * 1024;
/// Read span per task for slice-parallel staged-file verification.
const VERIFY_SPAN_TARGET_BYTES: usize = 4 * 1024 * 1024;
/// Bytes one span holds at once. A span grows past
/// [`VERIFY_SPAN_TARGET_BYTES`] until its slices fill the multi-buffer MD5
/// kernel's lanes; one that then fits is read whole, and a larger one is
/// hashed in lockstep pieces of this budget divided by its slice count.
const VERIFY_SPAN_LANES_MAX_BYTES: usize = 16 * 1024 * 1024;
/// What a span widened to fill the kernel's lanes should fit in to be read
/// whole. A kernel wider than [`VERIFY_SPAN_NARROW_LANES`] whose full width
/// does not fit narrows to a half or a quarter of its lanes that does: one
/// read per span in place of a strided read per slice piece, and a smaller
/// buffer per worker.
const VERIFY_SPAN_WHOLE_BYTES: usize = 8 * 1024 * 1024;
/// The narrowest batch a span is narrowed to: one full vector set on every
/// multi-buffer kernel wider than this.
const VERIFY_SPAN_NARROW_LANES: u64 = 8;
/// The least one worker stages however small its share of the budget: a 16 KiB
/// piece for each of sixteen lanes.
const VERIFY_STAGING_MIN_BYTES: usize = 256 * 1024;

/// What one worker may stage for slice proof, at most `cap` bytes.
///
/// Every pool thread can hold a staging buffer at once, so each gets an equal
/// share of the default repair memory budget
/// ([`crate::repair::default_repair_memory_limit`]): the staging of a whole
/// verification stays inside the budget a repair of the same set works in,
/// however many threads the pool has. A share smaller than the cap narrows
/// the spans, and below that the slices are hashed in lockstep pieces, so
/// every worker keeps running.
fn worker_staging_bytes(cap: usize) -> usize {
    staging_share(
        crate::repair::default_repair_memory_limit(),
        rayon::current_num_threads(),
        cap,
    )
}

/// What one worker of the BLAKE3 index hashes at a time when a slice is not
/// held whole: its share of the same budget slice proof stages in, at most
/// 16 MiB.
#[cfg(feature = "blake3")]
pub(crate) fn worker_piece_bytes() -> usize {
    worker_staging_bytes(VERIFY_SPAN_LANES_MAX_BYTES)
}

fn staging_share(budget: usize, workers: usize, cap: usize) -> usize {
    (budget / workers.max(1)).clamp(VERIFY_STAGING_MIN_BYTES.min(cap), cap)
}

/// Seekable reader used by repair streams that revisit many ranges in one
/// source file. Implementations may return one to avoid reopening per slice.
pub trait FileRangeReader: Read + Seek {}

impl<T: Read + Seek> FileRangeReader for T {}

/// Abstraction for file I/O during verification and repair.
pub trait FileAccess {
    /// Read a range of bytes from a file identified by its FileId.
    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>>;

    /// Read bytes into a caller-provided buffer, returning the number of bytes read.
    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let data = self.read_file_range(file_id, offset, dst.len() as u64)?;
        let read_len = data.len().min(dst.len());
        dst[..read_len].copy_from_slice(&data[..read_len]);
        Ok(read_len)
    }

    /// Open a forward-only reader for hot paths that consume a whole file from offset 0.
    fn open_sequential_reader(&self, _file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
        Ok(None)
    }

    /// Open a reusable seekable reader for range-oriented repair input.
    fn open_range_reader(&self, _file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        Ok(None)
    }

    /// Whether every byte of `file_id` can be read with
    /// [`Self::read_file_range_into`] from several threads at once. Only then
    /// do [`ReadStrategy::Positioned`] and [`ReadStrategy::Prefetch`] apply to
    /// it; otherwise it is read sequentially. An access that wraps another
    /// forwards this and [`Self::advise`]; the default reads every file
    /// sequentially.
    fn positioned_reads(&self, _file_id: &FileId) -> bool {
        false
    }

    /// Ask the storage behind `file_id` to start reading `len` bytes at
    /// `offset` into the page cache, without waiting for them. Returns
    /// whether the advice was given; `false` means this access or platform
    /// has no such advice, and [`ReadStrategy::Prefetch`] then reads the file
    /// sequentially.
    fn advise(&self, _file_id: &FileId, _offset: u64, _len: u64) -> io::Result<bool> {
        Ok(false)
    }

    /// Check if a file exists on disk.
    fn file_exists(&self, file_id: &FileId) -> bool;

    /// Get the actual length of a file on disk.
    fn file_length(&self, file_id: &FileId) -> Option<u64>;

    /// Read the entire file content.
    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>>;

    /// Write data to a file at the given offset.
    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()>;

    /// Fill `dst` with the payload bytes of recovery block `exponent`, from
    /// byte `offset` of its payload on: exactly `dst.len()` bytes, a range
    /// that never reaches past the payload's end.
    ///
    /// A repair calls this only for payloads given as
    /// [`RecoverySliceData::Provided`], one chunk at a time as its memory
    /// limit allows, on the thread that called the repair. The library
    /// zero-fills whatever lies past the payload's end. The default returns
    /// an `Unsupported` error, which fails the repair before it writes.
    ///
    /// [`RecoverySliceData::Provided`]: crate::packet::RecoverySliceData::Provided
    fn read_recovery_range_into(
        &self,
        exponent: u32,
        _offset: u64,
        _dst: &mut [u8],
    ) -> io::Result<()> {
        Err(no_recovery_data(exponent))
    }
}

/// The error of a [`FileAccess`] that reads no caller-provided recovery data.
pub(crate) fn no_recovery_data(exponent: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "recovery block {exponent} is provided by the caller, but this FileAccess does not read recovery data"
        ),
    )
}

/// Simple in-memory file access for testing.
pub struct MemoryFileAccess {
    files: HashMap<FileId, Vec<u8>>,
}

impl MemoryFileAccess {
    pub fn new() -> Self {
        Self {
            files: HashMap::new(),
        }
    }

    pub fn add_file(&mut self, file_id: FileId, data: Vec<u8>) {
        self.files.insert(file_id, data);
    }
}

impl Default for MemoryFileAccess {
    fn default() -> Self {
        Self::new()
    }
}

impl FileAccess for MemoryFileAccess {
    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let data = self
            .files
            .get(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
        // Compared as u64 first, so a 32-bit target does not wrap an offset
        // or length of 4 GiB or more into the data.
        if offset >= data.len() as u64 {
            return Ok(Vec::new());
        }
        let offset = offset as usize;
        let end = offset + len.min((data.len() - offset) as u64) as usize;
        Ok(data[offset..end].to_vec())
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let data = self
            .files
            .get(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
        // An offset no `usize` holds is past the end of any data in memory.
        let Some(offset) = usize::try_from(offset).ok().filter(|o| *o < data.len()) else {
            return Ok(0);
        };
        let end = (offset + dst.len()).min(data.len());
        let read_len = end - offset;
        dst[..read_len].copy_from_slice(&data[offset..end]);
        Ok(read_len)
    }

    fn open_sequential_reader(&self, _file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
        Ok(None)
    }

    fn open_range_reader(&self, _file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        Ok(None)
    }

    fn positioned_reads(&self, file_id: &FileId) -> bool {
        self.files.contains_key(file_id)
    }

    /// Bytes in memory have no storage to read ahead from.
    fn advise(&self, _file_id: &FileId, _offset: u64, _len: u64) -> io::Result<bool> {
        Ok(false)
    }

    fn read_recovery_range_into(
        &self,
        exponent: u32,
        _offset: u64,
        _dst: &mut [u8],
    ) -> io::Result<()> {
        Err(no_recovery_data(exponent))
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.files.contains_key(file_id)
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        self.files.get(file_id).map(|d| d.len() as u64)
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        self.files
            .get(file_id)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        let file_data = self
            .files
            .get_mut(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
        let offset = offset as usize;
        let end = offset + data.len();
        // Extend the file if needed.
        if end > file_data.len() {
            file_data.resize(end, 0);
        }
        file_data[offset..end].copy_from_slice(data);
        Ok(())
    }
}

/// Status of a single file after verification.
#[derive(Debug, Clone)]
pub enum FileStatus {
    /// File matches the selected verification checks.
    Complete,
    /// File is damaged: N slices are bad.
    Damaged(u32),
    /// File was not found on disk.
    Missing,
    /// File was found at a different path (identified via 16k hash).
    Renamed(PathBuf),
}

/// Verification result for a single file.
#[derive(Debug, Clone)]
pub struct FileVerification {
    pub file_id: FileId,
    pub filename: String,
    pub status: FileStatus,
    /// Per-slice validity: true = valid, false = damaged/missing.
    pub valid_slices: Vec<bool>,
    /// Number of damaged/missing slices.
    pub missing_slice_count: u32,
}

/// Repairability assessment.
#[derive(Debug, Clone)]
pub enum Repairability {
    /// No repair needed; all files are intact.
    NotNeeded,
    /// Repair is possible with available recovery data.
    Repairable {
        blocks_needed: u32,
        blocks_available: u32,
    },
    /// Insufficient recovery data to repair.
    Insufficient {
        blocks_needed: u32,
        blocks_available: u32,
        deficit: u32,
    },
    /// Selected file IDs have no File Description packet. Their names, lengths
    /// and hashes are unknown, so neither completeness nor repair can be proven.
    IncompleteMetadata { file_ids: Vec<FileId> },
    /// Verification could not continue within configured resource limits.
    ResourceLimited { reason: String },
}

/// Overall verification result.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// Results for files with descriptions. IDs without descriptions are kept
    /// in [`Repairability::IncompleteMetadata`], never silently verified.
    pub files: Vec<FileVerification>,
    /// Recovery blocks the set describes. Verification never reads a recovery
    /// payload, so this is [`Par2FileSet::recovery_block_count`]'s upper bound:
    /// a block with a damaged payload is counted until repair validates it.
    pub recovery_blocks_available: u32,
    pub total_missing_blocks: u32,
    pub repairable: Repairability,
}

impl VerificationResult {
    pub fn needs_repair(&self) -> bool {
        matches!(self.repairable, Repairability::IncompleteMetadata { .. })
            || self.total_missing_blocks > 0
            || self
                .files
                .iter()
                .any(|file| !matches!(file.status, FileStatus::Complete))
    }

    pub fn refresh_repairability(&mut self) {
        // Only a new verification can resolve an unknown file description.
        if matches!(self.repairable, Repairability::IncompleteMetadata { .. }) {
            return;
        }
        if let Repairability::ResourceLimited { .. } = self.repairable
            && (self.total_missing_blocks > 0
                || self
                    .files
                    .iter()
                    .any(|file| !matches!(file.status, FileStatus::Complete)))
        {
            return;
        }

        self.repairable = repairability_for_result(
            &self.files,
            self.total_missing_blocks,
            self.recovery_blocks_available,
        );
    }
}

fn repairability_for_result(
    files: &[FileVerification],
    total_missing_blocks: u32,
    recovery_blocks_available: u32,
) -> Repairability {
    if total_missing_blocks == 0
        && files
            .iter()
            .all(|file| matches!(file.status, FileStatus::Complete))
    {
        Repairability::NotNeeded
    } else {
        repairability_for_counts(total_missing_blocks, recovery_blocks_available)
    }
}

fn repairability_for_result_with_resource_limit(
    files: &[FileVerification],
    total_missing_blocks: u32,
    recovery_blocks_available: u32,
    resource_limit_reason: Option<String>,
) -> Repairability {
    match resource_limit_reason {
        Some(reason) => Repairability::ResourceLimited { reason },
        None => repairability_for_result(files, total_missing_blocks, recovery_blocks_available),
    }
}

/// The resource-limit reason for the first of `files` that is past the
/// verifier's slice limit. [`Repairability::IncompleteMetadata`] replaces a
/// [`Repairability::ResourceLimited`] verdict, so a merge re-derives the
/// limit from the set instead of trusting the verdict to still carry it.
fn slice_limit_reason(par2: &Par2FileSet, files: &[FileVerification]) -> Option<String> {
    files.iter().find_map(|file| {
        let desc = par2.file_description(&file.file_id)?;
        bounded_slice_count(par2, desc.length)
            .is_none()
            .then(|| slice_limit_message(&desc.filename))
    })
}

pub(crate) fn with_missing_descriptions(
    repairable: Repairability,
    mut file_ids: Vec<FileId>,
) -> Repairability {
    if file_ids.is_empty() {
        repairable
    } else {
        let mut seen = std::collections::HashSet::new();
        file_ids.retain(|id| seen.insert(*id));
        Repairability::IncompleteMetadata { file_ids }
    }
}

fn repairability_for_counts(
    total_missing_blocks: u32,
    recovery_blocks_available: u32,
) -> Repairability {
    if total_missing_blocks == 0 {
        Repairability::NotNeeded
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
    }
}

/// The resource-limit reason for a file past the verifier's slice limit.
pub(crate) fn slice_limit_message(filename: &str) -> String {
    format!("file {filename} exceeds verifier slice limits")
}

/// The slice count of a `length`-byte file, or `None` past the verifier's
/// per-file slice limit.
pub(crate) fn bounded_slice_count(par2: &Par2FileSet, length: u64) -> Option<usize> {
    let count = usize::try_from(par2.slice_count_for_file(length)).ok()?;
    (count <= MAX_SLICES_PER_FILE).then_some(count)
}

pub(crate) fn resource_limited_verification(file_id: FileId, filename: String) -> FileVerification {
    FileVerification {
        file_id,
        filename,
        status: FileStatus::Damaged(0),
        valid_slices: Vec::new(),
        missing_slice_count: 0,
    }
}

/// Perform a 16KB quick-check on a file.
///
/// Reads the first 16384 bytes (or less if file is shorter) and computes MD5,
/// comparing against the stored `hash_16k` from the File Description packet.
pub fn quick_check_16k(
    par2: &Par2FileSet,
    file_id: &FileId,
    access: &dyn FileAccess,
) -> Option<bool> {
    let mut scratch = [0u8; QUICK_CHECK_16K_BYTES];
    quick_check_16k_with_scratch(par2, file_id, access, &mut scratch)
}

fn quick_check_16k_with_scratch(
    par2: &Par2FileSet,
    file_id: &FileId,
    access: &dyn FileAccess,
    scratch: &mut [u8; QUICK_CHECK_16K_BYTES],
) -> Option<bool> {
    let desc = par2.file_description(file_id)?;

    if !access.file_exists(file_id) {
        return Some(false);
    }

    let read_len = if let Some(mut reader) = access.open_sequential_reader(file_id).ok()? {
        let scratch_len = scratch.len();
        read_from_sequential_reader(&mut *reader, scratch, scratch_len).ok()?
    } else {
        access.read_file_range_into(file_id, 0, scratch).ok()?
    };
    let hash = checksum::md5(&scratch[..read_len]);
    Some(hash == desc.hash_16k)
}

/// Perform full-file MD5 verification.
pub fn verify_full_hash(
    par2: &Par2FileSet,
    file_id: &FileId,
    access: &dyn FileAccess,
) -> Option<bool> {
    let desc = par2.file_description(file_id)?;
    let actual_len = access.file_length(file_id)?;
    if actual_len != desc.length {
        return Some(false);
    }
    verify_full_hash_streaming(desc.hash_full, actual_len, file_id, access)
}

/// What the strict single-file streaming pass established.
enum StrictStreamOutcome {
    /// A slice's CRC32 disagreed with its IFSC entry, so the file's bytes
    /// provably differ from the protected content. The stream stopped there:
    /// the whole-file hashes were never finished, and could not have changed
    /// the verdict (see [`verify_selected_file_ids_resolved`]).
    SliceCrcMismatch,
    /// The whole file streamed to the end. Verdicts for the 16 KiB prefix and
    /// the whole-file MD5, exactly as the unfused pass reported them.
    Hashes { quick_ok: bool, full_ok: bool },
}

/// Slice-aligned chunk size for the fused strict stream: the largest whole
/// number of slices that fits in [`VERIFY_FULL_HASH_CHUNK_BYTES`], so every
/// chunk ends on a slice boundary and the per-slice CRC32 needs no carry
/// state between chunks. `None` when a single slice does not fit, in which
/// case the stream runs unfused at the original chunk size. The buffer is
/// therefore never larger than the unfused pass's, so the resident-memory
/// accounting of a verify is unchanged.
fn fused_chunk_bytes(slice_size: u64) -> Option<usize> {
    let slice = usize::try_from(slice_size).ok()?;
    if slice == 0 || slice > VERIFY_FULL_HASH_CHUNK_BYTES {
        return None;
    }
    Some((VERIFY_FULL_HASH_CHUNK_BYTES / slice) * slice)
}

/// One streaming pass over a file that feeds the 16 KiB and whole-file MD5
/// chains and, when `slice_checksums` is supplied, CRC32s each slice out of the
/// same buffer.
///
/// The CRC32 rides along on bytes already in cache for the MD5 chain, so it
/// costs no extra read, no extra buffer, and no extra thread — a clean file
/// pays only the CRC32 arithmetic. Its value is the early exit: the first slice
/// whose CRC32 disagrees with its IFSC entry proves the file's content differs
/// from the protected content, and from there the serial MD5 chain can only
/// confirm what is already known, so the pass abandons it.
///
/// `slice_checksums` must be `Some` only when the entry count matches the
/// file's slice count and the on-disk length matches the description — the
/// same preconditions under which [`verify_slices`] indexes those entries.
fn stream_strict_hashes(
    par2: &Par2FileSet,
    file_id: &FileId,
    access: &dyn FileAccess,
    slice_checksums: Option<&[SliceChecksum]>,
) -> Option<StrictStreamOutcome> {
    let desc = par2.file_description(file_id)?;
    let actual_len = access.file_length(file_id)?;
    let slice_size = par2.slice_size;
    // `fused_chunk_bytes` is `None` for a zero or oversized slice size, so a
    // fused pass always has a positive, slice-aligned chunk.
    let fused = slice_checksums.zip(fused_chunk_bytes(slice_size));
    let chunk_bytes = fused.map_or(VERIFY_FULL_HASH_CHUNK_BYTES, |(_, chunk)| chunk);

    let mut quick_state = checksum::FileHashState::new();
    let mut full_state = None;
    let mut buf = vec![0u8; chunk_bytes];
    let mut total_read = 0u64;
    let mut reader = access.open_sequential_reader(file_id).ok()?;

    while total_read < actual_len {
        let want = (actual_len - total_read).min(chunk_bytes as u64) as usize;
        let read_len = match reader.as_mut() {
            // Chunks are filled exactly, not by a single `read`, so the chunk
            // boundary stays slice-aligned for the CRC32 ride-along.
            Some(reader) => {
                read_from_sequential_reader(&mut **reader, &mut buf[..want], want).ok()?
            }
            None => access
                .read_file_range_into(file_id, total_read, &mut buf[..want])
                .ok()?,
        };
        if read_len == 0 {
            break;
        }
        let data = &buf[..read_len];
        update_quick_and_full_hash_states(&mut quick_state, &mut full_state, data);
        if let Some((checksums, _)) = fused
            && chunk_proves_slice_damage(data, total_read, slice_size, actual_len, checksums)
        {
            return Some(StrictStreamOutcome::SliceCrcMismatch);
        }
        total_read += read_len as u64;
        if read_len < want {
            break;
        }
    }

    // A file that grew past its reported length is not the described file. The
    // unfused pass caught that by reading to EOF; the fused pass stops at
    // `actual_len`, so it probes for a trailing byte instead.
    let grew = match reader.as_mut() {
        Some(reader) => {
            let mut probe = [0u8; 1];
            read_from_sequential_reader(&mut **reader, &mut probe, 1).ok()? != 0
        }
        None => false,
    };
    if total_read != actual_len || grew {
        return Some(StrictStreamOutcome::Hashes {
            quick_ok: false,
            full_ok: false,
        });
    }

    let quick_hash = quick_state.finalize();
    let full_hash = full_state.map_or(quick_hash, checksum::FileHashState::finalize);
    Some(StrictStreamOutcome::Hashes {
        quick_ok: quick_hash == desc.hash_16k,
        full_ok: actual_len == desc.length && full_hash == desc.hash_full,
    })
}

/// True when some slice wholly contained in this slice-aligned chunk has a
/// CRC32 that disagrees with its IFSC entry.
///
/// Only a window that is either a full slice or the file's final (zero-padded)
/// slice is judged; a short window anywhere else is the product of a short
/// read, and padding it would manufacture a mismatch. Padding matches
/// [`check_slice_span`] and [`verify_slices`] exactly, so a slice this rejects
/// is one they reject too.
fn chunk_proves_slice_damage(
    data: &[u8],
    chunk_offset: u64,
    slice_size: u64,
    file_len: u64,
    checksums: &[SliceChecksum],
) -> bool {
    debug_assert!(chunk_offset.is_multiple_of(slice_size));
    let slice = slice_size as usize;
    let first_slice = (chunk_offset / slice_size) as usize;
    for (index, window) in data.chunks(slice).enumerate() {
        let Some(expected) = checksums.get(first_slice + index) else {
            return false;
        };
        let window_end = chunk_offset + (index as u64) * slice_size + window.len() as u64;
        if window.len() != slice && window_end != file_len {
            return false;
        }
        if checksum::crc32_padded(window, slice_size) != expected.crc32 {
            return true;
        }
    }
    false
}

/// Per-slice CRC32 + MD5 verdicts accumulated over one sequential stream of a
/// file, chunk by chunk.
///
/// Slices wholly inside a chunk are hashed in SIMD lanes; a slice that
/// straddles a chunk boundary (only possible when a slice is larger than the
/// chunk) is carried across in a streaming [`checksum::SliceChecksumState`].
/// Either way a slice is judged on exactly the bytes, and with exactly the
/// zero padding, that [`verify_slices`] judges it on, so the vector this
/// produces is the vector `verify_slices` would.
struct SliceVerdictStream<'a> {
    checksums: &'a [SliceChecksum],
    slice_size: u64,
    file_len: u64,
    /// Bytes fed so far; the next `feed` must start here.
    fed: u64,
    valid: Vec<bool>,
    partial: Option<checksum::SliceChecksumState>,
    any_invalid: bool,
}

impl<'a> SliceVerdictStream<'a> {
    fn new(checksums: &'a [SliceChecksum], slice_size: u64, file_len: u64) -> Self {
        Self {
            checksums,
            slice_size,
            file_len,
            fed: 0,
            valid: Vec::with_capacity(checksums.len()),
            partial: None,
            any_invalid: false,
        }
    }

    fn push(&mut self, crc32: u32, md5: [u8; 16]) {
        let ok = self
            .checksums
            .get(self.valid.len())
            .is_some_and(|expected| expected.crc32 == crc32 && expected.md5 == md5);
        self.any_invalid |= !ok;
        self.valid.push(ok);
    }

    fn feed(&mut self, mut data: &[u8]) {
        let kernel_lanes = md5_simd::max_lanes().min(VERIFY_SIMD_MAX_LANES);
        while !data.is_empty() && self.fed < self.file_len {
            let slice_start = (self.fed / self.slice_size) * self.slice_size;
            let slice_end = (slice_start + self.slice_size).min(self.file_len);
            let need = (slice_end - self.fed) as usize;
            if self.partial.is_none() && self.fed == slice_start && data.len() >= need {
                // A run of whole slices: hash it lane batch by lane batch.
                let mut inputs: [&[u8]; VERIFY_SIMD_MAX_LANES] = [&[]; VERIFY_SIMD_MAX_LANES];
                let mut lanes = 0usize;
                let mut cursor = self.fed;
                let mut taken = 0usize;
                while lanes < kernel_lanes && cursor < self.file_len {
                    let end = (cursor + self.slice_size).min(self.file_len);
                    let len = (end - cursor) as usize;
                    if taken + len > data.len() {
                        break;
                    }
                    inputs[lanes] = &data[taken..taken + len];
                    lanes += 1;
                    taken += len;
                    cursor = end;
                }
                let slice_size = self.slice_size;
                slice_checksum_batch(&inputs[..lanes], slice_size, |_, crc32, md5| {
                    self.push(crc32, md5)
                });
                self.fed = cursor;
                data = &data[taken..];
                continue;
            }
            let take = need.min(data.len());
            let state = self
                .partial
                .get_or_insert_with(checksum::SliceChecksumState::new);
            state.update(&data[..take]);
            self.fed += take as u64;
            data = &data[take..];
            if take == need {
                let state = self.partial.take().expect("slice in progress");
                let (crc32, md5) = state.finalize(Some(self.slice_size));
                self.push(crc32, md5);
            }
        }
    }

    /// The verdict vector, or `None` when the stream did not cover every
    /// slice (a short read), in which case it says nothing reliable.
    fn finish(self) -> Option<Vec<bool>> {
        (self.partial.is_none() && self.valid.len() == self.checksums.len()).then_some(self.valid)
    }
}

/// The (CRC-32, MD5) of each of up to [`md5_simd::max_lanes`] slices, each
/// zero-padded to `slice_size`, handed to `emit` with its position. A lone
/// slice gains nothing from the lane kernel, which runs it at a fraction of
/// the scalar rate, so it takes the single-stream state; a batch of two or
/// more is one [`md5_simd::md5_multi_into`] call, with CRC-32 from
/// `crc-turbo`.
fn slice_checksum_batch(
    inputs: &[&[u8]],
    slice_size: u64,
    mut emit: impl FnMut(usize, u32, [u8; 16]),
) {
    if let [input] = inputs {
        let mut state = checksum::SliceChecksumState::new();
        state.update(input);
        let (crc32, md5) = state.finalize(Some(slice_size));
        emit(0, crc32, md5);
        return;
    }
    let mut md5s = [[0u8; 16]; VERIFY_SIMD_MAX_LANES];
    let md5s = &mut md5s[..inputs.len()];
    md5_simd::md5_multi_into(inputs, Some(slice_size), md5s);
    #[cfg(test)]
    MULTI_BATCHES.with(|count| count.set(count.get() + 1));
    for (lane, (input, md5)) in inputs.iter().zip(md5s.iter()).enumerate() {
        emit(lane, checksum::crc32_padded(input, slice_size), *md5);
    }
}

#[cfg(test)]
std::thread_local! {
    /// Lane batches [`slice_checksum_batch`] handed to the multi-buffer MD5.
    static MULTI_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Check a batch of slices against their IFSC checksums.
///
/// `slices[i]` holds the bytes of a slice whose checksums are `expected[i]`;
/// the slices need not be adjacent or of one file. A slice shorter than
/// `slice_size` (a file's last slice) is zero-padded to it, as PAR2 requires,
/// without the padding being materialized. Returns one verdict per slice; a
/// slice longer than `slice_size` does not match.
///
/// Slices are hashed [`md5_simd::max_lanes`] at a time with the multi-buffer
/// MD5, and CRC-32 comes from `crc-turbo`. A batch of one, and the last
/// slice of a batch that leaves one over, take the single-stream MD5, which
/// is faster for a lone slice. Results equal those of
/// [`SliceChecksumState`](checksum::SliceChecksumState) for every slice.
///
/// # Panics
///
/// Panics when `slices` and `expected` differ in length.
pub fn check_slices(slices: &[&[u8]], expected: &[SliceChecksum], slice_size: u64) -> Vec<bool> {
    let mut out = vec![false; slices.len()];
    check_slices_into(slices, expected, slice_size, &mut out);
    out
}

/// [`check_slices`] writing into a caller-owned slice.
///
/// # Panics
///
/// Panics when `slices`, `expected` and `out` are not all the same length.
pub fn check_slices_into(
    slices: &[&[u8]],
    expected: &[SliceChecksum],
    slice_size: u64,
    out: &mut [bool],
) {
    assert_eq!(slices.len(), expected.len(), "one checksum per slice");
    assert_eq!(slices.len(), out.len(), "one verdict slot per slice");
    let lanes = md5_simd::max_lanes().clamp(1, VERIFY_SIMD_MAX_LANES);
    for ((batch, expected), out) in slices
        .chunks(lanes)
        .zip(expected.chunks(lanes))
        .zip(out.chunks_mut(lanes))
    {
        slice_checksum_batch(batch, slice_size, |lane, crc32, md5| {
            out[lane] = batch[lane].len() as u64 <= slice_size
                && expected[lane].crc32 == crc32
                && expected[lane].md5 == md5;
        });
    }
}

/// Incremental check of one file against the set's checksums, for callers
/// that read the file's bytes themselves and feed them in order.
///
/// Feed the file in pieces of any size, a piece may span slice boundaries.
/// Each slice is judged as soon as its last byte arrives, and the first
/// 16 KiB and the whole file at [`finish`](Self::finish). The caller never
/// says which hash to use, and the verdicts mean the same either way.
///
/// When the set was loaded with a BLAKE3 extension index that authenticated
/// against its packets (feature `blake3`), and the index still describes
/// this file, the file is checked against the index's digests, each byte
/// hashed once, with the trust checks of the default path verification: an
/// index whose full-file digest contradicts its slice digests is not used,
/// and a slice that fails its digest is checked against its IFSC CRC32 and
/// MD5 until four such slices fail both. When the IFSC accepts a slice the
/// index rejected, the slice counts as valid and every later slice is
/// judged by its IFSC entry alone. Slices judged before that keep the
/// index's verdict, and the whole-file verdict then follows from the slice
/// verdicts, since the bytes are not fed again.
///
/// Otherwise each slice's CRC32 and MD5 are judged against its IFSC entry
/// (the last slice zero-padded to the slice size), and the 16 KiB and
/// whole-file MD5 against the File Description. One pass covers both: where
/// the native MD5 backend is built and the slice size is a multiple of 64
/// bytes, the slice and file MD5 chains run together through the paired
/// kernel; otherwise whole slices within a piece are hashed in multi-buffer
/// lanes beside a single-stream file chain. Once a slice fails, the file
/// cannot match, so the file chain stops and only the slice checks
/// continue.
pub struct FileChecksumStream<'a> {
    length: u64,
    hash_16k: [u8; 16],
    hash_full: [u8; 16],
    fed: u64,
    inner: ChecksumStreamInner<'a>,
    /// What [`Self::set_pool_hashing`] was last given.
    pool_hash: bool,
}

enum ChecksumStreamInner<'a> {
    Paired(StitchedVerdictStream<'a>),
    Lanes {
        slices: SliceVerdictStream<'a>,
        quick: checksum::FileHashState,
        full: Option<checksum::FileHashState>,
    },
    #[cfg(feature = "blake3")]
    Indexed(Box<crate::blake3_extension::IndexedFileStream<'a>>),
}

/// Outcome of [`FileChecksumStream::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChecksumVerdict {
    /// One verdict per described slice; a slice not fed in full is `false`.
    pub valid_slices: Vec<bool>,
    /// The first 16 KiB (the whole file when shorter) were fed and match
    /// the set's 16 KiB digest.
    pub prefix_matches: bool,
    /// Exactly the described length was fed and the file matches the set's
    /// full-file digest.
    pub full_matches: bool,
    /// Exactly the described length was fed, every slice is valid, and the
    /// first 16 KiB and the whole file match.
    pub complete: bool,
}

impl<'a> FileChecksumStream<'a> {
    /// A stream for file `id` of `set`. `None` when the set has no
    /// description of the file, its slice size is zero, or the file is not
    /// empty and its IFSC entries are missing or not one per slice.
    pub fn new(set: &'a Par2FileSet, id: &FileId) -> Option<Self> {
        let desc = set.file_description(id)?;
        let slice_size = set.slice_size;
        if slice_size == 0 {
            return None;
        }
        let count = desc.length.div_ceil(slice_size);
        let checksums: &'a [SliceChecksum] = match set.file_checksums(id) {
            Some(checksums) => checksums,
            None if count == 0 => &[],
            None => return None,
        };
        if checksums.len() as u64 != count {
            return None;
        }
        let standard = || {
            if checksum::paired_slice_md5(slice_size) {
                ChecksumStreamInner::Paired(StitchedVerdictStream::new(
                    checksums,
                    slice_size,
                    desc.length,
                ))
            } else {
                ChecksumStreamInner::Lanes {
                    slices: SliceVerdictStream::new(checksums, slice_size, desc.length),
                    quick: checksum::FileHashState::new(),
                    full: None,
                }
            }
        };
        #[cfg(feature = "blake3")]
        let inner = crate::blake3_extension::IndexedFileStream::new(set, id, checksums)
            .map_or_else(standard, |stream| {
                ChecksumStreamInner::Indexed(Box::new(stream))
            });
        #[cfg(not(feature = "blake3"))]
        let inner = standard();
        Some(Self {
            length: desc.length,
            hash_16k: desc.hash_16k,
            hash_full: desc.hash_full,
            fed: 0,
            inner,
            pool_hash: false,
        })
    }

    /// Let [`Self::update`] hash on the Rayon pool the calling thread is in,
    /// where the hash allows it. Off by default.
    ///
    /// Only a file checked against a BLAKE3 index (see the type's
    /// documentation) uses it: a piece of at least
    /// [`POOL_HASH_BYTES`](crate::POOL_HASH_BYTES) per pool thread is split
    /// across the pool, whole slices side by side, and anything smaller
    /// stays on the calling thread. Hashing forks onto whatever pool `update`
    /// is called from, or Rayon's global pool when it is called from no
    /// pool, so turn this on only when every `update` call is made from
    /// inside the pool that should do the work. Every fork wakes the pool's
    /// idle workers, so the CPU a split costs grows with the pool's width.
    /// An MD5 chain takes its blocks one after another and cannot be split,
    /// so a file checked by MD5 hashes on the calling thread either way.
    /// Verdicts are the same either way.
    pub fn set_pool_hashing(&mut self, enabled: bool) {
        self.pool_hash = enabled;
        #[cfg(feature = "blake3")]
        if let ChecksumStreamInner::Indexed(stream) = &mut self.inner {
            stream.set_pool_hashing(enabled);
        }
    }

    /// Whether [`Self::set_pool_hashing`] is on.
    #[must_use]
    pub fn pool_hashing(&self) -> bool {
        self.pool_hash
    }

    /// Hash the next bytes of the file. Bytes past the described length are
    /// counted but not hashed, and fail the whole-file verdict.
    pub fn update(&mut self, bytes: &[u8]) {
        let inside = self.length.saturating_sub(self.fed).min(bytes.len() as u64) as usize;
        self.fed += bytes.len() as u64;
        let bytes = &bytes[..inside];
        if bytes.is_empty() {
            return;
        }
        match &mut self.inner {
            ChecksumStreamInner::Paired(stream) => stream.feed(bytes),
            ChecksumStreamInner::Lanes {
                slices,
                quick,
                full,
            } => {
                if !slices.any_invalid {
                    update_quick_and_full_hash_states(quick, full, bytes);
                }
                slices.feed(bytes);
            }
            #[cfg(feature = "blake3")]
            ChecksumStreamInner::Indexed(stream) => stream.update(bytes),
        }
    }

    /// Bytes fed so far, including any past the described length.
    pub fn bytes_fed(&self) -> u64 {
        self.fed
    }

    /// Verdicts of the slices completed so far, in file order.
    pub fn slice_verdicts(&self) -> &[bool] {
        match &self.inner {
            ChecksumStreamInner::Paired(stream) => &stream.slices.valid,
            ChecksumStreamInner::Lanes { slices, .. } => &slices.valid,
            #[cfg(feature = "blake3")]
            ChecksumStreamInner::Indexed(stream) => stream.slice_verdicts(),
        }
    }

    /// The verdicts once every byte has been fed.
    pub fn finish(self) -> FileChecksumVerdict {
        let quick_end = (QUICK_CHECK_16K_BYTES as u64).min(self.length);
        let exact = self.fed == self.length;
        let (slices, hash_16k, hash_full) = match self.inner {
            ChecksumStreamInner::Paired(stream) => {
                let ran = !stream.slices.any_invalid && exact;
                let full = ran.then(|| stream.file.clone().finalize());
                // A file that ends inside the first 16 KiB has no snapshot:
                // its 16 KiB hash is its whole hash.
                let whole = self.fed >= quick_end && !stream.slices.any_invalid;
                let quick = stream
                    .quick
                    .or_else(|| whole.then(|| stream.file.finalize()));
                (stream.slices, quick, full)
            }
            ChecksumStreamInner::Lanes {
                slices,
                quick,
                full,
            } => {
                let ran = !slices.any_invalid && exact;
                let quick_hash = (quick.bytes_fed() >= quick_end).then(|| quick.clone().finalize());
                let full_hash =
                    ran.then(|| full.map_or_else(|| quick.finalize(), |full| full.finalize()));
                (slices, quick_hash, full_hash)
            }
            #[cfg(feature = "blake3")]
            ChecksumStreamInner::Indexed(stream) => {
                let (valid_slices, prefix_matches, full_matches) = (*stream).finish(exact);
                let complete = exact
                    && valid_slices.iter().all(|&valid| valid)
                    && prefix_matches
                    && full_matches;
                return FileChecksumVerdict {
                    valid_slices,
                    prefix_matches,
                    full_matches,
                    complete,
                };
            }
        };
        let count = slices.checksums.len();
        let mut valid_slices = slices.valid;
        valid_slices.resize(count, false);
        let prefix_matches = hash_16k == Some(self.hash_16k);
        let full_matches = hash_full == Some(self.hash_full);
        let complete =
            exact && valid_slices.iter().all(|&valid| valid) && prefix_matches && full_matches;
        FileChecksumVerdict {
            valid_slices,
            prefix_matches,
            full_matches,
            complete,
        }
    }
}

/// Incremental check of one recovery block, for callers that read recovery
/// packets themselves and feed the payload in order.
///
/// Built from the packet's exponent and the packet hash its header carries;
/// feed the payload (the bytes after the header and the 4-byte exponent) in
/// pieces of any size, then ask [`matches`](Self::matches). The caller never
/// says which hash to use.
///
/// When the set was loaded with a BLAKE3 extension index that authenticated
/// against its packets (feature `blake3`), the block is checked against the
/// index's digest for that exponent, which covers the set ID, the packet
/// type, the exponent and the payload. As in the BLAKE3 path verification,
/// a block the index has no digest for, or whose header names another
/// packet hash than the index records, is not the block the index describes
/// and does not match. Otherwise the block is checked against its packet
/// hash: the MD5 of the set ID, the packet type, the exponent and the
/// payload.
pub struct RecoveryBlockCheck {
    inner: RecoveryCheckInner,
    fed: u64,
    size: u64,
}

enum RecoveryCheckInner {
    Md5 {
        state: checksum::FileHashState,
        expected: [u8; 16],
    },
    #[cfg(feature = "blake3")]
    Indexed(Box<crate::Blake3RecoveryCheck>),
    #[cfg(feature = "blake3")]
    Uncovered,
}

impl RecoveryBlockCheck {
    /// A check of recovery block `exponent` of `set`, whose packet header
    /// carries `packet_hash`.
    pub fn new(set: &Par2FileSet, exponent: u32, packet_hash: [u8; 16]) -> Self {
        #[cfg(feature = "blake3")]
        if let Some(index) = set.blake3_index_for_rows() {
            let inner = match index.recovery_packet_hash(exponent) {
                Some(recorded) if recorded == packet_hash => index
                    .recovery_check(exponent)
                    .map_or(RecoveryCheckInner::Uncovered, |check| {
                        RecoveryCheckInner::Indexed(Box::new(check))
                    }),
                _ => RecoveryCheckInner::Uncovered,
            };
            return Self {
                inner,
                fed: 0,
                size: set.slice_size,
            };
        }
        let mut state = checksum::FileHashState::new();
        state.update(set.recovery_set_id.as_bytes());
        state.update(crate::packet::header::TYPE_RECOVERY);
        state.update(&exponent.to_le_bytes());
        Self {
            inner: RecoveryCheckInner::Md5 {
                state,
                expected: packet_hash,
            },
            fed: 0,
            size: set.slice_size,
        }
    }

    /// Feed the next payload bytes.
    pub fn update(&mut self, payload: &[u8]) {
        self.fed += payload.len() as u64;
        match &mut self.inner {
            RecoveryCheckInner::Md5 { state, .. } => state.update(payload),
            #[cfg(feature = "blake3")]
            RecoveryCheckInner::Indexed(check) => check.update(payload),
            #[cfg(feature = "blake3")]
            RecoveryCheckInner::Uncovered => {}
        }
    }

    /// Payload bytes fed so far.
    pub fn bytes_fed(&self) -> u64 {
        self.fed
    }

    /// Whether exactly one slice of payload was fed and the block matches.
    pub fn matches(self) -> bool {
        if self.fed != self.size {
            return false;
        }
        match self.inner {
            RecoveryCheckInner::Md5 { state, expected } => state.finalize() == expected,
            #[cfg(feature = "blake3")]
            RecoveryCheckInner::Indexed(check) => check.matches(),
            #[cfg(feature = "blake3")]
            RecoveryCheckInner::Uncovered => false,
        }
    }
}

/// ParPar's stitched file/slice dependency chains, without a second worker
/// or a second read. A block reset changes only the slice state. The 16 KiB
/// prefix is a snapshot of the file chain, not a third hashing pass.
struct StitchedVerdictStream<'a> {
    slices: SliceVerdictStream<'a>,
    file: checksum::FileHashState,
    quick: Option<[u8; 16]>,
}

impl<'a> StitchedVerdictStream<'a> {
    fn new(checksums: &'a [SliceChecksum], slice_size: u64, file_len: u64) -> Self {
        Self {
            slices: SliceVerdictStream::new(checksums, slice_size, file_len),
            file: checksum::FileHashState::new(),
            quick: None,
        }
    }

    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() && self.slices.fed < self.slices.file_len {
            if self.slices.any_invalid {
                // The file chain can no longer establish completeness. Keep
                // the existing SIMD slice batches for the remaining bytes.
                self.slices.feed(data);
                return;
            }
            let end = ((self.slices.fed / self.slices.slice_size + 1) * self.slices.slice_size)
                .min(self.slices.file_len);
            let quick_end = (QUICK_CHECK_16K_BYTES as u64).min(self.slices.file_len);
            let mut take = (end - self.slices.fed).min(data.len() as u64) as usize;
            if self.slices.fed < quick_end {
                take = take.min((quick_end - self.slices.fed) as usize);
            }
            let part = self
                .slices
                .partial
                .get_or_insert_with(checksum::SliceChecksumState::new);
            let fed: std::result::Result<(), std::convert::Infallible> =
                part.update_with_file_hash(&mut self.file, &data[..take], |_, _| Ok(()));
            let Ok(()) = fed;
            self.slices.fed += take as u64;
            data = &data[take..];
            if self.slices.fed == quick_end && self.quick.is_none() {
                self.quick = Some(self.file.clone().finalize());
            }
            if self.slices.fed == end {
                let part = self.slices.partial.take().expect("slice in progress");
                let (crc, md5) = part.finalize(Some(self.slices.slice_size));
                self.slices.push(crc, md5);
            }
        }
    }
}

/// Chunk size for the single-read pass: the largest whole number of slices
/// that fits the slice-check batch budget ([`VERIFY_SIMD_BATCH_MEMORY_BYTES`]),
/// so each chunk carries enough slices to fill the MD5 lanes and the
/// per-chunk hand-off to the second worker is amortised over megabytes. A
/// slice larger than the budget is streamed across budget-sized chunks. The
/// buffer is the same size the two-pass path's second pass stages, and the
/// single-read pass never runs that second pass, so peak memory for a damaged
/// file does not grow.
/// Read buffers of the strict single-read pass, kept while a parallel
/// verification run is in flight so each file reuses one instead of faulting
/// in a fresh multi-MiB allocation; the allocator returns a released buffer
/// of that size to the kernel, and the next file pays a page fault per 4 KiB
/// again. The pool holds at most one buffer per file being read at once and
/// is emptied when the last run in flight ends.
struct ReadBufferPool {
    runs: usize,
    free: Vec<Vec<u8>>,
}

static READ_BUFFERS: std::sync::Mutex<ReadBufferPool> = std::sync::Mutex::new(ReadBufferPool {
    runs: 0,
    free: Vec::new(),
});

fn read_buffers() -> std::sync::MutexGuard<'static, ReadBufferPool> {
    READ_BUFFERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keeps released read buffers pooled for as long as it lives.
struct ReadBufferRun;

impl ReadBufferRun {
    fn begin() -> Self {
        read_buffers().runs += 1;
        Self
    }
}

impl Drop for ReadBufferRun {
    fn drop(&mut self) {
        let free = {
            let mut pool = read_buffers();
            pool.runs -= 1;
            if pool.runs == 0 {
                std::mem::take(&mut pool.free)
            } else {
                Vec::new()
            }
        };
        drop(free);
    }
}

/// A read buffer of exactly the requested length, taken from the pool when
/// a run is in flight and returned to it on drop. Its contents are
/// unspecified: callers read into it before looking at it.
struct PooledReadBuffer(Vec<u8>);

impl PooledReadBuffer {
    fn take(len: usize) -> Self {
        let pooled = read_buffers().free.pop();
        let mut buf = pooled.unwrap_or_default();
        buf.resize(len, 0);
        Self(buf)
    }
}

impl std::ops::Deref for PooledReadBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for PooledReadBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for PooledReadBuffer {
    fn drop(&mut self) {
        let mut pool = read_buffers();
        if pool.runs > 0 {
            pool.free.push(std::mem::take(&mut self.0));
        }
    }
}

fn single_read_chunk_bytes(slice_size: u64) -> usize {
    match usize::try_from(slice_size) {
        Ok(slice) if slice > 0 && slice <= VERIFY_SIMD_BATCH_MEMORY_BYTES => {
            (VERIFY_SIMD_BATCH_MEMORY_BYTES / slice) * slice
        }
        _ => VERIFY_SIMD_BATCH_MEMORY_BYTES,
    }
}

/// What the single-read strict pass learned about a file.
struct SingleReadOutcome {
    /// The 16 KiB prefix and whole-file MD5 both matched. Only then is the
    /// file complete, exactly as on the two-pass path.
    complete: bool,
    /// Per-slice verdicts identical to [`verify_slices`], or `None` when the
    /// pass could not cover the file (an I/O error or a short read) and the
    /// caller must fall back to the second pass.
    valid_slices: Option<Vec<bool>>,
}

/// The strict pipeline's first pass with the per-slice verdicts computed in
/// the same read ([`VerifyOptions::single_read`]).
///
/// On native MD5 targets, when verification has only one worker available,
/// the file and slice dependency chains are stitched round by round. An
/// available per-chunk join keeps the existing parallel pipeline so stitching
/// does not serialize independent work. After damage, either path uses the
/// existing SIMD slice batches.
/// Every chunk feeds two independent computations: the serial 16 KiB and
/// whole-file MD5 chain, and the per-slice CRC32 + MD5 checks, which hash in
/// SIMD lanes. Where rayon has a second worker the two run side by side on
/// each chunk, so the slice checks stay off the chain's critical path. The
/// pass always reads to the end — a damaged file is read once instead of up
/// to its first bad slice and then again in full. Once a slice has failed the
/// file cannot be complete, so the chain is abandoned from the next chunk on,
/// and the rest of a damaged file pays only for the slice checks.
///
/// `may_join` says whether the side-by-side join may open: see
/// [`single_read_may_join`]. Without it both computations run on the calling
/// thread, one after the other, over the same chunk.
fn stream_strict_single_read(
    par2: &Par2FileSet,
    file_id: &FileId,
    access: &dyn FileAccess,
    checksums: &[SliceChecksum],
    may_join: bool,
) -> SingleReadOutcome {
    let failed = SingleReadOutcome {
        complete: false,
        valid_slices: None,
    };
    let Some(desc) = par2.file_description(file_id) else {
        return failed;
    };
    let Some(actual_len) = access.file_length(file_id) else {
        return failed;
    };
    let slice_size = par2.slice_size;
    if slice_size == 0 {
        return failed;
    }
    let chunk_bytes = single_read_chunk_bytes(slice_size);
    let side_by_side = may_join
        && reedsolomon_rs::threading::parallel_enabled()
        && rayon::current_num_threads() > 1;

    let mut quick_state = checksum::FileHashState::new();
    let mut full_state = None;
    let mut slices = SliceVerdictStream::new(checksums, slice_size, actual_len);
    // Stitching saves CPU when the two chains would otherwise run serially.
    // Preserve the permitted parallel join for a lone file with spare workers:
    // the native A72 measurements show lower latency from that existing path.
    let use_stitched = cfg!(par2_md5_asm) && !side_by_side;
    #[cfg(par2_bench_diagnostics)]
    let use_stitched = cfg!(par2_md5_asm)
        && match std::env::var("RARPAR_BENCH_STITCHED").ok().as_deref() {
            Some("0") => false,
            Some("1") => true,
            _ => use_stitched,
        };
    #[cfg(par2_bench_diagnostics)]
    tracing::info!(
        file_id = %file_id,
        file_bytes = actual_len,
        chunk_bytes,
        side_by_side,
        use_stitched,
        "single-read hashing plan"
    );
    let mut stitched =
        use_stitched.then(|| StitchedVerdictStream::new(checksums, slice_size, actual_len));
    let mut buf = PooledReadBuffer::take(chunk_bytes);
    let mut total_read = 0u64;
    let Ok(mut reader) = access.open_sequential_reader(file_id) else {
        return failed;
    };

    while total_read < actual_len {
        let want = (actual_len - total_read).min(chunk_bytes as u64) as usize;
        let read = match reader.as_mut() {
            Some(reader) => read_from_sequential_reader(&mut **reader, &mut buf[..want], want),
            None => access.read_file_range_into(file_id, total_read, &mut buf[..want]),
        };
        let Ok(read_len) = read else {
            return failed;
        };
        if read_len == 0 {
            break;
        }
        let data = &buf[..read_len];
        if let Some(stitched) = &mut stitched {
            stitched.feed(data);
        } else if slices.any_invalid {
            slices.feed(data);
        } else if side_by_side {
            rayon::join(
                || update_quick_and_full_hash_states(&mut quick_state, &mut full_state, data),
                || slices.feed(data),
            );
        } else {
            update_quick_and_full_hash_states(&mut quick_state, &mut full_state, data);
            slices.feed(data);
        }
        total_read += read_len as u64;
        if read_len < want {
            break;
        }
    }

    if total_read != actual_len {
        return failed;
    }
    if let Some(stitched) = stitched {
        let abandoned = stitched.slices.any_invalid;
        let valid_slices = stitched.slices.finish();
        if abandoned {
            return SingleReadOutcome {
                complete: false,
                valid_slices,
            };
        }
        let grew = match reader.as_mut() {
            Some(reader) => {
                let mut probe = [0u8; 1];
                match read_from_sequential_reader(&mut **reader, &mut probe, 1) {
                    Ok(read) => read != 0,
                    Err(_) => return failed,
                }
            }
            None => false,
        };
        let full = stitched.file.finalize();
        return SingleReadOutcome {
            complete: !grew
                && actual_len == desc.length
                && stitched.quick.unwrap_or(full) == desc.hash_16k
                && full == desc.hash_full,
            valid_slices,
        };
    }
    let abandoned = slices.any_invalid;
    let valid_slices = slices.finish();
    if abandoned {
        return SingleReadOutcome {
            complete: false,
            valid_slices,
        };
    }
    // See `stream_strict_hashes`: the stream stops at `actual_len`, so a file
    // that grew past it is caught by probing for a trailing byte.
    let grew = match reader.as_mut() {
        Some(reader) => {
            let mut probe = [0u8; 1];
            match read_from_sequential_reader(&mut **reader, &mut probe, 1) {
                Ok(read) => read != 0,
                Err(_) => return failed,
            }
        }
        None => false,
    };
    let quick_hash = quick_state.finalize();
    let full_hash = full_state.map_or(quick_hash, checksum::FileHashState::finalize);
    SingleReadOutcome {
        complete: !grew
            && quick_hash == desc.hash_16k
            && actual_len == desc.length
            && full_hash == desc.hash_full,
        valid_slices,
    }
}

/// Whether [`stream_strict_single_read`] may join its two per-chunk
/// computations on rayon.
///
/// Parallelism runs on one axis at a time (see
/// [`verify_repaired_file_ids_parallel`]): a per-chunk join inside the
/// file-parallel `par_iter` of [`verify_selected_file_ids_parallel_with_options`]
/// would let a worker blocked on it steal other files' verification frames
/// onto its stack. So the join opens only when the caller has said there is
/// no other axis in flight (`span_access` present: a lone file), or when the
/// verify loop is not running on a rayon worker at all, so nothing it blocks
/// on can be stolen onto its stack.
fn single_read_may_join(span_access_present: bool) -> bool {
    span_access_present || rayon::current_thread_index().is_none()
}

fn verify_full_hash_streaming(
    expected_hash: [u8; 16],
    actual_len: u64,
    file_id: &FileId,
    access: &dyn FileAccess,
) -> Option<bool> {
    let mut state = checksum::FileHashState::new();
    let mut buf = vec![0u8; VERIFY_FULL_HASH_CHUNK_BYTES];

    if let Some(mut reader) = access.open_sequential_reader(file_id).ok()? {
        let mut total_read = 0u64;
        loop {
            let read_len = reader.read(&mut buf).ok()?;
            if read_len == 0 {
                break;
            }
            state.update(&buf[..read_len]);
            total_read += read_len as u64;
        }
        if total_read != actual_len {
            return Some(false);
        }
    } else {
        let mut offset = 0u64;
        while offset < actual_len {
            let chunk_len = (actual_len - offset).min(buf.len() as u64) as usize;
            let read_len = access
                .read_file_range_into(file_id, offset, &mut buf[..chunk_len])
                .ok()?;
            if read_len == 0 {
                return Some(false);
            }
            state.update(&buf[..read_len]);
            offset += read_len as u64;
        }
    }

    Some(state.finalize() == expected_hash)
}

fn update_quick_and_full_hash_states(
    quick_state: &mut checksum::FileHashState,
    full_state: &mut Option<checksum::FileHashState>,
    data: &[u8],
) {
    if data.is_empty() {
        return;
    }
    if let Some(full_state) = full_state.as_mut() {
        full_state.update(data);
        return;
    }

    let quick_remaining = QUICK_CHECK_16K_BYTES.saturating_sub(quick_state.bytes_fed() as usize);
    if data.len() <= quick_remaining {
        quick_state.update(data);
        return;
    }

    quick_state.update(&data[..quick_remaining]);
    let mut cloned = quick_state.clone();
    cloned.update(&data[quick_remaining..]);
    *full_state = Some(cloned);
}

/// Perform slice-level verification of a single file.
///
/// Returns a vector of booleans, one per slice: true = valid, false = damaged.
pub fn verify_slices(
    par2: &Par2FileSet,
    file_id: &FileId,
    access: &dyn FileAccess,
) -> Option<Vec<bool>> {
    let desc = par2.file_description(file_id)?;
    let checksums = par2.file_checksums(file_id)?;
    let slice_size = par2.slice_size;
    let expected_slices = bounded_slice_count(par2, desc.length)?;
    if checksums.len() != expected_slices {
        return Some(vec![false; expected_slices]);
    }

    if !access.file_exists(file_id) {
        return Some(vec![false; expected_slices]);
    }

    if let Some(results) =
        verify_slices_batched_md5(file_id, desc.length, checksums, slice_size, access).ok()?
    {
        return Some(results);
    }

    let mut results = vec![false; expected_slices];
    let mut buf = vec![0u8; VERIFY_SLICE_CHUNK_BYTES];

    for (i, result) in results.iter_mut().enumerate() {
        let offset = i as u64 * slice_size;
        let expected_data_len = desc.length.saturating_sub(offset).min(slice_size);
        let (actual, read_len) = checksum_file_slice_padded(
            file_id,
            offset,
            expected_data_len,
            slice_size,
            access,
            &mut buf,
        )
        .ok()?;
        // A slice the file ends before is damaged even when the bytes it lost
        // were zeros: the padded checksum would match, but the bytes are not
        // on disk for repair to read.
        *result = read_len == expected_data_len
            && actual.crc32 == checksums[i].crc32
            && actual.md5 == checksums[i].md5;
    }

    Some(results)
}

fn verify_slices_batched_md5(
    file_id: &FileId,
    file_len: u64,
    checksums: &[SliceChecksum],
    slice_size: u64,
    access: &dyn FileAccess,
) -> io::Result<Option<Vec<bool>>> {
    if checksums.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let Ok(slice_size_usize) = usize::try_from(slice_size) else {
        return Ok(None);
    };
    if slice_size_usize == 0 {
        return Ok(None);
    }

    // Lane count is the narrower of what the kernel offers and what the batch
    // memory budget affords, so a wide host is used fully without the staging
    // buffers growing past the budget.
    let max_lanes = (VERIFY_SIMD_BATCH_MEMORY_BYTES / slice_size_usize).min(md5_simd::max_lanes());
    debug_assert!(max_lanes <= VERIFY_SIMD_MAX_LANES);
    if max_lanes < 2 {
        return Ok(None);
    }

    let mut results = vec![false; checksums.len()];
    let mut buffers = (0..max_lanes)
        .map(|_| vec![0u8; slice_size_usize])
        .collect::<Vec<_>>();

    if let Some(mut reader) = access.open_sequential_reader(file_id)? {
        return verify_slices_batched_md5_from_reader(
            &mut *reader,
            file_len,
            checksums,
            slice_size,
            &mut buffers,
        )
        .map(Some);
    }

    let mut index = 0usize;

    while index < checksums.len() {
        let lanes = max_lanes.min(checksums.len() - index);
        let mut read_lens = Vec::with_capacity(lanes);
        // See `verify_slices`: a slice the file ends before is damaged.
        let mut read_complete = Vec::with_capacity(lanes);
        let mut crc32s = Vec::with_capacity(lanes);

        for (lane, buffer) in buffers.iter_mut().take(lanes).enumerate() {
            let slice_index = index + lane;
            let offset = slice_index as u64 * slice_size;
            let expected_data_len = file_len.saturating_sub(offset).min(slice_size);
            let read_len =
                read_file_slice_into(file_id, offset, expected_data_len, access, buffer)?;
            read_complete.push(read_len as u64 == expected_data_len);
            read_lens.push(read_len);
            crc32s.push(checksum::crc32_padded(&buffer[..read_len], slice_size));
        }
        if !read_complete.contains(&true) {
            // Past the end of the file: every lane stays damaged, unhashed.
            index += lanes;
            continue;
        }

        let inputs = buffers
            .iter()
            .take(lanes)
            .zip(read_lens.iter())
            .map(|(buffer, read_len)| &buffer[..*read_len])
            .collect::<Vec<_>>();
        let md5s = md5_simd::md5_multi(&inputs, Some(slice_size));

        for lane in 0..lanes {
            let expected = checksums[index + lane];
            results[index + lane] =
                read_complete[lane] && crc32s[lane] == expected.crc32 && md5s[lane] == expected.md5;
        }

        index += lanes;
    }

    Ok(Some(results))
}

fn verify_slices_batched_md5_from_reader(
    reader: &mut dyn Read,
    file_len: u64,
    checksums: &[SliceChecksum],
    slice_size: u64,
    buffers: &mut [Vec<u8>],
) -> io::Result<Vec<bool>> {
    let mut results = vec![false; checksums.len()];
    let max_lanes = buffers.len();
    let mut index = 0usize;

    while index < checksums.len() {
        let lanes = max_lanes.min(checksums.len() - index);
        let mut read_lens = Vec::with_capacity(lanes);
        // See `verify_slices`: a slice the file ends before is damaged.
        let mut read_complete = Vec::with_capacity(lanes);
        let mut crc32s = Vec::with_capacity(lanes);

        for (lane, buffer) in buffers.iter_mut().take(lanes).enumerate() {
            let slice_index = index + lane;
            let offset = slice_index as u64 * slice_size;
            let expected_data_len = file_len.saturating_sub(offset).min(slice_size) as usize;
            let read_len = read_from_sequential_reader(reader, buffer, expected_data_len)?;
            read_complete.push(read_len == expected_data_len);
            read_lens.push(read_len);
            crc32s.push(checksum::crc32_padded(&buffer[..read_len], slice_size));
        }
        if !read_complete.contains(&true) {
            // Past the end of the file: every lane stays damaged, unhashed.
            index += lanes;
            continue;
        }

        let inputs = buffers
            .iter()
            .take(lanes)
            .zip(read_lens.iter())
            .map(|(buffer, read_len)| &buffer[..*read_len])
            .collect::<Vec<_>>();
        let md5s = md5_simd::md5_multi(&inputs, Some(slice_size));

        for lane in 0..lanes {
            let expected = checksums[index + lane];
            results[index + lane] =
                read_complete[lane] && crc32s[lane] == expected.crc32 && md5s[lane] == expected.md5;
        }

        index += lanes;
    }

    Ok(results)
}

fn read_from_sequential_reader(
    reader: &mut dyn Read,
    dst: &mut [u8],
    expected_len: usize,
) -> io::Result<usize> {
    let expected_len = expected_len.min(dst.len());
    let mut read_len = 0usize;
    while read_len < expected_len {
        let n = reader.read(&mut dst[read_len..expected_len])?;
        if n == 0 {
            break;
        }
        read_len += n;
    }
    Ok(read_len)
}

fn read_file_slice_into(
    file_id: &FileId,
    offset: u64,
    expected_data_len: u64,
    access: &dyn FileAccess,
    dst: &mut [u8],
) -> io::Result<usize> {
    let mut consumed = 0u64;

    while consumed < expected_data_len {
        let start = consumed as usize;
        let remaining_capacity = dst.len().saturating_sub(start);
        if remaining_capacity == 0 {
            break;
        }
        let take = (expected_data_len - consumed).min(remaining_capacity as u64) as usize;
        let read_len = access.read_file_range_into(
            file_id,
            offset + consumed,
            &mut dst[start..start + take],
        )?;
        if read_len == 0 {
            break;
        }
        consumed += read_len as u64;
        if read_len < take {
            break;
        }
    }

    Ok(consumed as usize)
}

fn checksum_file_slice_padded(
    file_id: &FileId,
    offset: u64,
    expected_data_len: u64,
    slice_size: u64,
    access: &dyn FileAccess,
    buf: &mut [u8],
) -> io::Result<(SliceChecksum, u64)> {
    let mut state = checksum::SliceChecksumState::new();
    let mut consumed = 0u64;

    while consumed < expected_data_len {
        let take = (expected_data_len - consumed).min(buf.len() as u64) as usize;
        let read_len = access.read_file_range_into(file_id, offset + consumed, &mut buf[..take])?;
        if read_len == 0 {
            break;
        }
        state.update(&buf[..read_len]);
        consumed += read_len as u64;
    }

    // A slice the file ends before is damaged whatever its padded checksum, so
    // the missing bytes are not hashed as zeros.
    let pad_to = (consumed == expected_data_len).then_some(slice_size);
    let (crc32, md5) = state.finalize(pad_to);
    Ok((SliceChecksum { crc32, md5 }, consumed))
}

/// Verify file slices using pre-computed CRC32 values instead of reading from disk.
///
/// This is a CRC-only check (no MD5 verification). Useful when the download layer
/// has already computed CRC32s for each slice during decode, avoiding disk re-reads.
///
/// Returns a vector of booleans per slice (true = CRC matches), or `None` if the
/// file is not in the PAR2 set.
pub fn verify_slices_from_crcs(
    par2: &Par2FileSet,
    file_id: &FileId,
    slice_crcs: &[u32],
) -> Option<Vec<bool>> {
    let checksums = par2.file_checksums(file_id)?;

    let results: Vec<bool> = checksums
        .iter()
        .enumerate()
        .map(|(i, expected)| {
            slice_crcs
                .get(i)
                .map(|&crc| crc == expected.crc32)
                .unwrap_or(false)
        })
        .collect();

    Some(results)
}

/// Options controlling verification behavior.
// Verification learns new dials over time; a new one should not cost every
// consumer a major version. Build with `..Default::default()`.
#[non_exhaustive]
pub struct VerifyOptions {
    /// If set, verification will check this token and stop early if cancelled.
    pub cancel: Option<CancellationToken>,
    /// If set, called with progress updates after each file is verified.
    pub progress: Option<ProgressCallback>,
    /// Per-file slices the caller has already proven, keyed by [`FileId`].
    ///
    /// Each vector is one entry per slice of that file, in the set's slice
    /// order and of exactly the length the set's layout gives that file —
    /// the same shape as [`FileVerification::valid_slices`], so a caller can
    /// feed back what an earlier pass produced. `true` means "this slice is
    /// proven intact and need not be read"; `false` means "say nothing about
    /// it", which is what an entirely absent entry means for every slice.
    ///
    /// Verification then **reads only the unproven slices**, seeking over the
    /// byte ranges the proven ones cover, and reports a result shaped exactly
    /// as a full read would have: per-slice accounting is exact, and the file
    /// is `Complete` only when every one of its slices is accounted for by
    /// evidence or by a read that matched.
    ///
    /// # Trust contract
    ///
    /// This is caller-attested and is not re-derived. A wrong attestation
    /// produces a false `Complete` for the slices it covers — verification
    /// reads nothing that could contradict it. That is the same trust class
    /// as the crate's other evidence paths: what a caller vouches for, it
    /// vouches for. Attest only slices whose bytes you checksummed against
    /// this set's own per-slice checksums, on a file that is no longer being
    /// written.
    ///
    /// # When it is ignored
    ///
    /// Evidence applies only where a per-slice verdict can mean anything: the
    /// file must exist, its on-disk length must equal the description's, it
    /// must carry a complete IFSC checksum set, and it must be non-empty. A
    /// file failing any of those takes the pipeline it always took, evidence
    /// or no evidence — in particular, evidence about a **missing** file does
    /// not resurrect it, and evidence about a file whose length no longer
    /// matches is discarded rather than believed, because the offsets those
    /// verdicts were about are not the offsets in the file now on disk. A
    /// vector of the wrong length is ignored in full for the same reason.
    ///
    /// An entry that proves nothing (all `false`) is treated as absent, so an
    /// empty or all-`false` map leaves verification byte-for-byte what it was.
    pub proven_slices: HashMap<FileId, Vec<bool>>,
    /// Verify matching-length files against complete IFSC checksums at every slice size.
    /// Slices larger than 4 MiB are streamed through bounded worker buffers.
    ///
    /// Set to false for full verification, which also checks each file's
    /// whole-file and first-16-KiB digests. On the standard path these are the
    /// File Description's MD5 hashes, read from the file. In
    /// [`Blake3Verifier`](crate::Blake3Verifier) verification they are the
    /// index's full-file and 16 KiB BLAKE3 digests: the full-file digest must
    /// be the one the slice digests determine, and a file whose first 16 KiB
    /// match their slice digests must match the 16 KiB digest, or
    /// [`Par2Error::Blake3IndexInconsistent`](crate::Par2Error::Blake3IndexInconsistent)
    /// is returned. BLAKE3 verification checks every slice of every file either way and
    /// computes no MD5 for a slice that matches its digest.
    pub fast_verify: bool,
    /// Read a damaged file once on the strict path (default `true`).
    ///
    /// The strict pipeline streams each file through the 16 KiB and
    /// whole-file MD5 chain. With this set, the same pass also checks every
    /// slice's CRC32 and MD5, side by side with the chain, and reads to the
    /// end, so a damaged file's per-slice verdicts come out of that one read.
    /// With it clear, the pass checks only CRC32s, stops at the first bad
    /// slice, and a second pass re-reads the whole file for the verdicts.
    /// Verdicts are identical either way; the trade is that a clean file also
    /// pays for the per-slice MD5s, which mostly run on a second worker
    /// rather than lengthening the pass.
    pub single_read: bool,
    /// How verification reads one file. The crate never inspects the
    /// storage: the caller, which knows what the files sit on, picks the
    /// shape. The default is [`ReadStrategy::Positioned`] on every worker.
    pub read_strategy: ReadStrategy,
    /// Counts what the reads did, such as the advice
    /// [`ReadStrategy::Prefetch`] gives. Clones share the counters.
    pub read_diagnostics: ReadDiagnostics,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            cancel: None,
            progress: None,
            proven_slices: HashMap::new(),
            fast_verify: true,
            single_read: true,
            read_strategy: ReadStrategy::positioned(),
            read_diagnostics: ReadDiagnostics::default(),
        }
    }
}

impl VerifyOptions {
    /// The proven-slice evidence that applies to `file_id` under a layout of
    /// `slice_count` slices, or `None` when this call has nothing usable to
    /// say about that file.
    ///
    /// A vector of the wrong length describes a different layout than the one
    /// being verified, and there is no honest way to line the two up, so it is
    /// dropped whole rather than truncated or padded. A vector that proves
    /// nothing is dropped too, so that the no-evidence path is reached by
    /// exactly the same branch whether the caller passed no map, an empty map,
    /// or a map of all-`false` vectors.
    fn proven_slices_for(&self, file_id: &FileId, slice_count: usize) -> Option<&[bool]> {
        if slice_count == 0 {
            return None;
        }
        let proven = self.proven_slices.get(file_id)?;
        if proven.len() != slice_count {
            return None;
        }
        proven
            .iter()
            .any(|proven| *proven)
            .then_some(proven.as_slice())
    }
}

/// [`VerifyOptions::proven_slices_for`] for a caller that has not already
/// computed the file's slice count. Returns `None` for a file the set does not
/// describe or whose slice count exceeds the verifier's limits, which are the
/// same files evidence could not be applied to anyway.
fn proven_slices_for_file<'a>(
    par2: &Par2FileSet,
    options: &'a VerifyOptions,
    file_id: &FileId,
) -> Option<&'a [bool]> {
    let desc = par2.file_description(file_id)?;
    let slice_count = bounded_slice_count(par2, desc.length)?;
    options.proven_slices_for(file_id, slice_count)
}

/// Verify all files in a PAR2 set.
pub fn verify_all(par2: &Par2FileSet, access: &dyn FileAccess) -> VerificationResult {
    verify_all_with_options(par2, access, &VerifyOptions::default())
}

/// Verify only the selected PAR2 file IDs.
pub fn verify_selected_file_ids(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    file_ids: &[FileId],
) -> VerificationResult {
    verify_selected_file_ids_with_options(par2, access, file_ids, &VerifyOptions::default())
}

/// Verify all files in a PAR2 set with cancellation and progress support.
pub fn verify_all_with_options(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    options: &VerifyOptions,
) -> VerificationResult {
    verify_selected_file_ids_with_options(par2, access, &par2.recovery_file_ids, options)
}

/// Verify selected PAR2 file IDs with one rayon task per file. Each file
/// runs the serial single-file pipeline unchanged (no cancellation or
/// progress on this path), so results are identical to
/// [`verify_selected_file_ids`] with the set-level repairability assessed
/// once over the combined outcome.
pub fn verify_selected_file_ids_parallel(
    par2: &Par2FileSet,
    access: &(dyn FileAccess + Sync),
    file_ids: &[FileId],
) -> VerificationResult {
    verify_selected_file_ids_parallel_with_options(
        par2,
        access,
        file_ids,
        &VerifyOptions::default(),
    )
}

/// Like [`verify_selected_file_ids_parallel`] but honoring [`VerifyOptions`].
/// The options consulted on this path are `fast_verify` and `proven_slices`
/// (cancellation and progress are not surfaced here, as documented on the base
/// function). Per-slice evidence is applied first and reads only the slices it
/// does not already prove; it subsumes the fast arm for the files it covers,
/// because both prove completeness from the same IFSC entries. By default each
/// eligible file is proven complete from its IFSC slice checksums instead of a
/// full-file MD5 — span-parallel for a lone or dominant file and file-parallel for peers. Ineligible files
/// fall back to the serial pipeline. Strict mode checks the file description hashes.
pub fn verify_selected_file_ids_parallel_with_options(
    par2: &Par2FileSet,
    access: &(dyn FileAccess + Sync),
    file_ids: &[FileId],
    options: &VerifyOptions,
) -> VerificationResult {
    use rayon::prelude::*;
    let fast_verify = options.fast_verify;
    let _read_buffers = ReadBufferRun::begin();
    // When one file accounts for most of the data, verify it across spans
    // outside the file-parallel loop. This also covers a large survivor
    // alongside a smaller missing volume without nesting Rayon iterators.
    let dominant = if fast_verify && file_ids.len() > 1 {
        let sizes = file_ids
            .iter()
            .map(|id| par2.file_description(id).map_or(0, |desc| desc.length));
        let total: u128 = sizes.clone().map(u128::from).sum();
        sizes.enumerate().find_map(|(index, bytes)| {
            (bytes > VERIFY_SPAN_TARGET_BYTES as u64 && u128::from(bytes) * 2 > total)
                .then_some(index)
        })
    } else {
        None
    };
    let verify = |file_id: &FileId, span_parallel: bool| {
        // Per-slice evidence first: it subsumes the fast arm (both prove
        // from the same IFSC entries) and reads strictly less.
        if let Some(proven) = proven_slices_for_file(par2, options, file_id)
            && let Some(file) = verify_file_sliced_with_evidence(
                par2,
                access,
                file_id,
                span_parallel,
                Some(proven),
                Reads::of(options),
            )
        {
            return single_file_result(par2, file);
        }
        if fast_verify
            && let Some(file) =
                verify_file_sliced(par2, access, file_id, span_parallel, Reads::of(options))
        {
            return single_file_result(par2, file);
        }
        // A lone file has no other rayon axis in flight, so the strict
        // pipeline's damaged branch may fan out across this file's spans.
        // Otherwise identical to the `verify_selected_file_ids` call this
        // replaced, `fast_verify` included — an eligible file was already
        // handled above, and an ineligible one reaches the same branch
        // either way.
        verify_selected_file_ids_resolved(
            par2,
            access,
            span_parallel.then_some(access),
            std::slice::from_ref(file_id),
            &VerifyOptions {
                single_read: options.single_read,
                read_strategy: options.read_strategy,
                read_diagnostics: options.read_diagnostics.clone(),
                ..VerifyOptions::default()
            },
            fast_verify,
        )
    };
    let mut partials: Vec<_> = file_ids
        .par_iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != dominant)
        .map(|(_, id)| verify(id, file_ids.len() == 1))
        .collect();
    if let Some(index) = dominant {
        partials.insert(index, verify(&file_ids[index], true));
    }
    combine_partial_results(par2, partials)
}

/// Post-repair verification for staged files: every byte is read back and
/// checked against its IFSC slice checksum (MD5 + CRC32, tail padded),
/// with slice spans verified concurrently. Coverage matches the serial
/// full-hash pipeline — these are the same per-slice checksums that gate
/// block reuse during scanning — but the whole-file MD5 chain (inherently
/// serial) is replaced by slice-parallel hashing, so a repaired multi-GB
/// file verifies at read speed. `Complete` from slice proof is sound here
/// because a staged file's identity is definitional (the repair just built
/// it from the set's own layout); the scanner's stricter full-MD5 rule
/// exists to establish identity of found files, not to re-check content.
/// Files without IFSC data or with zero length take the serial single-file
/// pipeline, full-file MD5 included.
pub fn verify_repaired_file_ids_parallel(
    par2: &Par2FileSet,
    access: &(dyn FileAccess + Sync),
    file_ids: &[FileId],
) -> VerificationResult {
    verify_repaired_file_ids_parallel_with_proven(
        par2,
        access,
        file_ids,
        &HashMap::new(),
        Reads::standard(),
    )
}

/// [`verify_repaired_file_ids_parallel`] that skips the slices in `proven`:
/// per file, a mask over its slices whose `true` entries the repair rebuilt
/// and checked in memory against the same IFSC entries as it wrote them. Only
/// the other slices, the ones staging copied, are read back. A mask that does
/// not fit the file's layout is ignored and the whole file is read.
pub(crate) fn verify_repaired_file_ids_parallel_with_proven(
    par2: &Par2FileSet,
    access: &(dyn FileAccess + Sync),
    file_ids: &[FileId],
    proven: &HashMap<FileId, Vec<bool>>,
    reads: Reads<'_>,
) -> VerificationResult {
    use rayon::prelude::*;
    // Parallelism runs on exactly one axis: across files when there are
    // several, across a lone file's slice spans otherwise. Nesting the span
    // fan-out inside the file fan-out lets a blocked worker steal other
    // files' verification frames onto one stack — the same steal-on-block
    // recursion that overflowed worker stacks in the candidate scanner.
    let span_parallel = file_ids.len() == 1;
    let partials: Vec<VerificationResult> = file_ids
        .par_iter()
        .map(|file_id| {
            let mask = proven.get(file_id).and_then(|mask| {
                let slice_count = par2
                    .file_description(file_id)?
                    .length
                    .div_ceil(par2.slice_size) as usize;
                let mut mask = mask.clone();
                (mask.len() <= slice_count && mask.iter().any(|slice| *slice)).then(|| {
                    mask.resize(slice_count, false);
                    mask
                })
            });
            verify_file_sliced_with_evidence(
                par2,
                access,
                file_id,
                span_parallel,
                mask.as_deref(),
                reads,
            )
            .map(|file| single_file_result(par2, file))
            .unwrap_or_else(|| {
                verify_selected_file_ids(par2, access, std::slice::from_ref(file_id))
            })
        })
        .collect();
    combine_partial_results(par2, partials)
}

/// Precomputed layout for slice-proof verification of one eligible file: its
/// filename, on-disk length, slice size, slice count, and the work to do.
/// Produced by [`sliced_verify_plan`] only for files that pass the shared
/// fast-path / post-repair preconditions.
struct SlicedVerifyPlan {
    filename: String,
    length: u64,
    slice_size: u64,
    slice_count: usize,
    work: SlicedVerifyWork,
    /// Caller-attested per-slice verdicts, or `None` when this plan reads the
    /// whole file. When present it is exactly `slice_count` long, and every
    /// `true` entry names a slice the work does not cover.
    proven: Option<Vec<bool>>,
}

/// What one file's slice-proof pass has to read.
///
/// The two shapes are not interchangeable, and the difference is the whole
/// reason evidence pays off instead of costing.
///
/// Without evidence every slice is read, so the work is contiguous spans: one
/// span read fills one buffer that many slices are then hashed out of, in SIMD
/// lanes. That is the shape the fast-verify and post-repair readbacks have
/// always used, and it is untouched here.
///
/// With evidence the slices still to read can be scattered anywhere in the
/// file, and spanning them the same way would hand `md5_multi` one slice per
/// call for a mask that alternates — one lane of an eight-lane engine. That is
/// slower than reading the whole file, which would make the option a
/// pessimisation on exactly the masks a real host produces. So evidence work is
/// a list of slice indices instead, and the lanes are filled from wherever
/// those slices are: batching by lane rather than by adjacency. Reading one
/// slice per lane at an arbitrary offset is the same I/O discipline
/// [`verify_slices_batched_md5`] already uses for a whole file.
enum SlicedVerifyWork {
    /// `(start, count)` runs that together cover every slice, in order.
    Spans(Vec<(usize, usize)>),
    /// The slice indices to read, ascending. May be non-contiguous, and is
    /// empty for a fully proven file — the zero-read case.
    Slices(Vec<usize>),
}

/// Build the [`SlicedVerifyPlan`] for `file_id`, or `None` when the file is
/// ineligible for slice-proof verification: no file description, no or
/// incomplete IFSC checksums (the count must equal the expected slice count),
/// zero length or slice size, or an on-disk length that does not match the
/// description. These are exactly the preconditions the fast-verify
/// path and the post-repair readback share; an ineligible file falls back to
/// the serial full-hash pipeline.
///
/// `proven` folds in caller-attested per-slice evidence: the work then names
/// only the unproven slices. The eligibility gate above is deliberately
/// unchanged by it — evidence buys a shorter read of a file that was already
/// verifiable slice by slice, and buys nothing anywhere else. In particular the
/// on-disk length must still equal the description's, which is what makes a
/// per-slice verdict addressable at all: the offsets the caller's verdicts were
/// about are the offsets in this file only while its length is the described
/// one. `proven` must be `slice_count` long; callers reach this through
/// [`VerifyOptions::proven_slices_for`], which drops any other shape, and it is
/// re-checked here so no future caller can route around that.
///
/// `span_parallel` says the spans will be the parallel axis, which bounds how
/// wide one may grow (see [`span_slices`]).
fn sliced_verify_plan(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    file_id: &FileId,
    span_parallel: bool,
    proven: Option<&[bool]>,
) -> Option<SlicedVerifyPlan> {
    let desc = par2.file_description(file_id)?;
    let checksums = par2.file_checksums(file_id)?;
    let slice_size = par2.slice_size;
    if desc.length == 0 || slice_size == 0 {
        return None;
    }
    let expected_slices = bounded_slice_count(par2, desc.length)?;
    if expected_slices == 0 || checksums.len() != expected_slices {
        return None;
    }
    if access.file_length(file_id) != Some(desc.length) {
        return None;
    }
    let proven = proven.filter(|proven| proven.len() == expected_slices);

    let work = match proven {
        None => {
            let span_slices = span_slices(slice_size, expected_slices, span_parallel);
            SlicedVerifyWork::Spans(
                (0..expected_slices)
                    .step_by(span_slices)
                    .map(|start| (start, span_slices.min(expected_slices - start)))
                    .collect(),
            )
        }
        Some(proven) => SlicedVerifyWork::Slices(
            proven
                .iter()
                .enumerate()
                .filter_map(|(index, proven)| (!*proven).then_some(index))
                .collect(),
        ),
    };
    Some(SlicedVerifyPlan {
        filename: desc.filename.clone(),
        length: desc.length,
        slice_size,
        slice_count: expected_slices,
        work,
        proven: proven.map(<[bool]>::to_vec),
    })
}

/// Slices per span when a whole file is read for slice proof.
///
/// At least the target span, and at least [`span_lanes`] slices at every
/// slice size: a span too large for [`VERIFY_SPAN_LANES_MAX_BYTES`] is hashed
/// in lockstep pieces ([`check_slices_in_pieces`]), so filling the lanes
/// costs no memory. Without that, a 4 MiB span of 4 MiB slices hashes one
/// slice at a time, which costs as much CPU as strict verification.
///
/// When spans are the parallel axis, a span widened past what fits the
/// budget whole is held to the file's share per worker, so widening never
/// leaves workers without a span.
fn span_slices(slice_size: u64, expected_slices: usize, span_parallel: bool) -> usize {
    let lanes = span_lanes(
        md5_simd::max_lanes().clamp(1, VERIFY_SIMD_MAX_LANES) as u64,
        slice_size,
    );
    let by_target = (VERIFY_SPAN_TARGET_BYTES as u64 / slice_size).max(1);
    let mut span = by_target.max(lanes);
    if span_parallel {
        let staging = worker_staging_bytes(VERIFY_SPAN_LANES_MAX_BYTES) as u64;
        let whole = by_target.max(lanes.min(staging / slice_size));
        let share = (expected_slices as u64).div_ceil(rayon::current_num_threads().max(1) as u64);
        span = span.min(whole.max(share));
    }
    usize::try_from(span)
        .unwrap_or(usize::MAX)
        .clamp(1, expected_slices.max(1))
}

/// How many slices a span is widened to for a kernel of `lanes` lanes.
///
/// The kernel's full width when that many slices fit
/// [`VERIFY_SPAN_WHOLE_BYTES`]. Otherwise the widest half or quarter of it,
/// down to [`VERIFY_SPAN_NARROW_LANES`], that does fit, so the span is still
/// read whole. When none fits, the full width again, hashed in pieces.
fn span_lanes(lanes: u64, slice_size: u64) -> u64 {
    let fits = |width: u64| width.saturating_mul(slice_size) <= VERIFY_SPAN_WHOLE_BYTES as u64;
    let mut width = lanes;
    while width > VERIFY_SPAN_NARROW_LANES && !fits(width) {
        width /= 2;
    }
    if fits(width) { width } else { lanes }
}

/// How many slices one lane batch of a scattered read takes: the kernel's
/// width, never zero. A batch that does not fit
/// [`VERIFY_SIMD_BATCH_MEMORY_BYTES`] whole is hashed in lockstep pieces
/// ([`check_slices_in_pieces`]), so it holds the same working set as
/// [`verify_slices_batched_md5`] while keeping every lane busy.
fn slice_batch_lanes() -> usize {
    md5_simd::max_lanes().clamp(1, VERIFY_SIMD_MAX_LANES)
}

/// How many slices one parallel task takes, so a scattered read fans out in
/// units comparable to a span rather than one lane batch at a time. Always a
/// whole number of lane batches, so no task ends mid-batch.
fn slice_task_slices(slice_size: u64, lanes: usize) -> usize {
    let per_task = (VERIFY_SPAN_TARGET_BYTES as u64 / slice_size.max(1)).max(1) as usize;
    per_task.div_ceil(lanes).max(1) * lanes
}

/// Weave the read-backs into one per-slice validity vector.
///
/// The starting point is the caller's evidence, so a proven slice keeps its
/// attested verdict, and every slice the work covered is overwritten by what
/// the read found. Without evidence the spans tile the file, so this is a
/// scatter-shaped `concat`: the result is identical to the full-read vector,
/// which is the property `verify_selected_file_ids` with no evidence relies on.
fn assemble_valid_slices(plan: &SlicedVerifyPlan, results: Vec<Vec<bool>>) -> Vec<bool> {
    let mut valid = match &plan.proven {
        Some(proven) => proven.clone(),
        None => vec![false; plan.slice_count],
    };
    match &plan.work {
        SlicedVerifyWork::Spans(spans) => {
            for (&(start, count), results) in spans.iter().zip(results) {
                debug_assert_eq!(results.len(), count, "a span reports one verdict per slice");
                let end = (start + count).min(valid.len());
                valid[start..end].copy_from_slice(&results[..end - start]);
            }
        }
        SlicedVerifyWork::Slices(indices) => {
            for (index, result) in indices.iter().zip(results.into_iter().flatten()) {
                valid[*index] = result;
            }
        }
    }
    valid
}

/// Verify one lane batch of slices, wherever in the file they are.
///
/// Each slice is read into its own lane buffer at its own offset and the
/// batch is hashed in one [`md5_simd::md5_multi`] call, so a scattered set of
/// slices costs the same per slice as an adjacent one. Padding semantics match
/// [`check_slice_span`] exactly — `md5_multi(.., Some(slice_size))` and
/// [`checksum::crc32_padded`] zero-pad a short tail slice — so a slice this
/// judges is judged the same way the whole-file paths judge it.
///
/// A read error or a short read fails only the slice it happened to, not the
/// batch: a lane batch is an arbitrary grouping, not a contiguous run, so
/// failing its neighbours would report damage that was never observed.
fn check_slice_batch(
    access: &dyn FileAccess,
    file_id: &FileId,
    checksums: &[SliceChecksum],
    plan: &SlicedVerifyPlan,
    indices: &[usize],
    buffers: &mut Vec<Vec<u8>>,
    gate: &mut Gate<'_>,
) -> Vec<bool> {
    let slice_size = plan.slice_size;
    let Ok(slice_len) = usize::try_from(slice_size) else {
        return vec![false; indices.len()];
    };
    let staging = worker_staging_bytes(VERIFY_SIMD_BATCH_MEMORY_BYTES);
    if indices.len() as u64 * slice_size > staging as u64 {
        if buffers.is_empty() {
            buffers.push(Vec::new());
        }
        return check_slices_in_pieces(
            access,
            file_id,
            checksums,
            plan,
            indices,
            staging,
            &mut buffers[0],
        );
    }
    while buffers.len() < indices.len() {
        buffers.push(vec![0u8; slice_len]);
    }

    let mut read_lens = Vec::with_capacity(indices.len());
    let mut read_complete = Vec::with_capacity(indices.len());
    for (lane, &index) in indices.iter().enumerate() {
        let offset = index as u64 * slice_size;
        let want = plan.length.saturating_sub(offset).min(slice_size);
        let buffer = &mut buffers[lane];
        if buffer.len() < slice_len {
            buffer.resize(slice_len, 0);
        }
        match read_file_slice_into(file_id, offset, want, access, &mut buffer[..slice_len]) {
            Ok(read) => {
                read_lens.push(read);
                read_complete.push(read as u64 == want);
            }
            Err(_) => {
                read_lens.push(0);
                read_complete.push(false);
            }
        }
    }
    gate.take();

    let inputs: Vec<&[u8]> = buffers
        .iter()
        .zip(read_lens.iter())
        .map(|(buffer, read)| &buffer[..*read])
        .collect();
    let md5s = md5_simd::md5_multi(&inputs, Some(slice_size));
    indices
        .iter()
        .enumerate()
        .map(|(lane, index)| {
            let expected = &checksums[*index];
            read_complete[lane]
                && checksum::crc32_padded(inputs[lane], slice_size) == expected.crc32
                && md5s[lane] == expected.md5
        })
        .collect()
}

/// Verify a run of slice indices serially, lane batch by lane batch.
fn check_slice_indices(
    access: &dyn FileAccess,
    file_id: &FileId,
    checksums: &[SliceChecksum],
    plan: &SlicedVerifyPlan,
    indices: &[usize],
    buffers: &mut Vec<Vec<u8>>,
) -> Vec<bool> {
    let lanes = slice_batch_lanes();
    indices
        .chunks(lanes)
        .flat_map(|batch| {
            check_slice_batch(access, file_id, checksums, plan, batch, buffers, &mut None)
        })
        .collect()
}

/// Verify slices too large to hold together in `budget` bytes, hashing them
/// side by side a piece at a time.
///
/// Every slice in `indices` advances by the same piece per round: each is
/// read into its own share of `scratch` and the round goes through one
/// [`md5_simd::Md5MultiStream`], with CRC-32 from `crc-turbo` per slice. The
/// kernel's lanes stay as full as for slices read whole, while `scratch` holds
/// at most `budget` bytes. A slice's bytes past the end of the file are fed
/// as zeros, which is PAR2's tail padding, so verdicts equal
/// [`check_slice_span`]'s and [`check_slice_batch`]'s. A read error or a short
/// read fails only its own slice.
fn check_slices_in_pieces(
    access: &dyn FileAccess,
    file_id: &FileId,
    checksums: &[SliceChecksum],
    plan: &SlicedVerifyPlan,
    indices: &[usize],
    budget: usize,
    scratch: &mut Vec<u8>,
) -> Vec<bool> {
    let slice_size = plan.slice_size;
    let count = indices.len();
    if count == 0 {
        return Vec::new();
    }
    // Whole pages, so every piece but a slice's last is whole MD5 blocks.
    let piece = ((budget / count) as u64 / 4096).max(1) * 4096;
    let Ok(piece_len) = usize::try_from(piece.min(slice_size)) else {
        return vec![false; count];
    };
    if scratch.len() < count * piece_len {
        scratch.resize(count * piece_len, 0);
    }

    let mut stream = md5_simd::Md5MultiStream::new(count);
    let mut crcs = vec![checksum::Crc32Hasher::new(); count];
    let mut complete = vec![true; count];
    let mut md5s = vec![[0u8; 16]; count];
    let mut at = 0u64;
    loop {
        let len = (slice_size - at).min(piece) as usize;
        for (lane, (&index, buffer)) in indices
            .iter()
            .zip(scratch.chunks_exact_mut(piece_len))
            .enumerate()
        {
            let buffer = &mut buffer[..len];
            let offset = index as u64 * slice_size + at;
            let want = plan.length.saturating_sub(offset).min(len as u64);
            let read = match want {
                0 => 0,
                _ => read_file_slice_into(file_id, offset, want, access, buffer).unwrap_or(0),
            };
            if read as u64 != want {
                complete[lane] = false;
            }
            buffer[read..].fill(0);
            crcs[lane].update(buffer);
        }
        let pieces: Vec<&[u8]> = scratch
            .chunks_exact(piece_len)
            .take(count)
            .map(|buffer| &buffer[..len])
            .collect();
        at += len as u64;
        if at == slice_size {
            stream.finish(&pieces, None, &mut md5s);
            break;
        }
        stream.update(&pieces);
    }

    indices
        .iter()
        .zip(crcs)
        .zip(complete)
        .zip(md5s.iter())
        .map(|(((&index, crc), complete), md5)| {
            let expected = &checksums[index];
            complete && crc.finalize() == expected.crc32 && *md5 == expected.md5
        })
        .collect()
}

/// Verify one `(start, count)` slice span against its IFSC checksums (CRC32 +
/// MD5, tail slice zero-padded to `slice_size`). Returns one bool per slice in
/// the span. A failed span read is retried by slice. Shared verbatim
/// by the serial and span-parallel drivers.
///
/// The span is read into the caller's `scratch` buffer (grown once, reused
/// across spans) through the same short-read-looping [`read_file_slice_into`]
/// the strict pipeline uses — a bare `read_file_range_into` is one `read(2)`
/// and may come up short on a multi-megabyte span, which would report the
/// whole span damaged. Its slices are then hashed in SIMD lanes
/// ([`md5_simd::md5_multi`], [`md5_simd::max_lanes`] at a time) rather
/// than one scalar MD5 per slice, matching the strict path's
/// [`verify_slices_batched_md5`]. Padding semantics are unchanged:
/// `md5_multi(.., Some(slice_size))` and [`checksum::crc32_padded`] zero-pad a
/// short tail slice exactly as `SliceChecksumState::finalize(Some(slice_size))`
/// did. A span larger than [`VERIFY_SPAN_LANES_MAX_BYTES`] is not read whole:
/// its slices are hashed together in lockstep pieces
/// ([`check_slices_in_pieces`]).
#[allow(clippy::too_many_arguments)]
fn check_slice_span(
    access: &dyn FileAccess,
    file_id: &FileId,
    checksums: &[SliceChecksum],
    plan: &SlicedVerifyPlan,
    start: usize,
    count: usize,
    scratch: &mut Vec<u8>,
    gate: &mut Gate<'_>,
) -> Vec<bool> {
    let slice_size = plan.slice_size;
    let offset = start as u64 * slice_size;
    let want = (plan.length - offset).min(count as u64 * slice_size);
    let staging = worker_staging_bytes(VERIFY_SPAN_LANES_MAX_BYTES);
    if want > staging as u64 {
        let indices: Vec<usize> = (start..start + count).collect();
        return check_slices_in_pieces(
            access, file_id, checksums, plan, &indices, staging, scratch,
        );
    }
    let Ok(want_len) = usize::try_from(want) else {
        return vec![false; count];
    };
    if scratch.len() < want_len {
        scratch.resize(want_len, 0);
    }
    if !matches!(read_file_slice_into(file_id, offset, want, access, &mut scratch[..want_len]), Ok(n) if n == want_len)
    {
        // A bad sector or a short file can affect just one slice in the span.
        let indices: Vec<_> = (start..start + count).collect();
        return check_slice_indices(access, file_id, checksums, plan, &indices, &mut Vec::new());
    }
    gate.take();
    let data = &scratch[..want_len];

    let mut valid = Vec::with_capacity(count);
    let mut index = 0usize;
    let kernel_lanes = md5_simd::max_lanes().min(VERIFY_SIMD_MAX_LANES);
    while index < count {
        let lanes = kernel_lanes.min(count - index);
        let mut inputs: [&[u8]; VERIFY_SIMD_MAX_LANES] = [&[]; VERIFY_SIMD_MAX_LANES];
        for (lane, input) in inputs.iter_mut().take(lanes).enumerate() {
            let slice_index = (index + lane) as u64;
            let lo = (slice_index * slice_size).min(want) as usize;
            let hi = ((slice_index + 1) * slice_size).min(want) as usize;
            *input = &data[lo..hi];
        }
        let inputs = &inputs[..lanes];
        let md5s = md5_simd::md5_multi(inputs, Some(slice_size));
        for (lane, input) in inputs.iter().enumerate() {
            let expected = &checksums[start + index + lane];
            let crc32 = checksum::crc32_padded(input, slice_size);
            valid.push(crc32 == expected.crc32 && md5s[lane] == expected.md5);
        }
        index += lanes;
    }
    valid
}

/// Assemble the per-file outcome from a completed slice-validity vector:
/// `Complete` when every slice matched, else `Damaged(n)` carrying the same
/// per-slice validity vector the serial pipeline produces (repair planning
/// consumes `valid_slices` identically, so the damaged shape must match).
fn finish_sliced_verification(
    file_id: &FileId,
    plan: &SlicedVerifyPlan,
    valid_slices: Vec<bool>,
) -> FileVerification {
    let damaged = valid_slices.iter().filter(|valid| !**valid).count() as u32;
    let status = if damaged == 0 {
        FileStatus::Complete
    } else {
        FileStatus::Damaged(damaged)
    };
    FileVerification {
        file_id: *file_id,
        filename: plan.filename.clone(),
        status,
        valid_slices,
        missing_slice_count: damaged,
    }
}

/// Per-slice validity for the strict pipeline's damaged branch.
///
/// Uses the span-parallel scanner when the caller established there is no
/// other rayon axis in flight and the file is eligible for it, else the serial
/// [`verify_slices`]. Both compare the same per-slice CRC32 and zero-padded
/// MD5 against the same IFSC entries, so the vectors agree; only the span
/// iteration differs. An ineligible file (missing or short IFSC, length
/// mismatch) falls back, which is also where a length mismatch lands.
fn strict_slice_validity(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    span_access: Option<&(dyn FileAccess + Sync)>,
    file_id: &FileId,
    slice_count: usize,
    reads: Reads<'_>,
) -> Vec<bool> {
    if let Some(span_access) = span_access
        && let Some(file) = verify_file_sliced(par2, span_access, file_id, true, reads)
        && file.valid_slices.len() == slice_count
    {
        return file.valid_slices;
    }
    verify_slices(par2, file_id, access).unwrap_or_else(|| vec![false; slice_count])
}

/// Wrap a single [`FileVerification`] into a set-level [`VerificationResult`],
/// assessing repairability over just that file. Used by the per-file parallel
/// drivers that fold their partials with [`combine_partial_results`].
fn single_file_result(par2: &Par2FileSet, file: FileVerification) -> VerificationResult {
    let damaged = file.missing_slice_count;
    let files = vec![file];
    let recovery_blocks_available = par2.recovery_block_count();
    let repairable = repairability_for_result_with_resource_limit(
        &files,
        damaged,
        recovery_blocks_available,
        None,
    );
    VerificationResult {
        files,
        recovery_blocks_available,
        total_missing_blocks: damaged,
        repairable,
    }
}

/// Slice-span verification of one file against its IFSC checksums, spans run
/// concurrently when `span_parallel` is set. Returns `None` for ineligible
/// files (see [`sliced_verify_plan`]); the caller falls back to the serial
/// full-hash pipeline.
///
/// Matching-length files with complete IFSC data can be checked one slice at a time.
/// Strict verification additionally checks the file description's MD5 hashes.
fn verify_file_sliced(
    par2: &Par2FileSet,
    access: &(dyn FileAccess + Sync),
    file_id: &FileId,
    span_parallel: bool,
    reads: Reads<'_>,
) -> Option<FileVerification> {
    verify_file_sliced_with_evidence(par2, access, file_id, span_parallel, None, reads)
}

/// The read shape a path that reads one file on several workers runs under,
/// and the counters it reports to.
#[derive(Clone, Copy)]
pub(crate) struct Reads<'a> {
    pub(crate) strategy: ReadStrategy,
    pub(crate) diagnostics: &'a ReadDiagnostics,
}

impl<'a> Reads<'a> {
    pub(crate) fn new(strategy: ReadStrategy, diagnostics: &'a ReadDiagnostics) -> Self {
        Self {
            strategy,
            diagnostics,
        }
    }

    pub(crate) fn of(options: &'a VerifyOptions) -> Self {
        Self::new(options.read_strategy, &options.read_diagnostics)
    }
}

impl Reads<'static> {
    /// The default shape, for entry points that take no options.
    pub(crate) fn standard() -> Self {
        static DIAGNOSTICS: std::sync::LazyLock<ReadDiagnostics> =
            std::sync::LazyLock::new(ReadDiagnostics::default);
        Self::new(ReadStrategy::default(), &DIAGNOSTICS)
    }
}

/// Held by a reader under [`ReadStrategy::Sequential`] from taking a unit off
/// the queue until its reads are done, so one read is in flight at a time,
/// in file order, while hashing runs on every worker. `None` otherwise.
type Gate<'g> = Option<std::sync::MutexGuard<'g, usize>>;

/// How the units of one file are read when several workers hash them.
enum UnitReads<'a> {
    /// One worker reads and hashes every unit in order.
    Serial,
    /// `workers` take units from an in-order queue. `gate` holds the queue
    /// lock over each read ([`ReadStrategy::Sequential`]); `prefetch` advises
    /// ahead of the reads ([`ReadStrategy::Prefetch`]).
    Queue {
        workers: usize,
        gate: bool,
        prefetch: Option<Prefetcher<'a>>,
    },
}

impl<'a> UnitReads<'a> {
    /// The shape for `units` units of `file_id`, the first starting at byte
    /// `first`, when the caller allows several workers. Every fallback is
    /// [`UnitReads::Serial`] or the gated queue, both one reader in file
    /// order.
    #[allow(clippy::too_many_arguments)]
    fn plan(
        reads: Reads<'a>,
        access: &(dyn FileAccess + Sync),
        file_id: &FileId,
        units: usize,
        first: u64,
        len: u64,
        piece: u64,
        parallel: bool,
    ) -> Self {
        let threads = rayon::current_num_threads().min(units);
        if !parallel || threads < 2 || !access.positioned_reads(file_id) {
            return Self::Serial;
        }
        let gated = Self::Queue {
            workers: threads,
            gate: true,
            prefetch: None,
        };
        let Some(readers) = reads.strategy.readers() else {
            return gated;
        };
        let workers = readers.min(threads);
        if workers < 2 {
            return Self::Serial;
        }
        let prefetch = match reads.strategy.ahead() {
            None => None,
            Some(ahead) => match Prefetcher::start(
                ahead,
                piece,
                0,
                first,
                len,
                reads.diagnostics,
                |offset, count| access.advise(file_id, offset, count),
            ) {
                Some(prefetch) => Some(prefetch),
                None => return gated,
            },
        };
        Self::Queue {
            workers,
            gate: false,
            prefetch,
        }
    }

    /// Run `unit` over `0..units` in this shape and return the results in
    /// unit order. `end` gives the byte a unit's reads end at, for advice.
    fn run<T: Send, S>(
        &self,
        units: usize,
        len: u64,
        end: impl Fn(usize) -> u64 + Sync,
        advise: impl Fn(u64, u64) -> io::Result<bool> + Sync,
        init: impl Fn() -> S + Sync,
        unit: impl Fn(usize, &mut S, &mut Gate<'_>) -> T + Sync,
    ) -> Vec<T> {
        let Self::Queue {
            workers,
            gate,
            prefetch,
        } = self
        else {
            let mut state = init();
            return (0..units).map(|i| unit(i, &mut state, &mut None)).collect();
        };
        let next = std::sync::Mutex::new(0usize);
        let worker = || {
            let mut state = init();
            let mut done = Vec::new();
            loop {
                let mut queue = next.lock().unwrap_or_else(|e| e.into_inner());
                let index = *queue;
                if index >= units {
                    return done;
                }
                *queue += 1;
                let mut held = if *gate {
                    Some(queue)
                } else {
                    drop(queue);
                    None
                };
                if let Some(prefetch) = prefetch {
                    prefetch.before(0, end(index), len, &advise);
                }
                let result = unit(index, &mut state, &mut held);
                drop(held);
                done.push((index, result));
            }
        };
        // A worker runs until the queue is empty, so one that starts after
        // another on the same thread finds nothing left.
        let mut results: Vec<(usize, T)> = {
            use rayon::prelude::*;
            (0..*workers)
                .into_par_iter()
                .flat_map_iter(|_| worker())
                .collect()
        };
        results.sort_unstable_by_key(|(index, _)| *index);
        results.into_iter().map(|(_, result)| result).collect()
    }
}

/// [`verify_file_sliced`] over only the slices the caller has not proven.
///
/// The slices that *are* read are checked against the identical IFSC entries
/// with the identical padding, so a slice's verdict does not depend on whether
/// its neighbours were skipped; only which slices get read changes.
/// `Complete` still means every slice is accounted for — the difference is
/// that some are accounted for by the caller's attestation rather than by this
/// read. See [`VerifyOptions::proven_slices`] for what that costs if the
/// attestation is wrong.
fn verify_file_sliced_with_evidence(
    par2: &Par2FileSet,
    access: &(dyn FileAccess + Sync),
    file_id: &FileId,
    span_parallel: bool,
    proven: Option<&[bool]>,
    reads: Reads<'_>,
) -> Option<FileVerification> {
    let plan = sliced_verify_plan(par2, access, file_id, span_parallel, proven)?;
    let checksums = par2.file_checksums(file_id)?;
    let slice_size = plan.slice_size;
    let advise = |offset, count| access.advise(file_id, offset, count);
    let results: Vec<Vec<bool>> = match &plan.work {
        // Spans tile the file in order: each is one unit of the queue, read
        // into the worker's own buffer, reused across the spans it takes.
        SlicedVerifyWork::Spans(spans) => {
            let span_bytes = spans
                .first()
                .map_or(slice_size, |&(_, count)| count as u64 * slice_size);
            let shape = UnitReads::plan(
                reads,
                access,
                file_id,
                spans.len(),
                0,
                plan.length,
                span_bytes,
                span_parallel,
            );
            shape.run(
                spans.len(),
                plan.length,
                |index| {
                    let (start, count) = spans[index];
                    ((start + count) as u64 * slice_size).min(plan.length)
                },
                advise,
                Vec::new,
                |index, scratch, gate| {
                    let (start, count) = spans[index];
                    check_slice_span(
                        access, file_id, checksums, &plan, start, count, scratch, gate,
                    )
                },
            )
        }
        // Scattered slices are read where they are, so no advice runs ahead
        // of them: Prefetch reads them as Positioned does. Under the gate a
        // unit is one lane batch, released once its slices are read.
        SlicedVerifyWork::Slices(indices) => {
            let lanes = slice_batch_lanes();
            let mut shape = UnitReads::plan(
                Reads::new(
                    match reads.strategy {
                        ReadStrategy::Prefetch { readers, .. } => {
                            ReadStrategy::Positioned { readers }
                        }
                        strategy => strategy,
                    },
                    reads.diagnostics,
                ),
                access,
                file_id,
                indices.len().div_ceil(lanes),
                0,
                plan.length,
                slice_size,
                span_parallel,
            );
            let task = match shape {
                UnitReads::Queue { gate: true, .. } => lanes,
                UnitReads::Queue { .. } => slice_task_slices(slice_size, lanes),
                UnitReads::Serial => indices.len().max(1),
            };
            let units: Vec<&[usize]> = indices.chunks(task).collect();
            if units.len() < 2 {
                shape = UnitReads::Serial;
            }
            shape.run(
                units.len(),
                plan.length,
                |_| 0,
                advise,
                Vec::new,
                |index, buffers, gate| match gate {
                    Some(_) => check_slice_batch(
                        access,
                        file_id,
                        checksums,
                        &plan,
                        units[index],
                        buffers,
                        gate,
                    ),
                    None => check_slice_indices(
                        access,
                        file_id,
                        checksums,
                        &plan,
                        units[index],
                        buffers,
                    ),
                },
            )
        }
    };
    let valid_slices = assemble_valid_slices(&plan, results);
    Some(finish_sliced_verification(file_id, &plan, valid_slices))
}

/// Serial (span-sequential) sibling of [`verify_file_sliced`] for callers
/// holding a non-`Sync` [`FileAccess`] — namely the serial per-file verify
/// loop, which may itself run inside a file-parallel `par_iter` and so must
/// not open a second rayon axis. Shares the same eligibility gate and per-span
/// checks; only the span iteration differs.
fn verify_file_sliced_serial(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    file_id: &FileId,
) -> Option<FileVerification> {
    verify_file_sliced_serial_with_evidence(par2, access, file_id, None)
}

/// [`verify_file_sliced_serial`] over only the slices the caller has not
/// proven — the span-serial sibling of
/// [`verify_file_sliced_with_evidence`], used by the per-file verify loop
/// which may itself be running inside a file-parallel `par_iter`.
fn verify_file_sliced_serial_with_evidence(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    file_id: &FileId,
    proven: Option<&[bool]>,
) -> Option<FileVerification> {
    let plan = sliced_verify_plan(par2, access, file_id, false, proven)?;
    let checksums = par2.file_checksums(file_id)?;
    let results: Vec<Vec<bool>> = match &plan.work {
        SlicedVerifyWork::Spans(spans) => {
            let mut scratch = Vec::new();
            spans
                .iter()
                .map(|&(start, count)| {
                    check_slice_span(
                        access,
                        file_id,
                        checksums,
                        &plan,
                        start,
                        count,
                        &mut scratch,
                        &mut None,
                    )
                })
                .collect()
        }
        SlicedVerifyWork::Slices(indices) => {
            let mut buffers = Vec::new();
            vec![check_slice_indices(
                access,
                file_id,
                checksums,
                &plan,
                indices,
                &mut buffers,
            )]
        }
    };
    let valid_slices = assemble_valid_slices(&plan, results);
    Some(finish_sliced_verification(file_id, &plan, valid_slices))
}

/// Fold per-file verification results into one set-level result, summing
/// totals and reassessing repairability once over the combined files.
fn combine_partial_results(
    par2: &Par2FileSet,
    partials: Vec<VerificationResult>,
) -> VerificationResult {
    let mut files = Vec::with_capacity(partials.len());
    let mut missing_descriptions = Vec::new();
    let mut total_missing_blocks = 0u32;
    let mut resource_limit_reason = None;
    for partial in partials {
        if let Repairability::IncompleteMetadata { file_ids } = &partial.repairable {
            missing_descriptions.extend_from_slice(file_ids);
        }
        total_missing_blocks = total_missing_blocks.saturating_add(partial.total_missing_blocks);
        if let Repairability::ResourceLimited { reason } = &partial.repairable {
            resource_limit_reason.get_or_insert_with(|| reason.clone());
        }
        files.extend(partial.files);
    }
    let resource_limit_reason = resource_limit_reason.or_else(|| slice_limit_reason(par2, &files));

    let recovery_blocks_available = par2.recovery_block_count();
    let repairable = repairability_for_result_with_resource_limit(
        &files,
        total_missing_blocks,
        recovery_blocks_available,
        resource_limit_reason,
    );
    let repairable = with_missing_descriptions(repairable, missing_descriptions);
    VerificationResult {
        files,
        recovery_blocks_available,
        total_missing_blocks,
        repairable,
    }
}

/// Overlay `updated` per-file verifications onto `base` (matched by file
/// id), recomputing the totals and set-level repairability. Files absent
/// from `updated` keep their `base` entry — the caller asserts their state
/// on disk has not changed since `base` was computed.
pub fn merge_verification_results(
    par2: &Par2FileSet,
    base: &VerificationResult,
    updated: VerificationResult,
) -> VerificationResult {
    let mut updated_by_id: HashMap<FileId, FileVerification> = updated
        .files
        .into_iter()
        .map(|file| (file.file_id, file))
        .collect();
    let resolved_descriptions: std::collections::HashSet<_> =
        updated_by_id.keys().copied().collect();
    let mut files: Vec<FileVerification> = base
        .files
        .iter()
        .map(|file| {
            updated_by_id
                .remove(&file.file_id)
                .unwrap_or_else(|| file.clone())
        })
        .collect();

    let mut missing_descriptions = Vec::new();
    if let Repairability::IncompleteMetadata { file_ids } = &base.repairable {
        for id in file_ids {
            if let Some(file) = updated_by_id.remove(id) {
                files.push(file);
            }
            if !resolved_descriptions.contains(id) {
                missing_descriptions.push(*id);
            }
        }
    }
    if let Repairability::IncompleteMetadata { file_ids } = &updated.repairable {
        missing_descriptions.extend_from_slice(file_ids);
    }

    let mut total_missing_blocks = 0u32;
    for file in &files {
        total_missing_blocks = total_missing_blocks.saturating_add(file.missing_slice_count);
    }
    let resource_limit_reason = match &updated.repairable {
        Repairability::ResourceLimited { reason } => Some(reason.clone()),
        _ => match &base.repairable {
            Repairability::ResourceLimited { reason } => Some(reason.clone()),
            _ => slice_limit_reason(par2, &files),
        },
    };

    let recovery_blocks_available = par2.recovery_block_count();
    let repairable = repairability_for_result_with_resource_limit(
        &files,
        total_missing_blocks,
        recovery_blocks_available,
        resource_limit_reason,
    );
    let repairable = with_missing_descriptions(repairable, missing_descriptions);
    VerificationResult {
        files,
        recovery_blocks_available,
        total_missing_blocks,
        repairable,
    }
}

/// Verify selected PAR2 file IDs with cancellation and progress support.
pub fn verify_selected_file_ids_with_options(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    file_ids: &[FileId],
    options: &VerifyOptions,
) -> VerificationResult {
    let fast_verify = options.fast_verify;
    verify_selected_file_ids_resolved(par2, access, None, file_ids, options, fast_verify)
}

/// `span_access` is the same object as `access`, supplied only by a caller
/// that has established there is no other rayon axis in flight (a lone file).
/// It lets the damaged branch's slice scan fan out across spans instead of
/// walking them serially; the per-slice results are identical either way.
fn verify_selected_file_ids_resolved(
    par2: &Par2FileSet,
    access: &dyn FileAccess,
    span_access: Option<&(dyn FileAccess + Sync)>,
    file_ids: &[FileId],
    options: &VerifyOptions,
    fast_verify: bool,
) -> VerificationResult {
    let mut files = Vec::new();
    let mut total_missing_blocks = 0u32;
    let mut resource_limit_reason = None;
    let total_files = file_ids.len() as u32;
    let mut bytes_processed = 0u64;

    for (file_index, file_id) in file_ids.iter().enumerate() {
        // Check cancellation before each file.
        if let Some(ref cancel) = options.cancel
            && cancel.is_cancelled()
        {
            break;
        }

        let desc = match par2.file_description(file_id) {
            Some(d) => d,
            None => continue,
        };
        let Some(slice_count) = bounded_slice_count(par2, desc.length) else {
            resource_limit_reason.get_or_insert_with(|| slice_limit_message(&desc.filename));
            files.push(resource_limited_verification(
                *file_id,
                desc.filename.clone(),
            ));
            continue;
        };
        let slice_count_u32 = slice_count as u32;

        if !access.file_exists(file_id) {
            total_missing_blocks = total_missing_blocks.saturating_add(slice_count_u32);
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status: FileStatus::Missing,
                valid_slices: vec![false; slice_count],
                missing_slice_count: slice_count_u32,
            });
            continue;
        }

        let Some(actual_len) = access.file_length(file_id) else {
            total_missing_blocks = total_missing_blocks.saturating_add(slice_count_u32);
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status: FileStatus::Damaged(slice_count_u32),
                valid_slices: vec![false; slice_count],
                missing_slice_count: slice_count_u32,
            });
            continue;
        };

        // Empty file: PAR2 spec says 0-length files have 0 slices.
        if desc.length == 0 {
            let hash_matches = fast_verify
                || (desc.hash_16k == desc.hash_full && desc.hash_full == checksum::md5(&[]));
            let status = if actual_len == 0 && hash_matches {
                FileStatus::Complete
            } else {
                FileStatus::Damaged(0)
            };
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status,
                valid_slices: vec![],
                missing_slice_count: 0,
            });
            continue;
        }

        // Check for files that should have content but are empty on disk.
        if actual_len == 0 && desc.length > 0 {
            total_missing_blocks = total_missing_blocks.saturating_add(slice_count_u32);
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status: FileStatus::Damaged(slice_count_u32),
                valid_slices: vec![false; slice_count],
                missing_slice_count: slice_count_u32,
            });
            continue;
        }

        // If IFSC data is missing for this file, we can't do slice-level verification.
        // Fall back to full-file hash check only. This can happen with truncated PAR2 files.
        if par2.file_checksums(file_id).is_none() {
            let full_ok = verify_full_hash(par2, file_id, access).unwrap_or(false);
            if full_ok {
                files.push(FileVerification {
                    file_id: *file_id,
                    filename: desc.filename.clone(),
                    status: FileStatus::Complete,
                    valid_slices: vec![true; slice_count],
                    missing_slice_count: 0,
                });
            } else {
                // Can't determine which slices are bad without IFSC data.
                // Mark all slices as damaged — repair will treat the whole file as needing recovery.
                total_missing_blocks = total_missing_blocks.saturating_add(slice_count_u32);
                files.push(FileVerification {
                    file_id: *file_id,
                    filename: desc.filename.clone(),
                    status: FileStatus::Damaged(slice_count_u32),
                    valid_slices: vec![false; slice_count],
                    missing_slice_count: slice_count_u32,
                });
            }
            bytes_processed += desc.length;
            if let Some(ref progress) = options.progress {
                progress(ProgressUpdate {
                    stage: ProgressStage::Verifying,
                    current: file_index as u32 + 1,
                    total: total_files,
                    bytes_processed,
                    total_bytes: None,
                    phase: ProgressPhase::Whole,
                });
            }
            continue;
        }

        if actual_len != desc.length {
            let valid = strict_slice_validity(
                par2,
                access,
                span_access,
                file_id,
                slice_count,
                Reads::of(options),
            );
            let damaged = valid.iter().filter(|&&v| !v).count() as u32;
            total_missing_blocks = total_missing_blocks.saturating_add(damaged);
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status: FileStatus::Damaged(damaged),
                valid_slices: valid,
                missing_slice_count: damaged,
            });
            continue;
        }

        // Per-slice evidence (opt-in): the caller has already proven some of
        // this file's slices, so read only the ones it has not. The spans that
        // are read take the same `check_slice_span` against the same IFSC
        // entries the fast and strict arms use, which is why composing this
        // with either is not a third verdict rule but the same one over fewer
        // slices. The whole-file MD5 arm cannot run once any slice is skipped —
        // there is no way to hash bytes that were never read — so completeness
        // is decided from slice proof, exactly the shape fast verify already
        // reports (see `verify_file_sliced` for why slice proof plus a matching
        // length is sound). An entry that proves nothing, or is the wrong shape
        // for this file's layout, never reaches here: `proven_slices_for` drops
        // it, and the file takes the pipeline it always took.
        if let Some(proven) = options.proven_slices_for(file_id, slice_count)
            && let Some(evidenced) =
                verify_file_sliced_serial_with_evidence(par2, access, file_id, Some(proven))
        {
            total_missing_blocks =
                total_missing_blocks.saturating_add(evidenced.missing_slice_count);
            files.push(evidenced);
            // Progress counts the file's coverage, not this pass's reads: the
            // evidence accounts for the bytes it did not read, and a progress
            // stream that stalled on a skipped range would misreport the work
            // remaining.
            bytes_processed += desc.length;
            if let Some(ref progress) = options.progress {
                progress(ProgressUpdate {
                    stage: ProgressStage::Verifying,
                    current: file_index as u32 + 1,
                    total: total_files,
                    bytes_processed,
                    total_bytes: None,
                    phase: ProgressPhase::Whole,
                });
            }
            continue;
        }

        // The serial entry point can run within file-parallel verification.
        // Read its spans on the current worker and fall back when IFSC is incomplete.
        if fast_verify && let Some(fast) = verify_file_sliced_serial(par2, access, file_id) {
            total_missing_blocks = total_missing_blocks.saturating_add(fast.missing_slice_count);
            files.push(fast);
            bytes_processed += desc.length;
            if let Some(ref progress) = options.progress {
                progress(ProgressUpdate {
                    stage: ProgressStage::Verifying,
                    current: file_index as u32 + 1,
                    total: total_files,
                    bytes_processed,
                    total_bytes: None,
                    phase: ProgressPhase::Whole,
                });
            }
            continue;
        }

        // One streaming pass computes the 16 KiB and whole-file MD5 chains and
        // CRC32s each slice out of the same buffer. Passing the IFSC entries is
        // gated on the count matching this file's slice count, which is the
        // precondition under which `verify_slices` indexes them; `actual_len ==
        // desc.length` is already established above.
        let checksums = par2
            .file_checksums(file_id)
            .filter(|checksums| checksums.len() == slice_count);
        if options.single_read
            && let Some(checksums) = checksums
        {
            let single = stream_strict_single_read(
                par2,
                file_id,
                access,
                checksums,
                single_read_may_join(span_access.is_some()),
            );
            let file = if single.complete {
                FileVerification {
                    file_id: *file_id,
                    filename: desc.filename.clone(),
                    status: FileStatus::Complete,
                    valid_slices: vec![true; slice_count],
                    missing_slice_count: 0,
                }
            } else {
                // Only a pass that could not cover the file reads it again.
                let valid = single.valid_slices.unwrap_or_else(|| {
                    strict_slice_validity(
                        par2,
                        access,
                        span_access,
                        file_id,
                        slice_count,
                        Reads::of(options),
                    )
                });
                let damaged = valid.iter().filter(|&&v| !v).count() as u32;
                total_missing_blocks = total_missing_blocks.saturating_add(damaged);
                FileVerification {
                    file_id: *file_id,
                    filename: desc.filename.clone(),
                    status: FileStatus::Damaged(damaged),
                    valid_slices: valid,
                    missing_slice_count: damaged,
                }
            };
            files.push(file);
            bytes_processed += desc.length;
            if let Some(ref progress) = options.progress {
                progress(ProgressUpdate {
                    stage: ProgressStage::Verifying,
                    current: file_index as u32 + 1,
                    total: total_files,
                    bytes_processed,
                    total_bytes: None,
                    phase: ProgressPhase::Whole,
                });
            }
            continue;
        }
        let outcome = stream_strict_hashes(par2, file_id, access, checksums).unwrap_or(
            StrictStreamOutcome::Hashes {
                quick_ok: false,
                full_ok: false,
            },
        );

        // Only an intact 16 KiB prefix *and* an intact whole-file MD5 mark a
        // file complete; every other outcome is the damaged branch, which
        // reports the per-slice validity vector. That collapse is why the
        // stream may abandon the MD5 chain once a slice CRC32 has proven the
        // content differs: the abandoned chain's only reachable verdict was
        // `full_ok == false`, which lands in this same branch. Believing
        // otherwise would require an MD5 second-preimage — the assumption the
        // `full_ok == true` arm already rests on.
        let complete = matches!(
            outcome,
            StrictStreamOutcome::Hashes {
                quick_ok: true,
                full_ok: true
            }
        );
        if complete {
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status: FileStatus::Complete,
                valid_slices: vec![true; slice_count],
                missing_slice_count: 0,
            });
        } else {
            let valid = strict_slice_validity(
                par2,
                access,
                span_access,
                file_id,
                slice_count,
                Reads::of(options),
            );
            let damaged = valid.iter().filter(|&&v| !v).count() as u32;
            total_missing_blocks = total_missing_blocks.saturating_add(damaged);
            // Slice checks can identify usable blocks, but only a full
            // length+MD5 match is allowed to mark a file complete, so a
            // zero-damage slice scan still reports `Damaged(0)` here.
            files.push(FileVerification {
                file_id: *file_id,
                filename: desc.filename.clone(),
                status: FileStatus::Damaged(damaged),
                valid_slices: valid,
                missing_slice_count: damaged,
            });
        }

        bytes_processed += desc.length;
        if let Some(ref progress) = options.progress {
            progress(ProgressUpdate {
                stage: ProgressStage::Verifying,
                current: file_index as u32 + 1,
                total: total_files,
                bytes_processed,
                total_bytes: None,
                phase: ProgressPhase::Whole,
            });
        }
    }

    let recovery_blocks_available = par2.recovery_block_count();
    let repairable = repairability_for_result_with_resource_limit(
        &files,
        total_missing_blocks,
        recovery_blocks_available,
        resource_limit_reason,
    );
    let missing_descriptions = file_ids
        .iter()
        .copied()
        .filter(|id| par2.file_description(id).is_none())
        .collect();
    let repairable = with_missing_descriptions(repairable, missing_descriptions);

    VerificationResult {
        files,
        recovery_blocks_available,
        total_missing_blocks,
        repairable,
    }
}

#[cfg(test)]
mod streaming_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::{self, SliceChecksumState};
    use crate::packet::header;
    use crate::par2_set::Par2FileSet;
    use crate::types::SliceChecksum;
    use md5::{Digest, Md5};
    use std::collections::HashMap;
    use std::io::{self, Cursor};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    /// Helper to build a complete valid packet (header + body).
    fn make_full_packet(packet_type: &[u8; 16], body: &[u8], recovery_set_id: [u8; 16]) -> Vec<u8> {
        let length = (header::HEADER_SIZE + body.len()) as u64;
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&recovery_set_id);
        hash_input.extend_from_slice(packet_type);
        hash_input.extend_from_slice(body);
        let packet_hash: [u8; 16] = Md5::digest(&hash_input).into();

        let mut data = Vec::new();
        data.extend_from_slice(header::MAGIC);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&packet_hash);
        data.extend_from_slice(&recovery_set_id);
        data.extend_from_slice(packet_type);
        data.extend_from_slice(body);
        data
    }

    /// Build a Par2FileSet and MemoryFileAccess for testing.
    /// Creates a single file with known content and matching checksums.
    fn setup_test_set(
        file_data: &[u8],
        slice_size: u64,
    ) -> (Par2FileSet, MemoryFileAccess, FileId) {
        setup_test_set_with_full_hash(file_data, slice_size, None)
    }

    #[test]
    fn missing_descriptions_never_verify_as_complete() {
        for all_missing in [false, true] {
            let (mut set, access, id) = setup_test_set(b"AAAA", 4);
            let unknown = FileId::from_bytes([0x42; 16]);
            set.recovery_file_ids.push(unknown);
            if all_missing {
                set.files.clear();
            }
            for fast in [false, true] {
                let serial = verify_selected_file_ids_resolved(
                    &set,
                    &access,
                    None,
                    &set.recovery_file_ids,
                    &VerifyOptions::default(),
                    fast,
                );
                let parallel = verify_selected_file_ids_parallel_with_options(
                    &set,
                    &access,
                    &set.recovery_file_ids,
                    &VerifyOptions {
                        fast_verify: fast,
                        ..VerifyOptions::default()
                    },
                );
                for mut result in [serial, parallel] {
                    let expected = if all_missing {
                        vec![id, unknown]
                    } else {
                        vec![unknown]
                    };
                    assert!(matches!(&result.repairable,
                        Repairability::IncompleteMetadata { file_ids } if *file_ids == expected));
                    assert!(result.needs_repair());
                    result.refresh_repairability();
                    assert!(matches!(&result.repairable,
                        Repairability::IncompleteMetadata { file_ids } if *file_ids == expected));
                    assert!(matches!(
                        crate::repair::plan_repair(&set, &result),
                        Err(crate::error::Par2Error::InsufficientCriticalData { .. })
                    ));
                }
            }
        }
    }

    #[test]
    fn missing_descriptions_remain_until_each_id_is_reverified() {
        let (mut set, access, known) = setup_test_set(b"AAAA", 4);
        let unknown = FileId::from_bytes([0x42; 16]);
        set.recovery_file_ids.push(unknown);
        let description = set.files.remove(&known).unwrap();
        let base = verify_selected_file_ids(&set, &access, &set.recovery_file_ids);
        set.files.insert(known, description);
        let known_update = verify_selected_file_ids(&set, &access, &[known]);
        let merged = merge_verification_results(&set, &base, known_update);
        assert_eq!(merged.files.len(), 1);
        assert_eq!(merged.files[0].file_id, known);
        assert!(matches!(&merged.repairable,
            Repairability::IncompleteMetadata { file_ids } if *file_ids == vec![unknown]));
        let no_update = verify_selected_file_ids(&set, &access, &[]);
        let unchanged = merge_verification_results(&set, &merged, no_update);
        assert!(matches!(&unchanged.repairable,
            Repairability::IncompleteMetadata { file_ids } if *file_ids == vec![unknown]));
    }

    #[test]
    fn missing_description_reverification_replaces_an_existing_file_result() {
        let (mut set, access, id) = setup_test_set(b"AAAA", 4);
        let complete = verify_selected_file_ids(&set, &access, &[id]);
        let description = set.files.remove(&id).unwrap();
        let unknown = verify_selected_file_ids(&set, &access, &[id]);
        let incomplete = merge_verification_results(&set, &complete, unknown);
        assert!(incomplete.needs_repair());
        set.files.insert(id, description);
        let update = verify_selected_file_ids(&set, &access, &[id]);
        let resolved = merge_verification_results(&set, &incomplete, update);
        assert_eq!(resolved.files.len(), 1);
        assert!(!resolved.needs_repair());
        assert!(matches!(resolved.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn resolving_a_description_does_not_clear_a_resource_limit() {
        // Four bytes per slice put the described file past the slice limit, so
        // it is never read.
        let data = vec![0x41u8; (MAX_SLICES_PER_FILE + 1) * 4];
        let (mut set, mut access, limited) = setup_test_set(&data, 4);
        let (other_set, _, other) = setup_test_set(b"BBBB", 4);
        set.recovery_file_ids.push(other);
        access.add_file(other, b"BBBB".to_vec());
        let ids = set.recovery_file_ids.clone();
        for parallel in [false, true] {
            let verify = |set: &Par2FileSet, ids: &[FileId]| {
                if parallel {
                    verify_selected_file_ids_parallel(set, &access, ids)
                } else {
                    verify_selected_file_ids(set, &access, ids)
                }
            };
            let base = verify(&set, &ids);
            assert!(matches!(&base.repairable,
                Repairability::IncompleteMetadata { file_ids } if *file_ids == vec![other]));

            let mut described = set.clone();
            described
                .files
                .insert(other, other_set.files[&other].clone());
            described
                .slice_checksums
                .insert(other, other_set.slice_checksums[&other].clone());
            let update = verify(&described, &[other]);
            let merged = merge_verification_results(&described, &base, update);
            assert_eq!(merged.files.len(), 2);
            assert_eq!(merged.files[0].file_id, limited);
            assert!(matches!(
                merged.repairable,
                Repairability::ResourceLimited { .. }
            ));
        }
    }

    #[test]
    fn missing_description_can_be_resolved_by_a_later_verification() {
        let (mut set, access, id) = setup_test_set(b"AAAA", 4);
        let description = set.files.remove(&id).unwrap();
        let base = verify_selected_file_ids(&set, &access, &[id]);
        set.files.insert(id, description);
        let update = verify_repaired_file_ids_parallel(&set, &access, &[id]);
        let merged = merge_verification_results(&set, &base, update);
        assert_eq!(merged.files.len(), 1);
        assert_eq!(merged.files[0].file_id, id);
        assert!(!merged.needs_repair());
        assert!(matches!(merged.repairable, Repairability::NotNeeded));
    }

    /// [`setup_test_set`], optionally describing a different whole-file MD5
    /// than the data actually has. That combination cannot arise from real
    /// damage (it would need an MD5 collision), but it is the only way to
    /// exercise the strict pipeline's "whole-file hash disagrees while every
    /// slice checks out" verdict.
    fn setup_test_set_with_full_hash(
        file_data: &[u8],
        slice_size: u64,
        full_hash_override: Option<[u8; 16]>,
    ) -> (Par2FileSet, MemoryFileAccess, FileId) {
        let file_length = file_data.len() as u64;
        let hash_full = full_hash_override.unwrap_or_else(|| checksum::md5(file_data));
        let hash_16k_data = &file_data[..file_data.len().min(16384)];
        let hash_16k = checksum::md5(hash_16k_data);

        // Compute file_id: MD5(hash_16k || length || filename)
        let filename = b"testfile.dat";
        let mut id_input = Vec::new();
        id_input.extend_from_slice(&hash_16k);
        id_input.extend_from_slice(&file_length.to_le_bytes());
        id_input.extend_from_slice(filename);
        let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
        let file_id = FileId::from_bytes(file_id_bytes);

        // Build slice checksums
        let num_slices = if file_length == 0 {
            0
        } else {
            file_length.div_ceil(slice_size) as usize
        };

        let mut checksums = Vec::new();
        for i in 0..num_slices {
            let offset = i as u64 * slice_size;
            let end = ((offset + slice_size) as usize).min(file_data.len());
            let slice_data = &file_data[offset as usize..end];

            let mut state = SliceChecksumState::new();
            state.update(slice_data);
            let pad_to = if (slice_data.len() as u64) < slice_size {
                Some(slice_size)
            } else {
                None
            };
            let (crc, md5) = state.finalize(pad_to);
            checksums.push(SliceChecksum { crc32: crc, md5 });
        }

        // Build main body and RSID
        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&1u32.to_le_bytes());
        main_body.extend_from_slice(&file_id_bytes);
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        // File description body
        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&file_id_bytes);
        fd_body.extend_from_slice(&hash_full);
        fd_body.extend_from_slice(&hash_16k);
        fd_body.extend_from_slice(&file_length.to_le_bytes());
        fd_body.extend_from_slice(filename);
        // Pad to multiple of 4
        while fd_body.len() % 4 != 0 {
            fd_body.push(0);
        }

        // IFSC body
        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(&file_id_bytes);
        for cs in &checksums {
            ifsc_body.extend_from_slice(&cs.md5);
            ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
        }

        // Build stream
        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, &ifsc_body, rsid));

        let set = Par2FileSet::from_files(&[&stream]).unwrap();

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, file_data.to_vec());

        (set, access, file_id)
    }

    #[test]
    fn memory_access_reads_nothing_at_an_offset_past_four_gib() {
        let file_id = FileId::from_bytes([0x31; 16]);
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, b"0123456789".to_vec());
        let offset = (1u64 << 32) + 2;
        let mut dst = [0u8; 4];
        assert_eq!(
            access
                .read_file_range_into(&file_id, offset, &mut dst)
                .unwrap(),
            0
        );
        assert!(
            access
                .read_file_range(&file_id, offset, 4)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            access.read_file_range_into(&file_id, 2, &mut dst).unwrap(),
            4
        );
        assert_eq!(&dst, b"2345");
    }

    fn setup_test_set_multi(
        files: &[(&[u8], &str)],
        slice_size: u64,
    ) -> (Par2FileSet, MemoryFileAccess, Vec<FileId>) {
        let mut file_ids = Vec::new();
        let mut fd_bodies = Vec::new();
        let mut ifsc_bodies = Vec::new();
        let mut access = MemoryFileAccess::new();

        for &(file_data, filename) in files {
            let file_length = file_data.len() as u64;
            let hash_full = checksum::md5(file_data);
            let hash_16k = checksum::md5(&file_data[..file_data.len().min(16384)]);

            let mut id_input = Vec::new();
            id_input.extend_from_slice(&hash_16k);
            id_input.extend_from_slice(&file_length.to_le_bytes());
            id_input.extend_from_slice(filename.as_bytes());
            let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
            let file_id = FileId::from_bytes(file_id_bytes);
            file_ids.push(file_id);
            access.add_file(file_id, file_data.to_vec());

            let num_slices = if file_length == 0 {
                0
            } else {
                file_length.div_ceil(slice_size) as usize
            };

            let mut checksums = Vec::new();
            for i in 0..num_slices {
                let offset = i as u64 * slice_size;
                let end = ((offset + slice_size) as usize).min(file_data.len());
                let slice_data = &file_data[offset as usize..end];

                let mut state = SliceChecksumState::new();
                state.update(slice_data);
                let pad_to = if (slice_data.len() as u64) < slice_size {
                    Some(slice_size)
                } else {
                    None
                };
                let (crc, md5) = state.finalize(pad_to);
                checksums.push(SliceChecksum { crc32: crc, md5 });
            }

            let mut fd_body = Vec::new();
            fd_body.extend_from_slice(&file_id_bytes);
            fd_body.extend_from_slice(&hash_full);
            fd_body.extend_from_slice(&hash_16k);
            fd_body.extend_from_slice(&file_length.to_le_bytes());
            fd_body.extend_from_slice(filename.as_bytes());
            while fd_body.len() % 4 != 0 {
                fd_body.push(0);
            }
            fd_bodies.push(fd_body);

            let mut ifsc_body = Vec::new();
            ifsc_body.extend_from_slice(&file_id_bytes);
            for cs in &checksums {
                ifsc_body.extend_from_slice(&cs.md5);
                ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
            }
            ifsc_bodies.push(ifsc_body);
        }

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&(file_ids.len() as u32).to_le_bytes());
        for file_id in &file_ids {
            main_body.extend_from_slice(file_id.as_bytes());
        }
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        for fd_body in &fd_bodies {
            stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, fd_body, rsid));
        }
        for ifsc_body in &ifsc_bodies {
            stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, ifsc_body, rsid));
        }

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        (set, access, file_ids)
    }

    fn setup_oversized_file_set() -> Par2FileSet {
        let slice_size = 4u64;
        let file_length = (MAX_SLICES_PER_FILE as u64 + 1) * slice_size;
        let filename = b"huge.dat";
        let hash_full = [0u8; 16];
        let hash_16k = [0u8; 16];

        let mut id_input = Vec::new();
        id_input.extend_from_slice(&hash_16k);
        id_input.extend_from_slice(&file_length.to_le_bytes());
        id_input.extend_from_slice(filename);
        let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&1u32.to_le_bytes());
        main_body.extend_from_slice(&file_id_bytes);
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&file_id_bytes);
        fd_body.extend_from_slice(&hash_full);
        fd_body.extend_from_slice(&hash_16k);
        fd_body.extend_from_slice(&file_length.to_le_bytes());
        fd_body.extend_from_slice(filename);
        while fd_body.len() % 4 != 0 {
            fd_body.push(0);
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));

        Par2FileSet::from_files(&[&stream]).unwrap()
    }

    struct ReadIntoOnlyAccess {
        files: HashMap<FileId, Vec<u8>>,
    }

    impl FileAccess for ReadIntoOnlyAccess {
        fn read_file_range(
            &self,
            _file_id: &FileId,
            _offset: u64,
            _len: u64,
        ) -> io::Result<Vec<u8>> {
            panic!("read_file_range should not be used by quick_check_16k")
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> io::Result<usize> {
            let data = self
                .files
                .get(file_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
            let offset = offset as usize;
            if offset >= data.len() {
                return Ok(0);
            }
            let end = (offset + dst.len()).min(data.len());
            let read_len = end - offset;
            dst[..read_len].copy_from_slice(&data[offset..end]);
            Ok(read_len)
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.files.contains_key(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.files.get(file_id).map(|data| data.len() as u64)
        }

        fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
            self.files
                .get(file_id)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))
        }

        fn write_file_range(
            &mut self,
            _file_id: &FileId,
            _offset: u64,
            _data: &[u8],
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "test access is read-only",
            ))
        }
    }

    struct SequentialOnlyAccess {
        files: HashMap<FileId, Vec<u8>>,
    }

    impl FileAccess for SequentialOnlyAccess {
        fn read_file_range(
            &self,
            _file_id: &FileId,
            _offset: u64,
            _len: u64,
        ) -> io::Result<Vec<u8>> {
            panic!("read_file_range should not be used when a sequential reader is available")
        }

        fn read_file_range_into(
            &self,
            _file_id: &FileId,
            _offset: u64,
            _dst: &mut [u8],
        ) -> io::Result<usize> {
            panic!("read_file_range_into should not be used when a sequential reader is available")
        }

        fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
            let data = self
                .files
                .get(file_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
            Ok(Some(Box::new(Cursor::new(data.clone()))))
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.files.contains_key(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.files.get(file_id).map(|data| data.len() as u64)
        }

        fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
            self.files
                .get(file_id)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))
        }

        fn write_file_range(
            &mut self,
            _file_id: &FileId,
            _offset: u64,
            _data: &[u8],
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "test access is read-only",
            ))
        }
    }

    struct CountingSequentialAccess {
        files: HashMap<FileId, Vec<u8>>,
        open_calls: Arc<AtomicUsize>,
    }

    impl FileAccess for CountingSequentialAccess {
        fn read_file_range(
            &self,
            _file_id: &FileId,
            _offset: u64,
            _len: u64,
        ) -> io::Result<Vec<u8>> {
            panic!("read_file_range should not be used when a sequential reader is available")
        }

        fn read_file_range_into(
            &self,
            _file_id: &FileId,
            _offset: u64,
            _dst: &mut [u8],
        ) -> io::Result<usize> {
            panic!("read_file_range_into should not be used when a sequential reader is available")
        }

        fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
            self.open_calls.fetch_add(1, Ordering::Relaxed);
            let data = self
                .files
                .get(file_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
            Ok(Some(Box::new(Cursor::new(data.clone()))))
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.files.contains_key(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.files.get(file_id).map(|data| data.len() as u64)
        }

        fn read_file(&self, _file_id: &FileId) -> io::Result<Vec<u8>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "force streaming path in this test",
            ))
        }

        fn write_file_range(
            &mut self,
            _file_id: &FileId,
            _offset: u64,
            _data: &[u8],
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "test access is read-only",
            ))
        }
    }

    #[test]
    fn verify_slices_from_crcs_intact() {
        let file_data = vec![0xABu8; 2048];
        let (set, _access, file_id) = setup_test_set(&file_data, 1024);

        // Compute per-slice CRC32s manually.
        let crc0 = checksum::crc32(&file_data[0..1024]);
        let crc1 = checksum::crc32(&file_data[1024..2048]);

        let result = verify_slices_from_crcs(&set, &file_id, &[crc0, crc1]).unwrap();
        assert_eq!(result, vec![true, true]);
    }

    #[test]
    fn verify_slices_from_crcs_damaged() {
        let file_data = vec![0xABu8; 2048];
        let (set, _access, file_id) = setup_test_set(&file_data, 1024);

        let crc0 = checksum::crc32(&file_data[0..1024]);
        let wrong_crc = 0xDEADBEEF;

        let result = verify_slices_from_crcs(&set, &file_id, &[crc0, wrong_crc]).unwrap();
        assert_eq!(result, vec![true, false]);
    }

    #[test]
    fn verify_slices_from_crcs_with_padding() {
        // 1500 bytes, 1024 slice size -> last slice is 476 bytes, zero-padded to 1024
        let file_data = vec![0xCDu8; 1500];
        let (set, _access, file_id) = setup_test_set(&file_data, 1024);

        let crc0 = checksum::crc32(&file_data[0..1024]);
        // PAR2 checksums include zero-padding on the last slice
        let mut padded_last = file_data[1024..1500].to_vec();
        padded_last.resize(1024, 0);
        let crc1 = checksum::crc32(&padded_last);

        let result = verify_slices_from_crcs(&set, &file_id, &[crc0, crc1]).unwrap();
        assert_eq!(result, vec![true, true]);
    }

    #[test]
    fn verify_intact_file() {
        let file_data = vec![0xABu8; 2048];
        let (set, access, file_id) = setup_test_set(&file_data, 1024);

        // Quick check
        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(true));

        // Full hash
        assert_eq!(verify_full_hash(&set, &file_id, &access), Some(true));

        // Slice verification
        let slices = verify_slices(&set, &file_id, &access).unwrap();
        assert_eq!(slices.len(), 2);
        assert!(slices.iter().all(|&v| v));

        // Full verification
        let result = verify_all(&set, &access);
        assert_eq!(result.files.len(), 1);
        assert!(matches!(result.files[0].status, FileStatus::Complete));
        assert_eq!(result.total_missing_blocks, 0);
        assert!(matches!(result.repairable, Repairability::NotNeeded));
    }

    #[test]
    fn verify_damaged_file() {
        let mut file_data = vec![0xABu8; 2048];
        let (set, mut access, file_id) = setup_test_set(&file_data, 1024);

        // Corrupt the second slice
        file_data[1024] ^= 0xFF;
        file_data[1025] ^= 0xFF;
        access.add_file(file_id, file_data);

        // Slice verification should show second slice damaged
        let slices = verify_slices(&set, &file_id, &access).unwrap();
        assert!(slices[0]); // first slice intact
        assert!(!slices[1]); // second slice damaged

        // Full verification
        let result = verify_all(&set, &access);
        assert_eq!(result.files.len(), 1);
        assert!(matches!(result.files[0].status, FileStatus::Damaged(1)));
        assert_eq!(result.total_missing_blocks, 1);
    }

    #[test]
    fn verify_missing_file() {
        let file_data = vec![0xABu8; 2048];
        let (set, _, _file_id) = setup_test_set(&file_data, 1024);

        // Don't add file to access
        let access = MemoryFileAccess::new();

        let result = verify_all(&set, &access);
        assert_eq!(result.files.len(), 1);
        assert!(matches!(result.files[0].status, FileStatus::Missing));
        assert_eq!(result.total_missing_blocks, 2);
    }

    #[test]
    fn verify_file_with_partial_last_slice() {
        // File is 1500 bytes with 1024-byte slices -> 2 slices, last is 476 bytes
        let file_data = vec![0xCDu8; 1500];
        let (set, access, file_id) = setup_test_set(&file_data, 1024);

        let slices = verify_slices(&set, &file_id, &access).unwrap();
        assert_eq!(slices.len(), 2);
        assert!(slices[0]);
        assert!(slices[1]); // Last partial slice should still verify with padding
    }

    /// A file cut short loses slices whose bytes were zeros. Zero padding
    /// would reproduce their checksums from nothing, but repair reads a valid
    /// slice from disk, so they must be reported damaged.
    #[test]
    fn truncated_file_does_not_keep_zero_slices_past_its_end() {
        let mut file_data = vec![0xABu8; 16];
        file_data.resize(33, 0);
        let (set, _, file_id) = setup_test_set(&file_data, 8);
        for kept in [12usize, 16, 24, 30, 32] {
            let mut access = MemoryFileAccess::new();
            access.add_file(file_id, file_data[..kept].to_vec());
            let expected: Vec<bool> = (0..5).map(|slice| (slice + 1) * 8 <= kept).collect();
            assert_eq!(
                verify_slices(&set, &file_id, &access).unwrap(),
                expected,
                "kept {kept}"
            );
            let result = verify_all(&set, &access);
            assert_eq!(result.files[0].valid_slices, expected, "kept {kept}");
        }
    }

    #[test]
    fn quick_check_missing_file() {
        let file_data = vec![0xABu8; 100];
        let (set, _, file_id) = setup_test_set(&file_data, 1024);
        let access = MemoryFileAccess::new();

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(false));
    }

    #[test]
    fn quick_check_short_file_matches_and_detects_corruption() {
        let file_data = b"short-par2-file".to_vec();
        let (set, mut access, file_id) = setup_test_set(&file_data, 1024);

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(true));

        let mut corrupted = file_data.clone();
        corrupted[3] ^= 0xFF;
        access.add_file(file_id, corrupted);

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(false));
    }

    #[test]
    fn quick_check_exact_16k_boundary_matches_and_detects_corruption() {
        let file_data = (0..QUICK_CHECK_16K_BYTES)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let (set, mut access, file_id) = setup_test_set(&file_data, 4096);

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(true));

        let mut corrupted = file_data.clone();
        corrupted[QUICK_CHECK_16K_BYTES - 1] ^= 0x55;
        access.add_file(file_id, corrupted);

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(false));
    }

    #[test]
    fn quick_check_uses_read_into_path() {
        let file_data = vec![0x5Au8; 4096];
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let access = ReadIntoOnlyAccess {
            files: access.files,
        };

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(true));
    }

    #[test]
    fn quick_check_uses_sequential_reader_when_available() {
        let file_data = vec![0x6Bu8; 4096];
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let access = SequentialOnlyAccess {
            files: access.files,
        };

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(true));
    }

    #[test]
    fn verify_full_hash_uses_sequential_reader_when_available() {
        let file_data = (0..(QUICK_CHECK_16K_BYTES + 4096))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let access = SequentialOnlyAccess {
            files: access.files,
        };

        assert_eq!(verify_full_hash(&set, &file_id, &access), Some(true));
    }

    #[test]
    fn verify_selected_file_ids_uses_single_sequential_pass_for_healthy_file() {
        let file_data = (0..(QUICK_CHECK_16K_BYTES + 4096))
            .map(|i| (i % 241) as u8)
            .collect::<Vec<_>>();
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let open_calls = Arc::new(AtomicUsize::new(0));
        let access = CountingSequentialAccess {
            files: access.files,
            open_calls: open_calls.clone(),
        };

        // The strict path reads the file sequentially.
        let verification = verify_selected_file_ids_resolved(
            &set,
            &access,
            None,
            &[file_id],
            &VerifyOptions::default(),
            false,
        );

        assert_eq!(verification.total_missing_blocks, 0);
        assert!(matches!(verification.files[0].status, FileStatus::Complete));
        assert_eq!(open_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn verify_slices_uses_batched_sequential_reader_when_available() {
        let file_data = (0..8192)
            .map(|i| (i as u8).wrapping_mul(13).wrapping_add(7))
            .collect::<Vec<_>>();
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let access = SequentialOnlyAccess {
            files: access.files,
        };

        let slices = verify_slices(&set, &file_id, &access).unwrap();
        assert_eq!(slices, vec![true; 8]);
    }

    #[test]
    fn verifier_falls_back_to_read_into_when_no_sequential_reader_exists() {
        let file_data = (0..8192)
            .map(|i| (i as u8).wrapping_mul(17).wrapping_add(11))
            .collect::<Vec<_>>();
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let access = ReadIntoOnlyAccess {
            files: access.files,
        };

        assert_eq!(verify_full_hash(&set, &file_id, &access), Some(true));
        assert_eq!(verify_slices(&set, &file_id, &access), Some(vec![true; 8]));
    }

    #[test]
    fn verify_selected_file_ids_reuses_quick_check_scratch_without_allocating_reads() {
        let file_a = vec![0x11u8; 2048];
        let file_b = (0..(QUICK_CHECK_16K_BYTES + 257))
            .map(|i| (i % 239) as u8)
            .collect::<Vec<_>>();
        let files = [
            (file_a.as_slice(), "alpha.bin"),
            (file_b.as_slice(), "beta.bin"),
        ];
        let (set, access, file_ids) = setup_test_set_multi(&files, 1024);
        let access = ReadIntoOnlyAccess {
            files: access.files,
        };

        // Exercise scratch reuse in the strict verifier.
        let verification = verify_selected_file_ids_resolved(
            &set,
            &access,
            None,
            &file_ids,
            &VerifyOptions::default(),
            false,
        );

        assert_eq!(verification.files.len(), 2);
        assert!(
            verification
                .files
                .iter()
                .all(|file| matches!(file.status, FileStatus::Complete))
        );
        assert_eq!(verification.total_missing_blocks, 0);
    }

    #[test]
    fn verify_repairable_assessment() {
        let file_data = vec![0xABu8; 4096];
        let (mut set, mut access, file_id) = setup_test_set(&file_data, 1024);

        // Corrupt data
        let mut corrupted = file_data.clone();
        corrupted[0] ^= 0xFF;
        access.add_file(file_id, corrupted);

        // Add some recovery blocks
        use crate::par2_set::RecoverySlice;
        use bytes::Bytes;
        set.recovery_slices.insert(
            0,
            RecoverySlice {
                exponent: 0,
                data: Bytes::from(vec![0u8; 1024]).into(),
            },
        );
        set.recovery_slices.insert(
            1,
            RecoverySlice {
                exponent: 1,
                data: Bytes::from(vec![0u8; 1024]).into(),
            },
        );

        let result = verify_all(&set, &access);
        // 1 damaged slice, 2 recovery blocks available
        assert!(matches!(
            result.repairable,
            Repairability::Repairable {
                blocks_needed: 1,
                blocks_available: 2
            }
        ));
    }

    #[test]
    fn verify_insufficient_recovery() {
        let file_data = vec![0xABu8; 4096];
        let (set, _, _file_id) = setup_test_set(&file_data, 1024);
        let access = MemoryFileAccess::new(); // file missing = 4 slices needed, 0 available

        let result = verify_all(&set, &access);
        assert!(matches!(
            result.repairable,
            Repairability::Insufficient { .. }
        ));
    }

    #[test]
    fn verify_resource_limited_file_does_not_inflate_missing_blocks() {
        let set = setup_oversized_file_set();
        let access = MemoryFileAccess::new();

        let result = verify_all(&set, &access);

        assert_eq!(result.total_missing_blocks, 0);
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].missing_slice_count, 0);
        assert!(result.files[0].valid_slices.is_empty());
        assert!(matches!(result.files[0].status, FileStatus::Damaged(0)));
        match result.repairable {
            Repairability::ResourceLimited { reason } => {
                assert!(reason.contains("huge.dat"));
            }
            other => panic!("expected resource-limited repairability, got {other:?}"),
        }
    }

    #[test]
    fn verify_large_file_multiple_slices() {
        // 10 slices worth of data
        let file_data: Vec<u8> = (0..10240u32).map(|i| (i % 256) as u8).collect();
        let (set, access, file_id) = setup_test_set(&file_data, 1024);

        let slices = verify_slices(&set, &file_id, &access).unwrap();
        assert_eq!(slices.len(), 10);
        assert!(slices.iter().all(|&v| v));
    }

    #[test]
    fn verify_corrupted_first_slice_16k_check_fails() {
        let file_data = vec![0xABu8; 4096];
        let (set, mut access, file_id) = setup_test_set(&file_data, 1024);

        // Corrupt the first byte
        let mut corrupted = file_data.clone();
        corrupted[0] ^= 0xFF;
        access.add_file(file_id, corrupted);

        assert_eq!(quick_check_16k(&set, &file_id, &access), Some(false));
    }

    #[test]
    fn verify_selected_file_ids_only_counts_requested_files() {
        let good = vec![0x11u8; 2048];
        let damaged = vec![0x22u8; 2048];
        let (set, mut access, file_ids) =
            setup_test_set_multi(&[(&good, "good.rar"), (&damaged, "damaged.rar")], 1024);

        let mut corrupted = damaged.clone();
        corrupted[0] ^= 0xFF;
        access.add_file(file_ids[1], corrupted);

        let selected = verify_selected_file_ids(&set, &access, &[file_ids[0]]);
        assert_eq!(selected.files.len(), 1);
        assert_eq!(selected.total_missing_blocks, 0);
        assert!(matches!(selected.repairable, Repairability::NotNeeded));

        let damaged_only = verify_selected_file_ids(&set, &access, &[file_ids[1]]);
        assert_eq!(damaged_only.files.len(), 1);
        assert_eq!(damaged_only.total_missing_blocks, 1);
        assert!(matches!(
            damaged_only.files[0].status,
            FileStatus::Damaged(1)
        ));
    }

    #[test]
    fn parallel_selected_verify_matches_serial() {
        let intact = vec![0x11u8; 4096];
        let damaged = vec![0x22u8; 4096];
        let truncated = vec![0x33u8; 4096];
        let (set, mut access, file_ids) = setup_test_set_multi(
            &[
                (&intact, "intact.rar"),
                (&damaged, "damaged.rar"),
                (&truncated, "truncated.rar"),
            ],
            1024,
        );

        let mut corrupted = damaged.clone();
        corrupted[1500] ^= 0xFF;
        corrupted[3000] ^= 0xFF;
        access.add_file(file_ids[1], corrupted);
        access.add_file(file_ids[2], truncated[..2500].to_vec());

        let serial = verify_selected_file_ids(&set, &access, &file_ids);
        let parallel = verify_selected_file_ids_parallel(&set, &access, &file_ids);
        assert!(serial.total_missing_blocks > 0, "fixture must have damage");
        assert_eq!(
            format!("{serial:?}"),
            format!("{parallel:?}"),
            "parallel selected verify must match the serial pipeline exactly"
        );

        // Merging the post-repair way: overlaying a subset onto a base
        // keeps untouched entries and recomputes the totals.
        let base = verify_selected_file_ids(&set, &access, &file_ids);
        let fixed_subset = {
            let mut fixed = MemoryFileAccess::new();
            fixed.add_file(file_ids[0], intact.clone());
            fixed.add_file(file_ids[1], damaged.clone());
            fixed.add_file(file_ids[2], truncated.clone());
            verify_selected_file_ids_parallel(&set, &fixed, &file_ids[1..])
        };
        let merged = merge_verification_results(&set, &base, fixed_subset);
        assert_eq!(merged.files.len(), file_ids.len());
        assert_eq!(merged.total_missing_blocks, 0);
        assert!(
            merged
                .files
                .iter()
                .all(|file| matches!(file.status, FileStatus::Complete)),
            "merged result must show all files complete: {merged:?}"
        );
        assert!(matches!(merged.repairable, Repairability::NotNeeded));
    }

    /// Like [`setup_test_set`] but omits the IFSC packet, so the resulting set
    /// has no per-slice checksums (`file_checksums` returns `None`). Used to
    /// prove fast verify falls back to the serial full-hash pipeline.
    fn setup_test_set_no_ifsc(
        file_data: &[u8],
        slice_size: u64,
    ) -> (Par2FileSet, MemoryFileAccess, FileId) {
        let file_length = file_data.len() as u64;
        let hash_full = checksum::md5(file_data);
        let hash_16k = checksum::md5(&file_data[..file_data.len().min(16384)]);

        let filename = b"testfile.dat";
        let mut id_input = Vec::new();
        id_input.extend_from_slice(&hash_16k);
        id_input.extend_from_slice(&file_length.to_le_bytes());
        id_input.extend_from_slice(filename);
        let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
        let file_id = FileId::from_bytes(file_id_bytes);

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&slice_size.to_le_bytes());
        main_body.extend_from_slice(&1u32.to_le_bytes());
        main_body.extend_from_slice(&file_id_bytes);
        let rsid: [u8; 16] = Md5::digest(&main_body).into();

        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&file_id_bytes);
        fd_body.extend_from_slice(&hash_full);
        fd_body.extend_from_slice(&hash_16k);
        fd_body.extend_from_slice(&file_length.to_le_bytes());
        fd_body.extend_from_slice(filename);
        while fd_body.len() % 4 != 0 {
            fd_body.push(0);
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, file_data.to_vec());
        (set, access, file_id)
    }

    fn strict_opts() -> VerifyOptions {
        VerifyOptions {
            fast_verify: false,
            ..Default::default()
        }
    }

    fn fast_opts() -> VerifyOptions {
        VerifyOptions {
            fast_verify: true,
            ..Default::default()
        }
    }

    #[test]
    fn fast_verify_intact_matches_strict() {
        // Partial last slice (1500 % 1024) exercises tail zero-padding.
        let file_data = vec![0xA7u8; 1500];
        let (set, access, file_id) = setup_test_set(&file_data, 1024);

        let strict =
            verify_selected_file_ids_with_options(&set, &access, &[file_id], &strict_opts());
        let fast = verify_selected_file_ids_with_options(&set, &access, &[file_id], &fast_opts());

        assert!(matches!(fast.files[0].status, FileStatus::Complete));
        assert_eq!(fast.files[0].valid_slices, vec![true; 2]);
        assert_eq!(fast.total_missing_blocks, 0);
        assert!(matches!(fast.repairable, Repairability::NotNeeded));
        assert_eq!(
            format!("{strict:?}"),
            format!("{fast:?}"),
            "fast intact result must match strict byte for byte"
        );
    }

    #[test]
    fn fast_verify_uses_only_non_allocating_reads() {
        // The span reader must go through `read_file_slice_into` (looping
        // `read_file_range_into` on a reused scratch buffer), never the
        // allocating `read_file_range` this mock forbids.
        // 17 full slices + a 460-byte tail exercises several SIMD MD5 lane
        // batches within one span plus the padded-tail lane.
        let file_data = (0..(QUICK_CHECK_16K_BYTES + 1500))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let (set, access, file_id) = setup_test_set(&file_data, 1024);
        let access = ReadIntoOnlyAccess {
            files: access.files,
        };

        let result = verify_selected_file_ids_resolved(
            &set,
            &access,
            None,
            &[file_id],
            &VerifyOptions::default(),
            true,
        );

        assert!(matches!(result.files[0].status, FileStatus::Complete));
        assert_eq!(result.total_missing_blocks, 0);
        assert_eq!(result.files[0].valid_slices, vec![true; 18]);
    }

    #[test]
    fn fast_verify_damaged_matches_strict() {
        // 20 full 1024-byte slices. The 16k quick check covers the first 16
        // slices, so damage at offset 100 trips the gate (strict reaches its
        // slice scan via the quick-hash-fail route) while damage at offset
        // 18_000 does not (strict reaches it via the full-hash-fail route).
        // Fast and strict must agree in both cases.
        let base: Vec<u8> = (0..20480u32).map(|i| (i % 256) as u8).collect();

        for corrupt_offset in [100usize, 18_000usize] {
            let (set, mut access, file_id) = setup_test_set(&base, 1024);
            let mut corrupted = base.clone();
            corrupted[corrupt_offset] ^= 0xFF;
            access.add_file(file_id, corrupted);

            let strict =
                verify_selected_file_ids_with_options(&set, &access, &[file_id], &strict_opts());
            let fast =
                verify_selected_file_ids_with_options(&set, &access, &[file_id], &fast_opts());

            assert!(
                matches!(fast.files[0].status, FileStatus::Damaged(1)),
                "offset {corrupt_offset}: unexpected status {:?}",
                fast.files[0].status
            );
            assert_eq!(fast.total_missing_blocks, 1, "offset {corrupt_offset}");
            let damaged_slice = corrupt_offset / 1024;
            assert!(
                !fast.files[0].valid_slices[damaged_slice],
                "offset {corrupt_offset}: slice {damaged_slice} should be damaged"
            );
            assert_eq!(
                fast.files[0].valid_slices.iter().filter(|v| !**v).count(),
                1,
                "offset {corrupt_offset}: exactly one slice damaged"
            );
            assert_eq!(
                format!("{strict:?}"),
                format!("{fast:?}"),
                "fast and strict must agree for corruption at offset {corrupt_offset}"
            );
        }
    }

    #[test]
    fn fast_verify_falls_back_without_ifsc() {
        let file_data = vec![0x33u8; 4096];
        let (set, access, file_id) = setup_test_set_no_ifsc(&file_data, 1024);

        let strict =
            verify_selected_file_ids_with_options(&set, &access, &[file_id], &strict_opts());
        let fast = verify_selected_file_ids_with_options(&set, &access, &[file_id], &fast_opts());

        assert!(matches!(fast.files[0].status, FileStatus::Complete));
        assert_eq!(fast.total_missing_blocks, 0);
        assert_eq!(
            format!("{strict:?}"),
            format!("{fast:?}"),
            "without IFSC, fast verify must fall back to the serial pipeline"
        );
    }

    #[test]
    fn fast_verify_length_mismatch_falls_back() {
        let file_data = vec![0x5Cu8; 4096];
        let (set, mut access, file_id) = setup_test_set(&file_data, 1024);
        // Truncate on disk so the on-disk length no longer matches the
        // description: the fast path is ineligible and both modes take the
        // serial pipeline.
        access.add_file(file_id, file_data[..2500].to_vec());

        let strict =
            verify_selected_file_ids_with_options(&set, &access, &[file_id], &strict_opts());
        let fast = verify_selected_file_ids_with_options(&set, &access, &[file_id], &fast_opts());

        assert!(matches!(fast.files[0].status, FileStatus::Damaged(_)));
        assert_eq!(
            format!("{strict:?}"),
            format!("{fast:?}"),
            "length mismatch must fall back identically to strict"
        );
    }

    #[test]
    fn fast_verify_flag_off_matches_strict_expectation() {
        // One intact + one damaged file, flag off, must reproduce the
        // pre-change strict pipeline outcome exactly.
        let intact = vec![0x11u8; 4096];
        let damaged = vec![0x22u8; 4096];
        let (set, mut access, file_ids) =
            setup_test_set_multi(&[(&intact, "intact.rar"), (&damaged, "damaged.rar")], 1024);
        let mut corrupted = damaged.clone();
        corrupted[0] ^= 0xFF;
        access.add_file(file_ids[1], corrupted);

        let off = verify_selected_file_ids_with_options(&set, &access, &file_ids, &strict_opts());
        assert!(matches!(off.files[0].status, FileStatus::Complete));
        assert!(matches!(off.files[1].status, FileStatus::Damaged(1)));
        assert_eq!(off.total_missing_blocks, 1);

        // Both modes agree on ordinary damage when the metadata is consistent.
        let default = verify_selected_file_ids(&set, &access, &file_ids);
        assert_eq!(format!("{off:?}"), format!("{default:?}"));
    }

    #[test]
    fn fast_verify_parallel_matches_strict() {
        let intact = vec![0x11u8; 4096];
        let damaged = vec![0x22u8; 4096];
        let truncated = vec![0x33u8; 4096];
        let (set, mut access, file_ids) = setup_test_set_multi(
            &[
                (&intact, "intact.rar"),
                (&damaged, "damaged.rar"),
                (&truncated, "truncated.rar"),
            ],
            1024,
        );
        let mut corrupted = damaged.clone();
        corrupted[1500] ^= 0xFF;
        access.add_file(file_ids[1], corrupted);
        access.add_file(file_ids[2], truncated[..2500].to_vec());

        // Multi-file: file-parallel, each file's spans serial.
        let strict = verify_selected_file_ids_parallel_with_options(
            &set,
            &access,
            &file_ids,
            &strict_opts(),
        );
        let fast =
            verify_selected_file_ids_parallel_with_options(&set, &access, &file_ids, &fast_opts());
        assert!(fast.total_missing_blocks > 0, "fixture must have damage");
        assert_eq!(
            format!("{strict:?}"),
            format!("{fast:?}"),
            "parallel fast verify must match parallel strict verify"
        );

        // Single file: exercises the span-parallel fast path.
        for id in &file_ids {
            let strict_one = verify_selected_file_ids_parallel_with_options(
                &set,
                &access,
                std::slice::from_ref(id),
                &strict_opts(),
            );
            let fast_one = verify_selected_file_ids_parallel_with_options(
                &set,
                &access,
                std::slice::from_ref(id),
                &fast_opts(),
            );
            assert_eq!(
                format!("{strict_one:?}"),
                format!("{fast_one:?}"),
                "single-file span-parallel fast verify must match strict"
            );
        }
    }

    #[test]
    fn refresh_repairability_recomputes_after_missing_count_changes() {
        let mut result = VerificationResult {
            files: Vec::new(),
            recovery_blocks_available: 40,
            total_missing_blocks: 1380,
            repairable: Repairability::Insufficient {
                blocks_needed: 1380,
                blocks_available: 40,
                deficit: 1340,
            },
        };

        result.total_missing_blocks = 40;
        result.refresh_repairability();

        assert!(matches!(
            result.repairable,
            Repairability::Repairable {
                blocks_needed: 40,
                blocks_available: 40
            }
        ));
    }

    fn deterministic_file(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// The strict pipeline's damaged verdict must be exactly the per-slice
    /// vector `verify_slices` computes, wherever the damage sits — including
    /// the zero-padded tail slice, and including a slice size too large for
    /// the fused stream's slice-aligned chunk (which disables the CRC32
    /// ride-along and runs the whole-file hash to completion).
    #[test]
    fn strict_verify_reports_verify_slices_vector_for_every_damage_position() {
        for slice_size in [1024u64, (VERIFY_FULL_HASH_CHUNK_BYTES as u64) + 512] {
            let len = (slice_size as usize) * 5 + 300;
            let pristine = deterministic_file(len);
            let slice_count = (len as u64).div_ceil(slice_size) as usize;
            for damaged_slice in 0..slice_count {
                let mut data = pristine.clone();
                let at = (damaged_slice as u64 * slice_size) as usize + 7;
                data[at] ^= 0xff;
                let (set, _, file_id) = setup_test_set(&pristine, slice_size);
                let mut access = MemoryFileAccess::new();
                access.add_file(file_id, data);

                let expected = verify_slices(&set, &file_id, &access).expect("slice vector");
                assert!(!expected[damaged_slice], "slice {damaged_slice} must fail");
                let expected_damaged = expected.iter().filter(|valid| !**valid).count() as u32;

                for span_access in [None, Some(&access as &(dyn FileAccess + Sync))] {
                    let result = verify_selected_file_ids_resolved(
                        &set,
                        &access,
                        span_access,
                        &[file_id],
                        &VerifyOptions::default(),
                        false,
                    );
                    let file = &result.files[0];
                    assert!(
                        matches!(file.status, FileStatus::Damaged(count) if count == expected_damaged),
                        "slice_size {slice_size} damaged slice {damaged_slice}: {:?}",
                        file.status
                    );
                    assert_eq!(file.valid_slices, expected);
                    assert_eq!(file.missing_slice_count, expected_damaged);
                    assert_eq!(result.total_missing_blocks, expected_damaged);
                }
            }
        }
    }

    /// An intact file still needs the whole-file MD5 to be called complete,
    /// and the fused stream must run it to the end to say so.
    #[test]
    fn strict_verify_still_requires_the_whole_file_hash_to_report_complete() {
        let slice_size = 1024u64;
        let data = deterministic_file((slice_size as usize) * 4 + 11);
        let (set, access, file_id) = setup_test_set(&data, slice_size);

        for span_access in [None, Some(&access as &(dyn FileAccess + Sync))] {
            let result = verify_selected_file_ids_resolved(
                &set,
                &access,
                span_access,
                &[file_id],
                &VerifyOptions::default(),
                false,
            );
            assert!(matches!(result.files[0].status, FileStatus::Complete));
            assert_eq!(result.files[0].valid_slices, vec![true; 5]);
            assert_eq!(result.total_missing_blocks, 0);
        }
    }

    /// Every slice checks out but the described whole-file MD5 does not: the
    /// strict rule is that only a full length+MD5 match may mark a file
    /// complete, so this reports `Damaged(0)` with an all-valid slice vector.
    /// The fused stream must not short-circuit its way past that.
    #[test]
    fn strict_verify_reports_damaged_zero_when_only_the_whole_file_hash_disagrees() {
        // Over 16 KiB: below that the format requires hash_16k == hash_full,
        // so the two hashes cannot be made to disagree.
        let slice_size = 4096u64;
        let data = deterministic_file((slice_size as usize) * 6);
        let (set, access, file_id) =
            setup_test_set_with_full_hash(&data, slice_size, Some([0x5a; 16]));

        for span_access in [None, Some(&access as &(dyn FileAccess + Sync))] {
            let result = verify_selected_file_ids_resolved(
                &set,
                &access,
                span_access,
                &[file_id],
                &VerifyOptions::default(),
                false,
            );
            assert!(matches!(result.files[0].status, FileStatus::Damaged(0)));
            assert_eq!(result.files[0].valid_slices, vec![true; 6]);
            assert_eq!(result.total_missing_blocks, 0);
        }
    }

    /// `strict_slice_validity` may pick either scanner, so the span-parallel
    /// scanner and `verify_slices` must agree slice for slice.
    #[test]
    fn span_parallel_slice_scan_matches_verify_slices() {
        let slice_size = 1024u64;
        let pristine = deterministic_file((slice_size as usize) * 9 + 617);
        let mut data = pristine.clone();
        for damaged_slice in [0usize, 3, 9] {
            let at = (damaged_slice as u64 * slice_size) as usize + 1;
            data[at] ^= 0xff;
        }
        let (set, _, file_id) = setup_test_set(&pristine, slice_size);
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, data);

        let serial = verify_slices(&set, &file_id, &access).expect("slice vector");
        let diagnostics = ReadDiagnostics::default();
        for strategy in test_strategies() {
            let reads = Reads::new(strategy, &diagnostics);
            let spanned =
                verify_file_sliced(&set, &access, &file_id, true, reads).expect("span scan");
            assert_eq!(spanned.valid_slices, serial);
            assert_eq!(
                strict_slice_validity(&set, &access, Some(&access), &file_id, serial.len(), reads),
                serial
            );
        }
    }

    /// Every shape gives the same slice verdicts, for whole spans and for
    /// the evidence path's scattered slices, with the same reads and bytes;
    /// Sequential keeps one read in flight and costs what one reader costs,
    /// and only Prefetch advises.
    #[test]
    fn every_read_strategy_gives_the_same_verdicts_and_reads() {
        let slice_size = 64 * 1024u64;
        let pristine = deterministic_file(slice_size as usize * 300 + 4321);
        let mut data = pristine.clone();
        for damaged in [0usize, 77, 150, 300] {
            data[damaged * slice_size as usize + 5] ^= 0x5a;
        }
        let (set, _, file_id) = setup_test_set(&pristine, slice_size);
        let mut inner = MemoryFileAccess::new();
        inner.add_file(file_id, data);
        let access = CountingAccess::new(inner);
        let serial = verify_slices(&set, &file_id, &access.inner).expect("slice vector");
        let proven: Vec<bool> = (0..serial.len()).map(|index| index % 3 == 0).collect();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        pool.install(|| {
            let diagnostics = ReadDiagnostics::default();
            let run = |strategy| {
                let reads = Reads::new(strategy, &diagnostics);
                let before = diagnostics.source_advice();
                let spans = verify_file_sliced(&set, &access, &file_id, true, reads)
                    .expect("span scan")
                    .valid_slices;
                let span_counts = access.take_counts();
                let evidence = verify_file_sliced_with_evidence(
                    &set,
                    &access,
                    &file_id,
                    true,
                    Some(&proven),
                    reads,
                )
                .expect("evidence scan")
                .valid_slices;
                let evidence_counts = access.take_counts();
                let advice = diagnostics.source_advice() - before;
                (spans, evidence, span_counts, evidence_counts, advice)
            };
            // One reader on the same plan: the cost every shape is held to.
            let (_, one_evidence, one_spans, one_scattered, _) =
                run(ReadStrategy::Positioned { readers: 1 });
            assert_eq!(one_spans.3, 1);
            for strategy in test_strategies() {
                let (spans, evidence, span_counts, evidence_counts, advice) = run(strategy);
                eprintln!(
                    "{strategy:?}: spans (reads, bytes, advice, in flight) {span_counts:?}, \
                     scattered {evidence_counts:?}, counted advice {advice}"
                );
                assert_eq!(spans, serial, "{strategy:?}");
                assert_eq!(evidence, one_evidence, "{strategy:?}");
                assert_eq!(span_counts.0, one_spans.0, "{strategy:?}");
                assert_eq!(span_counts.1, one_spans.1, "{strategy:?}");
                assert_eq!(evidence_counts.1, one_scattered.1, "{strategy:?}");
                assert_eq!(evidence_counts.2, 0, "scattered slices take no advice");
                assert_eq!(span_counts.2 as u64, advice, "{strategy:?}");
                match strategy {
                    ReadStrategy::Sequential => {
                        assert_eq!(span_counts.3, 1);
                        assert_eq!(evidence_counts.3, 1);
                        assert!(evidence_counts.0 <= one_scattered.0);
                    }
                    ReadStrategy::Positioned { readers } => {
                        assert!(span_counts.3 <= readers);
                        assert_eq!(advice, 0);
                    }
                    ReadStrategy::Prefetch { .. } => assert!(advice > 0),
                }
            }
        });
    }

    fn test_strategies() -> [ReadStrategy; 5] {
        [
            ReadStrategy::Sequential,
            ReadStrategy::positioned(),
            ReadStrategy::Positioned { readers: 2 },
            ReadStrategy::prefetch(),
            ReadStrategy::Prefetch {
                readers: 3,
                ahead: 0,
            },
        ]
    }

    /// Measures what the CRC32 ride-along costs an intact file — the one case
    /// where its work buys nothing (every slice matches, so the early exit
    /// never fires). In-memory access, so the arithmetic has no I/O to hide
    /// behind: this is the overhead's worst case. Run by hand:
    ///
    /// ```sh
    /// cargo test --release -p par2-rs --lib -- --ignored perf_intact_ride_along
    /// ```
    #[test]
    #[ignore = "perf measurement, run by hand in release mode"]
    fn perf_intact_ride_along_overhead() {
        let slice_size = 512 * 1024u64;
        let len = 512 * 1024 * 1024usize;
        let data = deterministic_file(len);
        let (set, access, file_id) = setup_test_set_with_full_hash(&data, slice_size, None);
        let checksums = set.file_checksums(&file_id).expect("checksums");

        let mut timings: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
        // Alternate arms so thermal drift hits both equally.
        for _round in 0..5 {
            for (arm, slice_checksums) in [(0usize, None), (1usize, Some(checksums))] {
                let started = std::time::Instant::now();
                let outcome = stream_strict_hashes(&set, &file_id, &access, slice_checksums)
                    .expect("stream outcome");
                let elapsed = started.elapsed().as_secs_f64();
                assert!(matches!(
                    outcome,
                    StrictStreamOutcome::Hashes {
                        quick_ok: true,
                        full_ok: true
                    }
                ));
                timings[arm].push(elapsed);
            }
        }
        let best = |samples: &[f64]| samples.iter().copied().fold(f64::INFINITY, f64::min);
        let plain = best(&timings[0]);
        let fused = best(&timings[1]);
        let mb = len as f64 / (1024.0 * 1024.0);
        println!(
            "intact strict stream, {len} bytes, slice {slice_size}: \
             plain {:.0} MB/s, ride-along {:.0} MB/s, overhead {:+.2}%",
            mb / plain,
            mb / fused,
            (fused / plain - 1.0) * 100.0
        );
    }

    /// The fused stream must not read past the described length, and must
    /// still notice a file that grew behind the length it was told.
    #[test]
    fn fused_chunk_size_is_slice_aligned_and_bounded() {
        assert_eq!(fused_chunk_bytes(0), None);
        assert_eq!(
            fused_chunk_bytes((VERIFY_FULL_HASH_CHUNK_BYTES as u64) + 1),
            None
        );
        for slice_size in [2u64, 1024, 65536, VERIFY_FULL_HASH_CHUNK_BYTES as u64] {
            let chunk = fused_chunk_bytes(slice_size).expect("chunk");
            assert!(chunk > 0);
            assert!(chunk <= VERIFY_FULL_HASH_CHUNK_BYTES);
            assert_eq!(chunk as u64 % slice_size, 0);
        }
    }

    // --- Per-slice evidence intake ----------------------------------------

    /// A [`FileAccess`] that counts the bytes its reads actually deliver, so a
    /// test can assert on what a pipeline *read* and not only on what it
    /// concluded. It changes nothing else about the access it wraps: the
    /// evidence path's whole claim is that it reads less for the same verdict,
    /// and only a counter can hold it to that.
    struct CountingAccess {
        inner: MemoryFileAccess,
        bytes_read: AtomicUsize,
        range_reads: AtomicUsize,
        advice: AtomicUsize,
        in_flight: AtomicUsize,
        most_in_flight: AtomicUsize,
    }

    impl CountingAccess {
        fn new(inner: MemoryFileAccess) -> Self {
            Self {
                inner,
                bytes_read: AtomicUsize::new(0),
                range_reads: AtomicUsize::new(0),
                advice: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                most_in_flight: AtomicUsize::new(0),
            }
        }

        /// `(range reads, bytes, advice calls, most reads in flight at once)`
        /// since the last call.
        fn take_counts(&self) -> (usize, usize, usize, usize) {
            (
                self.range_reads.swap(0, Ordering::Relaxed),
                self.bytes_read.swap(0, Ordering::Relaxed),
                self.advice.swap(0, Ordering::Relaxed),
                self.most_in_flight.swap(0, Ordering::Relaxed),
            )
        }

        fn take_bytes_read(&self) -> usize {
            self.bytes_read.swap(0, Ordering::Relaxed)
        }
    }

    impl FileAccess for CountingAccess {
        fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
            let data = self.inner.read_file_range(file_id, offset, len)?;
            self.bytes_read.fetch_add(data.len(), Ordering::Relaxed);
            Ok(data)
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> io::Result<usize> {
            self.range_reads.fetch_add(1, Ordering::Relaxed);
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_in_flight.fetch_max(now, Ordering::SeqCst);
            // Hold the read open long enough for overlapping readers to show.
            std::thread::sleep(std::time::Duration::from_micros(200));
            let read = self.inner.read_file_range_into(file_id, offset, dst);
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            let read = read?;
            self.bytes_read.fetch_add(read, Ordering::Relaxed);
            Ok(read)
        }

        fn positioned_reads(&self, file_id: &FileId) -> bool {
            self.inner.positioned_reads(file_id)
        }

        fn advise(&self, _file_id: &FileId, _offset: u64, _len: u64) -> io::Result<bool> {
            self.advice.fetch_add(1, Ordering::Relaxed);
            Ok(true)
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.inner.file_exists(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.inner.file_length(file_id)
        }

        fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
            let data = self.inner.read_file(file_id)?;
            self.bytes_read.fetch_add(data.len(), Ordering::Relaxed);
            Ok(data)
        }

        fn write_file_range(
            &mut self,
            file_id: &FileId,
            offset: u64,
            data: &[u8],
        ) -> io::Result<()> {
            self.inner.write_file_range(file_id, offset, data)
        }
    }

    fn evidence_opts(proven: HashMap<FileId, Vec<bool>>) -> VerifyOptions {
        VerifyOptions {
            proven_slices: proven,
            ..Default::default()
        }
    }

    fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|index| ((index as u8).wrapping_mul(31)).wrapping_add(seed))
            .collect()
    }

    /// One corpus covering the shapes a verify has to get right: an intact
    /// file, a damaged one, one with a short tail slice, and one that is not
    /// there at all. Returns the set, an access holding only the files that
    /// exist, and the ids in corpus order.
    fn evidence_corpus(slice_size: u64) -> (Par2FileSet, MemoryFileAccess, Vec<FileId>) {
        let intact = deterministic_bytes(4 * slice_size as usize, 1);
        let damaged_source = deterministic_bytes(4 * slice_size as usize, 2);
        let short_tail = deterministic_bytes(3 * slice_size as usize - 7, 3);
        let absent = deterministic_bytes(2 * slice_size as usize, 4);

        let (set, _, ids) = setup_test_set_multi(
            &[
                (&intact, "intact.bin"),
                (&damaged_source, "damaged.bin"),
                (&short_tail, "short-tail.bin"),
                (&absent, "absent.bin"),
            ],
            slice_size,
        );

        // Damage slice 2 of `damaged.bin` and slice 0 of `short-tail.bin`, and
        // never add `absent.bin` at all.
        let mut damaged = damaged_source.clone();
        let start = 2 * slice_size as usize;
        damaged[start..start + slice_size as usize].fill(0);
        let mut short_tail_damaged = short_tail.clone();
        short_tail_damaged[..slice_size as usize].fill(0xFF);

        let mut access = MemoryFileAccess::new();
        access.add_file(ids[0], intact);
        access.add_file(ids[1], damaged);
        access.add_file(ids[2], short_tail_damaged);

        (set, access, ids)
    }

    /// Per-slice evidence for every slice a full read found valid — the
    /// attestation a host that had genuinely proven those slices would make.
    fn evidence_from(result: &VerificationResult) -> HashMap<FileId, Vec<bool>> {
        result
            .files
            .iter()
            .map(|file| (file.file_id, file.valid_slices.clone()))
            .collect()
    }

    /// Property (a): with nothing proven, verification is what it always was.
    /// An absent map, an empty map, an all-`false` map and a map whose vectors
    /// are the wrong shape must every one of them reach the same branch and
    /// produce the same result, byte for byte.
    #[test]
    fn absent_evidence_leaves_verification_unchanged() {
        let slice_size = 512u64;
        let (set, access, ids) = evidence_corpus(slice_size);
        let baseline = verify_selected_file_ids_with_options(&set, &access, &ids, &strict_opts());
        assert!(baseline.total_missing_blocks > 0, "{baseline:#?}");

        let nothing_proven: HashMap<FileId, Vec<bool>> = baseline
            .files
            .iter()
            .map(|file| (file.file_id, vec![false; file.valid_slices.len()]))
            .collect();
        let wrong_shape: HashMap<FileId, Vec<bool>> = baseline
            .files
            .iter()
            .map(|file| (file.file_id, vec![true; file.valid_slices.len() + 1]))
            .collect();

        for (label, proven) in [
            ("empty map", HashMap::new()),
            ("all-false vectors", nothing_proven),
            ("wrong-length vectors", wrong_shape),
        ] {
            let with_evidence =
                verify_selected_file_ids_with_options(&set, &access, &ids, &evidence_opts(proven));
            assert_eq!(
                format!("{with_evidence:?}"),
                format!("{baseline:?}"),
                "{label} must leave verification unchanged"
            );
        }
    }

    /// Property (b): correct evidence for the slices a full read would have
    /// found valid produces the same verdicts from strictly fewer bytes read.
    #[test]
    fn correct_evidence_keeps_the_verdicts_and_reads_fewer_bytes() {
        let slice_size = 512u64;
        let (set, memory, ids) = evidence_corpus(slice_size);
        let access = CountingAccess::new(memory);

        let baseline = verify_selected_file_ids_with_options(&set, &access, &ids, &strict_opts());
        let baseline_bytes = access.take_bytes_read();
        assert!(baseline_bytes > 0, "the unevidenced pass reads the corpus");

        let evidenced = verify_selected_file_ids_with_options(
            &set,
            &access,
            &ids,
            &evidence_opts(evidence_from(&baseline)),
        );
        let evidenced_bytes = access.take_bytes_read();

        assert_eq!(
            format!("{evidenced:?}"),
            format!("{baseline:?}"),
            "correct evidence must not change a single verdict"
        );
        assert!(
            evidenced_bytes < baseline_bytes,
            "evidence must save reads: {evidenced_bytes} vs {baseline_bytes} bytes"
        );
    }

    /// Property (c): damage in a slice the evidence says nothing about is
    /// still found, and the whole result — statuses, per-slice vectors, totals
    /// and repairability — matches the full read exactly. Every damage
    /// position is walked, because an off-by-one in span reassembly would only
    /// show at some of them.
    #[test]
    fn damage_in_an_unproven_slice_matches_the_full_read_at_every_position() {
        let slice_size = 256u64;
        let slice_count = 6usize;
        let clean = deterministic_bytes(slice_count * slice_size as usize, 9);
        let (set, _, ids) = setup_test_set_multi(&[(&clean, "walked.bin")], slice_size);
        let file_id = ids[0];

        for damaged_index in 0..slice_count {
            let mut damaged = clean.clone();
            let start = damaged_index * slice_size as usize;
            damaged[start..start + slice_size as usize].fill(0x5A);
            let mut memory = MemoryFileAccess::new();
            memory.add_file(file_id, damaged);
            let access = CountingAccess::new(memory);

            let baseline =
                verify_selected_file_ids_with_options(&set, &access, &ids, &strict_opts());
            let baseline_bytes = access.take_bytes_read();
            assert_eq!(
                baseline.files[0].missing_slice_count, 1,
                "slice {damaged_index} must read as damaged"
            );

            // Prove everything the full read found valid — that is, every
            // slice except the damaged one — and leave the damaged one to be
            // read.
            let evidenced = verify_selected_file_ids_with_options(
                &set,
                &access,
                &ids,
                &evidence_opts(evidence_from(&baseline)),
            );
            let evidenced_bytes = access.take_bytes_read();

            assert_eq!(
                format!("{evidenced:?}"),
                format!("{baseline:?}"),
                "slice {damaged_index}: the evidenced result must match the full read exactly"
            );
            assert_eq!(
                evidenced_bytes, slice_size as usize,
                "slice {damaged_index}: only the unproven slice should be read \
                 (full read was {baseline_bytes} bytes)"
            );
        }
    }

    /// Property (d): a file that is not there cannot be attested into
    /// existence. The existence check runs before evidence is consulted, so
    /// all-`true` evidence for a missing file leaves it `Missing` with every
    /// slice invalid, exactly as with no evidence at all.
    #[test]
    fn evidence_cannot_resurrect_a_missing_file() {
        let slice_size = 512u64;
        let data = deterministic_bytes(3 * slice_size as usize, 5);
        let (set, _, ids) = setup_test_set_multi(&[(&data, "gone.bin")], slice_size);
        let access = CountingAccess::new(MemoryFileAccess::new());

        let baseline = verify_selected_file_ids_with_options(&set, &access, &ids, &strict_opts());
        let proven: HashMap<FileId, Vec<bool>> = [(ids[0], vec![true; 3])].into_iter().collect();
        let evidenced =
            verify_selected_file_ids_with_options(&set, &access, &ids, &evidence_opts(proven));

        assert!(matches!(evidenced.files[0].status, FileStatus::Missing));
        assert_eq!(evidenced.files[0].valid_slices, vec![false; 3]);
        assert_eq!(evidenced.total_missing_blocks, 3);
        assert_eq!(format!("{evidenced:?}"), format!("{baseline:?}"));
        assert_eq!(access.take_bytes_read(), 0);
    }

    /// A file whose on-disk length no longer matches the description is not
    /// the file those per-slice verdicts were about — the offsets have moved
    /// under them — so the evidence is discarded and the file takes the
    /// pipeline it always took.
    #[test]
    fn evidence_for_a_length_mismatched_file_is_ignored() {
        let slice_size = 512u64;
        let data = deterministic_bytes(3 * slice_size as usize, 6);
        let (set, _, ids) = setup_test_set_multi(&[(&data, "truncated.bin")], slice_size);
        let mut memory = MemoryFileAccess::new();
        memory.add_file(ids[0], data[..data.len() - 100].to_vec());
        let access = CountingAccess::new(memory);

        let baseline = verify_selected_file_ids_with_options(&set, &access, &ids, &strict_opts());
        let proven: HashMap<FileId, Vec<bool>> = [(ids[0], vec![true; 3])].into_iter().collect();
        let evidenced =
            verify_selected_file_ids_with_options(&set, &access, &ids, &evidence_opts(proven));

        assert!(matches!(baseline.files[0].status, FileStatus::Damaged(_)));
        assert_eq!(
            format!("{evidenced:?}"),
            format!("{baseline:?}"),
            "a length mismatch must discard the evidence, not believe it"
        );
    }

    /// The degenerate end of the range: a file whose every slice is proven is
    /// `Complete` without a byte being read. The whole-file MD5 arm cannot run
    /// once any slice is skipped, so completeness comes from slice proof — the
    /// same shape fast verify already reports.
    #[test]
    fn a_fully_proven_file_is_complete_without_a_read() {
        let slice_size = 512u64;
        let data = deterministic_bytes(4 * slice_size as usize, 7);
        let (set, memory, ids) = setup_test_set_multi(&[(&data, "proven.bin")], slice_size);
        let access = CountingAccess::new(memory);

        let proven: HashMap<FileId, Vec<bool>> = [(ids[0], vec![true; 4])].into_iter().collect();
        let evidenced =
            verify_selected_file_ids_with_options(&set, &access, &ids, &evidence_opts(proven));

        assert!(matches!(evidenced.files[0].status, FileStatus::Complete));
        assert_eq!(evidenced.files[0].valid_slices, vec![true; 4]);
        assert_eq!(evidenced.total_missing_blocks, 0);
        assert!(matches!(evidenced.repairable, Repairability::NotNeeded));
        assert_eq!(
            access.take_bytes_read(),
            0,
            "a fully proven file must cost no reads"
        );
    }

    /// Evidence composes with the fast arm the way it composes with the strict
    /// one: the proven slices are skipped, the rest go through the same
    /// per-slice checks, and the verdict is the same either way. It also
    /// composes with the file-parallel driver, which consults the same option.
    #[test]
    fn evidence_composes_with_fast_verify_and_the_parallel_driver() {
        let slice_size = 512u64;
        let (set, memory, ids) = evidence_corpus(slice_size);
        let baseline = verify_selected_file_ids_with_options(&set, &memory, &ids, &strict_opts());
        let proven = evidence_from(&baseline);

        let mut fast_with_evidence = fast_opts();
        fast_with_evidence.proven_slices = proven.clone();
        let fast = verify_selected_file_ids_with_options(&set, &memory, &ids, &fast_with_evidence);
        assert_eq!(
            format!("{fast:?}"),
            format!("{baseline:?}"),
            "evidence under fast verify must reach the same verdicts"
        );

        let access = CountingAccess::new(memory);
        let parallel_baseline =
            verify_selected_file_ids_parallel_with_options(&set, &access, &ids, &strict_opts());
        let parallel_bytes = access.take_bytes_read();
        let parallel = verify_selected_file_ids_parallel_with_options(
            &set,
            &access,
            &ids,
            &evidence_opts(proven),
        );
        let parallel_evidenced_bytes = access.take_bytes_read();
        assert_eq!(
            format!("{parallel:?}"),
            format!("{parallel_baseline:?}"),
            "the parallel driver must honour evidence without changing verdicts"
        );
        assert!(
            parallel_evidenced_bytes < parallel_bytes,
            "the parallel driver must also save reads: \
             {parallel_evidenced_bytes} vs {parallel_bytes}"
        );
    }

    #[test]
    fn oversized_slices_use_streaming_verification() {
        let size = 10 * 1024 * 1024u64;
        let data = deterministic_bytes(size as usize * 2 + 19, 3);
        let (set, memory, id) = setup_test_set_with_full_hash(&data, size, Some([0; 16]));
        let mut access = CountingAccess::new(memory);
        assert!(sliced_verify_plan(&set, &access, &id, false, None).is_some());
        for run in [false, true] {
            let verify = |access: &CountingAccess, opts: &VerifyOptions| {
                if run {
                    verify_selected_file_ids_parallel_with_options(&set, access, &[id], opts)
                } else {
                    verify_selected_file_ids_with_options(&set, access, &[id], opts)
                }
            };
            assert!(matches!(
                verify(&access, &fast_opts()).files[0].status,
                FileStatus::Complete
            ));
            assert!(matches!(
                verify(&access, &strict_opts()).files[0].status,
                FileStatus::Damaged(0)
            ));
            access.take_bytes_read();
            access.range_reads.store(0, Ordering::Relaxed);
            let opts = evidence_opts(HashMap::from([(id, vec![true, false, true])]));
            assert!(matches!(
                verify(&access, &opts).files[0].status,
                FileStatus::Complete
            ));
            assert_eq!(access.take_bytes_read(), size as usize);
            assert_eq!(access.range_reads.load(Ordering::Relaxed), 3);
            access
                .write_file_range(&id, size + 7, &[data[size as usize + 7] ^ 1])
                .unwrap();
            assert_eq!(
                verify(&access, &fast_opts()).files[0].valid_slices,
                [true, false, true]
            );
            access
                .write_file_range(&id, size + 7, &data[size as usize + 7..][..1])
                .unwrap();
        }
    }

    /// A plan built with evidence must name exactly the unproven slices, in
    /// order, and a plan built without it must still tile the whole file in
    /// spans — the shape every existing caller depends on.
    #[test]
    fn the_plan_names_exactly_the_unproven_slices() {
        let slice_size = 512u64;
        let data = deterministic_bytes(6 * slice_size as usize, 11);
        let (set, access, ids) = setup_test_set_multi(&[(&data, "planned.bin")], slice_size);
        let file_id = ids[0];

        let full = sliced_verify_plan(&set, &access, &file_id, false, None).expect("plan");
        match full.work {
            SlicedVerifyWork::Spans(spans) => {
                let covered: usize = spans.iter().map(|(_, count)| count).sum();
                assert_eq!(covered, 6, "spans must tile every slice: {spans:?}");
                assert_eq!(spans[0].0, 0);
            }
            SlicedVerifyWork::Slices(_) => panic!("a plan with no evidence reads spans"),
        }
        assert!(full.proven.is_none());

        for mask in [
            vec![false; 6],
            vec![true, false, true, false, true, false],
            vec![true, true, false, false, false, true],
            vec![true; 6],
        ] {
            let plan =
                sliced_verify_plan(&set, &access, &file_id, false, Some(&mask)).expect("plan");
            let expected: Vec<usize> = mask
                .iter()
                .enumerate()
                .filter_map(|(index, proven)| (!*proven).then_some(index))
                .collect();
            match plan.work {
                SlicedVerifyWork::Slices(indices) => assert_eq!(indices, expected, "{mask:?}"),
                SlicedVerifyWork::Spans(_) => panic!("an evidenced plan reads named slices"),
            }
            assert_eq!(plan.proven.as_deref(), Some(mask.as_slice()));
        }
    }

    /// A lane batch is an arbitrary grouping, so a slice whose read fails must
    /// fail alone. Reading past the end of a truncated file is the reachable
    /// version of that, and the slices batched alongside it must keep the
    /// verdicts their own bytes earned.
    #[test]
    fn a_failed_read_fails_only_its_own_slice_in_a_batch() {
        let slice_size = 512u64;
        let slice_count = 6usize;
        let data = deterministic_bytes(slice_count * slice_size as usize, 13);
        let (set, _, ids) = setup_test_set_multi(&[(&data, "cut-short.bin")], slice_size);
        let file_id = ids[0];

        // The access reports the described length but only holds the first
        // four slices, so reads of slices 4 and 5 come up short.
        struct ShortAccess {
            data: Vec<u8>,
            reported_len: u64,
            file_id: FileId,
        }
        impl FileAccess for ShortAccess {
            fn read_file_range(
                &self,
                _file_id: &FileId,
                offset: u64,
                len: u64,
            ) -> io::Result<Vec<u8>> {
                let start = (offset as usize).min(self.data.len());
                let end = (start + len as usize).min(self.data.len());
                Ok(self.data[start..end].to_vec())
            }
            fn read_file_range_into(
                &self,
                _file_id: &FileId,
                offset: u64,
                dst: &mut [u8],
            ) -> io::Result<usize> {
                let start = (offset as usize).min(self.data.len());
                let end = (start + dst.len()).min(self.data.len());
                dst[..end - start].copy_from_slice(&self.data[start..end]);
                Ok(end - start)
            }
            fn file_exists(&self, file_id: &FileId) -> bool {
                *file_id == self.file_id
            }
            fn file_length(&self, _file_id: &FileId) -> Option<u64> {
                Some(self.reported_len)
            }
            fn read_file(&self, _file_id: &FileId) -> io::Result<Vec<u8>> {
                Ok(self.data.clone())
            }
            fn write_file_range(
                &mut self,
                _file_id: &FileId,
                _offset: u64,
                _data: &[u8],
            ) -> io::Result<()> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "read-only"))
            }
        }

        let access = ShortAccess {
            data: data[..4 * slice_size as usize].to_vec(),
            reported_len: data.len() as u64,
            file_id,
        };
        let proven: HashMap<FileId, Vec<bool>> =
            [(file_id, vec![false; slice_count])].into_iter().collect();
        let result =
            verify_selected_file_ids_with_options(&set, &access, &ids, &evidence_opts(proven));

        assert_eq!(
            result.files[0].valid_slices,
            vec![true, true, true, true, false, false],
            "a short read must condemn only the slices it actually cut short"
        );
        assert_eq!(result.files[0].missing_slice_count, 2);
    }

    /// Slices hashed side by side in pieces get the verdicts a whole read
    /// gives: adjacent and scattered slices, one or two (the stream
    /// assembly) or more than a kernel's width, a short tail slice, damage in
    /// a first and a later piece, and a file that ends early. The scratch
    /// never outgrows the budget.
    #[test]
    fn pieces_give_the_verdicts_of_whole_reads() {
        let slice_size = 3 * 4096u64;
        let slice_count = 9usize;
        let len = (slice_count - 1) * slice_size as usize + 1000;
        let data = deterministic_bytes(len, 17);
        let (set, mut access, ids) = setup_test_set_multi(&[(&data, "pieces.bin")], slice_size);
        let file_id = ids[0];
        for offset in [2 * slice_size + 5000, 5 * slice_size + 7] {
            let byte = data[offset as usize] ^ 0x5a;
            access.write_file_range(&file_id, offset, &[byte]).unwrap();
        }
        let plan = sliced_verify_plan(&set, &access, &file_id, false, None).expect("plan");
        let checksums = set.file_checksums(&file_id).expect("checksums");
        let whole = check_slice_span(
            &access,
            &file_id,
            checksums,
            &plan,
            0,
            slice_count,
            &mut Vec::new(),
            &mut None,
        );
        assert_eq!(
            whole,
            [true, true, false, true, true, false, true, true, true]
        );

        let mut cut = MemoryFileAccess::new();
        cut.add_file(file_id, data[..6 * slice_size as usize + 100].to_vec());
        let all: Vec<usize> = (0..slice_count).collect();
        for indices in [all, vec![8], vec![1, 2], vec![0, 2, 5, 8], vec![3, 4, 5]] {
            for piece in [4096usize, 8192, 3 * 4096] {
                let budget = piece * indices.len();
                let mut scratch = Vec::new();
                let got = check_slices_in_pieces(
                    &access,
                    &file_id,
                    checksums,
                    &plan,
                    &indices,
                    budget,
                    &mut scratch,
                );
                let expected: Vec<bool> = indices.iter().map(|&index| whole[index]).collect();
                assert_eq!(got, expected, "indices={indices:?} piece={piece}");
                assert!(scratch.len() <= budget);

                let got = check_slices_in_pieces(
                    &cut,
                    &file_id,
                    checksums,
                    &plan,
                    &indices,
                    budget,
                    &mut scratch,
                );
                let expected: Vec<bool> = indices.iter().map(|&index| index < 6).collect();
                assert_eq!(
                    got, expected,
                    "cut short: indices={indices:?} piece={piece}"
                );
            }
        }
    }

    /// A wide kernel's span narrows only to a width it can read whole, and
    /// never below one full vector set; narrower kernels keep their width.
    #[test]
    fn span_lanes_narrow_a_wide_kernel_to_a_whole_read() {
        const KIB: u64 = 1024;
        // Fits whole at full width.
        assert_eq!(span_lanes(32, 256 * KIB), 32);
        // Half, then a quarter, of the lanes fit whole.
        assert_eq!(span_lanes(32, 512 * KIB), 16);
        assert_eq!(span_lanes(32, 716_800), 8);
        assert_eq!(span_lanes(32, 1024 * KIB), 8);
        // No width fits whole: full width, hashed in pieces.
        assert_eq!(span_lanes(32, 1025 * KIB), 32);
        assert_eq!(span_lanes(32, 64 * 1024 * KIB), 32);
        // Kernels of eight lanes or fewer are never narrowed.
        for lanes in [1, 4, 8] {
            for slice_size in [16 * KIB, 716_800, 4096 * KIB, 65_536 * KIB] {
                assert_eq!(span_lanes(lanes, slice_size), lanes);
            }
        }
    }

    /// Without evidence a span holds at least [`span_lanes`] slices at every
    /// slice size, so large slices no longer hash one at a time; as the
    /// parallel axis it never narrows below the spans that fit the budget
    /// whole.
    #[test]
    fn spans_fill_the_kernel_lanes_at_every_slice_size() {
        let kernel_lanes = md5_simd::max_lanes().clamp(1, VERIFY_SIMD_MAX_LANES);
        for slice_size in [256u64 << 10, 1 << 20, 2 << 20, 4 << 20, 8 << 20, 64 << 20] {
            let lanes = span_lanes(kernel_lanes as u64, slice_size) as usize;
            assert!(lanes >= kernel_lanes.min(VERIFY_SPAN_NARROW_LANES as usize));
            let serial = span_slices(slice_size, 4096, false);
            assert!(
                serial >= lanes,
                "slice_size={slice_size}: {serial} < {lanes}"
            );
            assert_eq!(span_slices(slice_size, 3, false), serial.min(3));
            let by_target = (VERIFY_SPAN_TARGET_BYTES as u64 / slice_size).max(1);
            let whole =
                by_target
                    .max((lanes as u64).min(
                        worker_staging_bytes(VERIFY_SPAN_LANES_MAX_BYTES) as u64 / slice_size,
                    ));
            let parallel = span_slices(slice_size, 4096, true);
            assert!(parallel <= serial && parallel as u64 >= whole);
        }
    }

    #[test]
    fn a_workers_staging_is_its_share_of_the_budget() {
        const MIB: usize = 1024 * 1024;
        let cap = VERIFY_SPAN_LANES_MAX_BYTES;
        // Sixteen workers under 512 MiB each have room for the whole cap.
        assert_eq!(staging_share(512 * MIB, 16, cap), cap);
        // More workers, or a smaller budget, divide it: all of them together
        // stay inside the budget.
        assert_eq!(staging_share(512 * MIB, 64, cap), 8 * MIB);
        assert_eq!(staging_share(128 * MIB, 16, cap), 8 * MIB);
        assert!(staging_share(128 * MIB, 96, cap) * 96 <= 128 * MIB);
        // A share never falls below what sixteen lanes need to advance.
        assert_eq!(
            staging_share(128 * MIB, 4096, cap),
            VERIFY_STAGING_MIN_BYTES
        );
        assert_eq!(staging_share(0, 0, cap), VERIFY_STAGING_MIN_BYTES);
        assert_eq!(staging_share(512 * MIB, 16, 4 * MIB), 4 * MIB);
    }

    // --- Single-read strict pass -------------------------------------------

    fn two_pass_opts() -> VerifyOptions {
        VerifyOptions {
            single_read: false,
            ..strict_opts()
        }
    }

    /// A sequential-reader access that counts the bytes its readers deliver,
    /// so the reader path of the strict pass is held to the same bound as the
    /// range path [`CountingAccess`] covers.
    struct CountingReaderAccess {
        files: HashMap<FileId, Vec<u8>>,
        bytes_read: Arc<AtomicUsize>,
    }

    struct CountingReader {
        inner: Cursor<Vec<u8>>,
        bytes_read: Arc<AtomicUsize>,
    }

    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let read = self.inner.read(buf)?;
            self.bytes_read.fetch_add(read, Ordering::Relaxed);
            Ok(read)
        }
    }

    impl CountingReaderAccess {
        fn take_bytes_read(&self) -> usize {
            self.bytes_read.swap(0, Ordering::Relaxed)
        }
    }

    impl FileAccess for CountingReaderAccess {
        fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
            let data = self
                .files
                .get(file_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
            let start = (offset as usize).min(data.len());
            let end = (start + len as usize).min(data.len());
            self.bytes_read.fetch_add(end - start, Ordering::Relaxed);
            Ok(data[start..end].to_vec())
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> io::Result<usize> {
            let data = self.read_file_range(file_id, offset, dst.len() as u64)?;
            dst[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }

        fn open_sequential_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn Read>>> {
            let data = self
                .files
                .get(file_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
            Ok(Some(Box::new(CountingReader {
                inner: Cursor::new(data.clone()),
                bytes_read: Arc::clone(&self.bytes_read),
            })))
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.files.contains_key(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.files.get(file_id).map(|data| data.len() as u64)
        }

        fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
            let len = self.file_length(file_id).unwrap_or(0);
            self.read_file_range(file_id, 0, len)
        }

        fn write_file_range(
            &mut self,
            _file_id: &FileId,
            _offset: u64,
            _data: &[u8],
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "test access is read-only",
            ))
        }
    }

    /// The single-read pass reports exactly what the two-pass path reports —
    /// every field of every `FileVerification`, and the set totals — wherever
    /// the damage sits: each slice alone, the zero-padded tail, several slices
    /// at once, none at all, and only the whole-file hash. Slice sizes cover a
    /// chunk-aligned power of two, a size that does not divide the chunk, and
    /// one larger than a chunk, whose slices straddle chunk boundaries. Both
    /// read paths (ranges and a sequential reader) and both damaged-branch
    /// scanners are exercised.
    #[test]
    fn single_read_verdicts_match_the_two_pass_path_for_every_damage_position() {
        let serial_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        for slice_size in [1024u64, 3000, (VERIFY_FULL_HASH_CHUNK_BYTES as u64) + 512] {
            let len = (slice_size as usize) * 5 + 300;
            let pristine = deterministic_file(len);
            let slice_count = (len as u64).div_ceil(slice_size) as usize;
            let mut damage_sets: Vec<Vec<usize>> = (0..slice_count).map(|i| vec![i]).collect();
            damage_sets.push(Vec::new());
            damage_sets.push(vec![0, 2, slice_count - 1]);
            damage_sets.push(vec![1, 3]);
            for damaged in &damage_sets {
                let mut data = pristine.clone();
                for &slice in damaged {
                    let at = (slice as u64 * slice_size) as usize + 7;
                    data[at] ^= 0xff;
                }
                let (set, _, file_id) = setup_test_set(&pristine, slice_size);
                let mut memory = MemoryFileAccess::new();
                memory.add_file(file_id, data.clone());
                let reader_access = CountingReaderAccess {
                    files: HashMap::from([(file_id, data)]),
                    bytes_read: Arc::new(AtomicUsize::new(0)),
                };
                for access in [&memory as &(dyn FileAccess + Sync), &reader_access] {
                    for span_access in [None, Some(access)] {
                        let run = |options: &VerifyOptions| {
                            verify_selected_file_ids_resolved(
                                &set,
                                access,
                                span_access,
                                &[file_id],
                                options,
                                false,
                            )
                        };
                        let single = run(&strict_opts());
                        let serial_single = serial_pool.install(|| run(&strict_opts()));
                        let two_pass = run(&two_pass_opts());
                        assert_eq!(
                            format!("{serial_single:?}"),
                            format!("{two_pass:?}"),
                            "serial slice_size {slice_size} damaged {damaged:?}"
                        );
                        assert_eq!(
                            format!("{single:?}"),
                            format!("{two_pass:?}"),
                            "slice_size {slice_size} damaged {damaged:?}"
                        );
                        if damaged.is_empty() {
                            assert!(matches!(single.files[0].status, FileStatus::Complete));
                        } else {
                            let expected = verify_slices(&set, &file_id, access).unwrap();
                            assert_eq!(single.files[0].valid_slices, expected);
                        }
                    }
                }
            }
        }

        // Only the whole-file hash disagrees: `Damaged(0)` with every slice
        // valid, from both paths.
        let slice_size = 4096u64;
        let data = deterministic_file((slice_size as usize) * 6);
        let (set, access, file_id) =
            setup_test_set_with_full_hash(&data, slice_size, Some([0x5a; 16]));
        let single =
            verify_selected_file_ids_with_options(&set, &access, &[file_id], &strict_opts());
        let two_pass =
            verify_selected_file_ids_with_options(&set, &access, &[file_id], &two_pass_opts());
        assert!(matches!(single.files[0].status, FileStatus::Damaged(0)));
        assert_eq!(format!("{single:?}"), format!("{two_pass:?}"));
        let serial_single = serial_pool.install(|| {
            verify_selected_file_ids_with_options(&set, &access, &[file_id], &strict_opts())
        });
        assert_eq!(format!("{serial_single:?}"), format!("{two_pass:?}"));
    }

    /// The native pair must actually run when confined to one worker, while
    /// preserving the independent-chain join when a lone file can use it.
    /// Dispatch counters check execution, rather than inferring it from time.
    #[cfg(par2_md5_asm)]
    #[test]
    fn single_read_keeps_parallel_chains_and_stitches_serial_work() {
        let slice_size = 64 * 1024;
        let data = deterministic_file(2 * slice_size as usize + 17);
        let (set, access, file_id) = setup_test_set(&data, slice_size);
        let checksums = set.file_checksums(&file_id).unwrap();
        for (workers, may_join) in [(1, true), (2, true), (2, false)] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            pool.install(|| {
                let before: usize = crate::md5_pair_asm::executions().iter().sum();
                let outcome =
                    stream_strict_single_read(&set, &file_id, &access, checksums, may_join);
                let after: usize = crate::md5_pair_asm::executions().iter().sum();
                assert!(outcome.complete, "workers={workers} may_join={may_join}");
                assert_eq!(outcome.valid_slices, Some(vec![true; 3]));
                let parallel =
                    may_join && workers > 1 && reedsolomon_rs::threading::parallel_enabled();
                if parallel {
                    assert_eq!(after, before, "keep the available parallel hashing path");
                } else {
                    assert!(
                        after > before,
                        "serial verification reaches paired assembly"
                    );
                }
            });
        }
    }

    /// A damaged file costs exactly one read of its length in single-read
    /// mode, on either read path, where the two-pass path reads it up to the
    /// damage and then again in full. A clean file costs one read either way.
    #[test]
    fn single_read_reads_a_damaged_file_once() {
        let serial_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        let slice_size = 64 * 1024u64;
        let len = (slice_size as usize) * 64;
        let pristine = deterministic_file(len);
        for damaged_slice in [0usize, 32, 63] {
            let mut data = pristine.clone();
            data[damaged_slice * slice_size as usize + 3] ^= 0xff;
            let (set, _, file_id) = setup_test_set(&pristine, slice_size);
            let mut memory = MemoryFileAccess::new();
            memory.add_file(file_id, data.clone());
            let ranges = CountingAccess::new(memory);
            let reader = CountingReaderAccess {
                files: HashMap::from([(file_id, data)]),
                bytes_read: Arc::new(AtomicUsize::new(0)),
            };

            let single =
                verify_selected_file_ids_with_options(&set, &ranges, &[file_id], &strict_opts());
            assert_eq!(
                ranges.take_bytes_read(),
                len,
                "damaged slice {damaged_slice}"
            );
            let two_pass =
                verify_selected_file_ids_with_options(&set, &ranges, &[file_id], &two_pass_opts());
            assert!(ranges.take_bytes_read() > len);
            assert_eq!(format!("{single:?}"), format!("{two_pass:?}"));
            let serial_single = serial_pool.install(|| {
                verify_selected_file_ids_with_options(&set, &ranges, &[file_id], &strict_opts())
            });
            assert_eq!(ranges.take_bytes_read(), len);
            assert_eq!(format!("{serial_single:?}"), format!("{two_pass:?}"));

            verify_selected_file_ids_with_options(&set, &reader, &[file_id], &strict_opts());
            assert_eq!(
                reader.take_bytes_read(),
                len,
                "damaged slice {damaged_slice}"
            );
            serial_pool.install(|| {
                verify_selected_file_ids_with_options(&set, &reader, &[file_id], &strict_opts())
            });
            assert_eq!(reader.take_bytes_read(), len);
        }

        let (set, _, file_id) = setup_test_set(&pristine, slice_size);
        let mut memory = MemoryFileAccess::new();
        memory.add_file(file_id, pristine.clone());
        let ranges = CountingAccess::new(memory);
        for options in [strict_opts(), two_pass_opts()] {
            let result = verify_selected_file_ids_with_options(&set, &ranges, &[file_id], &options);
            assert!(matches!(result.files[0].status, FileStatus::Complete));
            assert_eq!(ranges.take_bytes_read(), len);
        }
    }

    /// File-parallel strict verification with single-read on must give the
    /// verdicts of the sequential path, file for file, when several files are
    /// damaged at different slices — and its per-chunk join stays closed on
    /// the workers that run the file-level `par_iter`, so the two parallel
    /// axes never nest. The join decision is checked on a pool worker and off
    /// one directly rather than inferred from timing.
    #[test]
    fn file_parallel_single_read_matches_sequential_and_never_nests_the_join() {
        let slice_size = 4096u64;
        let len = (slice_size as usize) * 12 + 100;
        let names = [
            "invented-volume-a.bin",
            "invented-volume-b.bin",
            "invented-volume-c.bin",
            "invented-volume-d.bin",
            "invented-volume-e.bin",
        ];
        let pristine: Vec<Vec<u8>> = (0..names.len())
            .map(|i| {
                deterministic_file(len)
                    .into_iter()
                    .map(|byte| byte.wrapping_add(i as u8))
                    .collect()
            })
            .collect();
        let entries: Vec<(&[u8], &str)> = pristine
            .iter()
            .zip(names)
            .map(|(data, name)| (data.as_slice(), name))
            .collect();
        let (set, mut access, file_ids) = setup_test_set_multi(&entries, slice_size);
        // Four of five files damaged, each somewhere else; one stays intact.
        for (index, damaged_slices) in [vec![0usize], vec![5, 6], vec![12], vec![3, 9, 11]]
            .into_iter()
            .enumerate()
        {
            let mut data = pristine[index].clone();
            for slice in damaged_slices {
                data[slice * slice_size as usize + 11] ^= 0x5a;
            }
            access.add_file(file_ids[index], data);
        }

        let sequential =
            verify_selected_file_ids_with_options(&set, &access, &file_ids, &two_pass_opts());
        assert_eq!(
            sequential
                .files
                .iter()
                .filter(|file| matches!(file.status, FileStatus::Damaged(_)))
                .count(),
            4,
            "fixture must damage four files"
        );
        for options in [strict_opts(), two_pass_opts()] {
            let parallel =
                verify_selected_file_ids_parallel_with_options(&set, &access, &file_ids, &options);
            assert_eq!(format!("{parallel:?}"), format!("{sequential:?}"));
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        assert!(!pool.install(|| single_read_may_join(false)));
        assert!(pool.install(|| single_read_may_join(true)));
        assert!(single_read_may_join(false));
    }

    /// Process CPU time (user + system, every thread), for the perf
    /// measurement below.
    #[cfg(unix)]
    fn process_cpu_seconds() -> f64 {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: `getrusage` fills the struct it is handed and nothing else.
        let usage = unsafe {
            libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr());
            usage.assume_init()
        };
        let seconds = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
        seconds(usage.ru_utime) + seconds(usage.ru_stime)
    }

    /// Wall time, CPU time and bytes read of a strict verify of one
    /// page-cached on-disk file, single-read against two-pass, clean and
    /// damaged in its last slice. Run by hand:
    ///
    /// ```sh
    /// cargo test --locked --release -p par2-rs --lib -- --ignored perf_single_read
    /// ```
    #[cfg(unix)]
    #[test]
    #[ignore = "perf measurement, run by hand in release mode"]
    fn perf_single_read_against_two_pass() {
        let _keep_cached = crate::file_cache::CacheEvictionDeferral::acquire();
        let len = 255 * 1024 * 1024usize;
        let pristine = deterministic_file(len);
        for slice_size in [64 * 1024u64, 768 * 1024, 4 * 1024 * 1024] {
            let (set, _, file_id) = setup_test_set(&pristine, slice_size);
            let dir = tempfile::tempdir().unwrap();
            let name = set.file_description(&file_id).unwrap().filename.clone();
            let path = dir.path().join(&name);
            let mut damaged = pristine.clone();
            damaged[len - 5] ^= 0xff;
            for (label, bytes) in [("clean", &pristine), ("damaged-at-end", &damaged)] {
                std::fs::write(&path, bytes).unwrap();
                let access = crate::DiskFileAccess::new(dir.path().to_path_buf(), &set);
                let _ = std::fs::read(&path).unwrap();
                let mut samples: [Vec<(f64, f64)>; 2] = [Vec::new(), Vec::new()];
                for _ in 0..7 {
                    for (arm, options) in [two_pass_opts(), strict_opts()].iter().enumerate() {
                        let cpu = process_cpu_seconds();
                        let started = std::time::Instant::now();
                        let result = verify_selected_file_ids_with_options(
                            &set,
                            &access,
                            &[file_id],
                            options,
                        );
                        let wall = started.elapsed().as_secs_f64();
                        samples[arm].push((wall, process_cpu_seconds() - cpu));
                        std::hint::black_box(result);
                    }
                }
                // Fastest sample: the measurement is of what the pass costs,
                // not of whatever else the host was running at the time.
                let fastest = |values: &mut Vec<(f64, f64)>| {
                    values.sort_by(|a, b| a.0.total_cmp(&b.0));
                    values[0]
                };
                let (two_wall, two_cpu) = fastest(&mut samples[0]);
                let (one_wall, one_cpu) = fastest(&mut samples[1]);
                let bytes_two = {
                    let mut memory = MemoryFileAccess::new();
                    memory.add_file(file_id, bytes.clone());
                    let counting = CountingAccess::new(memory);
                    verify_selected_file_ids_with_options(
                        &set,
                        &counting,
                        &[file_id],
                        &two_pass_opts(),
                    );
                    counting.take_bytes_read()
                };
                let bytes_one = {
                    let mut memory = MemoryFileAccess::new();
                    memory.add_file(file_id, bytes.clone());
                    let counting = CountingAccess::new(memory);
                    verify_selected_file_ids_with_options(
                        &set,
                        &counting,
                        &[file_id],
                        &strict_opts(),
                    );
                    counting.take_bytes_read()
                };
                println!(
                    "slice {slice_size} {label}: two-pass wall {:.1} ms cpu {:.1} ms bytes {bytes_two}; \
                     single-read wall {:.1} ms cpu {:.1} ms bytes {bytes_one}; wall {:+.1}%",
                    two_wall * 1e3,
                    two_cpu * 1e3,
                    one_wall * 1e3,
                    one_cpu * 1e3,
                    (one_wall / two_wall - 1.0) * 100.0
                );
            }
        }
    }
}
