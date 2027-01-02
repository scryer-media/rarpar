//! Off-thread hashing for high-throughput extraction paths.
//!
//! Store-mode extraction and the solid decode apply phase are wall-clock bound
//! by hashing performed inline on the hot thread. This module moves checksum
//! work onto dedicated worker threads:
//!
//! - CRC32 uses two chunk workers for completed archives. Results are folded
//!   in stream order as they arrive, with bounded outstanding work and no
//!   end-of-member result accumulation or sorting. On Apple silicon the
//!   coordinator computes it itself, and a member with no other checksum gets
//!   no pipeline: the thread that produces it does (see [`COORDINATOR_CRC`]).
//! - BLAKE2sp is parallelized by construction: the format defines 8
//!   independent BLAKE2s leaf streams, interleaved in 64-byte blocks. Each
//!   incoming chunk is shared with the lane workers, and every worker walks
//!   only the bytes it owns straight out of that shared buffer (the same
//!   strided split unrar's `blake2sp.cpp` hands to its threads); the root node
//!   combines the leaf digests at finalize. The output is bit-identical to a
//!   serial BLAKE2sp (verified against `blake2s_simd::blake2sp` in tests).
//!
//!   How many leaves one worker owns is a policy choice — see
//!   [`LEAVES_PER_WORKER`]. On aarch64 and ARMv7 each worker owns a 4-leaf
//!   group and drives the in-crate NEON group kernel (2 vector workers). On x86 one
//!   worker owns all eight leaves for runtime-dispatched cross-leaf SIMD.
//!   Other targets retain one leaf per worker.
//!
//! Serial chases and hosts with at most two logical CPUs compute requested
//! hashes together on the coordinator, without additional lane threads. So
//! does every stored member that gets a pipeline: its copy costs little beside
//! its checksum, and each further thread adds a wakeup per span. A stored copy
//! that overlaps its reads and writes gets no pipeline at all: the thread that
//! writes and the one that reads or decrypts ahead of it share the checksum
//! (see `archive::store_copy`).
//! A plain stored member that spans volumes has no pipeline either when its
//! only checksum is a CRC32: one pass over its bytes serves the packed CRC32 of
//! each volume and, combined, the member's (see [`SegmentCrcs`]).
//! A caller that asked for inline hashing
//! ([`RarArchive::set_inline_hashing`](crate::RarArchive::set_inline_hashing))
//! gets no pipeline at any size.
//! Pipelines spawn threads per instance, so callers should only use them for
//! members large enough to amortize spawn cost (see [`PIPELINE_MIN_BYTES`] and
//! [`BLAKE_PIPELINE_MIN_BYTES`]).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;

#[cfg(any(target_arch = "aarch64", unrar_arm_kernel))]
use crate::crypto::GROUP_LEAVES;
use crate::error::RarError;
use blake2s_simd::Params as Blake2sParams;
#[cfg(not(any(
    target_arch = "aarch64",
    unrar_arm_kernel,
    target_arch = "x86",
    target_arch = "x86_64"
)))]
use blake2s_simd::State as Blake2sState;
use crc_turbo::{CrcAlgorithm, CrcCombine};

/// Chunk buffers cycled between the submitter and the hash workers, sized to
/// the largest span any submitter fills ([`PENDING_FLUSH_BYTES`]): a larger
/// capacity is never written, so it only reserves memory.
const CHUNK_CAPACITY: usize = PENDING_FLUSH_BYTES;
/// Bounded in-flight chunks: caps memory and applies backpressure when the
/// hash side falls behind the reader.
const MAX_IN_FLIGHT: usize = 4;
/// BLAKE2sp interleaves its leaves in 64-byte blocks.
const BLAKE_BLOCK: usize = 64;
/// Number of BLAKE2sp leaf lanes, fixed by the format.
const LANES: usize = 8;
/// Distance between two consecutive blocks owned by the same lane.
const LANE_STRIDE: u64 = (LANES * BLAKE_BLOCK) as u64;
/// Below this size the thread spawn + channel overhead outweighs the win;
/// callers should stay on the inline hashing path.
pub(crate) const PIPELINE_MIN_BYTES: u64 = 8 * 1024 * 1024;
/// [`PIPELINE_MIN_BYTES`] for a decoded member with a BLAKE2sp digest.
///
/// Equal to it: 1 MiB was measured on x86-64 over an archive of source text
/// and cost 10% more processor time than hashing those members inline, the
/// thread start and the smaller writes outweighing the overlap. A lower value
/// has to show less processor time, not only less wall time, to be taken.
///
/// A member between the two thresholds gets one thread, the coordinator, which
/// computes every requested hash itself: the lanes would add one to eight more
/// thread starts to a member that may be one of thousands.
#[cfg(not(test))]
pub(crate) const BLAKE_PIPELINE_MIN_BYTES: u64 = PIPELINE_MIN_BYTES;
/// Unit tests keep a lower value so that the path between the two thresholds
/// stays exercised while production does not take it.
#[cfg(test)]
pub(crate) const BLAKE_PIPELINE_MIN_BYTES: u64 = 1024 * 1024;
/// How much of a member between the two thresholds is written and handed to
/// the hash at a time. The decoder passes on up to 4 MiB in one write, which
/// can be all of such a member, so without the split the hash would only start
/// once the whole member was written.
const SMALL_PIPELINE_SPAN: usize = 128 * 1024;
/// Whether the coordinator computes the CRC32 itself instead of fanning chunks
/// out to [`CrcLanes`]. One Apple silicon core folds CRC32 many times faster
/// than the kernel copies the same bytes in and out, so there a lane only adds
/// a wakeup in each direction per chunk and holds its buffer for longer. The
/// same holds of the coordinator when the CRC32 is all it would compute, so
/// such a member is hashed where it is produced (see [`worth_a_pipeline`]).
/// Elsewhere one core may not keep up, and the pipeline and its lanes stay.
const COORDINATOR_CRC: bool = cfg!(all(target_vendor = "apple", target_arch = "aarch64"));

pub(crate) struct HashPipelineOutputs {
    pub crc32: Option<u32>,
    pub blake2sp: Option<[u8; 32]>,
}

enum ChunkMsg {
    Data(Vec<u8>),
}

/// A stream chunk shared by every hash lane. The coordinator keeps the last
/// reference and returns the buffer to the submitter's free pool once all
/// lanes have dropped theirs.
type SharedChunk = Arc<Vec<u8>>;

enum LaneMsg {
    /// `stream_offset` is the absolute stream position of `chunk`'s first
    /// byte, which is all a lane needs to locate the blocks it owns.
    Data {
        chunk: SharedChunk,
        stream_offset: u64,
    },
}

/// Logical CPUs the hashing policy counts on, or 1 when that is unknown.
fn hash_cpus() -> usize {
    #[cfg(test)]
    if let Some(cpus) = test_policy::cpus() {
        return cpus;
    }
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// Whether hashing may use more threads than the coordinator.
fn parallel_hashing() -> bool {
    !crate::decompress::policy::serial() && hash_cpus() > 2
}

/// Per-thread CPU count override and pipeline count, for tests.
#[cfg(test)]
pub(crate) mod test_policy {
    use std::cell::Cell;

    thread_local! {
        static CPUS: Cell<Option<usize>> = const { Cell::new(None) };
        static PIPELINES: Cell<usize> = const { Cell::new(0) };
        static LANES: Cell<usize> = const { Cell::new(0) };
        static READERS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn cpus() -> Option<usize> {
        CPUS.get()
    }

    /// Run `body` as if the host had `cpus` logical CPUs.
    pub(crate) fn with_cpus<T>(cpus: usize, body: impl FnOnce() -> T) -> T {
        struct Restore(Option<usize>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CPUS.set(self.0);
            }
        }
        let _restore = Restore(CPUS.replace(Some(cpus)));
        body()
    }

    pub(crate) fn count_pipeline() {
        PIPELINES.set(PIPELINES.get() + 1);
    }

    /// Pipelines this thread started since the last call.
    pub(crate) fn take_pipelines() -> usize {
        PIPELINES.replace(0)
    }

    /// A pipeline is about to start `lanes` threads beside its coordinator.
    pub(super) fn count_lanes(lanes: usize) {
        LANES.set(LANES.get() + lanes);
    }

    /// Lane threads of the pipelines this thread started since the last call.
    pub(crate) fn take_lanes() -> usize {
        LANES.replace(0)
    }

    /// A stored copy is about to start a thread that reads or decrypts ahead.
    pub(crate) fn count_reader() {
        READERS.set(READERS.get() + 1);
    }

    /// Read-ahead threads this thread started since the last call.
    pub(crate) fn take_readers() -> usize {
        READERS.replace(0)
    }
}

/// Off-thread hasher accepting in-order stream chunks.
pub(crate) struct HashPipeline {
    chunk_tx: Option<mpsc::SyncSender<ChunkMsg>>,
    free_rx: mpsc::Receiver<Vec<u8>>,
    /// Buffers taken off `free_rx`, most recently hashed last. Reusing that
    /// one first keeps the copy on the buffers most likely still in cache.
    free: RefCell<Vec<Vec<u8>>>,
    /// Capacity of each chunk buffer.
    chunk_capacity: usize,
    coordinator: Option<JoinHandle<io::Result<CoordinatorResult>>>,
    compute_crc: bool,
    compute_blake: bool,
}

struct CoordinatorResult {
    crc32: Option<u32>,
    blake2sp: Option<[u8; 32]>,
}

impl HashPipeline {
    pub(crate) fn new(compute_crc: bool, compute_blake: bool) -> Self {
        Self::with_lanes(
            compute_crc,
            compute_blake,
            parallel_hashing(),
            CHUNK_CAPACITY,
        )
    }

    /// A pipeline of one thread, for a member below [`PIPELINE_MIN_BYTES`].
    fn small(compute_crc: bool, compute_blake: bool) -> Self {
        Self::with_lanes(compute_crc, compute_blake, false, SMALL_PIPELINE_SPAN)
    }

    /// A pipeline of one thread, for a stored member of any size.
    fn stored(compute_crc: bool, compute_blake: bool) -> Self {
        Self::with_lanes(compute_crc, compute_blake, false, CHUNK_CAPACITY)
    }

    fn with_lanes(
        compute_crc: bool,
        compute_blake: bool,
        parallel_lanes: bool,
        chunk_capacity: usize,
    ) -> Self {
        assert!(
            compute_crc || compute_blake,
            "hash pipeline needs at least one hash kind"
        );
        let (chunk_tx, chunk_rx) = mpsc::sync_channel::<ChunkMsg>(MAX_IN_FLIGHT);
        let (free_tx, free_rx) = mpsc::channel::<Vec<u8>>();

        let on_lanes = LaneChoice {
            crc: parallel_lanes && !COORDINATOR_CRC,
            blake: parallel_lanes,
        };
        #[cfg(test)]
        {
            test_policy::count_pipeline();
            let crc_lanes = usize::from(compute_crc && on_lanes.crc) * CRC_LANE_COUNT;
            let blake_lanes = usize::from(compute_blake && on_lanes.blake) * BLAKE_WORKERS;
            test_policy::count_lanes(crc_lanes + blake_lanes);
        }
        let coordinator = std::thread::Builder::new()
            .name("weaver-rar-hash".into())
            .spawn(move || {
                coordinator_loop(chunk_rx, free_tx, compute_crc, compute_blake, on_lanes)
            })
            .expect("spawn hash pipeline coordinator");

        Self {
            chunk_tx: Some(chunk_tx),
            free_rx,
            free: RefCell::new(Vec::new()),
            chunk_capacity,
            coordinator: Some(coordinator),
            compute_crc,
            compute_blake,
        }
    }

    /// Fetch a recycled chunk buffer (or allocate one). The returned buffer is
    /// empty with at least `chunk_capacity` capacity.
    pub(crate) fn take_buffer(&self) -> Vec<u8> {
        let mut buf = self.take_buffer_raw();
        buf.clear();
        buf
    }

    /// Fetch a recycled chunk buffer without clearing it (recycled contents
    /// are stale chunk data, useful when the caller overwrites in place). A
    /// new one comes zeroed at full length straight from the allocator.
    fn take_buffer_raw(&self) -> Vec<u8> {
        let mut free = self.free.borrow_mut();
        free.extend(self.free_rx.try_iter());
        free.pop().unwrap_or_else(|| vec![0u8; self.chunk_capacity])
    }

    /// A sender for one [`send_chunk`] outside the stream's lock.
    fn chunk_sender(&self) -> mpsc::SyncSender<ChunkMsg> {
        self.chunk_tx
            .clone()
            .expect("hash pipeline already finalized")
    }

    /// Submit the next chunk of the stream, in order.
    pub(crate) fn submit(&self, chunk: Vec<u8>) -> io::Result<()> {
        send_chunk(
            self.chunk_tx
                .as_ref()
                .expect("hash pipeline already finalized"),
            chunk,
        )
    }

    /// Copy `data` into a pooled buffer and submit it. Convenience for
    /// writer-wrapper call sites that only have a borrowed slice.
    #[cfg(test)]
    pub(crate) fn update(&self, data: &[u8]) -> io::Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            let take = (data.len() - offset).min(CHUNK_CAPACITY);
            let mut buf = self.take_buffer();
            buf.extend_from_slice(&data[offset..offset + take]);
            self.submit(buf)?;
            offset += take;
        }
        Ok(())
    }

    /// Signal end of stream and collect the digests.
    pub(crate) fn finalize(mut self) -> io::Result<HashPipelineOutputs> {
        drop(self.chunk_tx.take());
        let result = self
            .coordinator
            .take()
            .expect("hash pipeline already finalized")
            .join()
            .map_err(|_| RarError::internal("hash pipeline coordinator panicked").into_io())??;
        debug_assert_eq!(result.crc32.is_some(), self.compute_crc);
        debug_assert_eq!(result.blake2sp.is_some(), self.compute_blake);
        Ok(HashPipelineOutputs {
            crc32: result.crc32,
            blake2sp: result.blake2sp,
        })
    }
}

impl Drop for HashPipeline {
    fn drop(&mut self) {
        drop(self.chunk_tx.take());
        if let Some(handle) = self.coordinator.take() {
            let _ = handle.join();
        }
    }
}

/// Queue one chunk for the coordinator, waiting while [`MAX_IN_FLIGHT`] are
/// already queued.
fn send_chunk(chunk_tx: &mpsc::SyncSender<ChunkMsg>, chunk: Vec<u8>) -> io::Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    chunk_tx
        .send(ChunkMsg::Data(chunk))
        .map_err(|_| RarError::internal("hash pipeline worker terminated early").into_io())
}

/// Which requested hashes run on lane threads. The coordinator computes the
/// others itself.
#[derive(Clone, Copy)]
struct LaneChoice {
    crc: bool,
    blake: bool,
}

fn coordinator_loop(
    chunk_rx: mpsc::Receiver<ChunkMsg>,
    free_tx: mpsc::Sender<Vec<u8>>,
    compute_crc: bool,
    compute_blake: bool,
    on_lanes: LaneChoice,
) -> io::Result<CoordinatorResult> {
    // Input-limited chases keep hashing off the decoder but need no fan-out.
    let mut inline_crc = (compute_crc && !on_lanes.crc).then(crate::crc::Crc32::new);
    let mut inline_blake =
        (compute_blake && !on_lanes.blake).then(crate::crypto::Blake2spHasher::new);
    let mut crc_lanes = (compute_crc && on_lanes.crc).then(CrcLanes::spawn);
    let mut blake = (compute_blake && on_lanes.blake).then(BlakeLanes::spawn);
    // Chunks handed to the lanes, oldest first. Every lane reads the chunk in
    // place, so a buffer only becomes recyclable once they have all let go.
    let mut in_flight: VecDeque<SharedChunk> = VecDeque::new();

    while let Ok(ChunkMsg::Data(chunk)) = chunk_rx.recv() {
        if crc_lanes.is_none() && blake.is_none() {
            if let Some(crc) = &mut inline_crc {
                crc.update(&chunk);
            }
            if let Some(blake) = &mut inline_blake {
                blake.update(&chunk);
            }
            let _ = free_tx.send(chunk);
            continue;
        }
        // The lanes start on the chunk before the coordinator hashes it.
        let shared: SharedChunk = Arc::new(chunk);
        if let Some(ref mut lanes) = blake {
            lanes.dispatch(&shared)?;
        }
        if let Some(ref mut lanes) = crc_lanes {
            lanes.submit(Arc::clone(&shared))?;
        }
        if let Some(crc) = &mut inline_crc {
            crc.update(&shared);
        }
        if let Some(blake) = &mut inline_blake {
            blake.update(&shared);
        }
        in_flight.push_back(shared);
        recycle_spent_chunks(&mut in_flight, &free_tx);
    }

    let crc32 = crc_lanes
        .take()
        .map(CrcLanes::finalize)
        .transpose()?
        .or_else(|| inline_crc.map(|crc| crc.finalize()));
    let blake2sp = blake
        .take()
        .map(BlakeLanes::finalize)
        .transpose()?
        .or_else(|| inline_blake.map(|blake| blake.finalize()));
    Ok(CoordinatorResult { crc32, blake2sp })
}

/// Return buffers whose lanes have all finished to the submitter's free pool.
/// Chunks leave the lanes in roughly submission order, so popping from the
/// front until one is still referenced drains everything that is ready.
fn recycle_spent_chunks(in_flight: &mut VecDeque<SharedChunk>, free_tx: &mpsc::Sender<Vec<u8>>) {
    while in_flight
        .front()
        .is_some_and(|chunk| Arc::strong_count(chunk) == 1)
    {
        let chunk = in_flight.pop_front().expect("front was just observed");
        if let Ok(buf) = Arc::try_unwrap(chunk) {
            let _ = free_tx.send(buf);
        }
    }
}

/// CRC32 of a whole stream, computed as independent per-chunk CRCs on two
/// worker threads and folded back together in chunk order. Folding uses the
/// standard GF(2) length-shift operator: crc(A ++ B) =
/// shift(crc(A), len(B)) ^ crc(B). Two lanes keep CRC off the read loop's
/// critical path even when a single lane cannot match the read rate.
struct CrcLanes {
    txs: Vec<mpsc::SyncSender<(u64, SharedChunk)>>,
    results: Vec<mpsc::Receiver<ChunkCrc>>,
    handles: Vec<JoinHandle<()>>,
    next_seq: u64,
    next_fold: u64,
    crc: u32,
    // Typical streams use one chunk size plus a tail. Keep even irregular
    // producer writes bounded, instead of retaining every length ever seen.
    ops: VecDeque<(u64, CrcCombine)>,
}

struct ChunkCrc {
    seq: u64,
    crc: u32,
    len: u64,
}

const CRC_LANE_COUNT: usize = 2;

impl CrcLanes {
    fn spawn() -> Self {
        let mut lanes = Self {
            txs: Vec::with_capacity(CRC_LANE_COUNT),
            results: Vec::with_capacity(CRC_LANE_COUNT),
            handles: Vec::with_capacity(CRC_LANE_COUNT),
            next_seq: 0,
            next_fold: 0,
            crc: 0,
            ops: VecDeque::new(),
        };
        for lane in 0..CRC_LANE_COUNT {
            let (tx, rx) = mpsc::sync_channel::<(u64, SharedChunk)>(MAX_IN_FLIGHT);
            let (result_tx, result_rx) = mpsc::sync_channel(MAX_IN_FLIGHT);
            let handle = std::thread::Builder::new()
                .name(format!("weaver-rar-crc-{lane}"))
                .spawn(move || {
                    while let Ok((seq, chunk)) = rx.recv() {
                        let result = ChunkCrc {
                            seq,
                            crc: crc32fast::hash(&chunk),
                            len: chunk.len() as u64,
                        };
                        drop(chunk);
                        if result_tx.send(result).is_err() {
                            break;
                        }
                    }
                })
                .expect("spawn CRC lane");
            lanes.txs.push(tx);
            lanes.results.push(result_rx);
            lanes.handles.push(handle);
        }
        lanes
    }

    fn submit(&mut self, chunk: SharedChunk) -> io::Result<()> {
        let seq = self.next_seq;
        let lane = (seq as usize) % self.txs.len();
        self.txs[lane]
            .send((seq, chunk))
            .map_err(|_| RarError::internal("CRC worker terminated early").into_io())?;
        self.next_seq += 1;
        if self.next_seq - self.next_fold >= MAX_IN_FLIGHT as u64 {
            self.fold_next()?;
        }
        Ok(())
    }

    fn fold_next(&mut self) -> io::Result<()> {
        // Each lane is FIFO. Waiting for the next lane bounds reordering and
        // outstanding work even if that worker is slower than all its peers.
        let lane = self.next_fold as usize % self.results.len();
        let entry = self.results[lane].recv().map_err(|_| {
            RarError::internal("CRC worker terminated before returning its result").into_io()
        })?;
        if entry.seq != self.next_fold {
            return Err(RarError::internal("CRC worker returned an out-of-order result").into_io());
        }
        if !self.ops.iter().any(|(len, _)| *len == entry.len) {
            if self.ops.len() == MAX_IN_FLIGHT {
                self.ops.pop_front();
            }
            self.ops.push_back((entry.len, crc_combine(entry.len)));
        }
        let (_, op) = self.ops.iter().find(|(len, _)| *len == entry.len).unwrap();
        self.crc = op.combine(self.crc.into(), entry.crc.into()) as u32;
        self.next_fold += 1;
        Ok(())
    }

    fn finalize(mut self) -> io::Result<u32> {
        self.txs.clear();
        while self.next_fold < self.next_seq {
            self.fold_next()?;
        }
        while let Some(handle) = self.handles.pop() {
            handle
                .join()
                .map_err(|_| RarError::internal("CRC worker panicked").into_io())?;
        }
        Ok(self.crc)
    }
}

impl Drop for CrcLanes {
    fn drop(&mut self) {
        self.txs.clear();
        self.results.clear();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// The operator that appends `len` bytes to a CRC32: it takes the CRC32 of what
/// precedes them and their own, and yields that of both.
fn crc_combine(len: u64) -> CrcCombine {
    CrcCombine::new(CrcAlgorithm::Crc32IsoHdlc, len)
}

/// Compares the CRC32 of a segment's bytes with what its header states.
pub(crate) type SegmentCrcCheck = Box<dyn FnOnce(u32) -> io::Result<()> + Send>;

/// The one CRC32 pass over a stored member that spans volumes.
///
/// A stored member's packed bytes are its own bytes, so the CRC32 each segment
/// is checked against also yields the member's, combined in stream order. The
/// segment reader [begins](Self::begin) each segment as it reaches it, and
/// every byte then goes through [`Self::update`] once: in the reader, before
/// the read returns, or in the copy that takes the reader's spans, before it
/// writes them. Either way a segment's mismatch surfaces before the bytes that
/// completed the segment are written.
pub(crate) struct SegmentCrcs {
    /// Segments the reader has reached and [`Self::update`] has not. Apart from
    /// `fold`, so that the reader never waits for a span's checksum.
    begun: std::sync::Mutex<VecDeque<SegmentCrc>>,
    fold: std::sync::Mutex<SegmentFold>,
    /// Whether the copy updates this, and not the reader.
    in_copy: bool,
}

struct SegmentCrc {
    len: u64,
    remaining: u64,
    crc: crate::crc::Crc32,
    check: Option<SegmentCrcCheck>,
}

#[derive(Default)]
struct SegmentFold {
    current: Option<SegmentCrc>,
    /// CRC32 of every segment before the current one.
    crc: u32,
}

impl SegmentFold {
    /// Append the `len` bytes that went into `crc`, and return their CRC32.
    fn append(&mut self, len: u64, crc: crate::crc::Crc32) -> u32 {
        let crc = crc.finalize();
        self.crc = crc_combine(len).combine(self.crc.into(), crc.into()) as u32;
        crc
    }
}

impl SegmentCrcs {
    fn new(in_copy: bool) -> Self {
        Self {
            begun: std::sync::Mutex::new(VecDeque::new()),
            fold: std::sync::Mutex::new(SegmentFold::default()),
            in_copy,
        }
    }

    /// Reader side: the bytes read from here on are the next segment's, `len`
    /// of them and at least one. `check` runs once the last is in.
    pub(crate) fn begin(&self, len: u64, check: Option<SegmentCrcCheck>) {
        debug_assert!(len > 0, "an empty segment has no last byte");
        self.begun
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_back(SegmentCrc {
                len,
                remaining: len,
                crc: crate::crc::Crc32::new(),
                check,
            });
    }

    /// Reader side: `data` was read. Checksums it unless the copy does.
    pub(crate) fn read(&self, data: &[u8]) -> io::Result<()> {
        if self.in_copy {
            return Ok(());
        }
        self.update(data)
    }

    /// Checksum the next bytes of the member, which lie in one segment.
    fn update(&self, data: &[u8]) -> io::Result<()> {
        let mut fold = self
            .fold
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if fold.current.is_none() {
            fold.current = self
                .begun
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop_front();
        }
        let len = data.len() as u64;
        let Some(segment) = fold
            .current
            .as_mut()
            .filter(|segment| len <= segment.remaining)
        else {
            return Err(RarError::internal("stored bytes outside their segment").into_io());
        };
        segment.crc.update(data);
        segment.remaining -= len;
        if segment.remaining > 0 {
            return Ok(());
        }
        let Some(segment) = fold.current.take() else {
            return Ok(());
        };
        let crc = fold.append(segment.len, segment.crc);
        segment.check.map_or(Ok(()), |check| check(crc))
    }

    /// CRC32 of every byte the member's copy took.
    fn finalize(&self) -> u32 {
        let mut fold = self
            .fold
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A member can end before its last segment does.
        if let Some(segment) = fold.current.take() {
            fold.append(segment.len - segment.remaining, segment.crc);
        }
        fold.crc
    }
}

/// A worker owns four leaves on NEON, eight on x86, and one on other targets.
/// x86 dispatches at runtime to AVX-512VL, upstream SSE4.1/AVX2, legacy
/// SSE2/SSSE3, or scalar code. One worker enables cross-leaf SIMD and avoids
/// eight worker wakeups per chunk.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const LEAVES_PER_WORKER: usize = 8;
#[cfg(any(target_arch = "aarch64", unrar_arm_kernel))]
const LEAVES_PER_WORKER: usize = GROUP_LEAVES;
#[cfg(not(any(
    target_arch = "aarch64",
    unrar_arm_kernel,
    target_arch = "x86",
    target_arch = "x86_64"
)))]
const LEAVES_PER_WORKER: usize = 1;

/// Number of BLAKE2sp workers: one x86 group, two NEON groups, or eight leaves.
const BLAKE_WORKERS: usize = LANES / LEAVES_PER_WORKER;
/// Contiguous bytes a worker owns each time the round robin comes back to it.
/// The leaves a worker owns are adjacent, so its share of every `LANE_STRIDE`
/// cycle is one contiguous run.
const BLAKE_WORKER_SPAN: usize = LEAVES_PER_WORKER * BLAKE_BLOCK;

/// The hash state one worker drives: a single BLAKE2s leaf, or this crate's
/// 4-leaf NEON group. See [`LEAVES_PER_WORKER`].
#[cfg(any(target_arch = "aarch64", unrar_arm_kernel))]
type BlakeWorkerState = crate::crypto::Blake2spLeafGroup;
#[cfg(not(any(
    target_arch = "aarch64",
    unrar_arm_kernel,
    target_arch = "x86",
    target_arch = "x86_64"
)))]
type BlakeWorkerState = Blake2sState;

/// Build worker `worker`'s state, covering the `LEAVES_PER_WORKER` leaves that
/// start at `worker * LEAVES_PER_WORKER`.
#[cfg(any(target_arch = "aarch64", unrar_arm_kernel))]
fn new_worker_state(worker: usize) -> BlakeWorkerState {
    crate::crypto::Blake2spLeafGroup::new(worker)
}
#[cfg(not(any(
    target_arch = "aarch64",
    unrar_arm_kernel,
    target_arch = "x86",
    target_arch = "x86_64"
)))]
fn new_worker_state(worker: usize) -> BlakeWorkerState {
    blake2sp_leaf_params(worker).to_state()
}

/// Worker `worker`'s finished leaf digests, in leaf order.
#[cfg(any(target_arch = "aarch64", unrar_arm_kernel))]
fn finish_worker_state(state: &BlakeWorkerState) -> [[u8; 32]; LEAVES_PER_WORKER] {
    state.finalize_leaves()
}
#[cfg(not(any(
    target_arch = "aarch64",
    unrar_arm_kernel,
    target_arch = "x86",
    target_arch = "x86_64"
)))]
fn finish_worker_state(state: &BlakeWorkerState) -> [[u8; 32]; LEAVES_PER_WORKER] {
    let mut digest = [0u8; 32];
    digest.copy_from_slice(state.finalize().as_bytes());
    [digest]
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type BlakeWorkerState = crate::crypto::blake2sp_x86::State;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn new_worker_state(worker: usize) -> BlakeWorkerState {
    debug_assert_eq!(worker, 0);
    BlakeWorkerState::new()
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn finish_worker_state(state: &BlakeWorkerState) -> BlakeWorkerOutput {
    state.finalize()
}

// x86 owns the full stream and returns the final checksum, not leaf digests.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type BlakeWorkerOutput = [u8; 32];
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
type BlakeWorkerOutput = [[u8; 32]; LEAVES_PER_WORKER];

struct BlakeLanes {
    lane_tx: Vec<mpsc::SyncSender<LaneMsg>>,
    lane_handles: Vec<JoinHandle<BlakeWorkerOutput>>,
    /// Absolute stream offset of the next incoming byte.
    stream_offset: u64,
}

impl BlakeLanes {
    fn spawn() -> Self {
        let mut lane_tx = Vec::with_capacity(BLAKE_WORKERS);
        let mut lane_handles = Vec::with_capacity(BLAKE_WORKERS);
        for worker in 0..BLAKE_WORKERS {
            let (tx, rx) = mpsc::sync_channel::<LaneMsg>(MAX_IN_FLIGHT);
            let handle = std::thread::Builder::new()
                .name(format!("weaver-rar-b2-{worker}"))
                .spawn(move || {
                    let mut state = new_worker_state(worker);
                    while let Ok(LaneMsg::Data {
                        chunk,
                        stream_offset,
                    }) = rx.recv()
                    {
                        walk_owned_spans(worker, stream_offset, &chunk, |bytes| {
                            state.update(bytes);
                        });
                    }
                    finish_worker_state(&state)
                })
                .expect("spawn BLAKE2sp lane worker");
            lane_tx.push(tx);
            lane_handles.push(handle);
        }
        Self {
            lane_tx,
            lane_handles,
            stream_offset: 0,
        }
    }

    /// Hand the chunk to every worker that owns bytes inside it. Nothing is
    /// deinterleaved here: each worker walks its own spans straight out of the
    /// shared buffer, exactly as unrar's blake2sp threads do.
    fn dispatch(&mut self, chunk: &SharedChunk) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let stream_offset = self.stream_offset;
        self.stream_offset += chunk.len() as u64;
        for (worker, tx) in self.lane_tx.iter().enumerate() {
            if owned_span_start(worker, BLAKE_WORKER_SPAN, stream_offset)
                >= stream_offset + chunk.len() as u64
            {
                // Short chunk that stops before this worker's next span.
                continue;
            }
            tx.send(LaneMsg::Data {
                chunk: Arc::clone(chunk),
                stream_offset,
            })
            .map_err(|_| RarError::internal("BLAKE2sp worker terminated early").into_io())?;
        }
        Ok(())
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn finalize(mut self) -> io::Result<[u8; 32]> {
        self.lane_tx.clear();
        debug_assert_eq!(self.lane_handles.len(), 1);
        self.lane_handles
            .remove(0)
            .join()
            .map_err(|_| RarError::internal("BLAKE2sp worker panicked").into_io())
    }

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    fn finalize(mut self) -> io::Result<[u8; 32]> {
        self.lane_tx.clear();

        // Workers are ordered by first leaf, and each yields its leaves in
        // order, so joining in worker order visits leaves 0..8 in order.
        let mut root = blake2sp_root_params().to_state();
        while !self.lane_handles.is_empty() {
            let handle = self.lane_handles.remove(0);
            let digests = handle
                .join()
                .map_err(|_| RarError::internal("BLAKE2sp worker panicked").into_io())?;
            for digest in digests {
                root.update(&digest);
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(root.finalize().as_bytes());
        Ok(out)
    }
}

impl Drop for BlakeLanes {
    fn drop(&mut self) {
        self.lane_tx.clear();
        for handle in self.lane_handles.drain(..) {
            let _ = handle.join();
        }
    }
}

/// First absolute offset at or after `from` that starts, or lies inside, the
/// `span`-byte run owned by `index` in the stream's `LANE_STRIDE`-periodic
/// round robin. With `span == BLAKE_BLOCK` this is the leaf schedule (BLAKE2sp
/// assigns block `b` to leaf `b % 8`); with `span == BLAKE_WORKER_SPAN` it is
/// the worker schedule, which is the same schedule coarsened to the run of
/// adjacent leaves a worker owns.
fn owned_span_start(index: usize, span: usize, from: u64) -> u64 {
    let cycle = from / LANE_STRIDE;
    let start = cycle * LANE_STRIDE + (index * span) as u64;
    if start + span as u64 <= from {
        // This index's run in the current cycle already went by.
        start + LANE_STRIDE
    } else {
        start
    }
}

/// Hand `consume` the parts of `chunk` that `worker` owns, in order. `chunk`
/// starts at absolute `stream_offset`; chunk edges may split a span, but the
/// pieces still arrive in order, so the worker's state sees exactly its
/// interleaved substream.
fn walk_owned_spans(
    worker: usize,
    stream_offset: u64,
    chunk: &[u8],
    mut consume: impl FnMut(&[u8]),
) {
    if LEAVES_PER_WORKER == LANES {
        consume(chunk);
        return;
    }
    walk_spans(
        worker,
        BLAKE_WORKER_SPAN,
        stream_offset,
        chunk,
        &mut consume,
    );
}

/// [`walk_owned_spans`] with an explicit span, so the tests can drive the same
/// walker at leaf granularity as well as worker granularity.
fn walk_spans(
    index: usize,
    span: usize,
    stream_offset: u64,
    chunk: &[u8],
    consume: &mut impl FnMut(&[u8]),
) {
    let end = stream_offset + chunk.len() as u64;
    let mut span_start = owned_span_start(index, span, stream_offset);
    while span_start < end {
        let from = span_start.max(stream_offset);
        let to = (span_start + span as u64).min(end);
        consume(&chunk[(from - stream_offset) as usize..(to - stream_offset) as usize]);
        span_start += LANE_STRIDE;
    }
}

/// BLAKE2sp leaf parameters per the BLAKE2 tree spec (fanout 8, depth 2).
///
/// The leaf-per-worker arrangement builds its worker states from these. On
/// aarch64 the workers are 4-leaf NEON groups that carry the same parameters
/// internally, so there this is only the tests' independent statement of the
/// tree parameters.
// Live on non-aarch64 (scalar workers) and in the aarch64 test suite's
// reference implementations; dead only in aarch64 non-test builds.
#[cfg_attr(
    all(
        any(
            target_arch = "aarch64",
            unrar_arm_kernel,
            target_arch = "x86",
            target_arch = "x86_64"
        ),
        not(test)
    ),
    allow(dead_code)
)]
fn blake2sp_leaf_params(lane: usize) -> Blake2sParams {
    let mut params = Blake2sParams::new();
    params
        .hash_length(32)
        .fanout(8)
        .max_depth(2)
        .max_leaf_length(0)
        .node_offset(lane as u64)
        .node_depth(0)
        .inner_hash_length(32);
    if lane == LANES - 1 {
        params.last_node(true);
    }
    params
}

/// BLAKE2sp root-node parameters.
#[cfg(any(test, not(any(target_arch = "x86", target_arch = "x86_64"))))]
fn blake2sp_root_params() -> Blake2sParams {
    let mut params = Blake2sParams::new();
    params
        .hash_length(32)
        .fanout(8)
        .max_depth(2)
        .max_leaf_length(0)
        .node_offset(0)
        .node_depth(1)
        .inner_hash_length(32)
        .last_node(true);
    params
}

/// Threshold at which accumulated writer-path bytes are flushed to the
/// pipeline (keeps channel traffic coarse when the producer writes small
/// spans, as the solid apply phase does).
pub(crate) const PENDING_FLUSH_BYTES: usize = 1024 * 1024;

/// Final digests from a [`SharedHashStream`]. Fields are `Some` iff the
/// corresponding hash was requested at construction.
pub(crate) struct StreamHashOutputs {
    pub crc32: Option<u32>,
    pub rar14: Option<u16>,
    pub blake2sp: Option<[u8; 32]>,
}

enum StreamState {
    /// Hash inline on the submitting thread (small members, or RAR 1.4
    /// checksums which are not worth threading). This is the ONLY member-data
    /// CRC path taken on wasm (the threaded `Pipelined` lane path is
    /// const-folded off there), so its CRC goes through the [`crate::crc::Crc32`]
    /// seam, which delegates to the host under `crc-host` and is byte-identical
    /// `crc32fast` everywhere else.
    Inline {
        crc: Option<Box<crate::crc::Crc32>>,
        rar14: Option<u16>,
        blake: Option<Box<crate::crypto::Blake2spHasher>>,
        pool: Vec<Vec<u8>>,
    },
    /// Hash on worker threads; `pending` coalesces small writer-path updates.
    Pipelined {
        pipeline: HashPipeline,
        pending: Vec<u8>,
    },
    Finished,
}

/// `buffer` at exactly `len` bytes. Bytes it already held may stay in it, for
/// a caller that overwrites them.
pub(crate) fn resized_buffer(mut buffer: Vec<u8>, len: usize) -> Vec<u8> {
    if buffer.capacity() < len {
        // Nothing in a buffer this small is worth copying to a larger one.
        vec![0u8; len]
    } else {
        // Zeroes only what lies past the bytes written before.
        buffer.resize(len, 0);
        buffer
    }
}

/// Shared, thread-safe hashing front-end for extraction output streams.
///
/// One instance tracks the checksums of a single member's output stream and
/// is safe to share across successive per-volume writers (`Arc`). Internally
/// it hashes inline for small members and spawns the off-thread
/// [`HashPipeline`] for large ones; `Nop` behavior (no hashes requested)
/// still serves recycled buffers so call sites need no branching.
pub(crate) struct SharedHashStream {
    state: std::sync::Mutex<StreamState>,
    /// See [`Self::write_span`].
    write_span: usize,
    /// Bytes [`Self::update`] gathers before it hands them to the pipeline.
    flush_bytes: usize,
    /// See [`Self::overlaps_copy`].
    overlaps_copy: bool,
    /// See [`Self::segment_crcs`].
    segments: Option<Arc<SegmentCrcs>>,
}

/// Whether a member of `expected_len` bytes is large enough to hash beside the
/// thread that produces it, and may be.
///
/// `!cfg!(target_family = "wasm")` const-folds to `true` on native (LLVM drops
/// it, leaving the native decision unchanged) and to `false` on wasm, forcing
/// the `StreamState::Inline` path so no worker thread is ever spawned there.
fn off_thread(
    compute_crc: bool,
    compute_rar14: bool,
    compute_blake: bool,
    expected_len: u64,
) -> bool {
    !cfg!(target_family = "wasm")
        && !compute_rar14
        && (compute_crc || compute_blake)
        && expected_len >= PIPELINE_MIN_BYTES
        && !crate::decompress::policy::inline_hashing()
}

/// Whether the hashes of a member that may be taken [`off_thread`] start a
/// pipeline. A CRC32 on its own does not where [`COORDINATOR_CRC`] holds.
pub(crate) const fn worth_a_pipeline(compute_crc: bool, compute_blake: bool) -> bool {
    compute_blake || (compute_crc && !COORDINATOR_CRC)
}

impl SharedHashStream {
    /// The hash stream of a member whose threshold is [`PIPELINE_MIN_BYTES`]
    /// whatever its hashes are.
    pub(crate) fn new(
        compute_crc: bool,
        compute_rar14: bool,
        compute_blake: bool,
        expected_len: u64,
    ) -> std::sync::Arc<Self> {
        if off_thread(compute_crc, compute_rar14, compute_blake, expected_len)
            && worth_a_pipeline(compute_crc, compute_blake)
        {
            Self::pipelined(HashPipeline::new(compute_crc, compute_blake))
        } else {
            Self::inline(compute_crc, compute_rar14, compute_blake)
        }
    }

    /// The hash stream of a stored member whose copy reads and writes on the
    /// calling thread: as [`Self::new`], but on one thread at most.
    pub(crate) fn for_stored(
        compute_crc: bool,
        compute_blake: bool,
        expected_len: u64,
    ) -> std::sync::Arc<Self> {
        if off_thread(compute_crc, false, compute_blake, expected_len)
            && worth_a_pipeline(compute_crc, compute_blake)
        {
            Self::pipelined(HashPipeline::stored(compute_crc, compute_blake))
        } else {
            Self::inline(compute_crc, false, compute_blake)
        }
    }

    /// The hash stream of a stored member whose copy can read ahead. A large
    /// one starts no hashing thread: [`Self::overlaps_copy`] tells the copy to
    /// share the hash between its own threads. In serial mode the copy stays
    /// on the calling thread, and this is [`Self::for_stored`].
    pub(crate) fn for_stored_copy(
        compute_crc: bool,
        compute_rar14: bool,
        compute_blake: bool,
        expected_len: u64,
    ) -> std::sync::Arc<Self> {
        if !off_thread(compute_crc, compute_rar14, compute_blake, expected_len) {
            return Self::inline(compute_crc, compute_rar14, compute_blake);
        }
        if crate::decompress::policy::serial() {
            return Self::for_stored(compute_crc, compute_blake, expected_len);
        }
        std::sync::Arc::new(Self {
            overlaps_copy: true,
            ..Self::hashing_inline(compute_crc, false, compute_blake)
        })
    }

    /// The hash stream of a plain stored member that spans volumes and is
    /// checked against a CRC32 only. Its reader must take
    /// [`Self::segment_crcs`]. No hashing thread is started at any size; as
    /// with [`Self::for_stored_copy`], a large member's copy overlaps and
    /// shares the checksum between its two threads, if it `can_read_ahead`.
    pub(crate) fn for_stored_segments(
        expected_len: u64,
        can_read_ahead: bool,
    ) -> std::sync::Arc<Self> {
        let overlaps_copy = can_read_ahead
            && off_thread(true, false, false, expected_len)
            && !crate::decompress::policy::serial();
        std::sync::Arc::new(Self {
            overlaps_copy,
            segments: Some(Arc::new(SegmentCrcs::new(overlaps_copy))),
            ..Self::hashing_inline(false, false, false)
        })
    }

    /// Where this stream's CRC32 comes from when it is combined from the
    /// member's segments. The reader of the member's bytes has to be given it.
    pub(crate) fn segment_crcs(&self) -> Option<Arc<SegmentCrcs>> {
        self.segments.clone()
    }

    fn pipelined(pipeline: HashPipeline) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            state: std::sync::Mutex::new(StreamState::Pipelined {
                pipeline,
                pending: Vec::new(),
            }),
            write_span: usize::MAX,
            flush_bytes: PENDING_FLUSH_BYTES,
            overlaps_copy: false,
            segments: None,
        })
    }

    /// The hash stream of a compressed member. As [`Self::new`], but a member
    /// with a BLAKE2sp digest leaves the decoding thread from
    /// [`BLAKE_PIPELINE_MIN_BYTES`] on hosts with more than two logical CPUs.
    ///
    /// Stored members do not take this threshold: their copy moves 1 MiB spans
    /// and has constructors of its own ([`Self::for_stored_copy`]).
    pub(crate) fn for_decoded(
        compute_crc: bool,
        compute_blake: bool,
        expected_len: u64,
    ) -> std::sync::Arc<Self> {
        let small = !cfg!(target_family = "wasm")
            && compute_blake
            && (BLAKE_PIPELINE_MIN_BYTES..PIPELINE_MIN_BYTES).contains(&expected_len)
            && parallel_hashing()
            && !crate::decompress::policy::inline_hashing();
        if !small {
            return Self::new(compute_crc, false, compute_blake, expected_len);
        }
        std::sync::Arc::new(Self {
            state: std::sync::Mutex::new(StreamState::Pipelined {
                pipeline: HashPipeline::small(compute_crc, compute_blake),
                pending: Vec::new(),
            }),
            write_span: SMALL_PIPELINE_SPAN,
            flush_bytes: SMALL_PIPELINE_SPAN,
            overlaps_copy: false,
            segments: None,
        })
    }

    /// A BLAKE2sp-only [`Self::for_decoded`] that stays on the decoding thread
    /// at every size when the host has at most two logical CPUs.
    pub(crate) fn blake_for_decoded(expected_len: u64) -> std::sync::Arc<Self> {
        if expected_len >= BLAKE_PIPELINE_MIN_BYTES && hash_cpus() > 2 {
            Self::for_decoded(false, true, expected_len)
        } else {
            Self::inline(false, false, true)
        }
    }

    /// A stream hashed on the submitting thread, whatever its length.
    pub(crate) fn inline(
        compute_crc: bool,
        compute_rar14: bool,
        compute_blake: bool,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::hashing_inline(
            compute_crc,
            compute_rar14,
            compute_blake,
        ))
    }

    fn hashing_inline(compute_crc: bool, compute_rar14: bool, compute_blake: bool) -> Self {
        Self {
            state: std::sync::Mutex::new(StreamState::Inline {
                crc: compute_crc.then(|| Box::new(crate::crc::Crc32::new())),
                rar14: compute_rar14.then_some(0u16),
                blake: compute_blake.then(|| Box::new(crate::crypto::Blake2spHasher::new())),
                pool: Vec::new(),
            }),
            write_span: usize::MAX,
            flush_bytes: PENDING_FLUSH_BYTES,
            overlaps_copy: false,
            segments: None,
        }
    }

    /// The most a writer wrapper should write before it calls
    /// [`Self::update`], so that the hash of a small member overlaps the
    /// writes that follow.
    pub(crate) fn write_span(&self) -> usize {
        self.write_span
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StreamState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether the store copy reads ahead on another thread, and
    /// [`Self::update`]s this stream from that one and the calling one: a large
    /// member on a native target, unless the caller asked for inline hashing or
    /// serial decoding.
    pub(crate) fn overlaps_copy(&self) -> bool {
        self.overlaps_copy
    }

    /// Whether chunks are hashed on worker threads.
    #[cfg(test)]
    pub(crate) fn is_pipelined(&self) -> bool {
        matches!(*self.lock(), StreamState::Pipelined { .. })
    }

    /// Borrow-slice update (writer wrappers). May copy into an internal
    /// accumulation buffer in pipelined mode. Do not mix with
    /// [`Self::submit`] on the same stream.
    ///
    /// With [`Self::segment_crcs`] this can fail for the segment `data`
    /// completes, and `data` must then not be written.
    pub(crate) fn update(&self, data: &[u8]) -> io::Result<()> {
        if let Some(segments) = self.segments.as_ref().filter(|segments| segments.in_copy) {
            return segments.update(data);
        }
        let mut state = self.lock();
        match &mut *state {
            StreamState::Inline {
                crc, rar14, blake, ..
            } => {
                inline_update(crc, rar14, blake, data);
                Ok(())
            }
            StreamState::Pipelined { pipeline, pending } => {
                if pending.capacity() == 0 {
                    // Start from a pooled buffer rather than growing a fresh
                    // Vec from zero on the way to the flush threshold.
                    *pending = pipeline.take_buffer();
                }
                let mut remaining = data;
                while !remaining.is_empty() {
                    let take = remaining.len().min(self.flush_bytes - pending.len());
                    pending.extend_from_slice(&remaining[..take]);
                    remaining = &remaining[take..];
                    if pending.len() == self.flush_bytes {
                        let chunk = std::mem::replace(pending, pipeline.take_buffer());
                        pipeline.submit(chunk)?;
                    }
                }
                Ok(())
            }
            StreamState::Finished => {
                Err(RarError::internal("hash stream already finalized").into_io())
            }
        }
    }

    /// Fetch a recycled, cleared buffer for the zero-extra-copy submit path.
    #[cfg(test)]
    pub(crate) fn take_buffer(&self) -> Vec<u8> {
        let mut buf = self.take_buffer_len(0);
        buf.clear();
        buf
    }

    /// Fetch a recycled buffer resized to exactly `len` bytes. Only bytes
    /// beyond previously written data are zeroed: recycled bytes may hold
    /// stale chunk data, which callers overwrite via `Read` before use.
    pub(crate) fn take_buffer_len(&self, len: usize) -> Vec<u8> {
        let buf = {
            let mut state = self.lock();
            match &mut *state {
                StreamState::Inline { pool, .. } => pool.pop().unwrap_or_default(),
                StreamState::Pipelined { pipeline, .. } => pipeline.take_buffer_raw(),
                StreamState::Finished => Vec::new(),
            }
        };
        resized_buffer(buf, len)
    }

    /// Submit an owned in-order chunk previously obtained from
    /// [`Self::take_buffer_len`]. Do not mix with [`Self::update`].
    pub(crate) fn submit(&self, chunk: Vec<u8>) -> io::Result<()> {
        let mut state = self.lock();
        let chunk_tx = match &mut *state {
            StreamState::Inline {
                crc,
                rar14,
                blake,
                pool,
            } => {
                inline_update(crc, rar14, blake, &chunk);
                if pool.len() < MAX_IN_FLIGHT {
                    pool.push(chunk);
                }
                return Ok(());
            }
            StreamState::Pipelined { pipeline, .. } => pipeline.chunk_sender(),
            StreamState::Finished => {
                return Err(RarError::internal("hash stream already finalized").into_io());
            }
        };
        // The send waits while the hash is behind. Another thread may take
        // its next buffer through the same lock, so do not wait under it.
        drop(state);
        send_chunk(&chunk_tx, chunk)
    }

    /// Finish the stream and return the digests.
    pub(crate) fn finalize(&self) -> io::Result<StreamHashOutputs> {
        let mut state = self.lock();
        match std::mem::replace(&mut *state, StreamState::Finished) {
            StreamState::Inline {
                crc, rar14, blake, ..
            } => Ok(StreamHashOutputs {
                crc32: match &self.segments {
                    Some(segments) => Some(segments.finalize()),
                    None => crc.map(|hasher| hasher.finalize()),
                },
                rar14,
                blake2sp: blake.map(|hasher| hasher.finalize()),
            }),
            StreamState::Pipelined { pipeline, pending } => {
                if !pending.is_empty() {
                    pipeline.submit(pending)?;
                }
                let outputs = pipeline.finalize()?;
                Ok(StreamHashOutputs {
                    crc32: outputs.crc32,
                    rar14: None,
                    blake2sp: outputs.blake2sp,
                })
            }
            StreamState::Finished => {
                Err(RarError::internal("hash stream already finalized").into_io())
            }
        }
    }
}

fn inline_update(
    crc: &mut Option<Box<crate::crc::Crc32>>,
    rar14: &mut Option<u16>,
    blake: &mut Option<Box<crate::crypto::Blake2spHasher>>,
    data: &[u8],
) {
    if let Some(hasher) = crc {
        hasher.update(data);
    }
    if let Some(checksum) = rar14 {
        *checksum = crate::rar4::header::checksum14_update(*checksum, data);
    }
    if let Some(hasher) = blake {
        hasher.update(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_blake2sp(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(
            blake2s_simd::blake2sp::Params::new()
                .hash_length(32)
                .hash(data)
                .as_bytes(),
        );
        out
    }

    fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    fn run_pipeline(data: &[u8], chunk_sizes: &[usize]) -> HashPipelineOutputs {
        let pipeline = HashPipeline::new(true, true);
        let mut offset = 0;
        let mut size_index = 0;
        while offset < data.len() {
            let take = chunk_sizes[size_index % chunk_sizes.len()]
                .max(1)
                .min(data.len() - offset);
            pipeline.update(&data[offset..offset + take]).unwrap();
            offset += take;
            size_index += 1;
        }
        pipeline.finalize().unwrap()
    }

    #[test]
    fn pipeline_matches_reference_hashes_across_sizes() {
        for &len in &[
            0usize, 1, 63, 64, 65, 127, 128, 511, 512, 513, 1024, 4095, 4096, 4097, 65_535, 65_536,
            65_537, 1_000_000,
        ] {
            let data = deterministic_bytes(len, len as u64);
            let outputs = run_pipeline(&data, &[97, 64, 1, 511, 4096, 1 << 20]);
            assert_eq!(
                outputs.crc32.unwrap(),
                crc32fast::hash(&data),
                "crc mismatch at len {len}"
            );
            assert_eq!(
                outputs.blake2sp.unwrap(),
                reference_blake2sp(&data),
                "blake2sp mismatch at len {len}"
            );
        }
    }

    #[test]
    fn pipeline_matches_reference_on_large_streams() {
        let data = deterministic_bytes(23_456_789, 42);
        let outputs = run_pipeline(&data, &[CHUNK_CAPACITY]);
        assert_eq!(outputs.crc32.unwrap(), crc32fast::hash(&data));
        assert_eq!(outputs.blake2sp.unwrap(), reference_blake2sp(&data));
    }

    #[test]
    fn manual_lane_construction_matches_blake2sp_reference() {
        // Direct check of the tree parameters, independent of threading.
        for &len in &[0usize, 1, 64, 512, 5_000, 100_000] {
            let data = deterministic_bytes(len, 7 + len as u64);
            let mut leaves: Vec<_> = (0..LANES)
                .map(|lane| blake2sp_leaf_params(lane).to_state())
                .collect();
            for (index, block) in data.chunks(BLAKE_BLOCK).enumerate() {
                leaves[index % LANES].update(block);
            }
            let mut root = blake2sp_root_params().to_state();
            for leaf in &mut leaves {
                root.update(leaf.finalize().as_bytes());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(root.finalize().as_bytes());
            assert_eq!(out, reference_blake2sp(&data), "len {len}");
        }
    }

    #[test]
    fn owned_span_start_walks_the_interleave_schedule() {
        // Index I owns the `span`-byte run at I*span in every LANE_STRIDE
        // cycle. Starting inside one of its own runs must return that run, not
        // the next one. Checked at both granularities the walker is used at:
        // the leaf schedule (64) and the worker schedule.
        for &span in &[BLAKE_BLOCK, BLAKE_WORKER_SPAN] {
            for index in 0..(LANE_STRIDE as usize / span) {
                let own = (index * span) as u64;
                assert_eq!(owned_span_start(index, span, 0), own);
                assert_eq!(owned_span_start(index, span, own), own);
                assert_eq!(owned_span_start(index, span, own + 1), own);
                assert_eq!(owned_span_start(index, span, own + span as u64 - 1), own);
                assert_eq!(
                    owned_span_start(index, span, own + span as u64),
                    own + LANE_STRIDE
                );
                // Deep into the stream the schedule is still stride-periodic.
                let base = 97 * LANE_STRIDE;
                assert_eq!(owned_span_start(index, span, base), base + own);
            }
        }
    }

    #[test]
    fn strided_lane_walk_matches_deinterleaved_lanes() {
        // The strided walk must feed each leaf exactly the bytes a copying
        // deinterleave would have handed it, no matter where chunks split.
        for &chunk_len in &[1usize, 7, 63, 64, 65, 200, 512, 513, 4096, 100_000] {
            let data = deterministic_bytes(300_000, chunk_len as u64);
            let mut strided: Vec<_> = (0..LANES)
                .map(|lane| blake2sp_leaf_params(lane).to_state())
                .collect();
            let mut offset = 0u64;
            for chunk in data.chunks(chunk_len) {
                for (lane, state) in strided.iter_mut().enumerate() {
                    walk_spans(lane, BLAKE_BLOCK, offset, chunk, &mut |bytes: &[u8]| {
                        state.update(bytes);
                    });
                }
                offset += chunk.len() as u64;
            }

            let mut copied: Vec<_> = (0..LANES)
                .map(|lane| blake2sp_leaf_params(lane).to_state())
                .collect();
            for (index, block) in data.chunks(BLAKE_BLOCK).enumerate() {
                copied[index % LANES].update(block);
            }

            for lane in 0..LANES {
                assert_eq!(
                    strided[lane].finalize().as_bytes(),
                    copied[lane].finalize().as_bytes(),
                    "lane {lane} diverged at chunk length {chunk_len}"
                );
            }
        }
    }

    /// The worker walk must hand each worker exactly the bytes its leaves own:
    /// worker W's substream, concatenated in order, has to equal the
    /// concatenation of leaves `W*LEAVES_PER_WORKER..` blocks in leaf order.
    /// This is what lets a multi-leaf worker treat its input as one contiguous
    /// round-robin substream.
    #[test]
    fn worker_walk_delivers_exactly_its_leaves_bytes() {
        for &chunk_len in &[1usize, 7, 63, 64, 65, 200, 255, 256, 257, 512, 513, 4096] {
            let data = deterministic_bytes(300_000, 3 + chunk_len as u64);

            let mut walked: Vec<Vec<u8>> = vec![Vec::new(); BLAKE_WORKERS];
            let mut offset = 0u64;
            for chunk in data.chunks(chunk_len) {
                for (worker, sink) in walked.iter_mut().enumerate() {
                    walk_owned_spans(worker, offset, chunk, |bytes| {
                        sink.extend_from_slice(bytes);
                    });
                }
                offset += chunk.len() as u64;
            }

            // Independent construction straight from the BLAKE2sp schedule:
            // 64-byte block `b` belongs to leaf `b % 8`, hence to the worker
            // that owns that leaf. Blocks keep their stream order, which is the
            // round-robin order a multi-leaf worker's state expects.
            let mut expected: Vec<Vec<u8>> = vec![Vec::new(); BLAKE_WORKERS];
            for (index, block) in data.chunks(BLAKE_BLOCK).enumerate() {
                let leaf = index % LANES;
                expected[leaf / LEAVES_PER_WORKER].extend_from_slice(block);
            }
            for worker in 0..BLAKE_WORKERS {
                assert_eq!(
                    walked[worker], expected[worker],
                    "worker {worker} substream diverged at chunk length {chunk_len}"
                );
            }
        }
    }

    /// The in-crate 4-leaf NEON group must produce exactly the leaf digests the
    /// external `blake2s_simd` leaf states produce for the same leaves — the
    /// equality the aarch64 worker arrangement rests on. Driven directly, with
    /// no threads, over lengths that put 0, 1 and 2 blocks in each lane and
    /// straddle the group super-block boundary, and with randomized update
    /// splits so the group's buffering is exercised too.
    #[cfg(any(target_arch = "aarch64", unrar_arm_kernel))]
    #[test]
    fn neon_leaf_group_digests_match_external_leaf_states() {
        use crate::crypto::{Blake2spLeafGroup, GROUP_LEAVES};

        let lengths = [
            0usize, 1, 63, 64, 65, 127, 128, 192, 255, 256, 257, 448, 449, 511, 512, 513, 1024,
            4095, 4096, 65_537, 1_000_000,
        ];
        for &len in &lengths {
            let data = deterministic_bytes(len, 999 + len as u64);

            // Reference: the eight external leaf states, deinterleaved.
            let mut leaves: Vec<_> = (0..LANES)
                .map(|lane| blake2sp_leaf_params(lane).to_state())
                .collect();
            for (index, block) in data.chunks(BLAKE_BLOCK).enumerate() {
                leaves[index % LANES].update(block);
            }

            for group in 0..(LANES / GROUP_LEAVES) {
                // The group's own substream, in stream order.
                let mut substream = Vec::new();
                for (index, block) in data.chunks(BLAKE_BLOCK).enumerate() {
                    if (index % LANES) / GROUP_LEAVES == group {
                        substream.extend_from_slice(block);
                    }
                }

                // Feed it in one shot and in uneven splits; both must agree.
                for &split in &[usize::MAX, 1, 63, 64, 193, 256, 449, 1000] {
                    let mut state = Blake2spLeafGroup::new(group);
                    if split == usize::MAX {
                        state.update(&substream);
                    } else {
                        for piece in substream.chunks(split.max(1)) {
                            state.update(piece);
                        }
                    }
                    let digests = state.finalize_leaves();
                    // Idempotent, like the whole-tree state.
                    assert_eq!(digests, state.finalize_leaves(), "finalize not idempotent");

                    for (lane, digest) in digests.iter().enumerate() {
                        let leaf = group * GROUP_LEAVES + lane;
                        assert_eq!(
                            digest.as_slice(),
                            leaves[leaf].finalize().as_bytes(),
                            "leaf {leaf} diverged at len {len}, split {split}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn blake_lanes_share_chunks_without_deinterleaving() {
        // End-to-end through the shared-chunk dispatch, with chunk lengths that
        // are not block multiples so lanes see split blocks across messages.
        for &len in &[0usize, 63, 500, 4096, 5_000_000] {
            let data = deterministic_bytes(len, 11 + len as u64);
            let pipeline = HashPipeline::new(false, true);
            for chunk in data.chunks(333_331) {
                let mut buf = pipeline.take_buffer();
                buf.extend_from_slice(chunk);
                pipeline.submit(buf).unwrap();
            }
            let outputs = pipeline.finalize().unwrap();
            assert_eq!(
                outputs.blake2sp.unwrap(),
                reference_blake2sp(&data),
                "blake2sp mismatch at len {len}"
            );
            assert!(outputs.crc32.is_none());
        }
    }

    #[test]
    fn shared_stream_matches_reference_in_both_modes() {
        // Below the pipeline threshold (inline) and above it (pipelined),
        // via both the update() and take_buffer()/submit() interfaces.
        for &len in &[100_000usize, (PIPELINE_MIN_BYTES as usize) + 12_345] {
            let data = deterministic_bytes(len, len as u64);

            let via_update = SharedHashStream::new(true, false, true, len as u64);
            for chunk in data.chunks(70_001) {
                via_update.update(chunk).unwrap();
            }
            let outputs = via_update.finalize().unwrap();
            assert_eq!(outputs.crc32.unwrap(), crc32fast::hash(&data));
            assert_eq!(outputs.blake2sp.unwrap(), reference_blake2sp(&data));

            let via_submit = SharedHashStream::new(true, false, true, len as u64);
            for chunk in data.chunks(CHUNK_CAPACITY) {
                let mut buf = via_submit.take_buffer();
                buf.extend_from_slice(chunk);
                via_submit.submit(buf).unwrap();
            }
            let outputs = via_submit.finalize().unwrap();
            assert_eq!(outputs.crc32.unwrap(), crc32fast::hash(&data));
            assert_eq!(outputs.blake2sp.unwrap(), reference_blake2sp(&data));
        }
    }

    #[test]
    fn shared_stream_rar14_stays_inline_and_matches() {
        let data = deterministic_bytes(50_000_000, 3);
        let stream = SharedHashStream::new(false, true, false, data.len() as u64);
        stream.update(&data).unwrap();
        let outputs = stream.finalize().unwrap();
        let mut expected = 0u16;
        expected = crate::rar4::header::checksum14_update(expected, &data);
        assert_eq!(outputs.rar14.unwrap(), expected);
        assert!(outputs.crc32.is_none());
    }

    #[test]
    fn crc_only_pipeline_recycles_buffers() {
        let pipeline = HashPipeline::new(true, false);
        let data = deterministic_bytes(3 * CHUNK_CAPACITY + 17, 9);
        for chunk in data.chunks(CHUNK_CAPACITY) {
            let mut buf = pipeline.take_buffer();
            buf.extend_from_slice(chunk);
            pipeline.submit(buf).unwrap();
        }
        let outputs = pipeline.finalize().unwrap();
        assert_eq!(outputs.crc32.unwrap(), crc32fast::hash(&data));
        assert!(outputs.blake2sp.is_none());
    }

    /// The combination written out as a matrix over GF(2), which takes a
    /// finalized CRC32 past `len` zero bytes, as an independent reference.
    struct CrcShiftOp {
        op: Option<[u32; 32]>,
    }

    impl CrcShiftOp {
        fn new(len: u64) -> Self {
            if len == 0 {
                return Self { op: None };
            }

            fn mat_vec(mat: &[u32; 32], mut vec: u32) -> u32 {
                let mut sum = 0u32;
                let mut idx = 0usize;
                while vec != 0 {
                    if vec & 1 != 0 {
                        sum ^= mat[idx];
                    }
                    vec >>= 1;
                    idx += 1;
                }
                sum
            }
            fn mat_square(dst: &mut [u32; 32], src: &[u32; 32]) {
                for n in 0..32 {
                    dst[n] = mat_vec(src, src[n]);
                }
            }

            // One-bit shift operator over the reflected CRC32 polynomial; square
            // it up to the byte level, then square-and-multiply over `len`.
            let mut odd = [0u32; 32];
            odd[0] = 0xEDB8_8320;
            for (n, item) in odd.iter_mut().enumerate().skip(1) {
                *item = 1 << (n - 1);
            }
            let mut even = [0u32; 32];
            mat_square(&mut even, &odd); // 2 bits
            mat_square(&mut odd, &even); // 4 bits
            mat_square(&mut even, &odd); // 8 bits = 1 byte

            let mut combined = [0u32; 32];
            for (n, item) in combined.iter_mut().enumerate() {
                *item = 1 << n;
            }
            let mut per_step = even;
            let mut scratch = [0u32; 32];
            let mut remaining = len;
            loop {
                if remaining & 1 != 0 {
                    let previous = combined;
                    for n in 0..32 {
                        combined[n] = mat_vec(&per_step, previous[n]);
                    }
                }
                remaining >>= 1;
                if remaining == 0 {
                    break;
                }
                mat_square(&mut scratch, &per_step);
                per_step = scratch;
            }

            Self { op: Some(combined) }
        }

        fn shift(&self, crc: u32) -> u32 {
            let Some(ref op) = self.op else {
                return crc;
            };
            let mut sum = 0u32;
            let mut vec = crc;
            let mut idx = 0usize;
            while vec != 0 {
                if vec & 1 != 0 {
                    sum ^= op[idx];
                }
                vec >>= 1;
                idx += 1;
            }
            sum
        }
    }

    /// Combining by length agrees with the matrix reference and with one pass
    /// over the joined bytes, whatever the lengths, zero included.
    #[test]
    fn crc_combine_matches_the_matrix_and_the_joined_bytes() {
        let data = deterministic_bytes(70_000, 41);
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let combine = |a: u32, b: u32, len| crc_combine(len).combine(a.into(), b.into()) as u32;

        for case in 0..2_000u32 {
            let (mut split, mut end) = (next() as usize % 4_097, next() as usize % 4_097);
            match case {
                0 => (split, end) = (0, 0),
                1 => split = 0,
                2 => end = 0,
                3 => (split, end) = (1, 69_999),
                _ => {}
            }
            let (a, b) = data[..split + end].split_at(split);
            let (crc_a, crc_b) = (crc32fast::hash(a), crc32fast::hash(b));
            let len = b.len() as u64;
            let joined = crc32fast::hash(&data[..split + end]);
            assert_eq!(combine(crc_a, crc_b, len), joined, "{split} + {end}");
            assert_eq!(CrcShiftOp::new(len).shift(crc_a) ^ crc_b, joined);
        }

        // Lengths no test could hold in memory, over arbitrary checksums.
        for shift in 0..64 {
            for len in [next() >> shift, 1 << shift] {
                let (a, b) = (next() as u32, next() as u32);
                assert_eq!(
                    combine(a, b, len),
                    CrcShiftOp::new(len).shift(a) ^ b,
                    "length {len}"
                );
            }
        }
    }
}

#[cfg(test)]
mod scheduling_tests {
    use super::*;

    /// However a member is cut into segments and reads, one pass yields each
    /// segment's CRC32 and the member's, updated by the reader or by the copy.
    #[test]
    fn segment_crcs_combine_to_the_member_crc() {
        let data: Vec<u8> = (0..700_001usize)
            .map(|i| ((i * 131) ^ (i >> 9)) as u8)
            .collect();
        let many: Vec<usize> = (0..300).map(|i| 1 + i * 13 % 5000).collect();
        for lens in [
            vec![data.len()],
            vec![1],
            vec![data.len() - 1, 1],
            vec![1, data.len() - 1],
            vec![1, 1, 1, 65_536, 1],
            many,
        ] {
            let total = lens.iter().sum::<usize>();
            for (expected_len, in_copy) in [(0, false), (PIPELINE_MIN_BYTES, true)] {
                for step in [4_099, usize::MAX] {
                    let case = format!("{} segments, copy {in_copy}, {step}", lens.len());
                    let stream = SharedHashStream::for_stored_segments(expected_len, true);
                    assert_eq!(stream.overlaps_copy(), in_copy);
                    let segments = stream.segment_crcs().expect("segment checksums");
                    let checked = Arc::new(std::sync::Mutex::new(Vec::new()));
                    let mut wanted = Vec::new();
                    let mut rest = &data[..total];
                    for (index, &len) in lens.iter().enumerate() {
                        let (segment, after) = rest.split_at(len);
                        rest = after;
                        // The last segment states no packed checksum.
                        let check = (index + 1 < lens.len()).then(|| {
                            wanted.push(crc32fast::hash(segment));
                            let checked = Arc::clone(&checked);
                            Box::new(move |crc| {
                                checked.lock().unwrap().push(crc);
                                Ok(())
                            }) as SegmentCrcCheck
                        });
                        segments.begin(len as u64, check);
                        for span in segment.chunks(step) {
                            segments.read(span).unwrap();
                            stream.update(span).unwrap();
                        }
                    }
                    let outputs = stream.finalize().unwrap();
                    assert_eq!(
                        outputs.crc32,
                        Some(crc32fast::hash(&data[..total])),
                        "{case}"
                    );
                    assert_eq!(*checked.lock().unwrap(), wanted, "{case}");
                }
            }
        }
    }

    /// A member can end inside a segment, whose check then never runs, and
    /// bytes no segment holds are refused.
    #[test]
    fn segment_crcs_stop_where_the_member_does() {
        let stream = SharedHashStream::for_stored_segments(0, true);
        let segments = stream.segment_crcs().expect("segment checksums");
        assert!(segments.read(b"early").is_err());
        segments.begin(3, None);
        segments.read(b"abc").unwrap();
        segments.begin(10, Some(Box::new(|_| panic!("the segment is not whole"))));
        segments.read(b"defg").unwrap();
        assert!(segments.read(b"seven more").is_err());
        assert_eq!(
            stream.finalize().unwrap().crc32,
            Some(crc32fast::hash(b"abcdefg"))
        );
    }

    /// Only a large member whose copy can read ahead overlaps, and no mode
    /// starts a hashing thread.
    #[test]
    fn segment_crcs_start_no_hashing_thread() {
        let overlaps = |len, can_read_ahead| {
            test_policy::take_pipelines();
            let stream = SharedHashStream::for_stored_segments(len, can_read_ahead);
            assert_eq!(test_policy::take_pipelines(), 0);
            stream.overlaps_copy()
        };
        assert!(overlaps(PIPELINE_MIN_BYTES, true));
        assert!(!overlaps(PIPELINE_MIN_BYTES, false));
        assert!(!overlaps(PIPELINE_MIN_BYTES - 1, true));
        let _serial = crate::DecodeMode::Serial.enter();
        assert!(!overlaps(PIPELINE_MIN_BYTES, true));
    }

    #[test]
    fn crc_folds_during_acquisition_with_bounded_results_and_operator_cache() {
        let mut lanes = CrcLanes::spawn();
        let mut reference = crate::crc::Crc32::new();
        for seq in 0..10_000 {
            let bytes = vec![(seq * 31) as u8; 1 + seq % 127];
            reference.update(&bytes);
            lanes.submit(Arc::new(bytes)).unwrap();
            assert!(lanes.next_seq - lanes.next_fold < MAX_IN_FLIGHT as u64);
            assert!(lanes.ops.len() <= MAX_IN_FLIGHT);
        }
        assert!(lanes.next_fold > 9_990);
        assert_eq!(lanes.finalize().unwrap(), reference.finalize());
    }

    #[test]
    fn stopped_crc_worker_is_an_error_not_a_partial_checksum() {
        let mut lanes = CrcLanes::spawn();
        let (tx, rx) = mpsc::sync_channel(MAX_IN_FLIGHT);
        drop(rx);
        let old = std::mem::replace(&mut lanes.txs[0], tx);
        drop(old);
        assert!(lanes.submit(Arc::new(vec![1, 2, 3])).is_err());
        // Drop closes the remaining worker and joins it too.
    }

    #[test]
    fn stopped_blake_worker_is_an_error_not_a_zero_digest() {
        let mut lanes = BlakeLanes::spawn();
        let (tx, rx) = mpsc::sync_channel(MAX_IN_FLIGHT);
        drop(rx);
        drop(std::mem::replace(&mut lanes.lane_tx[0], tx));
        assert!(lanes.dispatch(&Arc::new(vec![1; 512])).is_err());
    }

    #[test]
    fn single_hash_worker_and_parallel_lanes_agree_on_irregular_chunks() {
        for on_lanes in [(false, false), (false, true), (true, false), (true, true)] {
            let on_lanes = LaneChoice {
                crc: on_lanes.0,
                blake: on_lanes.1,
            };
            for (crc, blake) in [(true, false), (false, true), (true, true)] {
                let (tx, rx) = mpsc::sync_channel(MAX_IN_FLIGHT);
                let (free_tx, _free_rx) = mpsc::channel();
                let worker =
                    std::thread::spawn(move || coordinator_loop(rx, free_tx, crc, blake, on_lanes));
                let mut expected = Vec::new();
                for seq in 0..128 {
                    let chunk = vec![seq as u8; 1 + (seq * 107) % 8192];
                    expected.extend_from_slice(&chunk);
                    tx.send(ChunkMsg::Data(chunk)).unwrap();
                }
                drop(tx);
                let result = worker.join().unwrap().unwrap();
                assert_eq!(result.crc32, crc.then(|| crc32fast::hash(&expected)));
                assert_eq!(
                    result.blake2sp,
                    blake.then(|| *blake2s_simd::blake2sp::blake2sp(&expected).as_array())
                );
            }
        }
    }

    /// A returned buffer is handed out again before any other, whatever its
    /// last length was, and comes back at the length asked for.
    #[test]
    fn the_last_returned_buffer_is_reused_first() {
        let (free_tx, free_rx) = mpsc::channel();
        let pipeline = HashPipeline {
            chunk_tx: None,
            free_rx,
            free: RefCell::new(Vec::new()),
            chunk_capacity: CHUNK_CAPACITY,
            coordinator: None,
            compute_crc: true,
            compute_blake: false,
        };
        for marker in 1..=3u8 {
            free_tx.send(vec![marker; 8]).unwrap();
        }
        assert_eq!(pipeline.take_buffer_raw(), [3; 8]);
        free_tx.send(vec![4; 5]).unwrap();
        assert_eq!(pipeline.take_buffer_raw(), [4; 5]);
        assert_eq!(pipeline.take_buffer_raw(), [2; 8]);
        assert_eq!(pipeline.take_buffer_raw(), [1; 8]);
        assert_eq!(pipeline.take_buffer_raw().len(), CHUNK_CAPACITY);

        for expected_len in [0, PIPELINE_MIN_BYTES] {
            let stream = SharedHashStream::new(true, false, false, expected_len);
            for len in [10usize, 0, CHUNK_CAPACITY, 3, 4096] {
                let buf = stream.take_buffer_len(len);
                assert_eq!(buf.len(), len);
                stream.submit(buf).unwrap();
            }
        }
    }

    /// The BLAKE2sp threshold applies to decoded members with that digest, on
    /// hosts with more than two CPUs, and to nothing else.
    #[test]
    fn blake_threshold_applies_to_decoded_blake_members_on_wide_hosts() {
        const BELOW: u64 = BLAKE_PIPELINE_MIN_BYTES - 1;
        const AT: u64 = BLAKE_PIPELINE_MIN_BYTES;
        for cpus in [1, 2, 3, 16] {
            test_policy::with_cpus(cpus, || {
                let wide = cpus > 2;
                let decoded =
                    |crc, blake, len| SharedHashStream::for_decoded(crc, blake, len).is_pipelined();
                for crc in [false, true] {
                    assert!(!decoded(crc, true, BELOW), "{cpus} CPUs");
                    assert_eq!(decoded(crc, true, AT), wide, "{cpus} CPUs");
                    assert_eq!(decoded(crc, true, PIPELINE_MIN_BYTES - 1), wide);
                    assert!(decoded(crc, true, PIPELINE_MIN_BYTES));
                }
                assert!(!decoded(true, false, PIPELINE_MIN_BYTES - 1));
                assert_eq!(decoded(true, false, PIPELINE_MIN_BYTES), !COORDINATOR_CRC);

                let blake_only = |len| SharedHashStream::blake_for_decoded(len).is_pipelined();
                assert!(!blake_only(BELOW));
                assert_eq!(blake_only(AT), wide);
                assert_eq!(blake_only(PIPELINE_MIN_BYTES), wide);

                // Stored members keep the one threshold.
                assert!(
                    !SharedHashStream::new(true, false, true, PIPELINE_MIN_BYTES - 1)
                        .is_pipelined()
                );
            });
        }
        // An input-limited chase does not gain from the lower threshold.
        let _serial = crate::DecodeMode::Serial.enter();
        test_policy::with_cpus(16, || {
            assert!(!SharedHashStream::for_decoded(false, true, AT).is_pipelined());
        });
    }

    /// A large member with only a CRC32 starts a hashing thread except on
    /// Apple silicon, and its checksum is the same either way. A BLAKE2sp
    /// digest keeps the thread everywhere, and a copy that can read ahead
    /// still overlaps.
    #[test]
    fn a_crc_alone_starts_a_hashing_thread_except_on_apple_silicon() {
        let data: Vec<u8> = (0..PIPELINE_MIN_BYTES as usize + 4_099)
            .map(|at| ((at * 131) ^ (at >> 9)) as u8)
            .collect();
        let len = data.len() as u64;
        let apple_silicon = cfg!(all(target_vendor = "apple", target_arch = "aarch64"));
        test_policy::with_cpus(8, || {
            type Make = fn(bool, bool, u64) -> Arc<SharedHashStream>;
            let makers: [Make; 3] = [
                SharedHashStream::for_stored,
                SharedHashStream::for_decoded,
                |crc, blake, len| SharedHashStream::new(crc, false, blake, len),
            ];
            for make in makers {
                test_policy::take_pipelines();
                let stream = make(true, false, len);
                assert_eq!(stream.is_pipelined(), !apple_silicon);
                assert_eq!(test_policy::take_pipelines(), usize::from(!apple_silicon));
                for piece in data.chunks(700_001) {
                    stream.update(piece).unwrap();
                }
                let outputs = stream.finalize().unwrap();
                assert_eq!(outputs.crc32, Some(crc32fast::hash(&data)));

                for crc in [false, true] {
                    assert!(make(crc, true, len).is_pipelined());
                }
            }
            assert!(SharedHashStream::for_stored_copy(true, false, false, len).overlaps_copy());
            assert!(SharedHashStream::for_stored_segments(len, true).overlaps_copy());
        });
    }

    #[test]
    fn small_pipeline_matches_reference_and_keeps_its_buffers_small() {
        let data: Vec<u8> = (0..BLAKE_PIPELINE_MIN_BYTES as usize + 777)
            .map(|at| (at * 31 % 251) as u8)
            .collect();
        test_policy::with_cpus(8, || {
            let stream = SharedHashStream::for_decoded(true, true, data.len() as u64);
            assert_eq!(stream.write_span(), SMALL_PIPELINE_SPAN);
            for piece in data.chunks(200_003) {
                stream.update(piece).unwrap();
            }
            {
                let state = stream.lock();
                let StreamState::Pipelined { pending, .. } = &*state else {
                    panic!("expected worker path")
                };
                assert_eq!(pending.capacity(), SMALL_PIPELINE_SPAN);
            }
            let result = stream.finalize().unwrap();
            assert_eq!(result.crc32, Some(crc32fast::hash(&data)));
            assert_eq!(
                result.blake2sp,
                Some(*blake2s_simd::blake2sp::blake2sp(&data).as_array())
            );
        });
    }

    /// A stream whose hashing thread died fails, on the update that finds out
    /// or at the end. It never yields a digest.
    #[test]
    fn a_dead_hashing_thread_fails_the_stream() {
        for panics in [false, true] {
            let (chunk_tx, chunk_rx) = mpsc::sync_channel::<ChunkMsg>(MAX_IN_FLIGHT);
            let (_free_tx, free_rx) = mpsc::channel();
            let coordinator = std::thread::spawn(move || {
                let _ = chunk_rx.recv();
                if panics {
                    // Unwinds as a panic does, without the hook's message.
                    std::panic::resume_unwind(Box::new("scripted panic"));
                }
                Err(RarError::internal("scripted hash failure").into_io())
            });
            let stream = SharedHashStream {
                state: std::sync::Mutex::new(StreamState::Pipelined {
                    pipeline: HashPipeline {
                        chunk_tx: Some(chunk_tx),
                        free_rx,
                        free: RefCell::new(Vec::new()),
                        chunk_capacity: SMALL_PIPELINE_SPAN,
                        coordinator: Some(coordinator),
                        compute_crc: false,
                        compute_blake: true,
                    },
                    pending: Vec::new(),
                }),
                write_span: SMALL_PIPELINE_SPAN,
                flush_bytes: SMALL_PIPELINE_SPAN,
                overlaps_copy: false,
                segments: None,
            };
            let _ = stream.update(&vec![7; 2 * SMALL_PIPELINE_SPAN + 1]);
            assert!(stream.finalize().is_err(), "panics: {panics}");
        }
    }

    #[test]
    fn oversized_writer_update_is_split_and_matches_reference() {
        let len = (PIPELINE_MIN_BYTES as usize).max(2 * CHUNK_CAPACITY) + 97;
        let data = vec![0xA7; len];
        let stream = SharedHashStream::new(true, false, true, data.len() as u64);
        stream.update(&data).unwrap();
        {
            let state = stream.lock();
            let StreamState::Pipelined { pending, .. } = &*state else {
                panic!("expected worker path")
            };
            assert!(pending.len() < PENDING_FLUSH_BYTES);
            assert_eq!(pending.capacity(), CHUNK_CAPACITY);
        }
        let result = stream.finalize().unwrap();
        assert_eq!(result.crc32, Some(crc32fast::hash(&data)));
        assert_eq!(
            result.blake2sp,
            Some(*blake2s_simd::blake2sp::blake2sp(&data).as_array())
        );
    }

    #[test]
    fn abandoning_a_busy_hash_pipeline_releases_all_shared_buffers() {
        let mut lanes = CrcLanes::spawn();
        let shared = Arc::new(vec![0x5A; 1024 * 1024]);
        for _ in 0..MAX_IN_FLIGHT - 1 {
            lanes.submit(Arc::clone(&shared)).unwrap();
        }
        drop(lanes);
        assert_eq!(Arc::strong_count(&shared), 1);
        let mut lanes = BlakeLanes::spawn();
        lanes.dispatch(&shared).unwrap();
        drop(lanes);
        assert_eq!(Arc::strong_count(&shared), 1);
    }
}
