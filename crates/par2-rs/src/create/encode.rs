//! Forward PAR2 recovery-data encoding.
//!
//! The encoder keeps the recovery output in output-major order while it walks
//! each input slice in bounded, stride-aligned stripes.  Input batches rotate
//! through two staging areas, so the arithmetic path can accumulate a complete
//! output stripe without requiring a source-sized working allocation.
//!
//! How long a stripe is follows [`StripePolicy`]: by default the stripe's
//! recovery rows and staged batch fit the host's last-level cache, and the
//! sources are read once per stripe; the single-pass policy takes the longest
//! stripe the memory budget allows, whole slices when they fit. The packed
//! XOR-JIT in its SSE2 width takes whole slices under either policy when they
//! fit, and works each input batch in chunk rounds over every recovery row.
//! When whole slices do not fit, the default policy takes the folded shuffle
//! in cache-sized stripes where the host has it, and the longest piece of
//! every slice the budget holds otherwise.
//!
//! Accumulation and output finishing split each stripe between worker
//! threads: into contiguous bands of recovery rows, or into byte ranges of
//! every row, under the single-pass policy and, for the folded x86-64
//! kernels, when a cache-sized stripe holds a tile per worker.  Workers write
//! disjoint regions and never share mutable state, so the produced recovery
//! bytes are identical at every worker count and under either policy.

use std::mem::size_of;

use crate::error::{Par2Error, Result};
use crate::gf;
use crate::types::{
    CancellationToken, MAX_TOTAL_INPUT_SLICES, ProgressCallback, ProgressPhase, ProgressStage,
    ProgressUpdate, RecoveryExponent,
};
use reedsolomon_rs::gf_simd::{self, PreparedFactorSrc};

use super::plan::default_memory_limit;
use super::source::FusedSourceHasher;
use super::transform::{self, TransformPolicy};

pub(crate) use super::transform::EncodeAttempt;

/// Sources per input batch for the families whose kernels take one slice per
/// source in fixed-size groups on x86 (the folded pair kernels take two groups
/// of six; the packed XOR-JIT is built for twelve regions).
const DEFAULT_INPUT_GROUPING: usize = 12;
/// Sources per input batch for the aarch64 CLMUL family. Its kernel folds
/// eight sources into the destination per pass, so twelve inputs cost a full
/// pass plus a half-empty one whose per-block reduction and destination
/// traffic are amortized over only four sources; sixteen is two full passes.
/// This is the reference's own batching rule (`inputBatchSize = 12 +
/// idealInputMultiple/2`, rounded down to a multiple of `idealInputMultiple`,
/// which is 8 for CLMUL_NEON/SHA3) — a fact about the kernel's group shape,
/// not about any core.
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    )),
    allow(dead_code)
)]
const CLMUL_INPUT_GROUPING: usize = 16;
/// Upper bound on any family's input grouping: sizes the fixed per-row arrays
/// (coefficient rows, prepared-source descriptors) that must not touch the
/// heap per output row.
const MAX_INPUT_GROUPING: usize = 16;
const _: () = assert!(DEFAULT_INPUT_GROUPING <= MAX_INPUT_GROUPING);
const _: () = assert!(CLMUL_INPUT_GROUPING <= MAX_INPUT_GROUPING);
/// Default depth of the per-stripe staging hand-off ring.
///
/// The producer fills area `batch_index % depth` and may run `depth - 1`
/// batches ahead of the slowest band. Two is the minimum that overlaps the
/// fill with the arithmetic at all, and was the shipped depth while the fill
/// was only a read and a layout conversion.
///
/// It is no longer enough. The fill now also hashes the bytes it reads (the
/// source digests the critical packets need), which makes the producer a
/// thread with real work on it, and the pass runs one band worker per host
/// thread — so the producer is the `+1` on a saturated machine and gets
/// descheduled. At depth two a descheduled producer starves every band
/// immediately, because the one area it has not filled is the one they need
/// next. Measured on an 18-thread host, 256 MiB over 4096 sources: the fused
/// hashing costs 0.51 s on one thread and the bands 4.3 ms per batch, so the
/// producer is four times faster than it needs to be — yet at depth two the
/// pass paid 0.32 s of it, and at six bands (no oversubscription, same
/// producer, same hashing) it paid 0.02-0.07 s. Depth is the difference: with
/// slack the bands ride through a preemption instead of stopping at it.
///
/// Each extra area costs one input batch of staging (about 1 MiB at the
/// 64 KiB-slice create shape, against a ~53 MiB recovery stripe), and
/// `Par2MemoryPlan` counts every one of them.
const DEFAULT_STAGING_AREA_COUNT: usize = 4;
/// Bound on the ring depth, so a hatch value cannot turn the staging plan into
/// an unbounded multiple of the stripe.
const MAX_STAGING_AREA_COUNT: usize = 8;
const _: () = assert!(DEFAULT_STAGING_AREA_COUNT >= 2);
const _: () = assert!(DEFAULT_STAGING_AREA_COUNT <= MAX_STAGING_AREA_COUNT);

// A stripe of a MiB or more is staged four lanes wide in two slots: at that
// length both copies of a 16-lane, four-slot input ring alone cost 128 MiB.
// Shorter stripes, including cache-sized stripes of large slices, keep the
// family grouping and the default ring depth.
const LARGE_SLICE_BYTES: usize = 1024 * 1024;
const LARGE_SLICE_BUFFER_LIMIT: usize = 512 * 1024 * 1024;
const SINGLE_PASS_HEADROOM: usize = LARGE_SLICE_BUFFER_LIMIT / 8;

/// Depth of the staging hand-off ring. `RARPAR_PAR2_CREATE_AREAS=N` (2..=8)
/// pins it so the depths can be A/B'd from one binary (same escape-hatch
/// pattern as `RARPAR_PAR2_CREATE_THREADS`); unset, `0`, or out of range means
/// two slots for stripes of [`LARGE_SLICE_BYTES`] or more and
/// [`DEFAULT_STAGING_AREA_COUNT`] otherwise.
///
/// Process-stable by construction, and read through this one function by both
/// [`BufferPlan`] and the encoder, so the memory a plan admits is the memory
/// the pass allocates.
fn configured_staging_areas(stripe_len: usize) -> usize {
    staging_areas_override().unwrap_or(if stripe_len >= LARGE_SLICE_BYTES {
        2
    } else {
        DEFAULT_STAGING_AREA_COUNT
    })
}

fn staging_areas_override() -> Option<usize> {
    static CONFIGURED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        std::env::var("RARPAR_PAR2_CREATE_AREAS")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|&areas| (2..=MAX_STAGING_AREA_COUNT).contains(&areas))
    })
}

/// Depth of the staging ring for a pass under `contract`: two areas for the
/// packed XOR-JIT in its SSE2 width, as the reference's CPU backend holds
/// (`PAR2ProcCPU(stagingAreas = 2)`), whose producer reads, hashes and
/// stages each batch on its own thread; [`configured_staging_areas`] for
/// every other family. The same override pins both.
fn staging_areas_for(contract: KernelContract, stripe_len: usize) -> usize {
    if contract.packed_rounds {
        staging_areas_override().unwrap_or(2)
    } else {
        configured_staging_areas(stripe_len)
    }
}

/// Whether the producer stages each input batch a few sources at a time
/// through one transfer slot and hashes each run before reading the next:
/// the packed XOR-JIT in its SSE2 width with a producer thread beside the
/// bands, where the bands never read the raw bytes. The slot then holds one
/// multi-buffer digest run of slices, not a whole batch per ring area, as
/// the reference reads one slice at a time into its two transfer buffers.
fn stages_in_lane_runs(contract: KernelContract) -> bool {
    contract.packed_rounds && reedsolomon_rs::threading::parallel_enabled()
}

/// Source slots in each transfer buffer, and how many transfer buffers a
/// pass with `areas` staging areas holds.
fn transfer_shape(contract: KernelContract, areas: usize) -> (usize, usize) {
    if stages_in_lane_runs(contract) {
        (transfer_group_lanes().min(contract.input_grouping), 1)
    } else {
        (contract.input_grouping, areas)
    }
}

/// Consecutive sources staged into the transfer buffer at once, and therefore
/// the widest multi-buffer digest a [`ForwardSourceObserver`] can run over the
/// feed.
///
/// The multi-buffer MD5 kernel's own lane count, clamped to one input batch:
/// staging a wider run than the kernel can hash buys nothing, and staging a
/// narrower one would make the fused source hashing fall back to one message
/// per pass — measured on x86 as roughly a 4x difference in per-slice digest
/// cost. Process-stable (the detection is cached per ISA) and read through
/// this one function by both [`BufferPlan`] and [`fill_staging`], so the plan
/// and the pass it admits always size the buffer the same way.
fn transfer_group_lanes() -> usize {
    static CONFIGURED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| crate::md5_simd::max_lanes().clamp(1, MAX_INPUT_GROUPING))
}

/// Folded coefficient groups covered by one output row, bounding the stack
/// reference tables in `accumulate_band`. The folded family's
/// [`KernelContract`] always uses [`DEFAULT_INPUT_GROUPING`], so this is the
/// exact group count, not a worst case; the arm still checks before slicing.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const MAX_FOLDED_GROUPS: usize = DEFAULT_INPUT_GROUPING / gf_simd::FOLDED_GROUP;

/// Worker bands used by forward accumulation. `RARPAR_PAR2_CREATE_THREADS=N`
/// pins the band count (1 = the sequential pre-banding behavior, except that
/// the SSE2 packed XOR-JIT keeps a producer thread beside its one band) so the
/// two shapes can be A/B'd without a rebuild (same escape-hatch pattern as
/// `RARPAR_GF16_FOLDED_AVX512`); unset or `0` follows the host CPU count.
///
/// The resolved value is process-stable by construction: it must not read
/// `rayon::current_num_threads()`, whose answer is pool-relative and would
/// make the plan's memory accounting differ between a caller's rayon worker
/// and the main thread (breaking `Par2CreatePlan` equality), and whose first
/// call would eagerly spawn the global pool from plan-only paths. Bands
/// therefore follow `available_parallelism`.
///
/// Forward accumulation now runs one scoped OS thread per band (see
/// [`encode_stripe_banded`] for why a work-stealing pool cannot host a
/// blocking producer/consumer ring), so this is literally the worker count of
/// a create pass rather than only a partitioning width — a deliberately huge
/// `RARPAR_PAR2_CREATE_THREADS` now costs that many threads per stripe.
/// Source hashing and staged-volume validation still run on rayon.
pub(crate) fn configured_create_threads() -> usize {
    static CONFIGURED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        // Single-threaded wasm (`wasm32-wasip1`) has no worker pool at all;
        // keep rayon machinery untouched there, exactly as before. On
        // `wasm32-wasip1-threads` the probe reports `true` and the normal
        // resolution below applies — including `RARPAR_PAR2_CREATE_THREADS`,
        // which is how an embedder states the host width, because
        // `available_parallelism()` answers `Ok(1)` under wasi (the guest
        // cannot see the host's core count) and would otherwise pin the
        // banding to 1 on a perfectly capable threaded runtime.
        if !reedsolomon_rs::threading::parallel_enabled() {
            return 1;
        }
        std::env::var("RARPAR_PAR2_CREATE_THREADS")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|&threads| threads != 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(std::num::NonZeroUsize::get)
                    .unwrap_or(1)
            })
    })
}

/// Input grouping for the slice-per-source families that have no structural
/// group size (`Portable`, `Simd`): the CLMUL grouping on aarch64, the default
/// elsewhere. `RARPAR_PAR2_CREATE_GROUPING=N` (1..=16) pins it so the two
/// batch shapes can be A/B'd from one binary (same escape-hatch pattern as
/// `RARPAR_PAR2_CREATE_THREADS`); unset, `0`, or out of range means the
/// family default, or four for stripes of [`LARGE_SLICE_BYTES`] or more.
/// Process-stable by construction: the staging plan and the
/// batch loop must agree.
fn configured_input_grouping(stripe_len: usize) -> usize {
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    let family_default = CLMUL_INPUT_GROUPING;
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    )))]
    let family_default = DEFAULT_INPUT_GROUPING;
    static CONFIGURED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    CONFIGURED
        .get_or_init(|| {
            std::env::var("RARPAR_PAR2_CREATE_GROUPING")
                .ok()
                .and_then(|value| value.trim().parse::<usize>().ok())
                .filter(|&grouping| (1..=MAX_INPUT_GROUPING).contains(&grouping))
        })
        .unwrap_or(if stripe_len >= LARGE_SLICE_BYTES {
            4
        } else {
            family_default
        })
}

/// Source lanes the `Simd` family block-interleaves into one contiguous
/// staging stream, so that one kernel pass reads one sequential run instead of
/// one region per source.
///
/// The aarch64 CLMUL pass folds [`gf_simd::INPUT_BATCH_INTERLEAVE_LANES`]
/// sources into the destination at a shared block offset. Laid out lane-major
/// that is eight source lines plus a destination line competing for one L1D
/// set per block, which no stride residue can make fit a 2-way set — Cortex-A72
/// kept 26 L1D refills per thousand instructions after the lane/row skew that
/// took Neoverse N1's 4-way L1D from 35 to 3. Interleaved, the same pass reads
/// one stream: two streams total with the destination, which any associativity
/// holds. The x86 folded family has always done this (`split_encode_scatter`,
/// six lanes at 32 B) and never aliased.
///
/// `RARPAR_PAR2_CREATE_INTERLEAVE=N` pins the width so the layouts can be A/B'd
/// without a rebuild (same escape-hatch pattern as
/// `RARPAR_PAR2_CREATE_GROUPING`); `1` is the lane-major layout this pass
/// shipped with. Widths below the kernel's own pass width also shorten the
/// passes, so only `1`, the kernel width and the whole grouping compare
/// like for like. Off aarch64 an interleaved width selects the portable
/// reference kernel in `reedsolomon-rs`, which is a correctness path and not a
/// fast one — the knob is for validating the layout there, not for running it.
///
/// Process-stable by construction, like every other layout input: the staging
/// plan and the batch loop must agree.
fn configured_interleave_lanes() -> usize {
    static CONFIGURED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        std::env::var("RARPAR_PAR2_CREATE_INTERLEAVE")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|&lanes| (1..=MAX_INPUT_GROUPING).contains(&lanes))
            .unwrap_or(default_interleave_lanes())
    })
}

/// The kernel's interleave width where its grouped kernel runs. A 32-bit ARM
/// core without NEON stays lane-major, which its scalar kernels read directly.
fn default_interleave_lanes() -> usize {
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if gf_simd::LinearBackend::Auto.kernel() != gf_simd::LinearKernel::Neon {
        return 1;
    }
    gf_simd::INPUT_BATCH_INTERLEAVE_LANES
}

/// Kernel granularity of the `Simd` family.
///
/// The block-interleaved layout is only expressible in whole
/// [`gf_simd::INPUT_BATCH_BLOCK_BYTES`] blocks, so the stripe and every tile
/// inside it must be a whole number of them; that is exactly what the family's
/// stride is for. aarch64 keeps the block stride even when the interleave is
/// pinned back to 1, so that pin isolates the layout and changes no plan
/// number. Elsewhere the family stays at the scalar word it has always used
/// unless the interleave is pinned on.
fn simd_stride() -> usize {
    if cfg!(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    )) || configured_interleave_lanes() > 1
    {
        gf_simd::INPUT_BATCH_BLOCK_BYTES
    } else {
        2
    }
}

/// Band shape for one encoding pass: `(band_size, band_count)` with
/// `band_count = ceil(output_count / band_size)` exactly, so chunked splits,
/// workspace counts, and memory admission all agree. Never zero-sized.
fn create_band_shape(output_count: usize) -> (usize, usize) {
    let outputs = output_count.max(1);
    let target = configured_create_threads().clamp(1, outputs);
    let band_size = outputs.div_ceil(target);
    (band_size, outputs.div_ceil(band_size))
}

/// Test-only record of which arithmetic family accumulated input batches, so
/// a test can show a front end actually ran the kernel it expects.
#[cfg(test)]
pub(crate) mod kernel_probe {
    use super::ForwardKernel;

    static RUNS: std::sync::Mutex<Vec<(ForwardKernel, usize)>> = std::sync::Mutex::new(Vec::new());

    pub(super) fn record(kernel: ForwardKernel) {
        let mut runs = RUNS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match runs.iter_mut().find(|(seen, _)| *seen == kernel) {
            Some((_, count)) => *count += 1,
            None => runs.push((kernel, 1)),
        }
    }

    /// Batches accumulated by `kernel` since the process started.
    pub(crate) fn batches(kernel: ForwardKernel) -> usize {
        RUNS.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .find(|(seen, _)| *seen == kernel)
            .map_or(0, |(_, count)| *count)
    }

    /// The kernel the automatic policy resolves to on this host.
    pub(crate) fn automatic() -> ForwardKernel {
        super::public_kernel(
            super::resolve_kernel_with_capabilities(
                ForwardKernel::Auto,
                super::runtime_kernel_capabilities(),
            )
            .expect("automatic selection cannot fail"),
        )
    }
}

/// Forward working-set quantities used by both planning and encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ForwardMemoryEstimate {
    pub(crate) factor_workspace_bytes: usize,
    pub(crate) jit_workspace_bytes: usize,
    pub(crate) stripe_buffer_bytes: usize,
    pub(crate) processing_peak_bytes: usize,
}

/// Arithmetic path requested for forward encoding.
///
/// `Auto` follows the creation-specific runtime ladder (the oracle's:
/// affine/shuffle families only).  The other variants are
/// useful for deterministic validation and controlled
/// benchmarking; an explicitly requested unavailable tier returns an error.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ForwardKernel {
    /// Select the best supported path for the current process.
    #[default]
    Auto,
    /// Word-wise portable arithmetic.  This is the final non-SIMD fallback.
    Portable,
    /// Direct grouped GF(2^16) SIMD dispatch.
    Simd,
    /// AVX2 split-layout folded dispatch (GFNI, 512/256-bit shuffle2x).
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Folded,
    /// Packed AVX2 XOR-JIT dispatch (fast-JIT CPUs without GFNI).
    #[cfg(target_arch = "x86_64")]
    XorJitAvx2,
}

/// How dense creation walks each source slice.
///
/// Every recovery row is updated once per batch of source slices, so the rows
/// and the staged batch are the working set of the encode. The two policies
/// trade processor time against how the sources are read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StripePolicy {
    /// Encode a cache-sized part of every slice at a time, so the recovery
    /// rows being updated stay in the processor's last-level cache. This uses
    /// the least processor time and memory. The sources are read once in file
    /// order to hash them and once more in pieces: each stripe reads its part
    /// of every slice, so a set is read with many short positioned reads.
    ///
    /// Where the packed XOR-JIT runs in its SSE2 width (x86-64 without AVX2),
    /// this policy takes whole slices whenever every recovery row fits the
    /// memory budget, reading the sources once as [`Self::SinglePass`] does.
    /// Otherwise the automatic kernel choice takes the folded shuffle (SSSE3)
    /// in cache-sized stripes; without it, or when the XOR-JIT was requested,
    /// it takes the longest piece of every slice the budget holds, read in one
    /// positioned read per slice per piece, with a hashing read in file order
    /// beside the encode.
    #[default]
    CacheSized,
    /// Encode as much of every slice at a time as the memory budget allows,
    /// whole slices when they fit. The sources are then read once, in order,
    /// in slice-sized reads, and hashed from the same bytes. Worker threads
    /// divide each stripe by byte range. Prefer this when the sources are on
    /// storage where extra or scattered reads are expensive.
    SinglePass,
}

/// Options controlling one forward encoding pass.
pub struct ForwardEncoderOptions {
    /// Maximum bytes retained by the stripe controller and active arithmetic
    /// tier.  The default follows the creator's system-memory policy.
    pub memory_limit: Option<usize>,
    /// Cooperative cancellation shared with the caller.
    pub cancel: Option<CancellationToken>,
    /// Optional progress callback.  Updates use the existing long-running
    /// operation progress shape and report the number of completed stripes.
    pub progress: Option<ProgressCallback>,
    /// Arithmetic path to use.
    pub kernel: ForwardKernel,
    /// How each slice is divided into stripes.
    pub stripe: StripePolicy,
    /// Whether this pass may take the transform arm (see
    /// [`super::transform`]). Creation resolves it from the environment once
    /// per process; tests set it directly so they never race a global.
    pub(crate) transform: TransformPolicy,
    /// Bytes a file-order hashing read holds beside this pass, taken out of
    /// the memory limit before the pass plans its stripes (see
    /// [`plan_beside_hash`]). Zero when nothing runs beside the pass.
    pub(crate) beside_hash_bytes: usize,
}

impl Default for ForwardEncoderOptions {
    fn default() -> Self {
        Self {
            memory_limit: None,
            cancel: None,
            progress: None,
            kernel: ForwardKernel::Auto,
            stripe: StripePolicy::default(),
            transform: TransformPolicy::default(),
            beside_hash_bytes: 0,
        }
    }
}

/// One complete recovery block produced by [`ForwardEncoder::encode`].
#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardRecoveryBlock {
    /// The PAR2 recovery exponent assigned to this block.
    pub exponent: RecoveryExponent,
    /// The recovery payload, exactly `slice_size` bytes long.
    pub data: Vec<u8>,
}

/// Ordered destination for streamed recovery stripes.
///
/// Calls occur in increasing stripe offset and increasing output index order.
/// A writer can therefore place each chunk directly into its recovery packet
/// without retaining all recovery blocks in memory.
pub trait ForwardRecoverySink {
    /// Store one output stripe.
    fn write_recovery_chunk(
        &mut self,
        output_index: usize,
        exponent: RecoveryExponent,
        offset: u64,
        data: &[u8],
    ) -> Result<()>;

    /// Store a whole band: `rows` outputs, each `chunks` consecutive stripes
    /// long, `chunk(row, at)` naming stripe `at` of output `row` as its
    /// exponent, offset and bytes. Rows are independent, so an implementation
    /// may store them concurrently; within a row the stripes are in ascending
    /// offset order. The default stores them one at a time.
    fn write_recovery_band<'d>(
        &mut self,
        rows: usize,
        chunks: usize,
        chunk: &(dyn Fn(usize, usize) -> (RecoveryExponent, u64, &'d [u8]) + Sync),
    ) -> Result<()> {
        for row in 0..rows {
            for at in 0..chunks {
                let (exponent, offset, data) = chunk(row, at);
                self.write_recovery_chunk(row, exponent, offset, data)?;
            }
        }
        Ok(())
    }
}

/// Source-slice access used by the forward stripe controller.
pub(crate) trait ForwardSourceProvider {
    /// Number of logical source slices in encoder order.
    fn source_count(&self) -> usize;

    /// Length of one source slice before zero padding.
    fn source_slice_len(&self, source_index: usize) -> Result<usize>;

    /// Read a slice range into the supplied staging buffer.
    fn read_source_chunk(
        &mut self,
        source_index: usize,
        offset: usize,
        destination: &mut [u8],
    ) -> Result<usize>;

    /// The PAR2 input-slice constant of each source in this provider's
    /// order, when that order is not the set's own slice order (a streamed
    /// set fed in a caller-chosen file order). `None` means the provider's
    /// order is the set's order.
    fn input_constants(&self) -> Option<Vec<u16>> {
        None
    }

    /// Fill one transform band: `[offset, offset + band_len)` of every slice
    /// into consecutive `band`-byte slots of `arena`, each zero-padded to the
    /// full slot, with each slice's real byte count in `band_lens`. The
    /// default reads the slices one chunk at a time.
    fn fill_band(
        &mut self,
        arena: &mut [u8],
        band_lens: &mut [usize],
        band: usize,
        offset: usize,
        band_len: usize,
    ) -> Result<()> {
        fill_band_by_chunks(self, arena, band_lens, band, offset, band_len)
    }
}

/// [`ForwardSourceProvider::fill_band`]'s default: one
/// [`ForwardSourceProvider::read_source_chunk`] per slice.
pub(crate) fn fill_band_by_chunks<P: ForwardSourceProvider + ?Sized>(
    provider: &mut P,
    arena: &mut [u8],
    band_lens: &mut [usize],
    band: usize,
    offset: usize,
    band_len: usize,
) -> Result<()> {
    for (source_index, slot) in arena.chunks_mut(band).enumerate() {
        let read = provider.read_source_chunk(source_index, offset, &mut slot[..band_len])?;
        slot[read..].fill(0);
        band_lens[source_index] = read;
    }
    Ok(())
}

/// Observer of the exact source bytes the encode feed reads, in feed order.
///
/// The feed walks sources in increasing index and hands each source's bytes to
/// the arithmetic exactly once per stripe, so a digest driven from here costs
/// no second read of the file. Runs of consecutive slices arrive together so
/// the observer can lane them through a multi-buffer kernel; the run is the
/// encoder's own transfer group, never split across a call.
///
/// A per-file digest is only correct from here while the pass is
/// single-stripe: with more than one stripe the feed is stripe-major, not file
/// order (pinned by
/// `the_feed_is_stripe_major_once_a_slice_needs_more_than_one_stripe`). The
/// caller decides; the observer is told the source index and may reject an
/// order it cannot serve.
pub(crate) trait ForwardSourceObserver: Send {
    /// One run of consecutive source slices, in increasing index, each with
    /// its real (unpadded) bytes for this stripe.
    fn observe_slices(&mut self, first_source_index: usize, slices: &[&[u8]]) -> Result<()>;
}

#[cfg(test)]
struct InMemorySourceProvider<'a> {
    sources: &'a [&'a [u8]],
}

#[cfg(test)]
impl ForwardSourceProvider for InMemorySourceProvider<'_> {
    fn source_count(&self) -> usize {
        self.sources.len()
    }

    fn source_slice_len(&self, source_index: usize) -> Result<usize> {
        self.sources
            .get(source_index)
            .map(|source| source.len())
            .ok_or_else(|| invalid_input("source slice index is out of range"))
    }

    fn read_source_chunk(
        &mut self,
        source_index: usize,
        offset: usize,
        destination: &mut [u8],
    ) -> Result<usize> {
        let source = self
            .sources
            .get(source_index)
            .ok_or_else(|| invalid_input("source slice index is out of range"))?;
        let start = offset.min(source.len());
        let take = destination.len().min(source.len().saturating_sub(start));
        destination[..take].copy_from_slice(&source[start..start + take]);
        Ok(take)
    }
}

/// The hook [`ForwardEncoder::encode_attempt_hooked`] hands the fused hasher
/// to before the sink receives the recovery rows.
type BeforeRows<'a> = Option<&'a mut dyn FnMut(&mut FusedSourceHasher<'_>) -> Result<()>>;

/// Forward PAR2 recovery encoder.
#[derive(Clone, Debug)]
pub struct ForwardEncoder {
    slice_size: usize,
    recovery_exponents: Vec<RecoveryExponent>,
}

impl ForwardEncoder {
    /// Construct an encoder for one PAR2 slice size and ordered exponents.
    pub fn new(slice_size: usize, recovery_exponents: Vec<RecoveryExponent>) -> Result<Self> {
        if slice_size == 0 || !slice_size.is_multiple_of(4) {
            return Err(invalid_input(format!(
                "slice size must be a nonzero multiple of 4, got {slice_size}"
            )));
        }
        if recovery_exponents.len() > u32::MAX as usize {
            return Err(resource_limit("recovery output count exceeds u32"));
        }
        Ok(Self {
            slice_size,
            recovery_exponents,
        })
    }

    /// The configured slice size.
    #[cfg(test)]
    pub fn slice_size(&self) -> usize {
        self.slice_size
    }

    /// Return the CPU paths available in this process.
    #[cfg(test)]
    pub fn available_kernels() -> Vec<ForwardKernel> {
        let kernels = vec![ForwardKernel::Portable, ForwardKernel::Simd];
        #[cfg(target_arch = "x86_64")]
        {
            let mut kernels = kernels;
            let capabilities = runtime_kernel_capabilities();
            if capabilities.folded {
                kernels.push(ForwardKernel::Folded);
            }
            if capabilities.avx2_jit || capabilities.sse2_jit {
                kernels.push(ForwardKernel::XorJitAvx2);
            }
            kernels
        }
        #[cfg(target_arch = "x86")]
        {
            let mut kernels = kernels;
            if runtime_kernel_capabilities().folded {
                kernels.push(ForwardKernel::Folded);
            }
            kernels
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        kernels
    }

    /// Resolve the automatic runtime choice without starting an encoding pass.
    #[cfg(test)]
    pub fn selected_kernel(&self, requested: ForwardKernel) -> Result<ForwardKernel> {
        resolve_kernel_with_capabilities(requested, runtime_kernel_capabilities())
            .map(public_kernel)
    }

    /// Encode all recovery blocks into memory.
    #[cfg(test)]
    pub fn encode(
        &self,
        sources: &[&[u8]],
        options: &ForwardEncoderOptions,
    ) -> Result<Vec<ForwardRecoveryBlock>> {
        let mut sink = VecRecoverySink::new(&self.recovery_exponents, self.slice_size);
        let mut provider = InMemorySourceProvider { sources };
        self.encode_to(&mut provider, options, &mut sink)?;
        Ok(sink.blocks)
    }

    /// Encode in-memory source slices through an ordered, bounded sink.
    #[cfg(test)]
    pub fn encode_slices_to<S: ForwardRecoverySink>(
        &self,
        sources: &[&[u8]],
        options: &ForwardEncoderOptions,
        sink: &mut S,
    ) -> Result<()> {
        let mut provider = InMemorySourceProvider { sources };
        self.encode_to(&mut provider, options, sink)
    }

    /// Encode provider-backed source slices through an ordered, bounded sink.
    #[cfg(test)]
    pub fn encode_to<P: ForwardSourceProvider + ?Sized, S: ForwardRecoverySink>(
        &self,
        provider: &mut P,
        options: &ForwardEncoderOptions,
        sink: &mut S,
    ) -> Result<()> {
        self.encode_to_observed(provider, options, sink, None)
    }

    /// Encode as [`Self::encode_to`], driving `observer` from the same source
    /// bytes the arithmetic reads. See [`ForwardSourceObserver`] for what the
    /// feed order does and does not allow an observer to compute.
    #[cfg(test)]
    pub(crate) fn encode_to_observed<P: ForwardSourceProvider + ?Sized, S: ForwardRecoverySink>(
        &self,
        provider: &mut P,
        options: &ForwardEncoderOptions,
        sink: &mut S,
        observer: Option<&mut FusedSourceHasher<'_>>,
    ) -> Result<()> {
        match self.encode_attempt(provider, options, sink, observer)? {
            EncodeAttempt::Complete => Ok(()),
            EncodeAttempt::TransformProbeMismatch => Err(resource_limit(
                "transform recovery arithmetic disagreed with the dense definition",
            )),
        }
    }

    /// [`Self::encode_to_observed`], reporting a transform-arm safety-row
    /// mismatch to the caller instead of turning it into an error: the create
    /// path answers that by recreating every volume from the dense arm.
    pub(crate) fn encode_attempt<P: ForwardSourceProvider + ?Sized, S: ForwardRecoverySink>(
        &self,
        provider: &mut P,
        options: &ForwardEncoderOptions,
        sink: &mut S,
        observer: Option<&mut FusedSourceHasher<'_>>,
    ) -> Result<EncodeAttempt> {
        self.encode_attempt_hooked(provider, options, sink, observer, None)
    }

    /// [`Self::encode_attempt`] that also hands the fused hasher to
    /// `before_rows` once every source slice has been observed and before the
    /// sink receives the recovery rows. Only a single-stripe dense pass has
    /// that moment; any other shape is refused when a hook is given.
    pub(crate) fn encode_attempt_hooked<
        P: ForwardSourceProvider + ?Sized,
        S: ForwardRecoverySink,
    >(
        &self,
        provider: &mut P,
        options: &ForwardEncoderOptions,
        sink: &mut S,
        observer: Option<&mut FusedSourceHasher<'_>>,
        mut before_rows: BeforeRows<'_>,
    ) -> Result<EncodeAttempt> {
        let mut observer = observer;
        let observer = &mut observer;
        validate_provider(provider, self.slice_size)?;
        check_cancel(options)?;

        if self.recovery_exponents.is_empty() {
            return Ok(EncodeAttempt::Complete);
        }

        let full_limit = options.memory_limit.unwrap_or_else(default_memory_limit);
        // The dense stripes plan within what the hashing read beside the pass
        // leaves; the transform is admitted on the whole limit, as the
        // creation plan that chose this feed admitted it.
        let memory_limit = full_limit
            .checked_sub(options.beside_hash_bytes)
            .filter(|&rest| rest > 0)
            .ok_or_else(|| resource_limit("the hashing read leaves the encoder no memory"))?;
        let (kernel, buffers) = select_kernel_for_memory(
            self.slice_size,
            self.recovery_exponents.len(),
            provider.source_count(),
            memory_limit,
            options.memory_limit.is_some(),
            options.kernel,
            options.stripe,
        )?;

        if let Some(arm) = admit_transform(
            self.slice_size,
            provider.source_count(),
            &self.recovery_exponents,
            full_limit,
            options.memory_limit.is_some(),
            options.transform,
        ) && (observer.is_none() || arm.shape().passes == 1)
            && before_rows.is_none()
            && provider.input_constants().is_none()
        {
            return transform::encode(
                &arm,
                self.slice_size,
                &self.recovery_exponents,
                provider,
                options,
                sink,
                match observer.as_mut() {
                    Some(observer) => Some(&mut **observer),
                    None => None,
                },
            );
        }

        let mut contract = KernelContract::for_kernel(kernel, buffers.shape_len);
        if contract.packed_rounds {
            // Every stripe of the pass is cut into the planned stripe's
            // rounds, which the column windows were planned on.
            contract.packed_round_len = packed_round_len(
                buffers.aligned_chunk_len,
                contract.stride,
                configured_create_threads(),
            );
        }

        let factors = match provider.input_constants() {
            Some(constants) if constants.len() == provider.source_count() => {
                FactorSource { constants }
            }
            Some(_) => return Err(invalid_input("input constants do not cover every source")),
            None => FactorSource::new(provider.source_count()),
        };
        if before_rows.is_some() && buffers.chunk_len < self.slice_size {
            return Err(resource_limit(
                "a streamed create needs one whole-slice stripe within the memory limit",
            ));
        }

        // Held behind `Arc` so one filled area can be handed to every band
        // worker for the duration of a batch and reclaimed for refilling by
        // `Arc::get_mut` once they have all let go — the hand-off is the
        // ownership, with no aliasing of a mutable buffer anywhere.
        let staging_areas = staging_areas_for(contract, buffers.shape_len);
        let mut staging: Vec<std::sync::Arc<AlignedBuffer>> = (0..staging_areas)
            .map(|_| std::sync::Arc::new(AlignedBuffer::new(buffers.staging_bytes)))
            .collect();
        // One raw batch per ring slot, reclaimed by the same `Arc::get_mut`
        // proof the staged areas use: a slot must stay live until its batch
        // has been both accumulated and hashed, which is exactly when every
        // band has dropped that batch's ticket. A producer that stages in
        // lane runs hashes each run itself before reading the next, so it
        // holds one slot of one run (see [`transfer_shape`]).
        let mut transfers: Vec<std::sync::Arc<TransferSlot>> =
            (0..transfer_shape(contract, staging_areas).1)
                .map(|_| std::sync::Arc::new(TransferSlot::new(buffers.transfer_bytes)))
                .collect();
        let mut output = AlignedBuffer::new(buffers.output_bytes);

        let (band_size, band_count) = create_band_shape(self.recovery_exponents.len());
        #[cfg(not(target_arch = "x86_64"))]
        let _ = band_count;
        #[cfg(target_arch = "x86_64")]
        let mut jit_workspaces: Vec<reedsolomon_rs::xor_jit::packed::PackedJitWorkspace> = (0
            ..band_count.max(buffers.columns.map_or(0, |columns| columns.count)))
            .map(|_| Default::default())
            .collect();
        #[cfg(target_arch = "x86_64")]
        let jit_code_budget = buffers.jit_build_limit_bytes;

        let stripe_count = self.slice_size.div_ceil(buffers.chunk_len);
        let stripe_count_u32 = u32::try_from(stripe_count)
            .map_err(|_| resource_limit("stripe count exceeds progress range"))?;
        let total_bytes = (self.recovery_exponents.len() as u64)
            .checked_mul(self.slice_size as u64)
            .ok_or_else(|| resource_limit("progress byte count overflow"))?;

        // One dispatch per stripe. The band workers are started once for the
        // stripe and walk every input batch themselves; this thread is the
        // producer, filling the staging ring ahead of them. The ring is what
        // bounds the hand-off: the producer may run `staging_areas - 1`
        // batches ahead of the slowest band and no further, which is the same
        // two-stage overlap the previous per-batch `rayon::in_place_scope`
        // gave, minus one scope entry and one band fan-out per input batch
        // (342 of each per stripe on the 4096-source create shape).
        //
        // `banded` is false exactly when banding is off (single-threaded wasm
        // and the `RARPAR_PAR2_CREATE_THREADS=1` escape hatch, except under
        // the SSE2 packed XOR-JIT, which keeps one band and a producer); the
        // sequential arm performs the identical operation order on one
        // thread, so the produced bytes cannot differ between the arms.
        let batch_starts: Vec<usize> = (0..provider.source_count())
            .step_by(contract.input_grouping)
            .collect();
        // A stripe divided by byte range is worked in parallel whatever the
        // row count, so a single recovery row is banded there too. The SSE2
        // packed XOR-JIT keeps its producer thread even with one band (see
        // [`producer_hashes_beside_bands`]).
        let banded = band_size < self.recovery_exponents.len()
            || buffers.columns.is_some()
            || producer_hashes_beside_bands(kernel);

        let mut stripe_offset = 0usize;
        let mut stripe_index = 0usize;
        while stripe_offset < self.slice_size {
            check_cancel(options)?;
            let actual_len = (self.slice_size - stripe_offset).min(buffers.chunk_len);
            let aligned_len = round_up(actual_len, contract.stride)?;
            if banded {
                encode_stripe_banded(
                    kernel,
                    provider,
                    options,
                    contract,
                    &factors,
                    &self.recovery_exponents,
                    &mut staging,
                    &mut transfers,
                    &mut output.as_bytes_mut()[..buffers.output_bytes],
                    &batch_starts,
                    StripeGeometry {
                        stripe_offset,
                        actual_len,
                        aligned_len,
                        output_stride: buffers.row_stride,
                    },
                    band_size,
                    buffers.columns,
                    #[cfg(target_arch = "x86_64")]
                    &mut jit_workspaces,
                    #[cfg(target_arch = "x86_64")]
                    jit_code_budget,
                    match observer.as_mut() {
                        Some(observer) => Some(&mut **observer),
                        None => None,
                    },
                )?;
            } else {
                output.as_bytes_mut()[..buffers.output_bytes].fill(0);
                let mut slice_lens = [0usize; MAX_INPUT_GROUPING];
                let source_count = provider.source_count();
                if let Some(&first_start) = batch_starts.first() {
                    let slot = std::sync::Arc::get_mut(&mut transfers[0])
                        .ok_or_else(|| resource_limit("transfer slot is still in use"))?;
                    fill_staging(
                        kernel,
                        std::sync::Arc::get_mut(&mut staging[0])
                            .ok_or_else(|| resource_limit("staging area is still in use"))?,
                        &mut slot.buffer,
                        provider,
                        first_start,
                        stripe_offset,
                        actual_len,
                        aligned_len,
                        contract,
                        &mut slice_lens,
                    )?;
                    if let Some(observer) = observer.as_mut() {
                        observe_batch(
                            &mut **observer,
                            transfers[0].buffer.as_bytes(),
                            first_start,
                            live_batch_inputs(source_count, first_start, contract),
                            transfer_slot_stride(aligned_len)?,
                            &slice_lens,
                        )?;
                    }
                }
                for (batch_index, &source_start) in batch_starts.iter().enumerate() {
                    check_cancel(options)?;
                    let live_inputs = live_batch_inputs(source_count, source_start, contract);
                    let next_start = batch_starts.get(batch_index + 1).copied();
                    let current_area = batch_index % staging_areas;
                    let next_area = (batch_index + 1) % staging_areas;
                    accumulate_batch(
                        kernel,
                        &mut output.as_bytes_mut()[..buffers.output_bytes],
                        &staging[current_area],
                        &factors,
                        &self.recovery_exponents,
                        source_start,
                        live_inputs,
                        aligned_len,
                        buffers.row_stride,
                        contract,
                        band_size,
                        #[cfg(target_arch = "x86_64")]
                        &mut jit_workspaces,
                        #[cfg(target_arch = "x86_64")]
                        jit_code_budget,
                    )?;
                    if let Some(next_start) = next_start {
                        let slot = std::sync::Arc::get_mut(&mut transfers[next_area])
                            .ok_or_else(|| resource_limit("transfer slot is still in use"))?;
                        fill_staging(
                            kernel,
                            std::sync::Arc::get_mut(&mut staging[next_area])
                                .ok_or_else(|| resource_limit("staging area is still in use"))?,
                            &mut slot.buffer,
                            provider,
                            next_start,
                            stripe_offset,
                            actual_len,
                            aligned_len,
                            contract,
                            &mut slice_lens,
                        )?;
                        if let Some(observer) = observer.as_mut() {
                            observe_batch(
                                &mut **observer,
                                transfers[next_area].buffer.as_bytes(),
                                next_start,
                                live_batch_inputs(source_count, next_start, contract),
                                transfer_slot_stride(aligned_len)?,
                                &slice_lens,
                            )?;
                        }
                    }
                }

                finish_output(
                    kernel,
                    &mut output.as_bytes_mut()[..buffers.output_bytes],
                    buffers.row_stride,
                    aligned_len,
                    self.recovery_exponents.len(),
                )?;
            }

            // The buffer plan checked row_count * row_stride at allocation.
            // Each row's packet can be hashed and written independently. A
            // stripe divided by byte range hands each row over as one chunk
            // per column, in offset order.
            if let Some(hook) = before_rows.as_mut()
                && let Some(hasher) = observer.as_deref_mut()
            {
                hook(hasher)?;
            }
            let rows = self.recovery_exponents.len();
            let (column_len, column_count) = match buffers.columns {
                Some(columns) if banded => (columns.len, actual_len.div_ceil(columns.len)),
                _ => (actual_len, 1),
            };
            sink.write_recovery_band(rows, column_count, &|row, column| {
                let at = column * column_len;
                let start = (column * rows + row) * buffers.row_stride;
                (
                    self.recovery_exponents[row],
                    (stripe_offset + at) as u64,
                    &output.as_bytes()[start..start + column_len.min(actual_len - at)],
                )
            })?;

            stripe_index += 1;
            let completed_stripe = u32::try_from(stripe_index - 1)
                .map_err(|_| resource_limit("completed stripe exceeds progress range"))?;
            report_progress(
                options,
                completed_stripe,
                stripe_count_u32,
                (stripe_index as u64)
                    .saturating_mul(self.recovery_exponents.len() as u64)
                    .saturating_mul(buffers.chunk_len as u64)
                    .min(total_bytes),
                total_bytes,
            );
            stripe_offset = stripe_offset
                .checked_add(actual_len)
                .ok_or_else(|| resource_limit("stripe offset overflow"))?;
        }

        check_cancel(options)?;
        Ok(EncodeAttempt::Complete)
    }
}

/// The per-stripe quantities every band worker and the producer share.
#[derive(Clone, Copy)]
struct StripeGeometry {
    stripe_offset: usize,
    actual_len: usize,
    aligned_len: usize,
    output_stride: usize,
}

/// One input batch's raw source bytes, one 64-byte-aligned slot per source,
/// with everything the source hasher needs to read them back.
///
/// Held in the same ring the staged areas are, and handed to the bands on the
/// same [`BatchTicket`], so the batch a band accumulates and the batch it may
/// hash are one object with one lifetime.
struct TransferSlot {
    buffer: AlignedBuffer,
    /// Distance between consecutive raw source slots in `buffer`.
    slot_stride: usize,
    /// Unpadded length of each source's slice in this stripe.
    slice_lens: [usize; MAX_INPUT_GROUPING],
}

impl TransferSlot {
    fn new(bytes: usize) -> Self {
        Self {
            buffer: AlignedBuffer::new(bytes),
            slot_stride: 0,
            slice_lens: [0; MAX_INPUT_GROUPING],
        }
    }
}

/// One filled staging area handed from the producer to the band workers.
///
/// The `Arc` is the hand-off: the producer cannot refill an area until every
/// band has dropped its clone, which is exactly the condition
/// [`StripeFeed`] tracks, and `Arc::get_mut` then proves it rather than
/// trusting it. The raw transfer slot rides the same ticket, so the same
/// proof covers the bytes the source hasher still has to read.
#[derive(Clone)]
struct BatchTicket {
    staging: std::sync::Arc<AlignedBuffer>,
    /// The batch's raw bytes, for a band that hashes them; `None` when the
    /// producer staged the batch in lane runs and hashed it itself.
    transfer: Option<std::sync::Arc<TransferSlot>>,
    source_start: usize,
    live_inputs: usize,
}

struct FeedState {
    tickets: Vec<Option<BatchTicket>>,
    /// Batches published so far; a band may consume batch `index` once
    /// `published > index`.
    published: usize,
    /// Batches every band has finished; the producer may refill the area of
    /// batch `index` once `completed + areas > index`.
    completed: usize,
    /// Bands that have finished the batch currently resident in each area.
    /// Unambiguous because a band can never be more than one batch ahead of
    /// the slowest: reaching batch `b + 2` needs `published > b + 2`, which
    /// needs `completed > b`, which needs every band to have finished `b`.
    done: Vec<usize>,
    /// The next batch whose source bytes may be hashed. The whole-file MD5 is
    /// one serial message per file, so the observer must see the batches in
    /// index order however they are shared out (see
    /// [`accumulate_band_stream`]).
    hash_turn: usize,
    /// Set by whichever side failed first (producer error, cancellation, or a
    /// band's error) so the other side stops waiting instead of deadlocking.
    failed: bool,
}

/// The bounded producer/consumer hand-off for one stripe.
struct StripeFeed {
    areas: usize,
    state: std::sync::Mutex<FeedState>,
    ready: std::sync::Condvar,
    free: std::sync::Condvar,
    hashed: std::sync::Condvar,
    band_count: usize,
}

impl StripeFeed {
    fn new(band_count: usize, areas: usize) -> Self {
        Self {
            areas,
            state: std::sync::Mutex::new(FeedState {
                tickets: vec![None; areas],
                published: 0,
                completed: 0,
                done: vec![0; areas],
                hash_turn: 0,
                failed: false,
            }),
            ready: std::sync::Condvar::new(),
            free: std::sync::Condvar::new(),
            hashed: std::sync::Condvar::new(),
            band_count,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FeedState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Producer: block until the area for `batch_index` may be refilled, and
    /// release the producer-side ticket clone that pins it. `false` means the
    /// pass has already failed and the producer must stop.
    fn wait_for_area(&self, batch_index: usize) -> bool {
        let mut state = self.lock();
        while !state.failed && state.completed + self.areas <= batch_index {
            state = self
                .free
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if state.failed {
            return false;
        }
        state.tickets[batch_index % self.areas] = None;
        true
    }

    /// Producer: hand a filled area to the bands.
    fn publish(&self, batch_index: usize, ticket: BatchTicket) {
        let mut state = self.lock();
        state.tickets[batch_index % self.areas] = Some(ticket);
        state.published = batch_index + 1;
        drop(state);
        self.ready.notify_all();
    }

    /// Band: block until batch `batch_index` is available. `None` means the
    /// pass failed elsewhere and this band must stop.
    fn acquire(&self, batch_index: usize) -> Option<BatchTicket> {
        let mut state = self.lock();
        while !state.failed && state.published <= batch_index {
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if state.failed {
            return None;
        }
        state.tickets[batch_index % self.areas].clone()
    }

    /// Band: record that this band is done with `batch_index`. Must be called
    /// only after the band's own ticket clone has been dropped.
    fn release(&self, batch_index: usize) {
        let mut state = self.lock();
        let area = batch_index % self.areas;
        state.done[area] += 1;
        if state.done[area] == self.band_count {
            state.done[area] = 0;
            state.completed = batch_index + 1;
            drop(state);
            self.free.notify_all();
        }
    }

    /// Band: block until this band's turn to hash batch `batch_index` comes
    /// round. `false` means the pass failed elsewhere and this band must stop.
    fn wait_for_hash_turn(&self, batch_index: usize) -> bool {
        let mut state = self.lock();
        while !state.failed && state.hash_turn < batch_index {
            state = self
                .hashed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        !state.failed
    }

    /// Band: hand the hashing turn to the band that owns the next batch. Must
    /// be called only after this band's own `observe` call has returned.
    fn finish_hash_turn(&self, batch_index: usize) {
        let mut state = self.lock();
        state.hash_turn = batch_index + 1;
        drop(state);
        self.hashed.notify_all();
    }

    /// Stop every side. Idempotent, and safe to call from any of them.
    fn fail(&self) {
        let mut state = self.lock();
        state.failed = true;
        // Dropping the parked tickets here would race a band that still holds
        // its clone; the areas are reclaimed when the whole feed is dropped.
        drop(state);
        self.ready.notify_all();
        self.free.notify_all();
        self.hashed.notify_all();
    }
}

/// Accumulate one stripe with the band workers dispatched once, fed by this
/// thread through [`StripeFeed`].
///
/// The workers are plain scoped OS threads rather than rayon tasks on purpose:
/// a band that waits for the producer, and a producer that waits for the
/// slowest band, are blocking waits, and blocking waits inside a work-stealing
/// pool deadlock as soon as the pool is narrower than the band count (a queued
/// band would never run, so the ring would never drain). The band count is the
/// process-stable [`configured_create_threads`] value the memory plan is
/// already built on, so this creates exactly the workers the plan admits.
#[allow(clippy::too_many_arguments)]
fn encode_stripe_banded<P: ForwardSourceProvider + ?Sized>(
    kernel: ResolvedKernel,
    provider: &mut P,
    options: &ForwardEncoderOptions,
    contract: KernelContract,
    factors: &FactorSource,
    exponents: &[RecoveryExponent],
    staging: &mut [std::sync::Arc<AlignedBuffer>],
    transfers: &mut [std::sync::Arc<TransferSlot>],
    output: &mut [u8],
    batch_starts: &[usize],
    geometry: StripeGeometry,
    band_size: usize,
    columns: Option<ColumnPlan>,
    #[cfg(target_arch = "x86_64")]
    jit_workspaces: &mut [reedsolomon_rs::xor_jit::packed::PackedJitWorkspace],
    #[cfg(target_arch = "x86_64")] jit_code_budget: usize,
    observer: Option<&mut FusedSourceHasher<'_>>,
) -> Result<()> {
    debug_assert_eq!(
        output.len(),
        exponents.len() * geometry.output_stride * columns.map_or(1, |columns| columns.count)
    );
    // The workers partition the output either way, so they never share
    // mutable state: by row (each a contiguous run of whole rows) or, when the
    // plan divides the stripe, by byte range (each one column of every row).
    // A byte-range worker reads only its own range of the staged batch, where
    // a row worker reads all of it.
    let bands: Vec<(&mut [u8], &[RecoveryExponent], ByteWindow)> = match columns {
        Some(columns) => {
            let column_bytes = checked_mul(
                exponents.len(),
                geometry.output_stride,
                "column byte range overflow",
            )?;
            output
                .chunks_mut(column_bytes)
                .take(geometry.aligned_len.div_ceil(columns.len))
                .enumerate()
                .map(|(column, column_output)| {
                    let start = column * columns.len;
                    (
                        column_output,
                        exponents,
                        ByteWindow {
                            start,
                            len: columns.len.min(geometry.aligned_len - start),
                        },
                    )
                })
                .collect()
        }
        None => {
            let band_bytes = checked_mul(
                band_size,
                geometry.output_stride,
                "band byte range overflow",
            )?;
            output
                .chunks_mut(band_bytes)
                .zip(exponents.chunks(band_size))
                .map(|(band_output, band_exponents)| {
                    (
                        band_output,
                        band_exponents,
                        ByteWindow::whole(geometry.aligned_len),
                    )
                })
                .collect()
        }
    };
    let band_count = bands.len();
    #[cfg(target_arch = "x86_64")]
    debug_assert!(jit_workspaces.len() >= band_count);
    let batch_count = batch_starts.len();
    let feed = StripeFeed::new(band_count, staging.len());
    let feed = &feed;
    let source_count = provider.source_count();

    // The bands advance the ordered whole-file digest from previously
    // published slots, and each slice's CRC and paired MD5 with it. The
    // producer feeds the observer (the BLAKE3 index digests) and hashes the
    // slice MD5s the paired kernel cannot take.
    // Under the SSE2 packed XOR-JIT the producer hashes every batch itself,
    // right after publishing it, so the bands only accumulate.
    let producer_hashes = producer_hashes_beside_bands(kernel);
    let (file_hashes, slice_hashes) = if producer_hashes {
        (
            None,
            observer.map(|observer| observer as &mut dyn ForwardSourceObserver),
        )
    } else {
        observer.map(FusedSourceHasher::split).unzip()
    };
    let observer = file_hashes.map(std::sync::Mutex::new);
    let observer = observer.as_ref();
    let mut band_results: Vec<Result<()>> = Vec::with_capacity(band_count);

    let produced = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(band_count);
        let bands = bands.into_iter();
        #[cfg(target_arch = "x86_64")]
        let bands = bands.zip(jit_workspaces.iter_mut());
        for (band_index, band) in bands.enumerate() {
            #[cfg(target_arch = "x86_64")]
            let ((band_output, band_exponents, window), jit_workspace) = band;
            #[cfg(not(target_arch = "x86_64"))]
            let (band_output, band_exponents, window) = band;
            handles.push(scope.spawn(move || {
                accumulate_band_stream(
                    feed,
                    kernel,
                    band_output,
                    band_exponents,
                    factors,
                    contract,
                    geometry,
                    window,
                    batch_count,
                    #[cfg(target_arch = "x86_64")]
                    jit_workspace,
                    #[cfg(target_arch = "x86_64")]
                    jit_code_budget,
                    BandHashDuty {
                        band_index,
                        band_count,
                        observer,
                    },
                )
            }));
        }

        let produced = produce_stripe(
            kernel,
            provider,
            options,
            contract,
            staging,
            transfers,
            batch_starts,
            geometry,
            source_count,
            slice_hashes,
            producer_hashes,
            feed,
        );
        if produced.is_err() {
            feed.fail();
        }
        band_results.extend(handles.into_iter().map(|handle| {
            handle
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
        }));
        produced
    });

    produced?;
    for result in band_results {
        result?;
    }
    Ok(())
}

/// A band worker's share of the fused source hashing: the batches whose index
/// is congruent to `band_index` modulo `band_count`.
#[derive(Clone, Copy)]
struct BandHashDuty<'turn, 'observer> {
    band_index: usize,
    band_count: usize,
    observer: Option<&'turn std::sync::Mutex<&'observer mut dyn ForwardSourceObserver>>,
}

/// The producer half of [`encode_stripe_banded`]: fill one staging area and
/// its raw transfer slot per input batch, in increasing source order, and hand
/// both to the bands.
#[allow(clippy::too_many_arguments)]
fn produce_stripe<P: ForwardSourceProvider + ?Sized>(
    kernel: ResolvedKernel,
    provider: &mut P,
    options: &ForwardEncoderOptions,
    contract: KernelContract,
    staging: &mut [std::sync::Arc<AlignedBuffer>],
    transfers: &mut [std::sync::Arc<TransferSlot>],
    batch_starts: &[usize],
    geometry: StripeGeometry,
    source_count: usize,
    mut slice_hashes: Option<&mut dyn ForwardSourceObserver>,
    hash_after_publish: bool,
    feed: &StripeFeed,
) -> Result<()> {
    let slot_stride = transfer_slot_stride(geometry.aligned_len)?;
    let lane_runs = stages_in_lane_runs(contract);
    for (batch_index, &source_start) in batch_starts.iter().enumerate() {
        check_cancel(options)?;
        if !feed.wait_for_area(batch_index) {
            // A band already failed; its error is the one that surfaces.
            return Ok(());
        }
        let area = batch_index % feed.areas;
        let staged = std::sync::Arc::get_mut(&mut staging[area])
            .ok_or_else(|| resource_limit("staging area is still in use"))?;
        let live_inputs = live_batch_inputs(source_count, source_start, contract);
        if lane_runs {
            // Read, stage and hash one multi-buffer digest run of sources at
            // a time through the one slot, so the raw batch is never held
            // whole; the bands get the staged area alone.
            let slot = std::sync::Arc::get_mut(&mut transfers[0])
                .ok_or_else(|| resource_limit("transfer slot is still in use"))?;
            slot.slot_stride = slot_stride;
            let run = transfer_shape(contract, feed.areas).0;
            for first in (0..contract.input_grouping).step_by(run) {
                let lanes = first..(first + run).min(contract.input_grouping);
                fill_staging_lanes(
                    kernel,
                    staged,
                    &mut slot.buffer,
                    provider,
                    source_start,
                    geometry.stripe_offset,
                    geometry.actual_len,
                    geometry.aligned_len,
                    contract,
                    &mut slot.slice_lens,
                    lanes.clone(),
                )?;
                let live = live_inputs.saturating_sub(first).min(lanes.len());
                if live > 0
                    && let Some(observer) = slice_hashes.as_deref_mut()
                {
                    let mut run_lens = [0usize; MAX_INPUT_GROUPING];
                    run_lens[..lanes.len()].copy_from_slice(&slot.slice_lens[lanes]);
                    observe_batch(
                        observer,
                        slot.buffer.as_bytes(),
                        source_start + first,
                        live,
                        slot_stride,
                        &run_lens,
                    )?;
                    #[cfg(test)]
                    producer_hash_probe::record();
                }
            }
            feed.publish(
                batch_index,
                BatchTicket {
                    staging: std::sync::Arc::clone(&staging[area]),
                    transfer: None,
                    source_start,
                    live_inputs,
                },
            );
            continue;
        }
        let slot = std::sync::Arc::get_mut(&mut transfers[area])
            .ok_or_else(|| resource_limit("transfer slot is still in use"))?;
        slot.slot_stride = slot_stride;
        fill_staging(
            kernel,
            staged,
            &mut slot.buffer,
            provider,
            source_start,
            geometry.stripe_offset,
            geometry.actual_len,
            geometry.aligned_len,
            contract,
            &mut slot.slice_lens,
        )?;
        if !hash_after_publish && let Some(observer) = slice_hashes.as_deref_mut() {
            observe_batch(
                observer,
                slot.buffer.as_bytes(),
                source_start,
                live_inputs,
                slot_stride,
                &slot.slice_lens,
            )?;
        }
        feed.publish(
            batch_index,
            BatchTicket {
                staging: std::sync::Arc::clone(&staging[area]),
                transfer: Some(std::sync::Arc::clone(&transfers[area])),
                source_start,
                live_inputs,
            },
        );
        // The band reads the published area while this thread hashes its raw
        // bytes; neither writes it, and only this thread refills it, after the
        // hash returns.
        if hash_after_publish && let Some(observer) = slice_hashes.as_deref_mut() {
            let slot = &transfers[area];
            observe_batch(
                observer,
                slot.buffer.as_bytes(),
                source_start,
                live_inputs,
                slot.slot_stride,
                &slot.slice_lens,
            )?;
            #[cfg(test)]
            producer_hash_probe::record();
        }
    }
    Ok(())
}

/// One band worker: zero its own output rows, accumulate every input batch of
/// the stripe from the feed, hash the batches this band owns, then finish its
/// rows. A band is either a run of whole rows (`window` is the stripe) or one
/// byte range of every row (see [`ColumnPlan`]).
#[allow(clippy::too_many_arguments)]
fn accumulate_band_stream(
    feed: &StripeFeed,
    kernel: ResolvedKernel,
    band_output: &mut [u8],
    band_exponents: &[RecoveryExponent],
    factors: &FactorSource,
    contract: KernelContract,
    geometry: StripeGeometry,
    window: ByteWindow,
    batch_count: usize,
    #[cfg(target_arch = "x86_64")]
    jit_workspace: &mut reedsolomon_rs::xor_jit::packed::PackedJitWorkspace,
    #[cfg(target_arch = "x86_64")] jit_code_budget: usize,
    hash_duty: BandHashDuty<'_, '_>,
) -> Result<()> {
    // Each band zeroes exactly its own rows, and the bands partition the
    // output buffer, so the union is the whole-buffer clear the per-batch
    // shape did on the calling thread.
    band_output.fill(0);
    for batch_index in 0..batch_count {
        let Some(ticket) = feed.acquire(batch_index) else {
            return Ok(());
        };
        let accumulated = accumulate_band(
            kernel,
            band_output,
            &ticket.staging,
            factors,
            band_exponents,
            ticket.source_start,
            ticket.live_inputs,
            geometry.aligned_len,
            window,
            geometry.output_stride,
            contract,
            #[cfg(target_arch = "x86_64")]
            jit_workspace,
            #[cfg(target_arch = "x86_64")]
            jit_code_budget,
        );
        if let Err(error) = accumulated {
            drop(ticket);
            feed.fail();
            return Err(error);
        }
        if let Some(hashed) = hash_batch_if_owned(feed, &ticket, batch_index, hash_duty) {
            if let Err(error) = hashed {
                drop(ticket);
                feed.fail();
                return Err(error);
            }
            // Only now may the turn move on: the observer is a single serial
            // stream and the next batch's owner is already waiting for it.
            feed.finish_hash_turn(batch_index);
        }
        // Released before the completion is recorded: the producer treats the
        // recorded completion as proof that no band still holds the area — of
        // the staged bytes and of the raw ones the hashing above just read.
        drop(ticket);
        feed.release(batch_index);
    }
    finish_band_rows(
        kernel,
        band_output,
        geometry.output_stride,
        window.len,
        band_exponents.len(),
    )
    .inspect_err(|_| feed.fail())
}

/// Hash one batch's raw source bytes if this band owns that batch, blocking
/// until the turn reaches it.
///
/// `None` means this band owes nothing for this batch (there is no observer,
/// or the batch belongs to another band, or the pass has already failed
/// elsewhere). `Some` is this band's own result, and the caller must pass the
/// turn on before releasing the area.
fn hash_batch_if_owned(
    feed: &StripeFeed,
    ticket: &BatchTicket,
    batch_index: usize,
    duty: BandHashDuty<'_, '_>,
) -> Option<Result<()>> {
    let observer = duty.observer?;
    if batch_index % duty.band_count != duty.band_index {
        return None;
    }
    if !feed.wait_for_hash_turn(batch_index) {
        // Some other band or the producer already failed; that error is the
        // one that surfaces, and this band stops without taking the turn.
        return None;
    }
    // The turn is the exclusion; the lock only expresses it to the compiler,
    // so it is never contended by a second hasher.
    let Some(transfer) = ticket.transfer.as_ref() else {
        return Some(Err(resource_limit(
            "a band was asked to hash a batch whose raw bytes it does not hold",
        )));
    };
    let mut observer = observer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Some(observe_batch(
        &mut **observer,
        transfer.buffer.as_bytes(),
        ticket.source_start,
        ticket.live_inputs,
        transfer.slot_stride,
        &transfer.slice_lens,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResolvedKernel {
    Portable,
    Simd,
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Folded,
    #[cfg(target_arch = "x86_64")]
    XorJitAvx2,
}

#[cfg(test)]
fn public_kernel(kernel: ResolvedKernel) -> ForwardKernel {
    match kernel {
        ResolvedKernel::Portable => ForwardKernel::Portable,
        ResolvedKernel::Simd => ForwardKernel::Simd,
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ResolvedKernel::Folded => ForwardKernel::Folded,
        #[cfg(target_arch = "x86_64")]
        ResolvedKernel::XorJitAvx2 => ForwardKernel::XorJitAvx2,
    }
}

fn resolve_kernel_with_capabilities(
    requested: ForwardKernel,
    capabilities: KernelCapabilities,
) -> Result<ResolvedKernel> {
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let _ = capabilities;

    match requested {
        ForwardKernel::Portable => Ok(ResolvedKernel::Portable),
        ForwardKernel::Simd => Ok(ResolvedKernel::Simd),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ForwardKernel::Folded => {
            if capabilities.folded {
                return Ok(ResolvedKernel::Folded);
            }
            Err(unavailable_kernel("folded AVX2"))
        }
        #[cfg(target_arch = "x86_64")]
        ForwardKernel::XorJitAvx2 => {
            // The packed family runs in its SSE2 width where AVX2 is absent
            // ([`packed_jit_width`]); an explicit request takes it there too.
            if capabilities.avx2_jit || capabilities.sse2_jit {
                return Ok(ResolvedKernel::XorJitAvx2);
            }
            Err(unavailable_kernel("packed XOR-JIT"))
        }
        ForwardKernel::Auto => {
            // The oracle's ladder, arm for arm (`default_method`,
            // gf16mul.cpp:1550-1572) — affine when GFNI exists, 512-bit
            // shuffle when AVX512BW/VL exists, 256-bit shuffle otherwise —
            // with one measured departure at the AVX2 line: the oracle puts
            // its XOR-JIT there behind the fast-JIT CPU gate, but for CREATE
            // our split-layout 256-bit shuffle beats our packed XOR-JIT on
            // that exact host class (Zen 2, 3 interleaved reps per cell):
            // 1.32x at 64 KiB slices, 2.85x at 16 KiB, 4.4x at 8 KiB. The JIT
            // builds one multi-row batch per input batch, and that build is
            // the whole gap once slices shrink; the shuffle builds nothing.
            // So the folded family (GFNI affine, 512-bit shuffle, or 256-bit
            // shuffle by capability) is the automatic choice wherever it
            // exists, and the packed XOR-JIT stays an explicit request
            // (`RARPAR_PAR2_CREATE_KERNEL=xor-jit-avx2`) so it can be A/B'd
            // any time. This is create only: the repair side keeps its own
            // AVX2 codebook behind the same gate, where it is measured to
            // win. The AVX-512 JIT is gone entirely (c5-measured; git
            // history preserves it).
            //
            // Below the AVX2 line the oracle takes its SSE2 XOR-JIT for long
            // regions on every CPU it does not consider emulated, ahead of
            // SSSE3 shuffle; the packed family runs in its SSE2 width there
            // ([`packed_jit_width`]), so it leads the ladder on those hosts.
            #[cfg(target_arch = "x86_64")]
            if capabilities.sse2_jit {
                return Ok(ResolvedKernel::XorJitAvx2);
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if capabilities.folded {
                return Ok(ResolvedKernel::Folded);
            }
            #[cfg(target_arch = "x86_64")]
            if capabilities.avx2_jit {
                return Ok(ResolvedKernel::XorJitAvx2);
            }
            Ok(ResolvedKernel::Simd)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KernelCapabilities {
    /// Split-layout folded family available (AVX2 present).
    folded: bool,
    /// The folded family's non-GFNI arm runs the 512-bit shuffle kernel.
    folded_wide: bool,
    /// Packed AVX2 XOR-JIT usable: fast-JIT CPU, no GFNI, strict W^X, not
    /// binary-translated (`JitWidth::detect`).
    avx2_jit: bool,
    /// Packed SSE2 XOR-JIT usable: no AVX2, no GFNI, strict W^X, not
    /// binary-translated (`JitWidth::detect_sse2`).
    sse2_jit: bool,
}

/// Width of the packed XOR-JIT family on this host: SSE2 where AVX2 is
/// absent and the SSE2 tier is usable, AVX2 otherwise.
#[cfg(target_arch = "x86_64")]
fn packed_jit_width() -> reedsolomon_rs::xor_jit::JitWidth {
    static WIDTH: std::sync::OnceLock<reedsolomon_rs::xor_jit::JitWidth> =
        std::sync::OnceLock::new();
    *WIDTH.get_or_init(|| {
        reedsolomon_rs::xor_jit::JitWidth::detect_sse2()
            .unwrap_or(reedsolomon_rs::xor_jit::JitWidth::Avx2)
    })
}

/// Whether the producer thread hashes every batch itself, beside the bands,
/// and keeps that thread even for a one-band pass: true for the packed XOR-JIT
/// in its SSE2 width, as the reference runs its SSE2 XOR-JIT (reading and
/// hashing on the main thread, the compute threads beside it; one compute
/// thread at `-t1`). Every other kernel shares the hashing out among its bands
/// and runs a one-band pass on the calling thread.
fn producer_hashes_beside_bands(kernel: ResolvedKernel) -> bool {
    #[cfg(test)]
    if producer_hash_probe::forced() {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    {
        kernel == ResolvedKernel::XorJitAvx2
            && packed_jit_width() == reedsolomon_rs::xor_jit::JitWidth::Sse2
            && reedsolomon_rs::threading::parallel_enabled()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = kernel;
        false
    }
}

/// Test-only switch that takes the one-band producer-hashing arm on any
/// kernel (the SSE2 width is not reachable on hosts with AVX2), and a count of
/// the batches that arm hashed, so a test can show it ran. Both arms produce
/// identical bytes, so a concurrent test that sees the switch set is unaffected.
#[cfg(test)]
pub(crate) mod producer_hash_probe {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static FORCED: AtomicUsize = AtomicUsize::new(0);
    static HASHED: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn with<T>(body: impl FnOnce() -> T) -> T {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                FORCED.fetch_sub(1, Ordering::SeqCst);
            }
        }
        FORCED.fetch_add(1, Ordering::SeqCst);
        let _restore = Restore;
        body()
    }

    pub(super) fn forced() -> bool {
        FORCED.load(Ordering::SeqCst) > 0
    }

    pub(super) fn record() {
        HASHED.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn hashed() -> usize {
        HASHED.load(Ordering::SeqCst)
    }
}

fn runtime_kernel_capabilities() -> KernelCapabilities {
    #[cfg(target_arch = "x86_64")]
    {
        KernelCapabilities {
            folded: gf_simd::altmap_supported(),
            folded_wide: gf_simd::folded_wide_shuffle_available(),
            avx2_jit: reedsolomon_rs::xor_jit::JitWidth::detect().is_some(),
            sse2_jit: reedsolomon_rs::xor_jit::JitWidth::detect_sse2().is_some(),
        }
    }
    #[cfg(target_arch = "x86")]
    {
        KernelCapabilities {
            folded: gf_simd::altmap_supported(),
            folded_wide: gf_simd::folded_wide_shuffle_available(),
            avx2_jit: false,
            sse2_jit: false,
        }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    KernelCapabilities {
        folded: false,
        folded_wide: false,
        avx2_jit: false,
        sse2_jit: false,
    }
}

/// Bytes of one input region that a band's output rows consume together.
///
/// The stripe length handed to [`accumulate_band`] comes from [`BufferPlan`],
/// which takes the largest chunk the memory budget allows — so without an inner
/// tile every output row of the band re-streams the whole
/// `input_grouping * aligned_len` staging area from memory, and the reuse
/// distance is a memory-budget number rather than a cache-sized one. Tiling the
/// byte dimension *inside* the in-memory stripe fixes that reuse distance
/// without touching the stripe: sources are still read once per stripe and the
/// coefficient state is still built once per (batch, band).
///
/// The constants are per kernel FAMILY, mirroring the reference's per-method
/// ideal chunk size (4 KiB where the multiply is a GFNI affine transform,
/// 8 KiB where it is a table/shuffle or CLMUL body): a family is a
/// kernel-availability fact, exactly like the tier ladder itself. They are
/// deliberately not per-microarchitecture and carry no topology probe.
/// Only the folded family selects this tile, and that family is x86-only.
#[cfg_attr(
    not(any(target_arch = "x86", target_arch = "x86_64")),
    allow(dead_code)
)]
const AFFINE_TILE_BYTES: usize = 4 * 1024;
const TABLE_TILE_BYTES: usize = 8 * 1024;
/// Sentinel for a family that consumes the whole stripe in one call. Only the
/// packed XOR-JIT family selects it, and that family is x86-only.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const UNTILED: usize = usize::MAX;

/// A/B override for the per-family tile, in bytes; `0` selects the untiled
/// shape. Same escape-hatch pattern as `RARPAR_PAR2_CREATE_THREADS`: it exists
/// so the tiled and untiled shapes can be compared, and the ladder's constants
/// re-derived on new hardware, without a rebuild. Nothing in the plan depends
/// on it — the tile lives strictly inside one already-planned stripe, so every
/// `Par2MemoryPlan` and `ForwardMemoryEstimate` number is identical at every
/// setting, as are the produced recovery bytes.
///
/// Process-stable by construction, for the same reason the band count is: two
/// reads inside one pass must not disagree.
fn configured_tile_bytes() -> Option<usize> {
    static CONFIGURED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        std::env::var("RARPAR_PAR2_CREATE_TILE")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .map(|bytes| if bytes == 0 { UNTILED } else { bytes })
    })
}

/// Resolve one family's tile: the A/B override when set, otherwise the
/// family's constant, rounded up to a whole number of kernel strides.
fn family_tile_bytes(default_bytes: usize, stride: usize) -> usize {
    let requested = configured_tile_bytes().unwrap_or(default_bytes);
    if requested == UNTILED || stride == 0 {
        return requested;
    }
    requested
        .max(stride)
        .div_ceil(stride)
        .saturating_mul(stride)
}

/// Largest skew inserted between consecutive staging lanes and between
/// consecutive output rows, in bytes.
///
/// A stripe of `aligned_len` bytes per lane used to place input lane `l` at
/// `l * aligned_len` and output row `r` at `r * aligned_len`. For the
/// power-of-two stripes real jobs run (64 KiB slices), every lane and the row a
/// kernel pass reads at one offset then map to the *same* L1D set: the CLMUL
/// arm's 8-source pass plus its destination is 9 lines competing for a 4-way
/// (Neoverse N1/V2) or 2-way (Cortex-A72) set, and every block refills. The
/// fleet's own counters showed it — 35 L1D refills per thousand instructions
/// against the reference's 1.6–2.5 on the same create at near-equal
/// instruction counts (fullround-20260815T215405Z, v2/n1) — and a code-free
/// A/B reproduced the mechanism on x86 (Alder Lake `simd` arm: 8.47% → 4.45%
/// L1D misses, cycles −4.2%, when the slice moved from 65,536 to 66,560 bytes
/// and nothing else changed). The split-layout folded family interleaves six
/// lanes per stream and was flat in the same A/B, which is the control.
///
/// The skew makes the lane and row stride land at `1 KiB (mod 4 KiB)`. Every
/// stride that is a multiple of 4 KiB puts consecutive lanes in the same set
/// group of every common L1D (4 KiB, 8 KiB and 16 KiB way sizes), and a
/// 2 KiB residue only halves that; a 1 KiB residue gives four lane groups on a
/// 4 KiB way size and, because 5 is coprime to 16, twelve distinct 16-set
/// windows on a 16 KiB way size — with room for the prefetch window in both.
/// The same x86 A/B measured all four residues: 0 → 8.47% misses, 2 KiB →
/// 6.85%, 1 KiB → 4.4% (twice, from either side). The skew is capped at 1/8 of
/// the stripe so short stripes never pay more than 12.5% extra memory, and a
/// stripe whose stride already has the residue pays none. This is a fixed rule
/// of the stripe length — no cache probe, no topology input — and it changes
/// no arithmetic: only where bytes sit.
const SKEW_PERIOD_BYTES: usize = 4096;
const SKEW_TARGET_RESIDUE_BYTES: usize = 1024;

/// Bytes of skew between consecutive lanes/rows of a stripe of `aligned_len`
/// bytes: the smallest amount that moves the stride to
/// [`SKEW_TARGET_RESIDUE_BYTES`] modulo [`SKEW_PERIOD_BYTES`], capped at
/// `aligned_len / 8` and rounded down to whole 64-byte lines so every lane and
/// row start keeps the alignment the stripe itself has.
fn stripe_skew_bytes(aligned_len: usize) -> usize {
    let residue = aligned_len % SKEW_PERIOD_BYTES;
    let wanted = (SKEW_TARGET_RESIDUE_BYTES + SKEW_PERIOD_BYTES - residue) % SKEW_PERIOD_BYTES;
    let cap = aligned_len / 8;
    wanted.min(cap) / 64 * 64
}

/// Distance between consecutive staging lanes for one stripe: skewed for the
/// families whose kernels take one slice per source, and exactly `aligned_len`
/// for the packed XOR-JIT family, whose `PackedRun` addresses source region
/// `r` at `src + r * len` by contract.
fn lane_stride(contract: KernelContract, aligned_len: usize) -> usize {
    if contract.skewed_lanes {
        aligned_len + stripe_skew_bytes(aligned_len)
    } else {
        aligned_len
    }
}

/// Where one input batch's staging bytes live.
///
/// Lanes are taken `interleave` at a time and each group's lanes are
/// **block-interleaved** into one contiguous stream: lane `j` of group `g`
/// starts its block `b` at
/// `group_base(g) + (b * width(g) + j) * INPUT_BATCH_BLOCK_BYTES`. A kernel
/// pass over the group therefore walks that stream front to back once —
/// **one** source stream plus the destination — where a lane-major layout gives
/// it `width` sources plus the destination at a shared offset, i.e. `width + 1`
/// lines wanting one L1D set per block. That is the whole point: contiguity is
/// associativity-independent, where the [`SKEW_PERIOD_BYTES`] residue rule only
/// moves the collision around and needs `width + 1` ways to pay off (it did on
/// the 4-way Neoverse parts and did not on the 2-way Cortex-A72).
///
/// `interleave == 1` is the lane-major layout and reproduces the pre-interleave
/// addresses exactly: `group_base(l) = l * lane_stride`, one lane per group.
/// Every family except `Simd` uses it.
///
/// Never larger than the planned staging area: the interleaved total is
/// `input_grouping * aligned_len + (groups - 1) * skew`, and the plan reserves
/// `input_grouping * (aligned_len + skew)`, which is larger for every
/// `groups <= input_grouping`.
#[derive(Clone, Copy)]
struct StagingLayout {
    /// Lanes per interleaved group; `1` = lane-major.
    interleave: usize,
    /// Lanes in the batch (the family's input grouping).
    lanes: usize,
    /// Payload bytes per lane in this stripe.
    aligned_len: usize,
    /// Distance between consecutive group bases.
    group_pitch: usize,
}

impl StagingLayout {
    fn new(contract: KernelContract, aligned_len: usize, lane_stride: usize) -> Self {
        let lanes = contract.input_grouping.max(1);
        let interleave = contract.interleave_lanes.clamp(1, lanes);
        let group_pitch = if interleave == 1 {
            lane_stride
        } else {
            // One group is `interleave` lanes wide; keep the skew rule between
            // groups, which are still separate streams even though the lanes
            // inside one no longer are.
            interleave * aligned_len + stripe_skew_bytes(aligned_len)
        };
        Self {
            interleave,
            lanes,
            aligned_len,
            group_pitch,
        }
    }

    fn group_count(&self) -> usize {
        self.lanes.div_ceil(self.interleave).max(1)
    }

    /// Lanes actually in `group` — the last group is short when the grouping is
    /// not a multiple of the interleave (twelve inputs interleaved eight-wide
    /// is a group of eight and a group of four), and its stream is narrower to
    /// match, so the layout never claims bytes the plan did not reserve.
    fn group_width(&self, group: usize) -> usize {
        self.lanes
            .saturating_sub(group * self.interleave)
            .min(self.interleave)
    }

    fn group_base(&self, group: usize) -> usize {
        group * self.group_pitch
    }

    /// Bytes this layout occupies, or `None` on overflow.
    fn total_bytes(&self) -> Option<usize> {
        let last = self.group_count() - 1;
        last.checked_mul(self.group_pitch)?
            .checked_add(self.group_width(last).checked_mul(self.aligned_len)?)
    }

    /// Byte range of `group`'s stream covering the tile at `tile_start`.
    ///
    /// The group's stream holds `width` bytes for every logical byte of a lane,
    /// so a tile of the lanes is the same tile of the stream, scaled.
    fn group_tile(&self, group: usize, tile_start: usize, tile_len: usize) -> (usize, usize) {
        let width = self.group_width(group);
        let start = self.group_base(group) + tile_start * width;
        (start, start + tile_len * width)
    }
}

/// Output rows whose coefficient state is built in one step.
///
/// The tile loop runs *inside* this, which is what keeps a row's coefficients
/// built once per (input batch, row) rather than once per tile: tiling must
/// not turn into a coefficient rebuild multiplier. Holding whole bands instead
/// would make the workspace scale with the recovery-row count, so this is a
/// compile-time constant — the per-band temporaries then stay a fixed size,
/// scaling with neither recovery rows nor threads, which is what
/// [`factor_workspace_bytes`] promises.
const COEFF_ROWS: usize = 16;

/// Byte ranges of one stripe in `tile_bytes` steps, last range short.
///
/// `aligned_len` is a multiple of the kernel stride and every tile constant is
/// a multiple of every stride in the ladder, so every emitted range is
/// stride-aligned — which is what lets the split-layout and word-wise kernels
/// be invoked per tile at all.
fn stripe_tiles(aligned_len: usize, tile_bytes: usize) -> impl Iterator<Item = (usize, usize)> {
    let tile = tile_bytes.min(aligned_len).max(1);
    (0..aligned_len)
        .step_by(tile)
        .map(move |start| (start, tile.min(aligned_len - start)))
}

/// Length of one chunk round of a round-major packed stripe (see
/// [`KernelContract::packed_rounds`]), a whole number of `block`s: the
/// reference's chunk length for its SSE2 XOR-JIT (`calcChunkSize` in
/// `controller_cpu.cpp`). The stripe is cut into rounds of about
/// [`SSE2_JIT_MIN_CHUNK_BYTES`]; with more than one worker the round count is
/// a multiple of the worker count, so the workers take equal runs of rounds.
/// The reference sizes against its slice plus one checksum block; this
/// encoder stages no checksum block, so the rounds cover the stripe alone.
fn packed_round_len(aligned_len: usize, block: usize, workers: usize) -> usize {
    let ideal = SSE2_JIT_MIN_CHUNK_BYTES;
    let workers = workers.max(1);
    let round_div = |value: usize, by: usize| (value + by / 2) / by;
    let worker_share = aligned_len.div_ceil(workers);
    let rounds = if worker_share <= ideal / 2 {
        round_div(aligned_len, ideal).max(1)
    } else {
        round_div(worker_share, ideal)
            .max(1)
            .saturating_mul(workers)
    };
    aligned_len
        .div_ceil(rounds)
        .div_ceil(block.max(1))
        .saturating_mul(block.max(1))
        .max(block.max(1))
}

/// The chunk round length of a round-major stripe of `aligned_len` bytes: the
/// pass's fixed length when the pass has set one, else the stripe's own.
fn pass_round_len(contract: KernelContract, aligned_len: usize, block: usize) -> usize {
    if contract.packed_round_len > 0 {
        contract.packed_round_len
    } else {
        packed_round_len(aligned_len, block, configured_create_threads())
    }
}

/// Chunk rounds of a round-major packed stripe that fall inside `window`:
/// `(start, len)` in stripe bytes. Round `start / round_len` of a staged
/// batch holds its regions back to back from `start * lanes`, each `len`
/// bytes long, which is the `PackedRun` region layout for that round.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn packed_round_spans(
    window: ByteWindow,
    aligned_len: usize,
    round_len: usize,
) -> impl Iterator<Item = (usize, usize)> {
    let end = window.start + window.len;
    (window.start..end)
        .step_by(round_len.max(1))
        .map(move |start| (start, round_len.min(aligned_len - start)))
}

/// Where the reference's CPU worker starts fetching the next round's inputs:
/// `(inputs fetched per call, in eighths of a region; first output row that
/// fetches them)`, from `compute_worker` in `controller_cpu.cpp` with the
/// SSE2 XOR-JIT's method facts (one input per ideal multiple, prefetch
/// downscale 1). Each packed call spends its first two regions fetching the
/// next output and the rest fetching inputs, so the last rows of a round
/// fetch the next round's batch.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn packed_input_prefetch(live_inputs: usize, rows: usize) -> (usize, usize) {
    const MAX_PF_FACTOR: u32 = 3;
    const PF_FACTOR: u32 = 1;
    let mut per_call = live_inputs;
    let mut first_row = rows.saturating_sub(1);
    if per_call > (1 << PF_FACTOR) {
        per_call = (per_call - (1 << PF_FACTOR)) << (MAX_PF_FACTOR - PF_FACTOR);
        let passes = (live_inputs << MAX_PF_FACTOR).div_ceil(per_call);
        first_row = rows.saturating_sub(passes);
    }
    (per_call, first_row)
}

/// Test-only count of chunk rounds the round-major packed arm ran, so a test
/// can show the arm executed on a host that selects it.
#[cfg(test)]
pub(crate) mod packed_round_probe {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    static ROUNDS: AtomicUsize = AtomicUsize::new(0);

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(super) fn record() {
        ROUNDS.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    pub(crate) fn rounds() -> usize {
        ROUNDS.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy)]
struct KernelContract {
    stride: usize,
    input_grouping: usize,
    tile_bytes: usize,
    /// Whether staging lanes sit `lane_stride` apart (skewed) rather than
    /// exactly `aligned_len` apart. See [`SKEW_PERIOD_BYTES`].
    skewed_lanes: bool,
    /// Source lanes block-interleaved into one contiguous staging stream;
    /// `1` is the lane-major layout. See [`StagingLayout`] and
    /// [`configured_interleave_lanes`].
    interleave_lanes: usize,
    /// The packed XOR-JIT in its SSE2 width: each input batch is staged
    /// round-major and accumulated one chunk round at a time over every
    /// output row, as the reference's CPU worker does. See
    /// [`packed_round_len`].
    packed_rounds: bool,
    /// Whether a cache-sized stripe is divided among the workers by byte
    /// range (see [`ColumnPlan`]) rather than into row bands, as the
    /// reference hands each of its compute threads its own run of chunks
    /// over every output (`run_kernel` in `controller_cpu.cpp`). True for the
    /// folded family only: with row bands every worker re-reads the whole
    /// staged batch and keeps its rows of the whole stripe, which outgrows the
    /// core's L2 once the stripe is sized for the shared last-level cache.
    stripe_columns: bool,
    /// The chunk round length every stripe of a round-major pass is cut
    /// into, fixed from the planned stripe so a shorter final stripe keeps
    /// the rounds its column windows were planned on (its last round is
    /// short), as the reference keeps one chunk length per pass. `0` until a
    /// pass fixes it; see [`pass_round_len`].
    packed_round_len: usize,
}

impl KernelContract {
    /// `stripe_len` is the staged stripe length the shape is chosen for; see
    /// [`configured_input_grouping`].
    fn for_kernel(kernel: ResolvedKernel, stripe_len: usize) -> Self {
        match kernel {
            // The word-wise reference walks one source at a time, so it wants
            // lanes it can address with a plain stride and a granularity of one
            // GF word — the layout this family has always had.
            ResolvedKernel::Portable => Self {
                stride: 2,
                input_grouping: configured_input_grouping(stripe_len),
                tile_bytes: family_tile_bytes(TABLE_TILE_BYTES, 2),
                skewed_lanes: true,
                interleave_lanes: 1,
                packed_rounds: false,
                stripe_columns: false,
                packed_round_len: 0,
            },
            ResolvedKernel::Simd => Self {
                stride: simd_stride(),
                input_grouping: configured_input_grouping(stripe_len),
                tile_bytes: family_tile_bytes(TABLE_TILE_BYTES, simd_stride()),
                // With an interleave the skew separates whole groups rather
                // than single lanes; one rule, either way.
                skewed_lanes: true,
                interleave_lanes: configured_interleave_lanes(),
                packed_rounds: false,
                stripe_columns: false,
                packed_round_len: 0,
            },
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            ResolvedKernel::Folded => Self {
                stride: gf_simd::SPLIT_BLOCK_BYTES,
                input_grouping: DEFAULT_INPUT_GROUPING,
                // The folded arm dispatches to the affine kernel exactly when
                // GFNI is usable and to the shuffle tables otherwise; that is
                // the same availability answer the arm itself branches on, so
                // the tile follows the kernel that will actually run.
                tile_bytes: family_tile_bytes(
                    if gf_simd::folded_uses_gfni() {
                        AFFINE_TILE_BYTES
                    } else {
                        TABLE_TILE_BYTES
                    },
                    gf_simd::SPLIT_BLOCK_BYTES,
                ),
                // Six lanes share one interleaved stream here, so the skew
                // separates the two group streams; harmless, and it keeps one
                // layout rule for every slice-per-source family.
                skewed_lanes: true,
                // This family does its own six-lane interleave inside
                // `split_encode_scatter`, which also splits the byte planes;
                // the generic block interleave is not its layout.
                interleave_lanes: 1,
                packed_rounds: false,
                stripe_columns: true,
                packed_round_len: 0,
            },
            #[cfg(target_arch = "x86_64")]
            ResolvedKernel::XorJitAvx2 => Self {
                stride: packed_jit_width().block_bytes(),
                input_grouping: DEFAULT_INPUT_GROUPING,
                // Untiled by family contract: `PackedRun` addresses source
                // region `r` at `src + r * len`, so a sub-range of a
                // lane-major stripe is not expressible. The SSE2 width stages
                // round-major instead (`packed_rounds`), where each chunk
                // round is its own `PackedRun`.
                tile_bytes: UNTILED,
                // The same contract fixes the lane stride at `len`; the skew
                // for this family needs a `PackedRun` source stride first.
                skewed_lanes: false,
                // `PackedRun` addresses region `r` at `src + r * len`, which is
                // lane-major by contract.
                interleave_lanes: 1,
                packed_rounds: packed_jit_width() == reedsolomon_rs::xor_jit::JitWidth::Sse2,
                stripe_columns: false,
                packed_round_len: 0,
            },
        }
    }
}

fn factor_workspace_bytes(
    kernel: ResolvedKernel,
    source_count: usize,
    stripe_len: usize,
) -> Result<usize> {
    let constants = checked_mul(
        source_count,
        size_of::<u16>(),
        "factor constant allocation overflow",
    )?;
    // The per-row arrays are sized for the widest grouping; the per-chunk
    // vectors below follow the family's actual grouping.
    let grouping = KernelContract::for_kernel(kernel, stripe_len).input_grouping;
    let row = checked_mul(
        MAX_INPUT_GROUPING,
        size_of::<u16>(),
        "factor row allocation overflow",
    )?;
    let active = match kernel {
        ResolvedKernel::Portable => row,
        ResolvedKernel::Simd => checked_add(
            row,
            checked_add(
                checked_mul(
                    // One row chunk's prepared factors, not one row's: the tile
                    // loop runs inside a chunk of `COEFF_ROWS` rows so no row's
                    // coefficients are rebuilt per tile. A compile-time count,
                    // so this still scales with neither rows nor threads.
                    checked_mul(COEFF_ROWS, grouping, "prepared factor allocation overflow")?,
                    size_of::<gf_simd::PreparedInputFactor>(),
                    "prepared factor allocation overflow",
                )?,
                checked_mul(
                    MAX_INPUT_GROUPING,
                    size_of::<PreparedFactorSrc>(),
                    "prepared source allocation overflow",
                )?,
                "prepared factor allocation overflow",
            )?,
            "prepared factor allocation overflow",
        )?,
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ResolvedKernel::Folded => {
            let groups = DEFAULT_INPUT_GROUPING / gf_simd::FOLDED_GROUP;
            // One row chunk's tables, not one row's; see the SIMD arm above.
            let chunk_lanes = checked_mul(
                COEFF_ROWS,
                DEFAULT_INPUT_GROUPING,
                "folded table allocation overflow",
            )?;
            let affine_tables = checked_mul(
                chunk_lanes,
                size_of::<gf_simd::AffineMulMatrices>(),
                "folded affine table allocation overflow",
            )?;
            let shuffle_tables = checked_mul(
                chunk_lanes,
                size_of::<gf_simd::Shuffle2xTables>(),
                "folded shuffle table allocation overflow",
            )?;
            let staging_views = checked_mul(
                groups,
                size_of::<&[u8]>(),
                "folded staging view allocation overflow",
            )?;
            let affine_sets = checked_mul(
                groups,
                size_of::<[&gf_simd::AffineMulMatrices; gf_simd::FOLDED_GROUP]>(),
                "folded affine set allocation overflow",
            )?;
            let shuffle_sets = checked_mul(
                groups,
                size_of::<[&gf_simd::Shuffle2xTables; gf_simd::FOLDED_GROUP]>(),
                "folded shuffle set allocation overflow",
            )?;
            checked_add(
                row,
                [
                    affine_tables,
                    shuffle_tables,
                    staging_views,
                    affine_sets,
                    shuffle_sets,
                ]
                .into_iter()
                .try_fold(0usize, |total, bytes| {
                    checked_add(total, bytes, "folded factor allocation overflow")
                })?,
                "folded factor allocation overflow",
            )?
        }
        #[cfg(target_arch = "x86_64")]
        ResolvedKernel::XorJitAvx2 => row,
    };
    // This counts ONE band's coefficient storage. The other bands' copies are
    // deliberately excluded: this value feeds
    // Par2MemoryPlan.factor_workspace_bytes, which must not scale with
    // recovery-row or band count, and every term above is a compile-time
    // quantity for exactly that reason.
    checked_add(constants, active, "factor workspace allocation overflow")
}

/// Reserved bytes for the banded JIT workspaces, and the per-build arena
/// limit handed to them. Each band holds ONE active multi-row batch at a
/// time (all of the band's rows for the current input batch) and recycles it
/// before the next batch, so the reservation is one band-sized arena per
/// band and never scales with the input-batch count. `columns` says whether
/// the plan may divide its stripe by byte range (an uncapped stripe).
fn jit_workspace_bytes(
    kernel: ResolvedKernel,
    output_count: usize,
    columns: bool,
) -> Result<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    if matches!(kernel, ResolvedKernel::XorJitAvx2) {
        // A round-major stripe divided by byte range has one column per
        // worker, each building every row (see [`ColumnPlan::for_stripe`]).
        let (band_size, band_count) = if columns
            && configured_create_threads() > 1
            && KernelContract::for_kernel(kernel, LARGE_SLICE_BYTES).packed_rounds
        {
            (output_count.max(1), configured_create_threads())
        } else {
            create_band_shape(output_count.max(1))
        };
        let estimate = reedsolomon_rs::xor_jit::packed::PackedJitBatch::memory_upper_bound(
            packed_jit_width(),
            band_size.max(1),
            DEFAULT_INPUT_GROUPING,
        )
        .ok_or_else(|| resource_limit("packed JIT workspace size overflows"))?;
        let reserved = estimate
            .peak_bytes
            .checked_mul(band_count)
            .ok_or_else(|| resource_limit("banded JIT workspace accounting overflows"))?;
        return Ok((reserved, estimate.executable_arena_bytes));
    }
    let _ = (kernel, output_count, columns);
    Ok((0, 0))
}

/// Parse a `RARPAR_PAR2_CREATE_KERNEL` value. Split out from the env reader
/// so the mapping is unit-testable without process-global state.
fn parse_kernel_override(value: &str) -> Result<ForwardKernel> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(ForwardKernel::Auto),
        "portable" => Ok(ForwardKernel::Portable),
        "simd" => Ok(ForwardKernel::Simd),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        "folded" => Ok(ForwardKernel::Folded),
        #[cfg(target_arch = "x86_64")]
        "xor-jit-avx2" => Ok(ForwardKernel::XorJitAvx2),
        other => Err(invalid_input(format!(
            "RARPAR_PAR2_CREATE_KERNEL={other:?} names no kernel on this \
             architecture; use auto, portable, simd, folded or xor-jit-avx2"
        ))),
    }
}

/// Optional create-kernel override from `RARPAR_PAR2_CREATE_KERNEL`, so a
/// tier A/B never needs a rebuild (there is no CLI flag for the kernel).
///
/// The override replaces the caller's requested kernel *before* capability
/// resolution, so forcing a kernel this host cannot run fails the pass loudly
/// through `unavailable_kernel` instead of silently measuring another tier,
/// and an unrecognized value is an error for the same reason. Process-stable,
/// and applied inside `select_kernel_for_memory`, which both the encoder and
/// `estimate_forward_memory` funnel through, so a plan and the pass it admits
/// always agree.
fn configured_kernel_override() -> Result<Option<ForwardKernel>> {
    static CONFIGURED: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CONFIGURED
        .get_or_init(|| std::env::var("RARPAR_PAR2_CREATE_KERNEL").ok())
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map(parse_kernel_override)
        .transpose()
}

/// The stripe working set used when the last-level cache size is unknown.
const CACHE_STRIPE_FALLBACK_BYTES: usize = 8 * 1024 * 1024;
/// Bounds on the cache-sized stripe working set, whatever the host reports.
const CACHE_STRIPE_MIN_BYTES: usize = 2 * 1024 * 1024;
const CACHE_STRIPE_MAX_BYTES: usize = 64 * 1024 * 1024;
/// The stripe working set each configured worker thread is given before the
/// cache bound applies: the stripe is at most this many bytes per worker.
const CACHE_STRIPE_PER_WORKER_BYTES: usize = 8 * 1024 * 1024;
/// The shortest chunk the cache-sized policy cuts a slice into while the
/// memory budget allows a longer one. With many recovery rows the working set
/// cannot fit the cache at any useful chunk length; below this the extra read
/// passes cost more than the cache saves.
const CACHE_STRIPE_MIN_CHUNK_BYTES: usize = 16 * 1024;
/// The cache-sized chunk floor for the packed XOR-JIT family in its SSE2
/// width: the reference's chunk length for its SSE2 XOR-JIT (64 KiB). Each
/// stripe and input batch runs one generated body per (output row, source)
/// over the whole chunk, so the common 16 KiB floor would spend more on
/// dispatch than the stripe saves. The AVX2 width keeps the common floor.
const SSE2_JIT_MIN_CHUNK_BYTES: usize = 64 * 1024;

/// The chunk floor a cache-sized stripe stops shrinking at: the SSE2 packed
/// XOR-JIT floor for a plan that reserves a JIT workspace in that width, the
/// common floor for every other plan.
fn capped_chunk_floor_bytes(jit_workspace_bytes: usize) -> usize {
    #[cfg(target_arch = "x86_64")]
    if jit_workspace_bytes > 0 {
        return jit_width_chunk_floor_bytes(packed_jit_width());
    }
    let _ = jit_workspace_bytes;
    CACHE_STRIPE_MIN_CHUNK_BYTES
}

/// The cache-sized chunk floor for the packed XOR-JIT family in `width`.
#[cfg(target_arch = "x86_64")]
fn jit_width_chunk_floor_bytes(width: reedsolomon_rs::xor_jit::JitWidth) -> usize {
    match width {
        reedsolomon_rs::xor_jit::JitWidth::Sse2 => SSE2_JIT_MIN_CHUNK_BYTES,
        reedsolomon_rs::xor_jit::JitWidth::Avx2 => CACHE_STRIPE_MIN_CHUNK_BYTES,
    }
}

/// The working set [`StripePolicy::CacheSized`] aims for: two thirds of the
/// host's last-level cache, and at most [`CACHE_STRIPE_PER_WORKER_BYTES`] per
/// configured worker thread.
///
/// The recovery rows of a stripe are read and written once per input batch,
/// and the staged batch once per group of rows. Larger than the last-level
/// cache, both are re-streamed from memory for every batch. Measured on a
/// 12 MiB L3 (2 GiB of sources, 1 MiB slices, 205 recovery rows, GFNI): the
/// whole-slice stripe took 104.5G cycles and 267 MB, a 12 MiB working set
/// 71.3G, 8 MiB 70.4G and 43 MB, 4 MiB 69.9G, and 24 MiB 87.8G.
///
/// The workers split the stripe's recovery rows, so each one keeps its share
/// of them close to the core only while that share is small; on a large
/// last-level cache few workers otherwise get a stripe far larger than they
/// can keep there. On a 105 MiB L3 (Sapphire Rapids, same sources, 205 rows),
/// one thread took 31.2G cycles and 70 MiB peak at the 64 MiB cache bound and
/// 29.4G and 20 MiB at 8 MiB; 768,000-byte slices 37.2G against 35.2G, and
/// 4 MiB slices 19.7G against 18.6G. On a 32 MiB L3 (Zen 4) one thread went
/// from 32.3G cycles and 29 MiB to 31.7G and 21 MiB. From 8 workers up the
/// per-worker bound is above the cache bound and nothing changes; a smaller
/// per-worker share there (2 MiB at 16 workers) cost more system time for the
/// extra, shorter reads.
fn cache_stripe_bytes() -> usize {
    let cache_bound = crate::host_cache::last_level_cache_bytes()
        .map_or(CACHE_STRIPE_FALLBACK_BYTES, |cache| {
            (cache / 3 * 2).clamp(CACHE_STRIPE_MIN_BYTES, CACHE_STRIPE_MAX_BYTES)
        });
    let worker_bound = configured_create_threads().saturating_mul(CACHE_STRIPE_PER_WORKER_BYTES);
    cache_bound.min(worker_bound)
}

/// `RARPAR_PAR2_CREATE_STRIPE_MIB`: a stripe working set in MiB that replaces
/// the caller's [`StripePolicy`], so either shape can be measured on any host
/// without a rebuild. `0` is [`StripePolicy::SinglePass`]; unset or unparsable
/// leaves the caller's policy in charge. Process-stable.
fn configured_stripe_override() -> Option<Option<usize>> {
    static CONFIGURED: std::sync::OnceLock<Option<Option<usize>>> = std::sync::OnceLock::new();
    *CONFIGURED.get_or_init(|| {
        let mib = std::env::var("RARPAR_PAR2_CREATE_STRIPE_MIB")
            .ok()?
            .trim()
            .parse::<usize>()
            .ok()?;
        Some((mib != 0).then(|| mib.saturating_mul(1024 * 1024)))
    })
}

/// The stripe working-set cap for `policy`, or `None` for no cap beyond the
/// memory budget. Resolved once per plan, and by the same function for the
/// encoder, [`estimate_forward_memory`] and [`forward_feed_shape`], so a plan
/// and the pass it admits always agree.
fn stripe_cap_bytes(policy: StripePolicy) -> Option<usize> {
    match configured_stripe_override() {
        Some(configured) => configured,
        None => match policy {
            StripePolicy::CacheSized => Some(cache_stripe_bytes()),
            StripePolicy::SinglePass => None,
        },
    }
}

/// One stripe divided by byte range: `count` columns of `len` bytes (the last
/// may be shorter), each holding every output row `stride` bytes apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ColumnPlan {
    len: usize,
    stride: usize,
    count: usize,
}

impl ColumnPlan {
    /// The column shape for a stripe of `aligned_len` bytes, or `None` when
    /// the stripe is not divided: one worker, a kernel that takes the stripe
    /// whole, or a stripe of a single tile.
    ///
    /// Columns start on the kernel's own tile grid, so the tiles a column
    /// worker walks are exactly the tiles the undivided loop walks.
    fn for_stripe(contract: KernelContract, aligned_len: usize) -> Option<Self> {
        let workers = configured_create_threads();
        if contract.packed_rounds {
            // The reference hands each worker an equal run of whole chunk
            // rounds, every output row of them (`run_kernel` in
            // `controller_cpu.cpp`); a column here is that run.
            if workers <= 1 {
                return None;
            }
            let round = pass_round_len(contract, aligned_len, contract.stride);
            let len = aligned_len
                .div_ceil(round)
                .div_ceil(workers)
                .checked_mul(round)?;
            let count = aligned_len.div_ceil(len.max(1));
            return (count > 1).then(|| Self {
                len,
                stride: len + stripe_skew_bytes(len),
                count,
            });
        }
        let tile = contract.tile_bytes;
        if workers <= 1
            || tile == UNTILED
            || tile == 0
            || !tile.is_multiple_of(contract.stride)
            || !tile.is_multiple_of(64)
        {
            return None;
        }
        let len = aligned_len
            .div_ceil(workers)
            .div_ceil(tile)
            .checked_mul(tile)?;
        let count = aligned_len.div_ceil(len.max(1));
        (count > 1).then(|| Self {
            len,
            stride: len + stripe_skew_bytes(len),
            count,
        })
    }
}

struct BufferPlan {
    chunk_len: usize,
    /// The stride-aligned stripe length the buffers are sized for. A
    /// round-major pass cuts every stripe into this length's chunk rounds;
    /// other runtime uses derive their own from `chunk_len`.
    aligned_chunk_len: usize,
    /// Distance between consecutive output rows in the output buffer:
    /// `aligned_chunk_len` plus the stripe skew (see [`SKEW_PERIOD_BYTES`]).
    /// Every row still holds exactly `aligned_chunk_len` payload bytes.
    row_stride: usize,
    /// Set when the stripe is divided by byte range rather than into row
    /// bands: the output buffer then holds `count` columns, each with every
    /// row `row_stride` (the column's stride) apart.
    columns: Option<ColumnPlan>,
    /// The stripe length the input grouping and ring depth were chosen for:
    /// the encoder and the factor workspace build their shape from it, so the
    /// pass allocates what the plan admitted.
    shape_len: usize,
    staging_bytes: usize,
    output_bytes: usize,
    /// One staged source group, held once (the producer is a single thread).
    transfer_bytes: usize,
    data_bytes: usize,
    memory_bytes: usize,
    // Read only by the x86 accumulate path; other arches plan it but never
    // consume it.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    jit_build_limit_bytes: usize,
    /// The JIT workspace reservation this plan was admitted with.
    jit_workspace_bytes: usize,
}

impl BufferPlan {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new_with_reserved(
        slice_size: usize,
        output_count: usize,
        contract: KernelContract,
        memory_limit: usize,
        factor_workspace_bytes: usize,
        jit_workspace_bytes: usize,
        jit_build_limit_bytes: usize,
        stripe_cap: Option<usize>,
    ) -> Result<Self> {
        Self::new_shaped(
            slice_size,
            slice_size,
            output_count,
            contract,
            memory_limit,
            factor_workspace_bytes,
            jit_workspace_bytes,
            jit_build_limit_bytes,
            stripe_cap,
        )
    }

    /// `contract` must be the one [`KernelContract::for_kernel`] builds for
    /// `shape_len`, which also sets the ring depth.
    #[allow(clippy::too_many_arguments)]
    fn new_shaped(
        slice_size: usize,
        shape_len: usize,
        output_count: usize,
        contract: KernelContract,
        memory_limit: usize,
        factor_workspace_bytes: usize,
        jit_workspace_bytes: usize,
        jit_build_limit_bytes: usize,
        stripe_cap: Option<usize>,
    ) -> Result<Self> {
        if memory_limit == 0 {
            return Err(resource_limit("forward memory limit is zero"));
        }
        let reserved_bytes = checked_add(
            factor_workspace_bytes,
            jit_workspace_bytes,
            "forward persistent memory accounting overflow",
        )?;
        let stripe_memory_limit = memory_limit.checked_sub(reserved_bytes).ok_or_else(|| {
            resource_limit(format!(
                "forward persistent allocations need {reserved_bytes} bytes, limit is {memory_limit}"
            ))
        })?;
        // A tighter caller budget always wins, and the cap never rejects a
        // shape that budget admits: at the chunk floor the loop below stops
        // honouring the cap and plans against the budget alone.
        let chosen_stripe_limit = match stripe_cap {
            Some(cap) => stripe_memory_limit.min(cap),
            None => stripe_memory_limit,
        };
        let capped = chosen_stripe_limit < stripe_memory_limit;
        let chunk_floor = if capped {
            let floor = capped_chunk_floor_bytes(jit_workspace_bytes);
            round_up(floor, contract.stride)?
        } else {
            2
        };
        // A full slice need not be SIMD-aligned. The staging and output arenas
        // already account for padding; only the logical bytes go to the sink.
        let mut chunk_len = slice_size.max(2);

        loop {
            let aligned_chunk_len = round_up(chunk_len.min(slice_size), contract.stride)?;
            // Staging is sized for the skewed lane stride whatever the family:
            // the packed XOR-JIT family lays its lanes exactly `aligned_len`
            // apart and simply leaves the tail unused, which keeps one plan
            // shape per stripe length instead of one per family.
            let skew = stripe_skew_bytes(aligned_chunk_len);
            let lane_alloc = checked_add(aligned_chunk_len, skew, "staging lane overflow")?;
            // The uncapped plan divides its stripe by byte range, and so does
            // a cache-sized stripe of a family that asks for it
            // ([`KernelContract::stripe_columns`]) when the stripe holds at
            // least one whole tile per worker: with fewer, byte-range columns
            // would leave workers idle that row bands keep busy. Elsewhere a
            // cache-sized stripe is already the whole working set.
            let columns = if stripe_cap.is_none()
                || (contract.stripe_columns
                    && aligned_chunk_len / contract.tile_bytes.max(1)
                        >= configured_create_threads())
            {
                ColumnPlan::for_stripe(contract, aligned_chunk_len)
            } else {
                None
            };
            let row_stride = columns.map_or(lane_alloc, |columns| columns.stride);
            let staging_bytes = checked_mul(
                contract.input_grouping,
                lane_alloc,
                "staging allocation overflow",
            )?;
            let output_bytes = checked_mul(
                checked_mul(output_count, row_stride, "output allocation overflow")?,
                columns.map_or(1, |columns| columns.count),
                "output allocation overflow",
            )?;
            let aligned_allocation_bytes = checked_mul(
                aligned_chunk_len.div_ceil(64),
                64,
                "aligned buffer allocation overflow",
            )?;
            let skewed_allocation_bytes = checked_add(
                aligned_allocation_bytes,
                skew,
                "aligned buffer allocation overflow",
            )?;
            // One transfer buffer per ring slot, each holding a whole input
            // batch of raw source bytes: the producer fills one while the
            // source hasher still holds the ones behind it. A producer that
            // stages in lane runs holds one run instead (see
            // [`stages_in_lane_runs`]).
            let areas = staging_areas_for(contract, shape_len);
            let (transfer_lanes, transfer_count) = transfer_shape(contract, areas);
            let transfer_bytes = checked_mul(
                transfer_lanes,
                aligned_allocation_bytes,
                "transfer allocation overflow",
            )?;
            let data_bytes = checked_add(
                checked_mul(
                    areas,
                    checked_mul(
                        contract.input_grouping,
                        skewed_allocation_bytes,
                        "staging allocation overflow",
                    )?,
                    "staging allocation overflow",
                )?,
                checked_add(
                    match columns {
                        Some(_) => output_bytes,
                        None => checked_mul(
                            output_count,
                            skewed_allocation_bytes,
                            "output allocation overflow",
                        )?,
                    },
                    checked_mul(
                        transfer_count,
                        transfer_bytes,
                        "transfer allocation overflow",
                    )?,
                    "forward buffer allocation overflow",
                )?,
                "forward buffer allocation overflow",
            )?;
            let limit = if aligned_chunk_len <= chunk_floor {
                stripe_memory_limit
            } else {
                chosen_stripe_limit
            };
            if data_bytes <= limit {
                return Ok(Self {
                    chunk_len: chunk_len.min(slice_size),
                    aligned_chunk_len,
                    row_stride,
                    columns,
                    shape_len,
                    staging_bytes,
                    output_bytes,
                    transfer_bytes,
                    data_bytes,
                    memory_bytes: reserved_bytes + data_bytes,
                    jit_build_limit_bytes,
                    jit_workspace_bytes,
                });
            }
            if chunk_len <= 2 {
                return Err(resource_limit(format!(
                    "forward persistent allocations and stripe buffers need {} bytes, limit is {memory_limit}",
                    reserved_bytes + data_bytes
                )));
            }
            if slice_size < contract.stride {
                chunk_len = 2;
                continue;
            }
            let bytes_per_aligned_byte = data_bytes / aligned_chunk_len;
            let max_aligned_len =
                (limit / bytes_per_aligned_byte) / contract.stride * contract.stride;
            let smaller_chunk_len = aligned_chunk_len.saturating_sub(contract.stride).max(2);
            let lower = if aligned_chunk_len > chunk_floor {
                chunk_floor
            } else {
                2
            };
            chunk_len = max_aligned_len.max(lower).min(smaller_chunk_len);
        }
    }
}

fn select_kernel_for_memory(
    slice_size: usize,
    output_count: usize,
    source_count: usize,
    memory_limit: usize,
    explicit_memory_limit: bool,
    requested: ForwardKernel,
    stripe: StripePolicy,
) -> Result<(ResolvedKernel, BufferPlan)> {
    let stripe_cap = stripe_cap_bytes(stripe);
    let plan = |limit| {
        select_kernel_with_stripe_cap(
            slice_size,
            output_count,
            source_count,
            limit,
            requested,
            runtime_kernel_capabilities(),
            stripe_cap,
        )
    };
    if !explicit_memory_limit
        && slice_size.saturating_mul(output_count) > DEFAULT_TRANSFORM_BUDGET_BYTES
        && transform::prefer_parallel_dense(slice_size, source_count, output_count)
    {
        // Spend the extra memory only when whole slices fit: one pass can
        // compute both source and file hashes as it feeds the recovery rows.
        let candidate = plan(memory_limit.min(384 * 1024 * 1024))?;
        if candidate.1.chunk_len == slice_size {
            return Ok(candidate);
        }
        return plan(memory_limit.min(128 * 1024 * 1024));
    }
    if !explicit_memory_limit && slice_size >= LARGE_SLICE_BYTES {
        // A few extra MiB can avoid a second input pass and retain fused MD5.
        let candidate = plan(memory_limit.min(LARGE_SLICE_BUFFER_LIMIT + SINGLE_PASS_HEADROOM))?;
        if candidate.1.chunk_len == slice_size
            || candidate.1.memory_bytes <= LARGE_SLICE_BUFFER_LIMIT
        {
            return Ok(candidate);
        }
        return plan(memory_limit.min(LARGE_SLICE_BUFFER_LIMIT));
    }
    plan(memory_limit)
}

/// A stripe cap that never binds: the plan takes the largest chunk the memory
/// budget allows and keeps row bands, the shape the plan tests reason about.
#[cfg(test)]
const ROW_BANDS: Option<usize> = Some(usize::MAX);

#[cfg(test)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn select_kernel_for_memory_with_capabilities(
    slice_size: usize,
    output_count: usize,
    source_count: usize,
    memory_limit: usize,
    requested: ForwardKernel,
    capabilities: KernelCapabilities,
) -> Result<(ResolvedKernel, BufferPlan)> {
    select_kernel_with_stripe_cap(
        slice_size,
        output_count,
        source_count,
        memory_limit,
        requested,
        capabilities,
        ROW_BANDS,
    )
}

fn select_kernel_with_stripe_cap(
    slice_size: usize,
    output_count: usize,
    source_count: usize,
    memory_limit: usize,
    requested: ForwardKernel,
    capabilities: KernelCapabilities,
    stripe_cap: Option<usize>,
) -> Result<(ResolvedKernel, BufferPlan)> {
    let requested = match configured_kernel_override()? {
        Some(forced) => forced,
        None => requested,
    };
    let candidates = match requested {
        ForwardKernel::Auto => auto_kernel_candidates(capabilities),
        requested => vec![resolve_kernel_with_capabilities(requested, capabilities)?],
    };
    let mut last_error = None;
    for kernel in candidates {
        let plan = |shape_len, stripe_cap: Option<usize>| -> Result<BufferPlan> {
            let contract = KernelContract::for_kernel(kernel, shape_len);
            let factor_bytes = factor_workspace_bytes(kernel, source_count, shape_len)?;
            // One active multi-row batch per band, recycled between input
            // batches: admission reserves one band-sized arena per band, and
            // the build limit is the largest band's arena bound.
            let (jit_bytes, jit_arena_bytes) =
                jit_workspace_bytes(kernel, output_count, stripe_cap.is_none())?;
            BufferPlan::new_shaped(
                slice_size,
                shape_len,
                output_count,
                contract,
                memory_limit,
                factor_bytes,
                jit_bytes,
                jit_arena_bytes,
                stripe_cap,
            )
        };
        // The narrow large-slice shape is planned first; when the stripe it
        // admits is shorter than a large slice, the stripe is replanned with
        // the family grouping and ring depth, which can only shorten it.
        let shaped = |stripe_cap: Option<usize>| {
            plan(slice_size, stripe_cap).map(|narrow| {
                if slice_size < LARGE_SLICE_BYTES || narrow.chunk_len >= LARGE_SLICE_BYTES {
                    narrow
                } else {
                    plan(narrow.chunk_len, stripe_cap).unwrap_or(narrow)
                }
            })
        };
        // The round-major packed family plans against the memory budget
        // alone, as the reference does (`CalculateProcessBlockSize`): whole
        // slices when every output row fits at full size, so each source byte
        // is read once, in file order, and hashed on the way; otherwise the
        // longest piece of every slice the budget holds, one pass per piece,
        // each reading that piece of every slice in one read. The cache-sized
        // stripe stays the fallback for a budget that holds no piece at all.
        //
        // Pieces cost the JIT its advantage: every piece reads every slice
        // again beside a separate hashing read, and the code built per input
        // batch is spent on a shorter run. So when the automatic choice can
        // fall back to the folded shuffle, a budget that does not hold whole
        // slices takes the shuffle's cache-sized stripes instead, which read
        // the sources twice in a fraction of the memory. Without the shuffle
        // (or under an explicit kernel request) the JIT keeps its pieces.
        let planned = if stripe_cap.is_some()
            && configured_stripe_override().is_none()
            && KernelContract::for_kernel(kernel, slice_size).packed_rounds
        {
            let shuffle_follows = requested == ForwardKernel::Auto && capabilities.folded;
            match shaped(None) {
                Ok(whole) if whole.chunk_len == slice_size => Ok(whole),
                _ if shuffle_follows => {
                    last_error = Some(resource_limit(
                        "the packed XOR-JIT needs whole slices within the memory limit",
                    ));
                    continue;
                }
                pieces => pieces.or_else(|_| shaped(stripe_cap)),
            }
        } else {
            shaped(stripe_cap)
        };
        match planned {
            Ok(buffers) => return Ok((kernel, buffers)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| resource_limit("no forward arithmetic kernel is available")))
}

fn auto_kernel_candidates(capabilities: KernelCapabilities) -> Vec<ResolvedKernel> {
    let mut kernels = Vec::with_capacity(4);
    let preferred = resolve_kernel_with_capabilities(ForwardKernel::Auto, capabilities)
        .expect("automatic forward kernel selection cannot fail");
    kernels.push(preferred);
    #[cfg(target_arch = "x86_64")]
    if (capabilities.avx2_jit || capabilities.sse2_jit) && preferred != ResolvedKernel::XorJitAvx2 {
        kernels.push(ResolvedKernel::XorJitAvx2);
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if capabilities.folded && preferred != ResolvedKernel::Folded {
        kernels.push(ResolvedKernel::Folded);
    }
    let simd = resolve_kernel_with_capabilities(ForwardKernel::Simd, capabilities)
        .expect("direct grouped SIMD selection cannot fail");
    if preferred != simd {
        kernels.push(simd);
    }
    let portable = resolve_kernel_with_capabilities(ForwardKernel::Portable, capabilities)
        .expect("portable selection cannot fail");
    if preferred != portable {
        kernels.push(portable);
    }
    kernels
}

struct FactorSource {
    /// PAR2 input-slice constants, one per source block. Every entry is an
    /// antilog value and therefore nonzero, which is what lets
    /// [`RowFactors::fill_row`] use the log form of `gf::pow` unconditionally.
    constants: Vec<u16>,
}

impl FactorSource {
    fn new(source_count: usize) -> Self {
        Self {
            constants: gf::input_slice_constants(source_count),
        }
    }

    /// Bind one input group's constants for a whole band of output rows.
    ///
    /// The discrete logs are the only part of `base^exponent` that depends on
    /// the source rather than the output row, so taking them once per (band,
    /// input group) removes `live_inputs` lookups into the 128 KiB log table
    /// from every output row — table traffic that also evicts the streaming
    /// kernel's working set.
    fn row_factors(&self, source_start: usize, live_inputs: usize) -> RowFactors {
        let mut logs = [0u16; MAX_INPUT_GROUPING];
        for (lane, log) in logs[..live_inputs].iter_mut().enumerate() {
            let constant = self.constants[source_start + lane];
            debug_assert_ne!(constant, 0, "input slice constants are never zero");
            *log = gf::log(constant);
        }
        RowFactors { logs, live_inputs }
    }
}

/// One input group's per-source discrete logs, reused across a band's rows.
struct RowFactors {
    logs: [u16; MAX_INPUT_GROUPING],
    live_inputs: usize,
}

impl RowFactors {
    fn fill_row(&self, exponent: RecoveryExponent, row: &mut [u16; MAX_INPUT_GROUPING]) {
        row.fill(0);
        for (factor, &log) in row[..self.live_inputs]
            .iter_mut()
            .zip(self.logs[..self.live_inputs].iter())
        {
            *factor = gf::pow_from_log(log, exponent);
        }
    }
}

/// How one forward pass will read its sources: how many times it walks each
/// slice, and whether the walks are transform bands (every slice's band
/// resident at once) or dense stripes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForwardFeedShape {
    pub(crate) passes: usize,
    pub(crate) transform: bool,
}

/// The feed one forward pass will take under the same budget the pass itself
/// resolves.
///
/// Creation asks this to decide where the whole-file digests come from: a
/// transform serves its first band from the file-parallel hashing sweep; a
/// one-stripe dense pass can drive a fused hasher, while other dense feeds
/// hash in a file-order read beside the pass. Funnels
/// through `select_kernel_for_memory` exactly as `estimate_forward_memory`
/// does, so the answer is the shape the pass will actually take.
#[allow(clippy::too_many_arguments)]
pub(crate) fn forward_feed_shape(
    slice_size: u64,
    source_count: usize,
    exponents: &[RecoveryExponent],
    memory_limit: usize,
    explicit_memory_limit: bool,
    requested_kernel: ForwardKernel,
    stripe: StripePolicy,
    transform_policy: TransformPolicy,
) -> Result<ForwardFeedShape> {
    let output_count = exponents.len();
    if output_count == 0 {
        return Ok(ForwardFeedShape {
            passes: 0,
            transform: false,
        });
    }
    let slice_size = usize::try_from(slice_size)
        .map_err(|_| resource_limit("slice size exceeds addressable memory"))?;
    let (_, buffers) = select_kernel_for_memory(
        slice_size,
        output_count,
        source_count,
        memory_limit,
        explicit_memory_limit,
        requested_kernel,
        stripe,
    )?;
    // The arm that will run is the one whose pass count decides whether the
    // feed is in file order, so the transform's admission is resolved with the
    // same inputs the pass itself will use.
    if let Some(arm) = admit_transform(
        slice_size,
        source_count,
        exponents,
        memory_limit,
        explicit_memory_limit,
        transform_policy,
    ) {
        return Ok(ForwardFeedShape {
            passes: arm.shape().passes,
            transform: true,
        });
    }
    Ok(ForwardFeedShape {
        passes: slice_size.div_ceil(buffers.chunk_len),
        transform: false,
    })
}

/// The feed creation takes, and how the file-order hashing read beside it is
/// staged when the feed cannot hash the sources itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlannedFeed {
    pub(crate) shape: ForwardFeedShape,
    /// The hashing read beside a dense pass that walks each slice more than
    /// once; its windows come out of the encoder's memory limit.
    pub(crate) beside: Option<super::source::HashReads>,
}

/// [`forward_feed_shape`] for creation, with the memory limit covering the
/// hashing read that runs beside a multi-pass dense encode: the read's
/// windows are taken out of the limit and the encoder plans within the rest
/// (see [`plan_beside_hash`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_creation_feed(
    slice_size: u64,
    source_count: usize,
    exponents: &[RecoveryExponent],
    input_count: usize,
    memory_limit: usize,
    explicit_memory_limit: bool,
    requested_kernel: ForwardKernel,
    stripe: StripePolicy,
    transform_policy: TransformPolicy,
) -> Result<PlannedFeed> {
    let shape = forward_feed_shape(
        slice_size,
        source_count,
        exponents,
        memory_limit,
        explicit_memory_limit,
        requested_kernel,
        stripe,
        transform_policy,
    )?;
    if shape.transform || shape.passes <= 1 {
        return Ok(PlannedFeed {
            shape,
            beside: None,
        });
    }
    let slice_size = usize::try_from(slice_size)
        .map_err(|_| resource_limit("slice size exceeds addressable memory"))?;
    match plan_beside_hash(
        slice_size,
        source_count,
        exponents.len(),
        input_count,
        memory_limit,
        explicit_memory_limit,
        requested_kernel,
        stripe,
    )? {
        Some((reads, _, buffers)) => Ok(PlannedFeed {
            shape: ForwardFeedShape {
                passes: slice_size.div_ceil(buffers.chunk_len),
                transform: false,
            },
            beside: Some(reads),
        }),
        None => Ok(PlannedFeed {
            shape,
            beside: None,
        }),
    }
}

/// The dense plan when the hashing read runs beside it. Return `None` when
/// threads are unavailable or whole slices fit and the pass hashes them.
///
/// The read's windows come out of the memory limit and the encoder plans
/// within the rest. The windows take the first shape of
/// [`super::source::beside_hash_ladder`] that leaves the encoder a plan, so
/// they shrink, down to one 64 KiB streaming window, before the encoder is
/// refused; when even that leaves no plan the limit is refused as the
/// encoder's own plan would be.
#[allow(clippy::too_many_arguments)]
fn plan_beside_hash(
    slice_size: usize,
    source_count: usize,
    output_count: usize,
    input_count: usize,
    memory_limit: usize,
    explicit_memory_limit: bool,
    requested_kernel: ForwardKernel,
    stripe: StripePolicy,
) -> Result<Option<(super::source::HashReads, ResolvedKernel, BufferPlan)>> {
    // A striped pass needs an ordered hash scan. On threadless Wasm let
    // encode_set run it first, without reserving a second reader's buffers.
    if !reedsolomon_rs::threading::parallel_enabled() {
        return Ok(None);
    }
    let plan = |limit| {
        select_kernel_for_memory(
            slice_size,
            output_count,
            source_count,
            limit,
            explicit_memory_limit,
            requested_kernel,
            stripe,
        )
    };
    if plan(memory_limit)?.1.chunk_len >= slice_size {
        return Ok(None);
    }
    let mut last_error = None;
    for reads in super::source::beside_hash_ladder(input_count, slice_size) {
        let Some(rest) = memory_limit
            .checked_sub(reads.window_bytes())
            .filter(|&rest| rest > 0)
        else {
            continue;
        };
        match plan(rest) {
            Ok((kernel, buffers)) => return Ok(Some((reads, kernel, buffers))),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        resource_limit("the memory limit cannot hold the hashing read beside the encode")
    }))
}

/// The one place the transform arm's admission is resolved, for the pass and
/// for the planning question that must agree with it.
///
/// The transform has its own bounded budget. A caller's lower limit still wins;
/// the create plan reports the larger of the transform and dense fallback peaks.
const DEFAULT_TRANSFORM_BUDGET_BYTES: usize = 192 * 1024 * 1024;

fn transform_budget(memory_limit: usize, explicit_memory_limit: bool) -> usize {
    if explicit_memory_limit {
        memory_limit
    } else {
        memory_limit.min(DEFAULT_TRANSFORM_BUDGET_BYTES)
    }
}

fn admit_transform(
    slice_size: usize,
    source_count: usize,
    exponents: &[RecoveryExponent],
    memory_limit: usize,
    explicit_memory_limit: bool,
    policy: TransformPolicy,
) -> Option<transform::TransformArm> {
    let budget = transform_budget(memory_limit, explicit_memory_limit);
    #[cfg(test)]
    let budget = transform::test_probe::budget_override().unwrap_or(budget);
    transform::admit(slice_size, source_count, exponents, budget, policy)
}

/// The forward pass's memory when its sources can be read only once: whole
/// slices, encoded and hashed from one read. Refused when a slice does not
/// fit `memory_limit` whole beside every recovery row.
pub(crate) fn estimate_one_read_memory(
    slice_size: u64,
    source_count: usize,
    output_count: usize,
    memory_limit: usize,
    explicit_memory_limit: bool,
    requested_kernel: ForwardKernel,
) -> Result<ForwardMemoryEstimate> {
    if output_count == 0 {
        return Ok(ForwardMemoryEstimate {
            factor_workspace_bytes: 0,
            jit_workspace_bytes: 0,
            stripe_buffer_bytes: 0,
            processing_peak_bytes: 0,
        });
    }
    let slice_size = usize::try_from(slice_size)
        .map_err(|_| resource_limit("slice size exceeds addressable memory"))?;
    let (kernel, buffers) = select_kernel_for_memory(
        slice_size,
        output_count,
        source_count,
        memory_limit,
        explicit_memory_limit,
        requested_kernel,
        StripePolicy::SinglePass,
    )?;
    if buffers.chunk_len < slice_size {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!(
                "a forward source is read once, and {output_count} recovery blocks of \
                 {slice_size} bytes do not fit one pass within {memory_limit} bytes"
            ),
        });
    }
    Ok(ForwardMemoryEstimate {
        factor_workspace_bytes: factor_workspace_bytes(kernel, source_count, buffers.shape_len)?,
        jit_workspace_bytes: buffers.jit_workspace_bytes,
        stripe_buffer_bytes: buffers.data_bytes,
        processing_peak_bytes: buffers.memory_bytes,
    })
}

/// The forward pass's memory under `memory_limit`. A dense pass that walks
/// each slice more than once counts the hashing read beside it (see
/// [`plan_beside_hash`]) and plans its stripes within what that read leaves.
#[allow(clippy::too_many_arguments)]
pub(crate) fn estimate_forward_memory(
    slice_size: u64,
    source_count: usize,
    exponents: &[RecoveryExponent],
    input_count: usize,
    memory_limit: usize,
    explicit_memory_limit: bool,
    requested_kernel: ForwardKernel,
    stripe: StripePolicy,
) -> Result<ForwardMemoryEstimate> {
    let output_count = exponents.len();
    if output_count == 0 {
        return Ok(ForwardMemoryEstimate {
            factor_workspace_bytes: 0,
            jit_workspace_bytes: 0,
            stripe_buffer_bytes: 0,
            processing_peak_bytes: 0,
        });
    }
    let slice_size = usize::try_from(slice_size)
        .map_err(|_| resource_limit("slice size exceeds addressable memory"))?;
    // The hashing read runs beside the dense pass only; a pass the transform
    // takes hashes in its first band (see `plan_creation_feed`).
    let transform_runs = admit_transform(
        slice_size,
        source_count,
        exponents,
        memory_limit,
        explicit_memory_limit,
        transform::policy_from_env(),
    )
    .is_some();
    let beside = if transform_runs {
        None
    } else {
        plan_beside_hash(
            slice_size,
            source_count,
            output_count,
            input_count,
            memory_limit,
            explicit_memory_limit,
            requested_kernel,
            stripe,
        )?
    };
    let (kernel, buffers, beside_bytes) = match beside {
        Some((reads, kernel, buffers)) => (kernel, buffers, reads.window_bytes()),
        None => {
            let (kernel, buffers) = select_kernel_for_memory(
                slice_size,
                output_count,
                source_count,
                memory_limit,
                explicit_memory_limit,
                requested_kernel,
                stripe,
            )?;
            (kernel, buffers, 0)
        }
    };
    let factor_workspace_bytes = factor_workspace_bytes(kernel, source_count, buffers.shape_len)?;
    let jit_workspace_bytes = buffers.jit_workspace_bytes;
    let transform_peak = admit_transform(
        slice_size,
        source_count,
        exponents,
        memory_limit,
        explicit_memory_limit,
        TransformPolicy::Force,
    )
    .map_or(0, |arm| {
        arm.estimated_peak_bytes(transform_budget(memory_limit, explicit_memory_limit))
    });
    Ok(ForwardMemoryEstimate {
        factor_workspace_bytes,
        jit_workspace_bytes,
        stripe_buffer_bytes: buffers.data_bytes,
        processing_peak_bytes: (buffers.memory_bytes + beside_bytes).max(transform_peak),
    })
}

#[repr(align(64))]
#[derive(Clone, Copy)]
struct AlignedCell(pub [u8; 64]);

impl AlignedCell {
    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }
}

pub(super) struct AlignedBuffer {
    cells: Vec<AlignedCell>,
    len: usize,
}

impl AlignedBuffer {
    pub(super) fn new(len: usize) -> Self {
        #[cfg(test)]
        aligned_buffer_probe::allocated(len.div_ceil(64) * 64);
        #[cfg(test)]
        phase_probe::allocated(len.div_ceil(64) * 64);
        Self {
            cells: vec![AlignedCell([0; 64]); len.div_ceil(64)],
            len,
        }
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        let ptr = self
            .cells
            .first()
            .map_or_else(|| self.cells.as_ptr().cast::<u8>(), AlignedCell::as_ptr);
        unsafe { std::slice::from_raw_parts(ptr, self.len) }
    }

    pub(super) fn as_bytes_mut(&mut self) -> &mut [u8] {
        let ptr = if self.cells.is_empty() {
            self.cells.as_mut_ptr().cast::<u8>()
        } else {
            self.cells[0].as_mut_ptr()
        };
        unsafe { std::slice::from_raw_parts_mut(ptr, self.len) }
    }
}

#[cfg(test)]
impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        aligned_buffer_probe::released(self.cells.len() * 64);
        phase_probe::released(self.cells.len() * 64);
    }
}

/// Test-only count of the [`AlignedBuffer`] bytes the current thread holds,
/// and their peak, so a test can hold a pass's allocations to its plan
/// without reading RSS. The encoder allocates every stripe buffer on the
/// calling thread before any worker starts.
#[cfg(test)]
pub(crate) mod aligned_buffer_probe {
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn allocated(bytes: usize) {
        LIVE.with(|live| {
            let now = live.get() + bytes;
            live.set(now);
            PEAK.with(|peak| peak.set(peak.get().max(now)));
        });
    }

    pub(super) fn released(bytes: usize) {
        LIVE.with(|live| live.set(live.get().saturating_sub(bytes)));
    }

    /// Run `body` and return its result with the peak bytes it held above
    /// what was live when it started.
    pub(crate) fn peak_during<T>(body: impl FnOnce() -> T) -> (T, usize) {
        let base = LIVE.with(Cell::get);
        PEAK.with(|peak| peak.set(base));
        let result = body();
        (result, PEAK.with(Cell::get) - base)
    }
}

/// Test-only process-wide count of the bytes a creation pass holds in
/// [`AlignedBuffer`]s and in the hashing read windows beside them, and their
/// peak. Unlike [`aligned_buffer_probe`] it sees every thread, so a test that
/// runs alone in its process can hold the whole create phase to its plan.
#[cfg(test)]
pub(crate) mod phase_probe {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    static BUFFERS_LIVE: AtomicUsize = AtomicUsize::new(0);
    static BUFFERS_PEAK: AtomicUsize = AtomicUsize::new(0);
    static WINDOWS_LIVE: AtomicUsize = AtomicUsize::new(0);
    static WINDOWS_PEAK: AtomicUsize = AtomicUsize::new(0);

    fn count(live: &AtomicUsize, peak: &AtomicUsize, bytes: usize) {
        let now = live.fetch_add(bytes, Ordering::SeqCst) + bytes;
        peak.fetch_max(now, Ordering::SeqCst);
    }

    pub(crate) fn allocated(bytes: usize) {
        count(&BUFFERS_LIVE, &BUFFERS_PEAK, bytes);
        count(&LIVE, &PEAK, bytes);
    }

    pub(crate) fn released(bytes: usize) {
        BUFFERS_LIVE.fetch_sub(bytes, Ordering::SeqCst);
        LIVE.fetch_sub(bytes, Ordering::SeqCst);
    }

    /// A hashing read window, counted while it lives.
    pub(crate) struct Held(usize);

    impl Held {
        pub(crate) fn new(bytes: usize) -> Self {
            count(&WINDOWS_LIVE, &WINDOWS_PEAK, bytes);
            count(&LIVE, &PEAK, bytes);
            Self(bytes)
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            WINDOWS_LIVE.fetch_sub(self.0, Ordering::SeqCst);
            LIVE.fetch_sub(self.0, Ordering::SeqCst);
        }
    }

    /// The peak bytes `body` held, on any thread, above what was live when it
    /// started: together, and for each kind alone. The two kinds live on
    /// different threads, so their own peaks need not coincide.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Peaks {
        pub(crate) total: usize,
        pub(crate) buffers: usize,
        pub(crate) windows: usize,
    }

    /// Run `body` and return its result with the peaks it reached.
    pub(crate) fn peak_during<T>(body: impl FnOnce() -> T) -> (T, Peaks) {
        let base = LIVE.load(Ordering::SeqCst);
        let buffers = BUFFERS_LIVE.load(Ordering::SeqCst);
        let windows = WINDOWS_LIVE.load(Ordering::SeqCst);
        PEAK.store(base, Ordering::SeqCst);
        BUFFERS_PEAK.store(buffers, Ordering::SeqCst);
        WINDOWS_PEAK.store(windows, Ordering::SeqCst);
        let result = body();
        let peaks = Peaks {
            total: PEAK.load(Ordering::SeqCst) - base,
            buffers: BUFFERS_PEAK.load(Ordering::SeqCst) - buffers,
            windows: WINDOWS_PEAK.load(Ordering::SeqCst) - windows,
        };
        (result, peaks)
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_staging<P: ForwardSourceProvider + ?Sized>(
    kernel: ResolvedKernel,
    staging: &mut AlignedBuffer,
    transfer: &mut AlignedBuffer,
    provider: &mut P,
    source_start: usize,
    stripe_offset: usize,
    actual_len: usize,
    aligned_len: usize,
    contract: KernelContract,
    slice_lens: &mut [usize; MAX_INPUT_GROUPING],
) -> Result<()> {
    fill_staging_lanes(
        kernel,
        staging,
        transfer,
        provider,
        source_start,
        stripe_offset,
        actual_len,
        aligned_len,
        contract,
        slice_lens,
        0..contract.input_grouping,
    )
}

/// Stage the batch lanes in `lanes` (a run starting the batch clears and
/// resets what the whole batch needs). Lane `l` is read into transfer slot
/// `l - lanes.start`, so the transfer buffer need hold only the run.
#[allow(clippy::too_many_arguments)]
fn fill_staging_lanes<P: ForwardSourceProvider + ?Sized>(
    kernel: ResolvedKernel,
    staging: &mut AlignedBuffer,
    transfer: &mut AlignedBuffer,
    provider: &mut P,
    source_start: usize,
    stripe_offset: usize,
    actual_len: usize,
    aligned_len: usize,
    contract: KernelContract,
    slice_lens: &mut [usize; MAX_INPUT_GROUPING],
    lanes: std::ops::Range<usize>,
) -> Result<()> {
    let staging_bytes = staging.as_bytes_mut();
    // The transfer buffer holds the staged lanes in their raw, unconverted
    // form, one 64-byte-aligned slot per source, so they can be handed to the
    // source hasher after they are staged (for a whole batch, instead of being
    // hashed on this thread).
    // The staged layouts are no help to a hasher: the folded family scatters
    // six lanes into one interleaved stream and the packed family rewrites
    // every block, so only the transfer buffer still holds PAR2's own bytes.
    let slot_stride = transfer_slot_stride(aligned_len)?;
    let transfer_bytes = transfer.as_bytes_mut();
    if lanes.start >= lanes.end
        || lanes.end > contract.input_grouping
        || transfer_bytes.len() < lanes.len().saturating_mul(slot_stride)
    {
        return Err(resource_limit(
            "transfer buffer is shorter than the staged run of the batch",
        ));
    }
    let lane_stride = lane_stride(contract, aligned_len);
    let layout = StagingLayout::new(contract, aligned_len, lane_stride);
    // One check for the whole batch instead of a per-lane one: every offset
    // below is bounded by the layout's last byte.
    let layout_bytes = layout
        .total_bytes()
        .ok_or_else(|| resource_limit("staging lane offset overflow"))?;
    if staging_bytes.len() < layout_bytes {
        return Err(resource_limit(
            "staging buffer is shorter than the batch layout",
        ));
    }
    // Every lane below rewrites its whole share of the layout, so the staging
    // buffer needs no clearing first. That holds when the stripe is a whole
    // number of the kernel's blocks and, for the folded family, when the batch
    // is a whole number of fold groups; any other shape is cleared as before.
    let covered = match kernel {
        ResolvedKernel::Portable | ResolvedKernel::Simd => {
            layout.interleave == 1 || aligned_len.is_multiple_of(gf_simd::INPUT_BATCH_BLOCK_BYTES)
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ResolvedKernel::Folded => {
            aligned_len.is_multiple_of(gf_simd::SPLIT_BLOCK_BYTES)
                && contract
                    .input_grouping
                    .is_multiple_of(gf_simd::FOLDED_GROUP)
        }
        #[cfg(target_arch = "x86_64")]
        ResolvedKernel::XorJitAvx2 => aligned_len.is_multiple_of(packed_jit_width().block_bytes()),
    };
    if !covered && lanes.start == 0 {
        staging_bytes.fill(0);
    }
    let source_count = provider.source_count();
    if lanes.start == 0 {
        *slice_lens = [0; MAX_INPUT_GROUPING];
    }

    let first_lane = lanes.start;
    for (lane, slice_len) in slice_lens[lanes].iter_mut().enumerate() {
        let lane = first_lane + lane;
        let slot_start = (lane - first_lane) * slot_stride;
        let source_index = source_start + lane;
        if source_index < source_count {
            *slice_len = provider.read_source_chunk(
                source_index,
                stripe_offset,
                &mut transfer_bytes[slot_start..slot_start + actual_len],
            )?;
        }
        // Only the bytes the read did not supply need zeros: a short final
        // slice, the alignment tail, or a lane past the last source.
        let filled = (*slice_len).min(actual_len);
        transfer_bytes[slot_start + filled..slot_start + aligned_len].fill(0);

        match kernel {
            ResolvedKernel::Portable | ResolvedKernel::Simd => {
                if layout.interleave == 1 {
                    let start = layout.group_base(lane);
                    staging_bytes[start..start + aligned_len]
                        .copy_from_slice(&transfer_bytes[slot_start..slot_start + aligned_len]);
                } else {
                    // Block-interleaved: this lane takes every `width`-th block
                    // of its group's stream, so a kernel pass over the group
                    // reads one sequential run. The family's stride is the
                    // block, so the stripe is a whole number of them.
                    const BLOCK: usize = gf_simd::INPUT_BATCH_BLOCK_BYTES;
                    debug_assert_eq!(aligned_len % BLOCK, 0, "interleaved stripe must be blocked");
                    let group = lane / layout.interleave;
                    let step = layout.group_width(group) * BLOCK;
                    let mut start = layout.group_base(group) + (lane % layout.interleave) * BLOCK;
                    for block in transfer_bytes[slot_start..slot_start + aligned_len]
                        .as_chunks::<BLOCK>()
                        .0
                        .iter()
                    {
                        staging_bytes[start..start + BLOCK].copy_from_slice(block);
                        start += step;
                    }
                }
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            ResolvedKernel::Folded => {
                let fold_group = lane / gf_simd::FOLDED_GROUP;
                let group_lane = lane % gf_simd::FOLDED_GROUP;
                let group_start = fold_group
                    .checked_mul(gf_simd::FOLDED_GROUP)
                    .and_then(|value| value.checked_mul(lane_stride))
                    .ok_or_else(|| resource_limit("folded staging offset overflow"))?;
                gf_simd::split_encode_scatter(
                    &transfer_bytes[slot_start..slot_start + aligned_len],
                    &mut staging_bytes
                        [group_start..group_start + aligned_len * gf_simd::FOLDED_GROUP],
                    group_lane,
                );
            }
            #[cfg(target_arch = "x86_64")]
            ResolvedKernel::XorJitAvx2 => {
                let width = packed_jit_width();
                let block = width.block_bytes();
                debug_assert_eq!(aligned_len % block, 0);
                // `PackedRun` reads region `r` at `src + r * len`.
                debug_assert_eq!(lane_stride, aligned_len);
                let lane_start = lane
                    .checked_mul(lane_stride)
                    .ok_or_else(|| resource_limit("packed staging offset overflow"))?;
                if contract.packed_rounds {
                    // Round-major, as the reference's `prepare_packed`: round
                    // `k` holds every lane's bytes of that round back to back
                    // from `k * round_len * lanes`, so each round is one
                    // `PackedRun` over contiguous regions. Same total bytes as
                    // the lane-major layout.
                    let round_len = pass_round_len(contract, aligned_len, block);
                    for (round_start, round_bytes) in
                        packed_round_spans(ByteWindow::whole(aligned_len), aligned_len, round_len)
                    {
                        let region = round_start * contract.input_grouping + lane * round_bytes;
                        for offset in (0..round_bytes).step_by(block) {
                            let from = slot_start + round_start + offset;
                            unsafe {
                                width.prepare_block(
                                    &transfer_bytes[from..from + block],
                                    &mut staging_bytes[region + offset..region + offset + block],
                                );
                            }
                        }
                    }
                    continue;
                }
                for offset in (0..aligned_len).step_by(block) {
                    unsafe {
                        width.prepare_block(
                            &transfer_bytes[slot_start + offset..slot_start + offset + block],
                            &mut staging_bytes[lane_start + offset..lane_start + offset + block],
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Distance between consecutive raw source slots in the transfer buffer: the
/// stripe rounded up to a whole cache line, so every slot keeps the alignment
/// the buffer base has and the split-layout scatter reads an aligned source.
fn transfer_slot_stride(aligned_len: usize) -> Result<usize> {
    round_up(aligned_len, 64)
}

/// Hand one staged batch's raw slices to the observer, in runs the
/// multi-buffer digest kernel can lane.
fn observe_batch(
    observer: &mut dyn ForwardSourceObserver,
    bytes: &[u8],
    first_source_index: usize,
    live_inputs: usize,
    slot_stride: usize,
    slice_lens: &[usize; MAX_INPUT_GROUPING],
) -> Result<()> {
    let run_len = transfer_group_lanes().clamp(1, MAX_INPUT_GROUPING);
    let mut index = 0usize;
    while index < live_inputs {
        let run = run_len.min(live_inputs - index);
        let mut views: [&[u8]; MAX_INPUT_GROUPING] = [&[][..]; MAX_INPUT_GROUPING];
        for (slot, view) in views[..run].iter_mut().enumerate() {
            let start = (index + slot) * slot_stride;
            *view = &bytes[start..start + slice_lens[index + slot]];
        }
        observer.observe_slices(first_source_index + index, &views[..run])?;
        index += run;
    }
    Ok(())
}

/// Sources actually present in the batch that starts at `source_start`.
fn live_batch_inputs(source_count: usize, source_start: usize, contract: KernelContract) -> usize {
    source_count
        .saturating_sub(source_start)
        .min(contract.input_grouping)
}

#[allow(clippy::too_many_arguments)]
fn accumulate_batch(
    kernel: ResolvedKernel,
    output: &mut [u8],
    staging: &AlignedBuffer,
    factors: &FactorSource,
    exponents: &[RecoveryExponent],
    source_start: usize,
    live_inputs: usize,
    aligned_len: usize,
    output_stride: usize,
    contract: KernelContract,
    band_size: usize,
    #[cfg(target_arch = "x86_64")]
    jit_workspaces: &mut [reedsolomon_rs::xor_jit::packed::PackedJitWorkspace],
    #[cfg(target_arch = "x86_64")] jit_code_budget: usize,
) -> Result<()> {
    let output_count = exponents.len();
    // The chunked splits below are exact only over a whole-output slice, and
    // the workspace zip silently truncates if the caller's band shape ever
    // disagrees with the workspace count.
    debug_assert_eq!(output.len(), output_count * output_stride);
    #[cfg(target_arch = "x86_64")]
    debug_assert_eq!(
        jit_workspaces.len(),
        output_count.max(1).div_ceil(band_size)
    );
    if band_size >= output_count || output_count <= 1 {
        return accumulate_band(
            kernel,
            output,
            staging,
            factors,
            exponents,
            source_start,
            live_inputs,
            aligned_len,
            ByteWindow::whole(aligned_len),
            output_stride,
            contract,
            #[cfg(target_arch = "x86_64")]
            &mut jit_workspaces[0],
            #[cfg(target_arch = "x86_64")]
            jit_code_budget,
        );
    }

    // Contiguous exponent bands map to contiguous output-major byte ranges,
    // so the chunked splits below hand each call a disjoint destination. The
    // split is walked in order here; the parallel pass drives the same
    // per-band function from [`encode_stripe_banded`], which is why the two
    // cannot produce different bytes.
    let band_bytes = checked_mul(band_size, output_stride, "band byte range overflow")?;
    let bands = output
        .chunks_mut(band_bytes)
        .zip(exponents.chunks(band_size));
    #[cfg(target_arch = "x86_64")]
    let bands = bands.zip(jit_workspaces.iter_mut());
    for band in bands {
        #[cfg(target_arch = "x86_64")]
        let ((band_output, band_exponents), jit_workspace) = band;
        #[cfg(not(target_arch = "x86_64"))]
        let (band_output, band_exponents) = band;
        accumulate_band(
            kernel,
            band_output,
            staging,
            factors,
            band_exponents,
            source_start,
            live_inputs,
            aligned_len,
            ByteWindow::whole(aligned_len),
            output_stride,
            contract,
            #[cfg(target_arch = "x86_64")]
            jit_workspace,
            #[cfg(target_arch = "x86_64")]
            jit_code_budget,
        )?;
    }
    Ok(())
}

/// The part of a stripe one call accumulates: `len` bytes of every output row
/// starting `start` bytes into the stripe. `output` holds those bytes only, at
/// the start of each row; the staged sources are addressed by stripe offset.
#[derive(Clone, Copy)]
struct ByteWindow {
    start: usize,
    len: usize,
}

impl ByteWindow {
    fn whole(aligned_len: usize) -> Self {
        Self {
            start: 0,
            len: aligned_len,
        }
    }
}

/// Accumulate one input batch into `output`'s rows over `window`.
///
/// `aligned_len` is the stripe's length and fixes the staging layout; it is
/// the window's length only when the window is the whole stripe.
#[allow(clippy::too_many_arguments)]
fn accumulate_band(
    kernel: ResolvedKernel,
    output: &mut [u8],
    staging: &AlignedBuffer,
    factors: &FactorSource,
    exponents: &[RecoveryExponent],
    source_start: usize,
    live_inputs: usize,
    aligned_len: usize,
    window: ByteWindow,
    output_stride: usize,
    contract: KernelContract,
    #[cfg(target_arch = "x86_64")]
    jit_workspace: &mut reedsolomon_rs::xor_jit::packed::PackedJitWorkspace,
    #[cfg(target_arch = "x86_64")] jit_code_budget: usize,
) -> Result<()> {
    let staging_bytes = staging.as_bytes();
    // An empty batch has no coefficients to build and no sources to read; the
    // per-arm row assembly below indexes lane 0 unconditionally.
    if live_inputs == 0 {
        return Ok(());
    }
    #[cfg(test)]
    kernel_probe::record(public_kernel(kernel));
    let lane_stride = lane_stride(contract, aligned_len);
    let layout = StagingLayout::new(contract, aligned_len, lane_stride);
    let mut row = [0u16; MAX_INPUT_GROUPING];
    match kernel {
        ResolvedKernel::Portable => {
            let row_factors = factors.row_factors(source_start, live_inputs);
            let mut rows = [[0u16; MAX_INPUT_GROUPING]; COEFF_ROWS];
            for (chunk_index, chunk) in exponents.chunks(COEFF_ROWS).enumerate() {
                for (slot, &exponent) in rows.iter_mut().zip(chunk) {
                    row_factors.fill_row(exponent, slot);
                }
                let first_output = chunk_index * COEFF_ROWS;
                for (tile_at, tile_len) in stripe_tiles(window.len, contract.tile_bytes) {
                    let tile_start = window.start + tile_at;
                    for (offset, row) in rows[..chunk.len()].iter().enumerate() {
                        let dst_start = (first_output + offset) * output_stride + tile_at;
                        scalar_accumulate(
                            &mut output[dst_start..dst_start + tile_len],
                            &staging_bytes[tile_start..],
                            lane_stride,
                            row,
                            live_inputs,
                            tile_len,
                        );
                    }
                }
            }
        }
        ResolvedKernel::Simd => {
            // One allocation for the whole band: the factors differ per row but
            // the capacity does not, so each row chunk rebuilds contents.
            let mut prepared: Vec<gf_simd::PreparedInputFactor> =
                Vec::with_capacity(COEFF_ROWS * live_inputs);
            let row_factors = factors.row_factors(source_start, live_inputs);
            for (chunk_index, chunk) in exponents.chunks(COEFF_ROWS).enumerate() {
                prepared.clear();
                for &exponent in chunk {
                    row_factors.fill_row(exponent, &mut row);
                    prepared.extend(
                        row[..live_inputs]
                            .iter()
                            .map(|&factor| gf_simd::prepare_input_factor(factor)),
                    );
                }
                let first_output = chunk_index * COEFF_ROWS;
                for (tile_at, tile_len) in stripe_tiles(window.len, contract.tile_bytes) {
                    let tile_start = window.start + tile_at;
                    for offset in 0..chunk.len() {
                        let dst_start = (first_output + offset) * output_stride + tile_at;
                        let row_base = offset * live_inputs;
                        if layout.interleave == 1 {
                            // Stack-resident: `live_inputs <=
                            // MAX_INPUT_GROUPING`, so the descriptor list never
                            // needs the heap. Building it per row used to cost
                            // one allocate/free pair per (output row, input
                            // group) — 3.3M of them on the 4096×819 create
                            // shape.
                            let inputs: [PreparedFactorSrc<'_>; MAX_INPUT_GROUPING] =
                                std::array::from_fn(|lane| {
                                    let clamped = lane.min(live_inputs - 1);
                                    let source_start_bytes =
                                        layout.group_base(clamped) + tile_start;
                                    PreparedFactorSrc {
                                        prepared: &prepared[row_base + clamped],
                                        src: &staging_bytes
                                            [source_start_bytes..source_start_bytes + tile_len],
                                    }
                                });
                            gf_simd::mul_acc_input_batch_prepared(
                                &mut output[dst_start..dst_start + tile_len],
                                &inputs[..live_inputs],
                            );
                            continue;
                        }
                        // One call per interleaved group: each is one kernel
                        // pass reading one contiguous stream, and no descriptor
                        // list is built at all because the group's factors are
                        // already contiguous in `prepared`.
                        for group in 0..layout.group_count() {
                            let first_lane = group * layout.interleave;
                            if first_lane >= live_inputs {
                                break;
                            }
                            let width = layout.group_width(group);
                            let live_in_group = (live_inputs - first_lane).min(width);
                            let (stream_start, stream_end) =
                                layout.group_tile(group, tile_start, tile_len);
                            gf_simd::mul_acc_input_batch_prepared_interleaved(
                                &mut output[dst_start..dst_start + tile_len],
                                &prepared
                                    [row_base + first_lane..row_base + first_lane + live_in_group],
                                &staging_bytes[stream_start..stream_end],
                                width,
                            );
                        }
                    }
                }
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        ResolvedKernel::Folded => {
            debug_assert_eq!(contract.input_grouping, DEFAULT_INPUT_GROUPING);
            let groups = contract.input_grouping / gf_simd::FOLDED_GROUP;
            if groups > MAX_FOLDED_GROUPS {
                return Err(invalid_input(
                    "folded input grouping exceeds the reserved group count",
                ));
            }
            let mut affine = Vec::with_capacity(COEFF_ROWS * live_inputs);
            let mut shuffle2x = Vec::with_capacity(COEFF_ROWS * live_inputs);
            // Hoisted: a process-wide capability answer, not a per-row one.
            let uses_gfni = gf_simd::folded_uses_gfni();
            let row_factors = factors.row_factors(source_start, live_inputs);
            // Rebuilt per tile, not per (tile, output row): the views only
            // depend on where the tile starts.
            let mut staging_views: Vec<&[u8]> = Vec::with_capacity(groups);
            for (chunk_index, chunk) in exponents.chunks(COEFF_ROWS).enumerate() {
                affine.clear();
                shuffle2x.clear();
                for &exponent in chunk {
                    row_factors.fill_row(exponent, &mut row);
                    if uses_gfni {
                        affine.extend(
                            row[..live_inputs]
                                .iter()
                                .map(|&factor| gf_simd::precompute_affine_matrices(factor)),
                        );
                    } else {
                        shuffle2x.extend(
                            row[..live_inputs]
                                .iter()
                                .map(|&factor| gf_simd::precompute_shuffle2x_tables(factor)),
                        );
                    }
                }
                let first_output = chunk_index * COEFF_ROWS;
                for (tile_at, tile_len) in stripe_tiles(window.len, contract.tile_bytes) {
                    let tile_start = window.start + tile_at;
                    staging_views.clear();
                    staging_views.extend((0..groups).map(|group| {
                        // Within a group the six lanes are interleaved by
                        // `SPLIT_BLOCK_BYTES` blocks, so the tile that starts at
                        // logical byte `tile_start` of every lane starts at
                        // `tile_start * FOLDED_GROUP` of the interleaved stream.
                        let start = group * gf_simd::FOLDED_GROUP * lane_stride
                            + tile_start * gf_simd::FOLDED_GROUP;
                        &staging_bytes[start..start + gf_simd::FOLDED_GROUP * tile_len]
                    }));
                    for offset in 0..chunk.len() {
                        let dst_start = (first_output + offset) * output_stride + tile_at;
                        let row_base = offset * live_inputs;
                        if uses_gfni {
                            // Stack-resident for the same reason as the SIMD
                            // arm's descriptor list: `groups` is bounded by the
                            // compile-time input grouping, so the reference
                            // table costs no allocator traffic per output row.
                            let matrix_sets: [[&gf_simd::AffineMulMatrices; gf_simd::FOLDED_GROUP];
                                MAX_FOLDED_GROUPS] = std::array::from_fn(|group| {
                                std::array::from_fn(|lane| {
                                    let source_index = group * gf_simd::FOLDED_GROUP + lane;
                                    affine
                                        .get(row_base + source_index)
                                        .filter(|_| source_index < live_inputs)
                                        .unwrap_or(&gf_simd::ZERO_AFFINE)
                                })
                            });
                            gf_simd::mul_acc_folded_batch(
                                &mut output[dst_start..dst_start + tile_len],
                                &staging_views,
                                &matrix_sets[..groups],
                            );
                        } else {
                            let table_sets: [[&gf_simd::Shuffle2xTables; gf_simd::FOLDED_GROUP];
                                MAX_FOLDED_GROUPS] = std::array::from_fn(|group| {
                                std::array::from_fn(|lane| {
                                    let source_index = group * gf_simd::FOLDED_GROUP + lane;
                                    shuffle2x
                                        .get(row_base + source_index)
                                        .filter(|_| source_index < live_inputs)
                                        .unwrap_or(&gf_simd::ZERO_SHUFFLE2X)
                                })
                            });
                            gf_simd::mul_acc_shuffle2x_batch(
                                &mut output[dst_start..dst_start + tile_len],
                                &staging_views,
                                &table_sets[..groups],
                            );
                        }
                    }
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        ResolvedKernel::XorJitAvx2 => {
            // Admission covers the workspace arena and stripe buffers before
            // any sink mutation. A later W^X/code-generation or execution
            // error is terminal for this pass; it is not a post-admission
            // tier downgrade.
            //
            // One sealed multi-row batch per input batch — every row of this
            // band in a single build, recycled before the next batch — never
            // a build per output row (per-row churn measured at 60% of create
            // on c5 pass 2) and never a pass-retained store (measured
            // self-rejecting at real job shapes on c5 pass 3).
            //
            // No tile loop: `PackedRun` addresses source region `r` at
            // `src + r * len`, so the family consumes the whole stripe per
            // call by contract. The SSE2 width stages round-major and runs
            // one call per chunk round instead ([`accumulate_packed_rounds`]).
            debug_assert_eq!(contract.tile_bytes, UNTILED);
            debug_assert_eq!(lane_stride, aligned_len);
            debug_assert_eq!(contract.input_grouping, DEFAULT_INPUT_GROUPING);
            let width = packed_jit_width();
            let row_factors = factors.row_factors(source_start, live_inputs);
            let rows: Vec<[u16; DEFAULT_INPUT_GROUPING]> = exponents
                .iter()
                .map(|&exponent| {
                    // Full-width row: zero tail factors keep their source
                    // positions for the packed group shape. The family's
                    // grouping is the packed width, so the wide row's tail
                    // beyond it is always zero.
                    let mut wide = [0u16; MAX_INPUT_GROUPING];
                    row_factors.fill_row(exponent, &mut wide);
                    let mut row = [0u16; DEFAULT_INPUT_GROUPING];
                    row.copy_from_slice(&wide[..DEFAULT_INPUT_GROUPING]);
                    row
                })
                .collect();
            let row_refs: Vec<&[u16]> = rows.iter().map(|row| &row[..]).collect();
            let batch = jit_workspace
                .build(width, &row_refs, jit_code_budget.max(1))
                .map_err(|error| jit_build_error(error.to_string()))?;
            if contract.packed_rounds {
                let accumulated = accumulate_packed_rounds(
                    width,
                    &batch,
                    output,
                    staging_bytes,
                    exponents.len(),
                    live_inputs,
                    aligned_len,
                    window,
                    output_stride,
                    contract,
                );
                jit_workspace
                    .recycle(batch)
                    .map_err(|error| jit_build_error(error.to_string()))?;
                return accumulated;
            }
            for output_index in 0..exponents.len() {
                let dst_start = output_index * output_stride;
                let code = batch
                    .row(output_index)
                    .ok_or_else(|| invalid_input("packed XOR-JIT output row missing"))?;
                unsafe {
                    width
                        .try_run_packed(
                            code,
                            &mut reedsolomon_rs::xor_jit::packed::PackedScratch::default(),
                            reedsolomon_rs::xor_jit::packed::PackedRun {
                                packed_regions: contract.input_grouping,
                                live_regions: live_inputs,
                                dst: output[dst_start..dst_start + aligned_len].as_mut_ptr(),
                                src: staging_bytes.as_ptr(),
                                len: aligned_len,
                                prefetch_in: Some(staging_bytes.as_ptr()),
                                prefetch_out: None,
                            },
                        )
                        .map_err(|error| jit_build_error(error.to_string()))?;
                }
            }
            jit_workspace
                .recycle(batch)
                .map_err(|error| jit_build_error(error.to_string()))?;
        }
    }
    Ok(())
}

/// Accumulate one input batch of a round-major packed stripe into every row of
/// `output` over `window`, as the reference's CPU worker (`compute_worker` in
/// `controller_cpu.cpp`) runs its SSE2 XOR-JIT: chunk round by chunk round,
/// every output row within a round, so one round's staged regions serve all
/// rows from cache. Prefetch follows the same worker: each call fetches the
/// next row's destination (after the last row, the first row's destination in
/// the next round), the last rows of a round also fetch the next round's
/// inputs, and the last row of the last round fetches nothing.
#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
fn accumulate_packed_rounds(
    width: reedsolomon_rs::xor_jit::JitWidth,
    batch: &reedsolomon_rs::xor_jit::packed::PackedJitBatch,
    output: &mut [u8],
    staging: &[u8],
    rows: usize,
    live_inputs: usize,
    aligned_len: usize,
    window: ByteWindow,
    output_stride: usize,
    contract: KernelContract,
) -> Result<()> {
    let lanes = contract.input_grouping;
    let round_len = pass_round_len(contract, aligned_len, contract.stride);
    debug_assert!(window.start.is_multiple_of(round_len));
    let staged_bytes = checked_mul(lanes, aligned_len, "packed staging range overflow")?;
    let output_bytes = checked_mul(rows, output_stride, "packed output range overflow")?;
    let window_end = window
        .start
        .checked_add(window.len)
        .ok_or_else(|| resource_limit("packed window overflow"))?;
    // One bounds check for the whole call: every region below lies inside
    // `lanes * aligned_len` staged bytes and every destination inside
    // `rows * output_stride` output bytes.
    if staging.len() < staged_bytes
        || output.len() < output_bytes
        || window.len > output_stride
        || window_end > aligned_len
    {
        return Err(resource_limit(
            "packed round buffers are shorter than the batch layout",
        ));
    }
    let (inputs_per_call, first_input_row) = packed_input_prefetch(live_inputs, rows);
    let staging_base = staging.as_ptr();
    let output_base = output.as_mut_ptr();
    for (start, len) in packed_round_spans(window, aligned_len, round_len) {
        #[cfg(test)]
        packed_round_probe::record();
        let at = start - window.start;
        let next_round = start + len < window_end;
        // SAFETY: `start * lanes + lanes * len <= lanes * aligned_len`, which
        // the check above bounds by `staging.len()`.
        let src = unsafe { staging_base.add(start * lanes) };
        for row in 0..rows {
            let code = batch
                .row(row)
                .ok_or_else(|| invalid_input("packed XOR-JIT output row missing"))?;
            let dst_start = row * output_stride + at;
            // Prefetch bases are hints: x86 prefetches never fault, so they
            // are formed with wrapping arithmetic and may run past the staged
            // batch as the reference's do.
            let prefetch_out = if row + 1 < rows {
                Some(
                    output_base
                        .wrapping_add(dst_start + output_stride)
                        .cast_const(),
                )
            } else if next_round {
                Some(output_base.wrapping_add(at + len).cast_const())
            } else {
                None
            };
            let prefetch_in = (next_round && row >= first_input_row).then(|| {
                staging_base.wrapping_add(
                    (start + len) * lanes
                        + ((inputs_per_call * (row - first_input_row) * len) >> 3),
                )
            });
            // SAFETY: `dst_start + len <= (rows - 1) * output_stride +
            // window.len <= rows * output_stride <= output.len()`, and the
            // source regions are bounded above; staging and output are
            // separate buffers, so the ranges do not overlap. `len` is a whole
            // number of the width's blocks because the stripe and the round
            // length are. The JIT width is the one `batch` was built for.
            unsafe {
                width
                    .try_run_packed(
                        code,
                        &mut reedsolomon_rs::xor_jit::packed::PackedScratch::default(),
                        reedsolomon_rs::xor_jit::packed::PackedRun {
                            packed_regions: lanes,
                            live_regions: live_inputs,
                            dst: output_base.add(dst_start),
                            src,
                            len,
                            prefetch_in,
                            prefetch_out,
                        },
                    )
                    .map_err(|error| jit_build_error(error.to_string()))?;
            }
        }
    }
    Ok(())
}

/// Word-wise accumulate of one tile.
///
/// `staging` starts at the tile's first byte of lane 0 and `staging_stride` is
/// the distance between lanes in the whole stripe, which is the stripe length
/// rather than the tile length whenever the stripe is tiled.
fn scalar_accumulate(
    dst: &mut [u8],
    staging: &[u8],
    staging_stride: usize,
    row: &[u16],
    live_inputs: usize,
    len: usize,
) {
    for word in 0..len / 2 {
        let mut value = u16::from_le_bytes([dst[word * 2], dst[word * 2 + 1]]);
        for (lane, &factor) in row.iter().take(live_inputs).enumerate() {
            let source_offset = lane * staging_stride + word * 2;
            let source = u16::from_le_bytes([staging[source_offset], staging[source_offset + 1]]);
            value ^= gf::mul(source, factor);
        }
        dst[word * 2..word * 2 + 2].copy_from_slice(&value.to_le_bytes());
    }
}

fn finish_output(
    kernel: ResolvedKernel,
    output: &mut [u8],
    output_stride: usize,
    aligned_len: usize,
    output_count: usize,
) -> Result<()> {
    debug_assert_eq!(output.len(), output_count * output_stride);
    finish_band_rows(kernel, output, output_stride, aligned_len, output_count)
}

/// Finish one contiguous run of output rows.
///
/// Row-local by construction on every family that needs it, which is what
/// lets each band worker finish its own rows at the end of a stripe instead of
/// a second banded pass over the whole output.
fn finish_band_rows(
    kernel: ResolvedKernel,
    output: &mut [u8],
    output_stride: usize,
    aligned_len: usize,
    output_count: usize,
) -> Result<()> {
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = (kernel, output, output_stride, aligned_len, output_count);
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if matches!(kernel, ResolvedKernel::Portable | ResolvedKernel::Simd) {
            return Ok(());
        }
        return finish_band(kernel, output, output_stride, aligned_len, output_count);
    }
    #[allow(unreachable_code)]
    Ok(())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn finish_band(
    kernel: ResolvedKernel,
    output: &mut [u8],
    output_stride: usize,
    aligned_len: usize,
    output_count: usize,
) -> Result<()> {
    for output_index in 0..output_count {
        let start = output_index
            .checked_mul(output_stride)
            .ok_or_else(|| resource_limit("output finish offset overflow"))?;
        let end = start
            .checked_add(aligned_len)
            .ok_or_else(|| resource_limit("output finish end overflow"))?;
        let dst = &mut output[start..end];

        match kernel {
            ResolvedKernel::Portable | ResolvedKernel::Simd => {}
            ResolvedKernel::Folded => {
                gf_simd::altmap_decode(dst);
            }
            #[cfg(target_arch = "x86_64")]
            ResolvedKernel::XorJitAvx2 => {
                let width = packed_jit_width();
                let block = width.block_bytes();
                for offset in (0..aligned_len).step_by(block) {
                    unsafe { width.finish_block(&mut dst[offset..offset + block]) };
                }
            }
        }
    }
    Ok(())
}

fn validate_provider<P: ForwardSourceProvider + ?Sized>(
    provider: &P,
    slice_size: usize,
) -> Result<()> {
    let source_count = provider.source_count();
    if source_count > MAX_TOTAL_INPUT_SLICES {
        return Err(resource_limit(format!(
            "input slice count {} exceeds {MAX_TOTAL_INPUT_SLICES}",
            source_count
        )));
    }
    for source_index in 0..source_count {
        if provider.source_slice_len(source_index)? > slice_size {
            return Err(invalid_input(
                "an input slice is longer than the configured slice size",
            ));
        }
    }
    Ok(())
}

fn check_cancel(options: &ForwardEncoderOptions) -> Result<()> {
    if options
        .cancel
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
    {
        Err(Par2Error::Cancelled)
    } else {
        Ok(())
    }
}

fn report_progress(
    options: &ForwardEncoderOptions,
    current: u32,
    total: u32,
    bytes_processed: u64,
    total_bytes: u64,
) {
    if let Some(progress) = &options.progress {
        progress(ProgressUpdate {
            stage: ProgressStage::Creating,
            current,
            total,
            bytes_processed,
            total_bytes: Some(total_bytes),
            phase: ProgressPhase::RecoveryEncode,
        });
    }
}

#[cfg(test)]
struct VecRecoverySink {
    blocks: Vec<ForwardRecoveryBlock>,
    slice_size: usize,
}

#[cfg(test)]
impl VecRecoverySink {
    fn new(exponents: &[RecoveryExponent], slice_size: usize) -> Self {
        Self {
            blocks: exponents
                .iter()
                .map(|&exponent| ForwardRecoveryBlock {
                    exponent,
                    data: vec![0; slice_size],
                })
                .collect(),
            slice_size,
        }
    }
}

#[cfg(test)]
impl ForwardRecoverySink for VecRecoverySink {
    fn write_recovery_chunk(
        &mut self,
        output_index: usize,
        exponent: RecoveryExponent,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let block = self
            .blocks
            .get_mut(output_index)
            .ok_or_else(|| invalid_input("recovery output index is out of order"))?;
        if block.exponent != exponent {
            return Err(invalid_input("recovery exponent changed during encoding"));
        }
        let start =
            usize::try_from(offset).map_err(|_| resource_limit("stripe offset overflow"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| resource_limit("recovery chunk end overflow"))?;
        if end > self.slice_size {
            return Err(invalid_input(
                "recovery chunk exceeds the configured slice size",
            ));
        }
        block.data[start..end].copy_from_slice(data);
        Ok(())
    }
}

fn round_up(value: usize, alignment: usize) -> Result<usize> {
    if alignment == 0 {
        return Err(invalid_input("zero alignment"));
    }
    value
        .checked_add(alignment - 1)
        .map(|value| value / alignment * alignment)
        .ok_or_else(|| resource_limit("aligned length overflow"))
}

fn checked_mul(left: usize, right: usize, reason: &'static str) -> Result<usize> {
    left.checked_mul(right)
        .ok_or_else(|| resource_limit(reason))
}

fn checked_add(left: usize, right: usize, reason: &'static str) -> Result<usize> {
    left.checked_add(right)
        .ok_or_else(|| resource_limit(reason))
}

fn invalid_input(reason: impl Into<String>) -> Par2Error {
    Par2Error::ReedSolomonError {
        reason: reason.into(),
    }
}

fn resource_limit(reason: impl Into<String>) -> Par2Error {
    Par2Error::ResourceLimitExceeded {
        reason: reason.into(),
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn unavailable_kernel(name: &'static str) -> Par2Error {
    Par2Error::ReedSolomonError {
        reason: format!("forward arithmetic kernel unavailable: {name}"),
    }
}

#[cfg(target_arch = "x86_64")]
fn jit_build_error(reason: String) -> Par2Error {
    Par2Error::ReedSolomonError {
        reason: format!("forward packed arithmetic dispatch failed: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The transform arm the automatic policy admits for one create shape,
    /// resolved against the default transform budget.
    fn auto_transform_for(
        slice_size: usize,
        source_count: usize,
        recovery_count: u32,
        memory_limit: usize,
    ) -> (Option<transform::TransformShape>, usize) {
        let exponents: Vec<RecoveryExponent> = (0..recovery_count).collect();
        let (_, dense) = select_kernel_for_memory(
            slice_size,
            exponents.len(),
            source_count,
            memory_limit,
            false,
            ForwardKernel::Auto,
            StripePolicy::default(),
        )
        .unwrap();
        let arm = admit_transform(
            slice_size,
            source_count,
            &exponents,
            memory_limit,
            false,
            TransformPolicy::Auto,
        );
        (arm.map(|arm| arm.shape()), dense.memory_bytes)
    }

    /// Default limit on a 64 GiB host, the machine the shapes below were
    /// measured on; a fixed figure keeps the pins independent of the test host.
    /// A 32-bit target takes its largest limit instead: the automatic transform
    /// reads the limit only through the 192 MiB default budget, so its
    /// decisions are the same.
    const MEASURED_HOST_LIMIT: usize = if usize::BITS >= 64 {
        (8u64 * 1024 * 1024 * 1024) as usize
    } else {
        usize::MAX
    };

    #[test]
    fn transform_budget_and_plan_peak_follow_explicit_limits() {
        const MIB: usize = 1024 * 1024;
        assert_eq!(transform_budget(64 * MIB, true), 64 * MIB);
        assert_eq!(transform_budget(1024 * MIB, false), 192 * MIB);
        assert_eq!(transform_budget(384 * MIB, true), 384 * MIB);

        let exponents: Vec<RecoveryExponent> = (0..819).collect();
        for (limit, explicit) in [(64 * MIB, true), (1024 * MIB, false), (384 * MIB, true)] {
            let (_, dense) = select_kernel_for_memory(
                65_536,
                exponents.len(),
                4_096,
                limit,
                explicit,
                ForwardKernel::Auto,
                StripePolicy::default(),
            )
            .unwrap();
            let estimate = estimate_forward_memory(
                65_536,
                4_096,
                &exponents,
                1,
                limit,
                explicit,
                ForwardKernel::Auto,
                StripePolicy::default(),
            )
            .unwrap();
            assert!(estimate.processing_peak_bytes >= dense.memory_bytes);
            assert!(estimate.processing_peak_bytes <= limit);
            if let Some(arm) = admit_transform(
                65_536,
                4_096,
                &exponents,
                limit,
                explicit,
                TransformPolicy::Auto,
            ) {
                assert!(estimate.processing_peak_bytes >= arm.shape().total_bytes);
                assert!(
                    estimate.processing_peak_bytes
                        >= arm.estimated_peak_bytes(transform_budget(limit, explicit))
                );
            }
        }
    }

    #[test]
    fn a_small_create_does_not_report_the_entire_transform_allowance() {
        let limit = 1024 * 1024 * 1024;
        for explicit in [false, true] {
            let estimate = estimate_forward_memory(
                4096,
                16,
                &[0, 1],
                1,
                limit,
                explicit,
                ForwardKernel::Portable,
                StripePolicy::default(),
            )
            .unwrap();
            assert!(estimate.processing_peak_bytes < transform_budget(limit, explicit) / 2);
        }
    }

    #[test]
    fn narrow_band_shapes_fit_the_default_transform_budget() {
        // 10 x 100 MiB at 32,008-byte slices: 32,760 sources and 3,277
        // recovery blocks (10%), whose dense reservation buys a ~2.9 KiB band.
        // 32,768 slices of 5,552 bytes with 32,768 recovery blocks buys
        // ~3.0 KiB. Both measured 12x-25x faster on the transform; both were
        // refused by the 4 KiB band floor this test pins against.
        for (label, slice_size, sources, recovery) in [
            ("10x100MiB/32008/3277", 32_008, 32_760, 3_277),
            ("1x173MiB/5552/32768", 5_552, 32_768, 32_768),
        ] {
            let (arm, _) = auto_transform_for(slice_size, sources, recovery, MEASURED_HOST_LIMIT);
            let shape = arm.unwrap_or_else(|| panic!("{label}: the transform was refused"));
            assert!(
                shape.total_bytes <= DEFAULT_TRANSFORM_BUDGET_BYTES,
                "{label}: {shape:?} exceeds the default transform budget"
            );
            assert!(shape.band >= 2 * 1024, "{label}: {shape:?}");
            assert!(shape.passes > 1, "{label}: expected a multi-pass arm");
        }
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn large_slices_with_moderate_recovery_use_parallel_dense_on_apple_silicon() {
        if configured_create_threads() >= 8 {
            let (arm, dense_bytes) = auto_transform_for(512 * 1024, 2048, 614, MEASURED_HOST_LIMIT);
            assert!(arm.is_none());
            assert!(dense_bytes <= 384 * 1024 * 1024);
            let (_, full) = select_kernel_for_memory(
                512 * 1024,
                614,
                2048,
                MEASURED_HOST_LIMIT,
                false,
                ForwardKernel::Auto,
                StripePolicy::SinglePass,
            )
            .unwrap();
            assert_eq!(full.chunk_len, 512 * 1024);
            let (_, striped_bytes) =
                auto_transform_for(512 * 1024, 2048, 1024, MEASURED_HOST_LIMIT);
            assert!(striped_bytes <= 128 * 1024 * 1024);
        }
    }

    #[test]
    fn shapes_the_fold_margin_rules_out_stay_dense() {
        // The measured losing shape: n = 5600 at 768,000-byte slices with 32
        // recovery blocks, where the plan performs MORE folds than the dense
        // arm (ratio 0.97). Memory is no constraint here; the margin is.
        let (arm, _) = auto_transform_for(768_000, 5_600, 32, MEASURED_HOST_LIMIT);
        assert_eq!(arm, None);
        // Too few sources for the 257-dimension to pay off.
        let (arm, _) = auto_transform_for(32_008, 400, 400, MEASURED_HOST_LIMIT);
        assert_eq!(arm, None);
    }

    fn test_sources() -> Vec<Vec<u8>> {
        (0..19usize)
            .map(|source| {
                (0..(73 + source * 11).min(256))
                    .map(|index| (index.wrapping_mul(17) ^ (source * 29)) as u8)
                    .collect()
            })
            .collect()
    }

    fn encode_with_kernel(
        sources: &[Vec<u8>],
        kernel: ForwardKernel,
    ) -> Result<Vec<ForwardRecoveryBlock>> {
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let encoder = ForwardEncoder::new(256, vec![0, 1, 2, 7, 31])?;
        encoder.encode(
            &refs,
            &ForwardEncoderOptions {
                memory_limit: Some(4 * 1024 * 1024),
                kernel,
                ..ForwardEncoderOptions::default()
            },
        )
    }

    #[test]
    fn portable_output_matches_every_available_cpu_path() {
        let sources = test_sources();
        let portable = encode_with_kernel(&sources, ForwardKernel::Portable).unwrap();
        for kernel in ForwardEncoder::available_kernels() {
            let actual = encode_with_kernel(&sources, kernel).unwrap();
            assert_eq!(actual, portable, "kernel {kernel:?} differs from portable");
        }
    }

    #[test]
    fn automatic_selection_matches_its_explicit_kernel() {
        let sources = test_sources();
        let auto = encode_with_kernel(&sources, ForwardKernel::Auto).unwrap();
        let encoder = ForwardEncoder::new(256, vec![0, 1, 2, 7, 31]).unwrap();
        let selected = encoder.selected_kernel(ForwardKernel::Auto).unwrap();
        let explicit = encode_with_kernel(&sources, selected).unwrap();
        assert_eq!(auto, explicit, "automatic kernel {selected:?} differs");
    }

    /// The env override's value mapping, tested without process-global state.
    #[test]
    fn kernel_override_values_parse_and_reject() {
        assert!(matches!(
            parse_kernel_override("auto"),
            Ok(ForwardKernel::Auto)
        ));
        assert!(matches!(
            parse_kernel_override(" Portable "),
            Ok(ForwardKernel::Portable)
        ));
        assert!(matches!(
            parse_kernel_override("SIMD"),
            Ok(ForwardKernel::Simd)
        ));
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(matches!(
            parse_kernel_override("folded"),
            Ok(ForwardKernel::Folded)
        ));
        #[cfg(target_arch = "x86_64")]
        {
            assert!(matches!(
                parse_kernel_override("xor-jit-avx2"),
                Ok(ForwardKernel::XorJitAvx2)
            ));
            // The AVX-512 JIT is removed; its old name must fail loudly, not
            // silently select something else.
            assert!(parse_kernel_override("xor-jit-avx512").is_err());
        }
        assert!(parse_kernel_override("fast").is_err());
        assert!(parse_kernel_override("").is_err());
    }

    /// The stripe hand-off must give every band every batch, in order, and
    /// must not let the producer refill an area a band is still reading.
    ///
    /// The marker byte is the witness: the producer stamps the batch index
    /// into the area it just filled, and every band asserts the stamp it sees
    /// is the batch it asked for. A ring that reclaimed an area early would
    /// overwrite a live area with the *next* batch's stamp, which is exactly
    /// the failure this catches; `Arc::get_mut` on the producer side is the
    /// same reclaim proof the encoder relies on.
    #[test]
    fn the_stripe_feed_reclaims_an_area_only_after_every_band_is_done() {
        const BATCHES: usize = 37;
        for band_count in [1usize, 2, 5] {
            let depth = configured_staging_areas(64);
            let feed = StripeFeed::new(band_count, depth);
            let feed = &feed;
            let mut areas: Vec<std::sync::Arc<AlignedBuffer>> = (0..depth)
                .map(|_| std::sync::Arc::new(AlignedBuffer::new(64)))
                .collect();
            let mut slots: Vec<std::sync::Arc<TransferSlot>> = (0..depth)
                .map(|_| std::sync::Arc::new(TransferSlot::new(64)))
                .collect();
            // Every batch's hashing turn, in the order the observer would have
            // been called: the bands push to this under the turn alone.
            let hashed = std::sync::Mutex::new(Vec::<usize>::with_capacity(BATCHES));
            let hashed = &hashed;
            // Bands record what they saw instead of asserting on their own
            // thread: a band that unwound mid-stripe would never release its
            // area and the producer would then block on a ring that can never
            // drain, so a known-bad injection has to FAIL this test rather
            // than hang it.
            let faults = std::sync::Mutex::new(Vec::<String>::new());
            let faults = &faults;
            std::thread::scope(|scope| {
                for band_index in 0..band_count {
                    scope.spawn(move || {
                        let note = |fault: String| faults.lock().expect("uncontended").push(fault);
                        for batch in 0..BATCHES {
                            let Some(ticket) = feed.acquire(batch) else {
                                note(format!("batch {batch}: no failure is injected"));
                                return;
                            };
                            let stamp = (batch % 251) as u8;
                            if ticket.source_start != batch * 7 {
                                note(format!("batch {batch}: batch order"));
                            }
                            if ticket.staging.as_bytes()[0] != stamp {
                                note(format!(
                                    "batch {batch}: area was refilled while a band still held it"
                                ));
                            }
                            if batch % band_count == band_index {
                                if !feed.wait_for_hash_turn(batch) {
                                    note(format!("batch {batch}: the hashing turn never came"));
                                    return;
                                }
                                if ticket.transfer.as_ref().unwrap().buffer.as_bytes()[0] != stamp {
                                    note(format!(
                                        "batch {batch}: transfer slot was refilled while a band still held it"
                                    ));
                                }
                                hashed.lock().expect("uncontended").push(batch);
                                feed.finish_hash_turn(batch);
                            }
                            drop(ticket);
                            feed.release(batch);
                        }
                    });
                }
                for batch in 0..BATCHES {
                    assert!(feed.wait_for_area(batch));
                    let area = batch % depth;
                    let buffer = std::sync::Arc::get_mut(&mut areas[area])
                        .expect("every band released the area before it was reclaimed");
                    buffer.as_bytes_mut()[0] = (batch % 251) as u8;
                    let slot = std::sync::Arc::get_mut(&mut slots[area])
                        .expect("every band released the transfer slot before it was reclaimed");
                    slot.buffer.as_bytes_mut()[0] = (batch % 251) as u8;
                    feed.publish(
                        batch,
                        BatchTicket {
                            staging: std::sync::Arc::clone(&areas[area]),
                            transfer: Some(std::sync::Arc::clone(&slots[area])),
                            source_start: batch * 7,
                            live_inputs: 1,
                        },
                    );
                }
            });
            assert!(
                faults.lock().expect("no band panicked").is_empty(),
                "{:?}",
                faults.lock().expect("no band panicked")
            );
            assert_eq!(
                hashed.lock().expect("no band panicked").as_slice(),
                (0..BATCHES).collect::<Vec<_>>(),
                "the hashing turn must reach the observer once per batch, in index order"
            );
        }
    }

    /// A failed pass must release every side of the hand-off. Without the
    /// flag, `acquire` waits for a publish that will never come,
    /// `wait_for_area` waits for a completion that will never come, and
    /// `wait_for_hash_turn` waits for a turn whose owner has already stopped.
    #[test]
    fn a_failed_pass_releases_both_sides_of_the_feed() {
        let feed = StripeFeed::new(2, configured_staging_areas(64));
        feed.fail();
        assert!(feed.acquire(0).is_none(), "a band must stop on failure");
        assert!(
            !feed.wait_for_hash_turn(7),
            "a band owing a hashing turn must stop on failure"
        );
        assert!(
            !feed.wait_for_area(configured_staging_areas(64)),
            "the producer must stop on failure"
        );
    }

    /// A one-band pass whose producer thread hashes every batch beside the band
    /// (the SSE2 packed XOR-JIT's thread model) writes the same recovery set as
    /// the one-thread sequential pass, and the producer arm actually ran.
    #[test]
    fn producer_hashing_beside_one_band_matches_the_sequential_pass() {
        use crate::create::{BlockSizing, Par2Creator, Par2CreatorOptions, RecoveryAmount};

        let create = |directory: &std::path::Path| {
            let mut sources = Vec::new();
            for (index, len) in [40_000usize, 9_000, 4_096].into_iter().enumerate() {
                let path = directory.join(format!("source{index}.bin"));
                std::fs::write(
                    &path,
                    (0..len)
                        .map(|value| {
                            (value as u32 ^ index as u32).wrapping_mul(2_654_435_761) as u8
                        })
                        .collect::<Vec<_>>(),
                )
                .unwrap();
                sources.push(path);
            }
            let mut options = Par2CreatorOptions::new(Some(directory.to_path_buf()), sources);
            options.output = Some(directory.join("set.par2"));
            options.block_sizing = BlockSizing::Bytes(4_096);
            options.recovery_amount = RecoveryAmount::Count(1);
            let creator = Par2Creator::new(options);
            let plan = creator.plan().unwrap();
            creator.create(&plan).unwrap();
            let mut files = std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    path.extension()
                        .is_some_and(|extension| extension == "par2")
                })
                .map(|path| {
                    (
                        path.file_name().unwrap().to_owned(),
                        std::fs::read(&path).unwrap(),
                    )
                })
                .collect::<Vec<_>>();
            files.sort();
            files
        };

        let sequential = tempfile::tempdir().unwrap();
        let sequential = create(sequential.path());
        let before = producer_hash_probe::hashed();
        let producer = tempfile::tempdir().unwrap();
        let producer = producer_hash_probe::with(|| create(producer.path()));
        assert!(
            producer_hash_probe::hashed() > before,
            "the producer-hashing arm did not run"
        );
        assert!(!sequential.is_empty());
        assert_eq!(producer, sequential);
    }

    /// The banded accumulate/finish split must be byte-identical to the
    /// sequential pass for every runtime kernel, including an uneven trailing
    /// band (seven outputs over three bands).
    #[test]
    fn banded_accumulation_matches_sequential() {
        let sources = test_sources();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents: Vec<RecoveryExponent> = vec![0, 1, 2, 7, 31, 64, 100];
        for requested in ForwardEncoder::available_kernels() {
            let resolved =
                resolve_kernel_with_capabilities(requested, runtime_kernel_capabilities())
                    .expect("advertised kernels resolve");
            let contract = KernelContract::for_kernel(resolved, 512);
            let aligned_len = round_up(256, contract.stride).unwrap();

            let mut passes = Vec::new();
            // band_size = 7 covers the sequential path; 3 exercises uneven
            // banding (bands of 3, 3, 1 outputs).
            for band_size in [7usize, 3] {
                let mut provider = InMemorySourceProvider { sources: &refs };
                let mut staging = AlignedBuffer::new(
                    contract.input_grouping * lane_stride(contract, aligned_len),
                );
                let mut transfer = AlignedBuffer::new(
                    contract.input_grouping * transfer_slot_stride(aligned_len).unwrap(),
                );
                fill_staging(
                    resolved,
                    &mut staging,
                    &mut transfer,
                    &mut provider,
                    0,
                    0,
                    256,
                    aligned_len,
                    contract,
                    &mut [0usize; MAX_INPUT_GROUPING],
                )
                .unwrap();
                let factors = FactorSource::new(refs.len());
                let mut output = AlignedBuffer::new(exponents.len() * aligned_len);
                #[cfg(target_arch = "x86_64")]
                let mut jit_workspaces: Vec<
                    reedsolomon_rs::xor_jit::packed::PackedJitWorkspace,
                > = (0..exponents.len().div_ceil(band_size))
                    .map(|_| Default::default())
                    .collect();
                accumulate_batch(
                    resolved,
                    output.as_bytes_mut(),
                    &staging,
                    &factors,
                    &exponents,
                    0,
                    contract.input_grouping.min(refs.len()),
                    aligned_len,
                    aligned_len,
                    contract,
                    band_size,
                    #[cfg(target_arch = "x86_64")]
                    &mut jit_workspaces,
                    #[cfg(target_arch = "x86_64")]
                    usize::MAX,
                )
                .unwrap();
                finish_output(
                    resolved,
                    output.as_bytes_mut(),
                    aligned_len,
                    aligned_len,
                    exponents.len(),
                )
                .unwrap();
                passes.push(output.as_bytes().to_vec());
            }
            assert_eq!(
                passes[0], passes[1],
                "kernel {requested:?} banded output differs from sequential"
            );
        }
    }

    /// Every emitted tile is stride-aligned and the ranges tile the stripe
    /// exactly once, including a stripe that is not a whole number of tiles.
    #[test]
    fn stripe_tiles_cover_the_stripe_exactly() {
        for (aligned_len, tile) in [
            (4096usize, 4096usize),
            (4096, 8192),
            (4096, UNTILED),
            (10 * 1024, 4096),
            (32, 4096),
            (0, 4096),
        ] {
            let ranges: Vec<(usize, usize)> = stripe_tiles(aligned_len, tile).collect();
            let mut next = 0usize;
            for (start, len) in &ranges {
                assert_eq!(*start, next, "tiles are contiguous");
                assert!(*len > 0 && *len <= tile.min(aligned_len).max(1));
                next += len;
            }
            assert_eq!(next, aligned_len, "tiles cover the stripe");
            if aligned_len > 0 {
                // Only the final tile may be short.
                for (_, len) in &ranges[..ranges.len() - 1] {
                    assert_eq!(*len, tile.min(aligned_len));
                }
            }
        }
    }

    /// Tiling one in-memory stripe is a pure loop transformation: for every
    /// runtime kernel whose family is tiled, the accumulated bytes must not
    /// depend on the tile size, including tiles that do not divide the stripe.
    #[test]
    fn stripe_tiling_matches_untiled_accumulation() {
        const SLICE: usize = 40 * 1024;
        let sources: Vec<Vec<u8>> = (0..14usize)
            .map(|source| {
                (0..SLICE)
                    .map(|index| (index.wrapping_mul(31) ^ (source * 131)) as u8)
                    .collect()
            })
            .collect();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents: Vec<RecoveryExponent> = vec![0, 1, 2, 7, 31];
        for requested in ForwardEncoder::available_kernels() {
            let resolved =
                resolve_kernel_with_capabilities(requested, runtime_kernel_capabilities())
                    .expect("advertised kernels resolve");
            let base = KernelContract::for_kernel(resolved, 512);
            if base.tile_bytes == UNTILED {
                continue;
            }
            let aligned_len = round_up(SLICE, base.stride).unwrap();
            let mut passes = Vec::new();
            for tile_bytes in [UNTILED, 8192, 4096, 96, base.stride] {
                let contract = KernelContract { tile_bytes, ..base };
                let mut provider = InMemorySourceProvider { sources: &refs };
                let mut staging = AlignedBuffer::new(
                    contract.input_grouping * lane_stride(contract, aligned_len),
                );
                let mut transfer = AlignedBuffer::new(
                    contract.input_grouping * transfer_slot_stride(aligned_len).unwrap(),
                );
                fill_staging(
                    resolved,
                    &mut staging,
                    &mut transfer,
                    &mut provider,
                    0,
                    0,
                    SLICE,
                    aligned_len,
                    contract,
                    &mut [0usize; MAX_INPUT_GROUPING],
                )
                .unwrap();
                let factors = FactorSource::new(refs.len());
                let mut output = AlignedBuffer::new(exponents.len() * aligned_len);
                #[cfg(target_arch = "x86_64")]
                let mut jit_workspaces: Vec<
                    reedsolomon_rs::xor_jit::packed::PackedJitWorkspace,
                > = vec![Default::default()];
                accumulate_batch(
                    resolved,
                    output.as_bytes_mut(),
                    &staging,
                    &factors,
                    &exponents,
                    0,
                    contract.input_grouping.min(refs.len()),
                    aligned_len,
                    aligned_len,
                    contract,
                    exponents.len(),
                    #[cfg(target_arch = "x86_64")]
                    &mut jit_workspaces,
                    #[cfg(target_arch = "x86_64")]
                    usize::MAX,
                )
                .unwrap();
                finish_output(
                    resolved,
                    output.as_bytes_mut(),
                    aligned_len,
                    aligned_len,
                    exponents.len(),
                )
                .unwrap();
                passes.push(output.as_bytes().to_vec());
            }
            for (index, pass) in passes.iter().enumerate().skip(1) {
                assert_eq!(
                    *pass, passes[0],
                    "kernel {requested:?} tiling pass {index} differs from the untiled pass"
                );
            }
        }
    }

    /// The order in which the encode feed asks for source bytes, which is what
    /// decides whether a hash can be driven from inside it.
    ///
    /// Within one stripe the feed walks sources in increasing index, and each
    /// source's bytes arrive in increasing offset across stripes — so a
    /// PER-SLICE digest can be carried across stripes and fused into the feed.
    /// A PER-FILE digest cannot unless the pass is single-stripe: with more
    /// than one stripe the order is stripe-major (every source's first chunk,
    /// then every source's second chunk), never file order. This test pins that
    /// distinction, because "hash from the encode feed" is only correct for the
    /// file MD5 while `chunk_len == slice_size`.
    #[test]
    fn the_feed_is_stripe_major_once_a_slice_needs_more_than_one_stripe() {
        struct Recorder<'a> {
            sources: &'a [&'a [u8]],
            reads: Vec<(usize, usize)>,
        }
        impl ForwardSourceProvider for Recorder<'_> {
            fn source_count(&self) -> usize {
                self.sources.len()
            }
            fn source_slice_len(&self, source_index: usize) -> Result<usize> {
                Ok(self.sources[source_index].len())
            }
            fn read_source_chunk(
                &mut self,
                source_index: usize,
                offset: usize,
                destination: &mut [u8],
            ) -> Result<usize> {
                if source_index < self.sources.len() {
                    self.reads.push((source_index, offset));
                }
                let source = self.sources[source_index];
                let start = offset.min(source.len());
                let take = destination.len().min(source.len() - start);
                destination[..take].copy_from_slice(&source[start..start + take]);
                Ok(take)
            }
        }

        const SLICE: usize = 4096;
        let sources: Vec<Vec<u8>> = (0..3usize).map(|s| vec![s as u8 + 1; SLICE]).collect();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let encoder = ForwardEncoder::new(SLICE, vec![0, 1]).unwrap();

        // A budget that admits the whole slice: one stripe, so every source is
        // delivered start to end before the next one begins — file order.
        let mut single = Recorder {
            sources: &refs,
            reads: Vec::new(),
        };
        let mut sink = VecRecoverySink::new(&[0, 1], SLICE);
        encoder
            .encode_to(
                &mut single,
                &ForwardEncoderOptions {
                    memory_limit: Some(4 * 1024 * 1024),
                    ..ForwardEncoderOptions::default()
                },
                &mut sink,
            )
            .unwrap();
        assert_eq!(
            single.reads,
            vec![(0, 0), (1, 0), (2, 0)],
            "a single-stripe feed must deliver each source once, whole"
        );

        // A budget that forces the slice into several stripes: the same source
        // is now revisited at a later offset only after every other source has
        // been served at the earlier one.
        let mut split = Recorder {
            sources: &refs,
            reads: Vec::new(),
        };
        let mut sink = VecRecoverySink::new(&[0, 1], SLICE);
        encoder
            .encode_to(
                &mut split,
                &ForwardEncoderOptions {
                    memory_limit: Some(32 * 1024),
                    ..ForwardEncoderOptions::default()
                },
                &mut sink,
            )
            .unwrap();
        let offsets: Vec<usize> = split.reads.iter().map(|&(_, offset)| offset).collect();
        assert!(
            offsets.iter().any(|&offset| offset > 0),
            "the tight budget must split the slice into stripes"
        );
        assert!(
            split
                .reads
                .windows(2)
                .any(|pair| pair[0].0 > pair[1].0 && pair[1].1 > pair[0].1),
            "a multi-stripe feed is stripe-major: {:?}",
            split.reads
        );
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn advertised_kernels_use_the_production_capability_resolver() {
        let capabilities = runtime_kernel_capabilities();
        let advertised = ForwardEncoder::available_kernels();
        assert_eq!(
            advertised.contains(&ForwardKernel::Folded),
            capabilities.folded
        );
        let encoder = ForwardEncoder::new(256, vec![0]).unwrap();
        for kernel in advertised {
            assert!(
                encoder.selected_kernel(kernel).is_ok(),
                "advertised kernel {kernel:?} cannot be selected"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn automatic_admission_keeps_the_full_kernel_ladder_ordered() {
        let folded_only = KernelCapabilities {
            folded: true,
            folded_wide: false,
            avx2_jit: false,
            sse2_jit: false,
        };
        assert_eq!(
            auto_kernel_candidates(folded_only),
            vec![
                ResolvedKernel::Folded,
                ResolvedKernel::Simd,
                ResolvedKernel::Portable,
            ]
        );

        let direct_simd_only = KernelCapabilities {
            folded: false,
            folded_wide: false,
            avx2_jit: false,
            sse2_jit: false,
        };
        assert_eq!(
            auto_kernel_candidates(direct_simd_only),
            vec![ResolvedKernel::Simd, ResolvedKernel::Portable]
        );
    }

    /// A fast-JIT AVX2 host (Zen 2 class: AVX2, no GFNI, no AVX-512) auto-
    /// selects the split-layout shuffle for create; the packed XOR-JIT is
    /// still an explicit request and still the first admission fallback.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn create_auto_ladder_prefers_shuffle_over_jit_on_fast_jit_hosts() {
        let fast_jit_avx2 = KernelCapabilities {
            folded: true,
            folded_wide: false,
            avx2_jit: true,
            sse2_jit: false,
        };
        assert_eq!(
            resolve_kernel_with_capabilities(ForwardKernel::Auto, fast_jit_avx2).unwrap(),
            ResolvedKernel::Folded
        );
        assert_eq!(
            resolve_kernel_with_capabilities(ForwardKernel::XorJitAvx2, fast_jit_avx2).unwrap(),
            ResolvedKernel::XorJitAvx2
        );
        assert_eq!(
            auto_kernel_candidates(fast_jit_avx2),
            vec![
                ResolvedKernel::Folded,
                ResolvedKernel::XorJitAvx2,
                ResolvedKernel::Simd,
                ResolvedKernel::Portable,
            ]
        );
        // Without the folded family (no AVX2 or SSSE3 altmap at all) the JIT
        // gate cannot be open either; the ladder degrades to the direct SIMD.
        let jit_without_folded = KernelCapabilities {
            folded: false,
            folded_wide: false,
            avx2_jit: true,
            sse2_jit: false,
        };
        assert_eq!(
            resolve_kernel_with_capabilities(ForwardKernel::Auto, jit_without_folded).unwrap(),
            ResolvedKernel::XorJitAvx2
        );
    }

    /// A host without AVX2 (SSSE3 folded shuffle available) auto-selects the
    /// packed XOR-JIT in its SSE2 width ahead of the shuffle, as the oracle
    /// does, and keeps the shuffle as the first admission fallback.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn create_auto_ladder_prefers_sse2_jit_without_avx2() {
        let sse2_host = KernelCapabilities {
            folded: true,
            folded_wide: false,
            avx2_jit: false,
            sse2_jit: true,
        };
        assert_eq!(
            resolve_kernel_with_capabilities(ForwardKernel::Auto, sse2_host).unwrap(),
            ResolvedKernel::XorJitAvx2
        );
        assert_eq!(
            auto_kernel_candidates(sse2_host),
            vec![
                ResolvedKernel::XorJitAvx2,
                ResolvedKernel::Folded,
                ResolvedKernel::Simd,
                ResolvedKernel::Portable,
            ]
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn production_admission_can_fall_back_from_folded_to_simd() {
        let capabilities = KernelCapabilities {
            folded: true,
            folded_wide: false,
            avx2_jit: false,
            sse2_jit: false,
        };
        let raw = resolve_kernel_with_capabilities(ForwardKernel::Auto, capabilities).unwrap();
        assert_eq!(raw, ResolvedKernel::Folded);

        let slice_size = 60;
        let source_count = 19;
        let first_exponent = 0_u32;
        let recovery_count = u32::from(u16::MAX);
        assert!(first_exponent + recovery_count < u32::from(u16::MAX) + 1);
        let output_count = recovery_count as usize;
        let minimum_memory_limit = |requested| {
            let (_, full_plan) = select_kernel_for_memory_with_capabilities(
                slice_size,
                output_count,
                source_count,
                usize::MAX,
                requested,
                capabilities,
            )
            .unwrap();
            let mut lower = 0;
            let mut upper = full_plan.memory_bytes;
            while lower < upper {
                let middle = lower + (upper - lower) / 2;
                if select_kernel_for_memory_with_capabilities(
                    slice_size,
                    output_count,
                    source_count,
                    middle,
                    requested,
                    capabilities,
                )
                .is_ok()
                {
                    upper = middle;
                } else {
                    lower = middle + 1;
                }
            }
            assert!(
                select_kernel_for_memory_with_capabilities(
                    slice_size,
                    output_count,
                    source_count,
                    lower,
                    requested,
                    capabilities,
                )
                .is_ok()
            );
            if lower > 0 {
                assert!(
                    select_kernel_for_memory_with_capabilities(
                        slice_size,
                        output_count,
                        source_count,
                        lower - 1,
                        requested,
                        capabilities,
                    )
                    .is_err()
                );
            }
            lower
        };
        let folded_minimum = minimum_memory_limit(ForwardKernel::Folded);
        let simd_minimum = minimum_memory_limit(ForwardKernel::Simd);
        assert!(
            folded_minimum > simd_minimum,
            "folded minimum {folded_minimum} is not above simd minimum {simd_minimum}"
        );
        let memory_limit = simd_minimum;
        assert!(
            select_kernel_for_memory_with_capabilities(
                slice_size,
                output_count,
                source_count,
                memory_limit,
                ForwardKernel::Folded,
                capabilities,
            )
            .is_err()
        );
        let (admitted, _) = select_kernel_for_memory_with_capabilities(
            slice_size,
            output_count,
            source_count,
            memory_limit,
            ForwardKernel::Auto,
            capabilities,
        )
        .unwrap();
        assert_eq!(admitted, ResolvedKernel::Simd);
    }

    #[test]
    fn final_stripe_is_not_padded_in_sink() {
        struct Sink {
            chunks: Vec<(usize, RecoveryExponent, u64, Vec<u8>)>,
        }
        impl ForwardRecoverySink for Sink {
            fn write_recovery_chunk(
                &mut self,
                output_index: usize,
                exponent: RecoveryExponent,
                offset: u64,
                data: &[u8],
            ) -> Result<()> {
                self.chunks
                    .push((output_index, exponent, offset, data.to_vec()));
                Ok(())
            }
        }

        let sources = test_sources();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let encoder =
            ForwardEncoder::new(260, vec![4, 9]).expect("slice size is a valid PAR2 size");
        let mut sink = Sink { chunks: Vec::new() };
        encoder
            .encode_slices_to(
                &refs,
                &ForwardEncoderOptions {
                    memory_limit: Some(8_800),
                    kernel: ForwardKernel::Portable,
                    ..ForwardEncoderOptions::default()
                },
                &mut sink,
            )
            .unwrap();
        assert!(sink.chunks.iter().all(|(_, _, _, data)| data.len() <= 260));
        // The stripe length is whatever the 8,800-byte budget admits for the
        // family's staging shape (256 with twelve lanes, 188 with sixteen);
        // what must hold regardless is that the final stripe carries exactly
        // the slice remainder and nothing after it.
        let stripe = sink.chunks[0].3.len();
        assert!(
            (2..260).contains(&stripe),
            "the memory limit must force a multi-stripe plan, got stripe {stripe}"
        );
        let stripes = 260usize.div_ceil(stripe);
        assert_eq!(sink.chunks.len(), 2 * stripes);
        let last = sink.chunks.last().unwrap();
        assert_eq!(last.2 as usize, (stripes - 1) * stripe);
        assert_eq!(last.3.len(), 260 - (stripes - 1) * stripe);
    }

    #[test]
    fn tight_memory_preserves_recovery_bytes_for_every_available_kernel() {
        let slice_size = 1028usize;
        let source_count = 19;
        let output_count = 3;
        let sources = (0..source_count)
            .map(|source| {
                (0..slice_size)
                    .map(|index| (index.wrapping_mul(17) ^ (source * 29)) as u8)
                    .collect()
            })
            .collect::<Vec<Vec<u8>>>();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents = vec![4, 9, 17];
        assert_eq!(refs.len(), source_count);
        assert_eq!(exponents.len(), output_count);
        let encoder = ForwardEncoder::new(slice_size, exponents).unwrap();
        let (_, reference_plan) = select_kernel_for_memory(
            slice_size,
            output_count,
            source_count,
            usize::MAX,
            true,
            ForwardKernel::Portable,
            StripePolicy::default(),
        )
        .unwrap();
        assert_eq!(reference_plan.chunk_len, slice_size);
        let reference = encoder
            .encode(
                &refs,
                &ForwardEncoderOptions {
                    memory_limit: Some(reference_plan.memory_bytes),
                    kernel: ForwardKernel::Portable,
                    ..ForwardEncoderOptions::default()
                },
            )
            .unwrap();

        for kernel in ForwardEncoder::available_kernels() {
            let (_, full_plan) = select_kernel_for_memory(
                slice_size,
                output_count,
                source_count,
                usize::MAX,
                true,
                kernel,
                StripePolicy::default(),
            )
            .unwrap();
            let (tight_limit, tight_plan) = if full_plan.chunk_len < slice_size {
                (full_plan.memory_bytes, full_plan)
            } else {
                let mut memory_limit = full_plan.memory_bytes;
                loop {
                    memory_limit = memory_limit
                        .checked_sub(1)
                        .expect("a full-stripe plan has a smaller admitted plan");
                    match select_kernel_for_memory(
                        slice_size,
                        output_count,
                        source_count,
                        memory_limit,
                        true,
                        kernel,
                        StripePolicy::default(),
                    ) {
                        Ok((_, plan))
                            if plan.chunk_len < slice_size
                                && !slice_size.is_multiple_of(plan.chunk_len) =>
                        {
                            break (memory_limit, plan);
                        }
                        Ok(_) | Err(_) => {}
                    }
                }
            };
            assert!(
                tight_plan.chunk_len < slice_size,
                "kernel {kernel:?} retained a full-size stripe"
            );
            let stripe_count = slice_size.div_ceil(tight_plan.chunk_len);
            assert!(stripe_count > 1, "kernel {kernel:?} used one stripe");
            let final_len = slice_size % tight_plan.chunk_len;
            assert!(
                final_len > 0 && final_len < tight_plan.chunk_len,
                "kernel {kernel:?} did not produce a short final stripe"
            );

            let actual = encoder
                .encode(
                    &refs,
                    &ForwardEncoderOptions {
                        memory_limit: Some(tight_limit),
                        kernel,
                        ..ForwardEncoderOptions::default()
                    },
                )
                .unwrap();
            assert_eq!(actual, reference, "kernel {kernel:?} differs from portable");
        }
    }

    #[test]
    fn single_pass_and_cache_sized_stripes_agree_for_every_available_kernel() {
        // Long enough for several tiles of every family, and not a multiple
        // of any SIMD stride, so the last byte range is short and padded.
        let slice_size = 70_004usize;
        let source_count = 27;
        let sources = (0..source_count)
            .map(|source| {
                (0..slice_size)
                    .map(|index| (index.wrapping_mul(31) ^ (source * 113) ^ (index >> 7)) as u8)
                    .collect()
            })
            .collect::<Vec<Vec<u8>>>();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        for exponents in [vec![3u32], vec![0, 5, 6, 40, 41, 300, 2000]] {
            let encoder = ForwardEncoder::new(slice_size, exponents).unwrap();
            let reference = encoder
                .encode(
                    &refs,
                    &ForwardEncoderOptions {
                        kernel: ForwardKernel::Portable,
                        stripe: StripePolicy::CacheSized,
                        ..ForwardEncoderOptions::default()
                    },
                )
                .unwrap();
            for kernel in ForwardEncoder::available_kernels() {
                for stripe in [StripePolicy::SinglePass, StripePolicy::CacheSized] {
                    let actual = encoder
                        .encode(
                            &refs,
                            &ForwardEncoderOptions {
                                kernel,
                                stripe,
                                ..ForwardEncoderOptions::default()
                            },
                        )
                        .unwrap();
                    assert_eq!(actual, reference, "kernel {kernel:?}, {stripe:?}");
                }
            }
        }
    }

    /// The reference's chunk length and input-prefetch rows for its SSE2
    /// XOR-JIT, at the slice sizes the parity benches use.
    #[test]
    fn packed_rounds_follow_the_reference_chunking() {
        assert_eq!(packed_round_len(1 << 20, 256, 1), 65_536);
        assert_eq!(packed_round_len(1 << 20, 256, 4), 65_536);
        assert_eq!(packed_round_len(768_000, 256, 1), 64_000);
        assert_eq!(packed_round_len(768_000, 256, 4), 64_000);
        assert_eq!(packed_round_len(4 << 20, 256, 4), 65_536);
        // Short stripes are one round, never shorter than a block.
        assert_eq!(packed_round_len(256, 256, 4), 256);
        assert_eq!(packed_round_len(16_384, 256, 1), 16_384);
        // Twelve inputs: 40 eighths of a region per call, last three rows.
        assert_eq!(packed_input_prefetch(12, 102), (40, 99));
        assert_eq!(packed_input_prefetch(4, 10), (8, 6));
        assert_eq!(packed_input_prefetch(2, 10), (2, 9));
        assert_eq!(packed_input_prefetch(12, 2), (40, 0));
        let spans: Vec<_> = packed_round_spans(
            ByteWindow {
                start: 128_000,
                len: 640_000,
            },
            768_000,
            64_000,
        )
        .collect();
        assert_eq!(spans.len(), 10);
        assert_eq!(spans[0], (128_000, 64_000));
        assert_eq!(spans[9], (704_000, 64_000));

        let contract = KernelContract {
            stride: 256,
            input_grouping: DEFAULT_INPUT_GROUPING,
            tile_bytes: UNTILED,
            skewed_lanes: false,
            interleave_lanes: 1,
            packed_rounds: true,
            stripe_columns: false,
            packed_round_len: 0,
        };
        for aligned_len in [256usize, 70_144, 768_000, 1 << 20, 4 << 20] {
            let Some(columns) = ColumnPlan::for_stripe(contract, aligned_len) else {
                continue;
            };
            let round = packed_round_len(aligned_len, 256, configured_create_threads());
            assert!(columns.len.is_multiple_of(round), "{aligned_len}");
            assert!(columns.count > 1 && columns.count <= configured_create_threads());
            assert!(columns.count * columns.len >= aligned_len);
            assert!((columns.count - 1) * columns.len < aligned_len);
        }
    }

    /// On a host whose packed XOR-JIT runs round-major (its SSE2 width), the
    /// round-major arm writes the portable definition's bytes at whole-slice
    /// and cache-sized stripes, with short final input batches and rounds, and
    /// actually ran.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn packed_rounds_match_the_portable_definition() {
        if !ForwardEncoder::available_kernels().contains(&ForwardKernel::XorJitAvx2)
            || !KernelContract::for_kernel(ResolvedKernel::XorJitAvx2, 1 << 20).packed_rounds
        {
            eprintln!("skipped: this host's packed XOR-JIT is not round-major");
            return;
        }
        for (slice_size, source_count) in [(70_004usize, 27usize), (300_032, 13), (1 << 20, 12)] {
            let sources = (0..source_count)
                .map(|source| {
                    (0..slice_size)
                        .map(|index| (index.wrapping_mul(29) ^ (source * 97) ^ (index >> 9)) as u8)
                        .collect()
                })
                .collect::<Vec<Vec<u8>>>();
            let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
            for exponents in [vec![7u32], vec![0, 1, 5, 6, 40, 41, 300, 2000, 9, 11]] {
                let encoder = ForwardEncoder::new(slice_size, exponents).unwrap();
                let reference = encoder
                    .encode(
                        &refs,
                        &ForwardEncoderOptions {
                            kernel: ForwardKernel::Portable,
                            ..ForwardEncoderOptions::default()
                        },
                    )
                    .unwrap();
                // The limited shapes cannot hold whole 1 MiB slices, so they
                // take the longest piece of each slice the budget holds, the
                // last piece shorter than the others, divided by byte range
                // between the workers when there are several.
                for (stripe, memory_limit) in [
                    (StripePolicy::SinglePass, None),
                    (StripePolicy::CacheSized, None),
                    (StripePolicy::CacheSized, Some(40 << 20)),
                    (StripePolicy::CacheSized, Some(24 << 20)),
                    (StripePolicy::SinglePass, Some(24 << 20)),
                ] {
                    let before = packed_round_probe::rounds();
                    let actual = encoder
                        .encode(
                            &refs,
                            &ForwardEncoderOptions {
                                kernel: ForwardKernel::XorJitAvx2,
                                stripe,
                                memory_limit,
                                ..ForwardEncoderOptions::default()
                            },
                        )
                        .unwrap();
                    assert!(
                        packed_round_probe::rounds() > before,
                        "the round-major arm did not run"
                    );
                    assert_eq!(
                        actual, reference,
                        "slice {slice_size}, {stripe:?}, limit {memory_limit:?}"
                    );
                }
            }
        }
    }

    /// A pass allocates the stripe buffers its plan counted, to the byte when
    /// the stripe is 64-byte aligned and never more otherwise, and the plan
    /// with its reservations stays inside an explicit memory limit, at whole
    /// slices and at budget-sized pieces of them. Where the packed XOR-JIT
    /// runs in its SSE2 width beside the folded shuffle, the automatic choice
    /// takes the shuffle once whole slices do not fit, an explicit XOR-JIT
    /// request keeps the pieces, and both write the same bytes.
    #[test]
    fn stripe_buffers_match_the_memory_plan() {
        #[cfg(target_arch = "x86_64")]
        let capabilities = runtime_kernel_capabilities();
        #[cfg(target_arch = "x86_64")]
        let sse2_beside_shuffle = capabilities.folded
            && capabilities.sse2_jit
            && KernelContract::for_kernel(ResolvedKernel::XorJitAvx2, 1 << 20).packed_rounds;
        for (slice_size, source_count, limit) in [
            (1usize << 20, 30usize, None),
            (1 << 20, 30, Some(24usize << 20)),
            (768_000, 30, Some(16 << 20)),
            (4 << 20, 14, Some(64 << 20)),
        ] {
            let rows = 10usize;
            let sources = (0..source_count)
                .map(|source| {
                    (0..slice_size)
                        .map(|index| (index.wrapping_mul(31) ^ (source * 101)) as u8)
                        .collect()
                })
                .collect::<Vec<Vec<u8>>>();
            let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let encoder = ForwardEncoder::new(slice_size, (0..rows as u32).collect()).unwrap();
            #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
            let mut kernels = vec![ForwardKernel::Auto];
            #[cfg(target_arch = "x86_64")]
            if capabilities.sse2_jit || capabilities.avx2_jit {
                kernels.push(ForwardKernel::XorJitAvx2);
            }
            let mut written: Option<Vec<ForwardRecoveryBlock>> = None;
            for requested in kernels {
                let (kernel, plan) = select_kernel_for_memory(
                    slice_size,
                    rows,
                    source_count,
                    limit.unwrap_or_else(default_memory_limit),
                    limit.is_some(),
                    requested,
                    StripePolicy::CacheSized,
                )
                .unwrap();
                if let Some(limit) = limit {
                    assert!(plan.memory_bytes <= limit, "plan exceeds {limit}");
                    assert!(
                        plan.chunk_len < slice_size,
                        "limit {limit} should split slices"
                    );
                }
                #[cfg(target_arch = "x86_64")]
                if sse2_beside_shuffle {
                    let expected = match (limit, requested) {
                        (Some(_), ForwardKernel::Auto) => ResolvedKernel::Folded,
                        _ => ResolvedKernel::XorJitAvx2,
                    };
                    assert_eq!(kernel, expected, "slice {slice_size}, limit {limit:?}");
                    if limit.is_none() {
                        assert_eq!(plan.chunk_len, slice_size);
                    }
                }
                let (blocks, peak) = aligned_buffer_probe::peak_during(|| {
                    encoder
                        .encode(
                            &refs,
                            &ForwardEncoderOptions {
                                memory_limit: limit,
                                kernel: requested,
                                transform: TransformPolicy::Never,
                                ..ForwardEncoderOptions::default()
                            },
                        )
                        .unwrap()
                });
                assert_eq!(blocks.len(), rows);
                assert!(
                    peak <= plan.data_bytes,
                    "slice {slice_size}, limit {limit:?}, {kernel:?}: allocated {peak}, planned {}",
                    plan.data_bytes
                );
                if plan.aligned_chunk_len % 64 == 0 {
                    assert_eq!(
                        peak, plan.data_bytes,
                        "slice {slice_size}, limit {limit:?}, {kernel:?}: allocation differs from the plan"
                    );
                }
                match &written {
                    Some(first) => {
                        for (block, expected) in blocks.iter().zip(first) {
                            let differs = block
                                .data
                                .iter()
                                .zip(&expected.data)
                                .position(|(left, right)| left != right);
                            assert!(
                                block.exponent == expected.exponent && differs.is_none(),
                                "slice {slice_size}, limit {limit:?}, {kernel:?}: exponent {} differs at byte {differs:?}",
                                block.exponent
                            );
                        }
                    }
                    None => written = Some(blocks),
                }
            }
        }
    }

    /// Environment variable that turns [`thread_count_digest_child`] on.
    const THREAD_DIGEST_ENV: &str = "PAR2_RS_TEST_THREAD_DIGEST";

    /// Child half of [`recovery_bytes_do_not_depend_on_the_thread_count`]:
    /// encodes stripes shorter than the slice (the last one shorter still)
    /// and prints one digest line per shape. The thread count is fixed per
    /// process, so the parent runs this once per count.
    #[test]
    #[ignore = "run by recovery_bytes_do_not_depend_on_the_thread_count"]
    fn thread_count_digest_child() {
        use std::hash::{Hash, Hasher};
        if std::env::var_os(THREAD_DIGEST_ENV).is_none() {
            return;
        }
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut kernels = vec![ForwardKernel::Auto, ForwardKernel::Portable];
        #[cfg(target_arch = "x86_64")]
        if ForwardEncoder::available_kernels().contains(&ForwardKernel::XorJitAvx2) {
            kernels.push(ForwardKernel::XorJitAvx2);
        }
        for (slice_size, source_count) in [(1usize << 20, 30usize), (300_032, 13)] {
            let sources = (0..source_count)
                .map(|source| {
                    (0..slice_size)
                        .map(|index| (index.wrapping_mul(29) ^ (source * 97) ^ (index >> 9)) as u8)
                        .collect()
                })
                .collect::<Vec<Vec<u8>>>();
            let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let encoder =
                ForwardEncoder::new(slice_size, vec![0, 1, 5, 6, 40, 41, 300, 2000, 9, 11])
                    .unwrap();
            for &kernel in &kernels {
                for (stripe, memory_limit) in [
                    (StripePolicy::SinglePass, 24usize << 20),
                    (StripePolicy::SinglePass, 16 << 20),
                    (StripePolicy::CacheSized, 24 << 20),
                ] {
                    let blocks = encoder
                        .encode(
                            &refs,
                            &ForwardEncoderOptions {
                                kernel,
                                stripe,
                                memory_limit: Some(memory_limit),
                                transform: TransformPolicy::Never,
                                ..ForwardEncoderOptions::default()
                            },
                        )
                        .unwrap();
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    for block in &blocks {
                        block.exponent.hash(&mut hasher);
                        block.data.hash(&mut hasher);
                    }
                    println!(
                        "DIGEST {slice_size} {kernel:?} {stripe:?} {memory_limit} {:016x}",
                        hasher.finish()
                    );
                }
            }
        }
    }

    /// Recovery bytes are the same at every create thread count when each
    /// slice is encoded in several stripes and the last one is shorter. The
    /// reference's verify does not read recovery data, so this compares the
    /// bytes themselves against the one-thread output.
    #[test]
    fn recovery_bytes_do_not_depend_on_the_thread_count() {
        let exe = std::env::current_exe().unwrap();
        let digests = |threads: usize| {
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "create::encode::tests::thread_count_digest_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads",
                    "1",
                ])
                .env("RARPAR_PAR2_CREATE_THREADS", threads.to_string())
                .env(THREAD_DIGEST_ENV, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{threads}-thread child failed");
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| line.starts_with("DIGEST "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let one = digests(1);
        assert!(!one.is_empty(), "the child printed no digests");
        for threads in [2, 3, 4] {
            let many = digests(threads);
            for (single, threaded) in one.iter().zip(&many) {
                assert_eq!(threaded, single, "{threads} threads");
            }
            assert_eq!(many.len(), one.len(), "{threads} threads");
        }
    }

    /// Under `ReadStrategy::Sequential` the file-order hashing read runs
    /// before a multi-stripe encode instead of beside it, with byte-identical
    /// output.
    #[test]
    fn sequential_reads_hash_before_the_encode_with_identical_output() {
        use crate::create::{BlockSizing, Par2Creator, Par2CreatorOptions, RecoveryAmount};
        let directory = tempfile::tempdir().unwrap();
        let inputs = (0..2usize)
            .map(|file| {
                let path = directory.path().join(format!("source{file}.bin"));
                let len = (3 << 20) + file * 300_007;
                let bytes = (0..len)
                    .map(|index| (index.wrapping_mul(31) ^ (index >> 11) ^ (file * 77)) as u8)
                    .collect::<Vec<_>>();
                std::fs::write(&path, bytes).unwrap();
                path
            })
            .collect::<Vec<_>>();
        let slice_size = 1u64 << 20;
        let recovery = 12u32;
        let mut checked = 0;
        for limit in [6usize << 20, 3 << 20, 1536 << 10] {
            let create = |strategy, name: &str| {
                let output = directory.path().join(format!("{name}-{limit}"));
                std::fs::create_dir(&output).unwrap();
                let mut options =
                    Par2CreatorOptions::new(Some(directory.path().to_path_buf()), inputs.clone());
                options.output = Some(output.join("set.par2"));
                options.block_sizing = BlockSizing::Bytes(slice_size);
                options.recovery_amount = RecoveryAmount::Count(recovery);
                options.memory_limit = Some(limit);
                options.read_strategy = strategy;
                let creator = Par2Creator::new(options);
                let plan =
                    transform::test_policy::with(TransformPolicy::Never, || creator.plan()).ok()?;
                let feed = plan_creation_feed(
                    plan.slice_size,
                    plan.source_slice_count as usize,
                    &plan.recovery_exponents,
                    plan.sources.len(),
                    limit,
                    true,
                    ForwardKernel::Auto,
                    StripePolicy::CacheSized,
                    TransformPolicy::Never,
                )
                .unwrap();
                feed.beside?;
                let ((), _, hydrates) = crate::create::source::test_probe::counted(|| {
                    transform::test_policy::with(TransformPolicy::Never, || {
                        creator.create(&plan).unwrap();
                    });
                });
                let mut files = std::fs::read_dir(&output)
                    .unwrap()
                    .map(|entry| {
                        let path = entry.unwrap().path();
                        (
                            path.file_name().unwrap().to_owned(),
                            std::fs::read(&path).unwrap(),
                        )
                    })
                    .collect::<Vec<_>>();
                files.sort();
                Some((files, hydrates))
            };
            let Some((beside, beside_hydrates)) = create(crate::ReadStrategy::default(), "beside")
            else {
                continue;
            };
            let (sequential, sequential_hydrates) =
                create(crate::ReadStrategy::Sequential, "sequential").unwrap();
            assert_eq!(beside, sequential, "limit {limit}");
            assert_eq!(
                (beside_hydrates, sequential_hydrates),
                (0, 1),
                "limit {limit}"
            );
            checked += 1;
        }
        assert!(
            checked > 0,
            "no limit ran the hashing read beside the encode"
        );
    }

    /// Environment variable that turns [`phase_memory_child`] on.
    const PHASE_MEMORY_ENV: &str = "PAR2_RS_TEST_PHASE_MEMORY";

    /// Child half of [`create_phase_memory_is_planned_within_the_limit`]:
    /// creates sets whose limit splits each slice into several stripes, so
    /// the file-order hashing read runs beside the encode, and holds what the
    /// create phase allocates on every thread (stripe buffers and read
    /// windows) to the plan, and the plan to the limit. It runs alone in its
    /// process, where nothing else allocates. Prints one line per set.
    #[test]
    #[ignore = "run by create_phase_memory_is_planned_within_the_limit"]
    fn phase_memory_child() {
        use crate::create::{BlockSizing, Par2Creator, Par2CreatorOptions, RecoveryAmount};
        if std::env::var_os(PHASE_MEMORY_ENV).is_none() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let inputs = (0..5usize)
            .map(|file| {
                let path = directory.path().join(format!("source{file}.bin"));
                let len = (3 << 20) + file * 300_007;
                let bytes = (0..len)
                    .map(|index| (index.wrapping_mul(31) ^ (index >> 11) ^ (file * 77)) as u8)
                    .collect::<Vec<_>>();
                std::fs::write(&path, bytes).unwrap();
                path
            })
            .collect::<Vec<_>>();
        let recovery = 12usize;
        let mut ladder_steps = std::collections::BTreeSet::new();
        let mut exact = 0usize;
        for slice_size in [1usize << 20, 256 << 10] {
            for stripe in [StripePolicy::CacheSized, StripePolicy::SinglePass] {
                for limit in [12usize << 20, 6 << 20, 3 << 20, 1536 << 10, 640 << 10] {
                    let name = format!("set-{slice_size}-{stripe:?}-{limit}.par2");
                    let mut options = Par2CreatorOptions::new(
                        Some(directory.path().to_path_buf()),
                        inputs.clone(),
                    );
                    options.output = Some(directory.path().join(name));
                    options.block_sizing = BlockSizing::Bytes(slice_size as u64);
                    options.recovery_amount = RecoveryAmount::Count(recovery as u32);
                    options.memory_limit = Some(limit);
                    options.stripe = stripe;
                    let creator = Par2Creator::new(options);
                    let plan = match transform::test_policy::with(TransformPolicy::Never, || {
                        creator.plan()
                    }) {
                        Ok(plan) => plan,
                        // Nothing fits: refused while planning, as before.
                        Err(Par2Error::ResourceLimitExceeded { .. }) => {
                            println!("PHASE {slice_size} {stripe:?} {limit} refused");
                            continue;
                        }
                        Err(error) => panic!("{slice_size} {stripe:?} {limit}: {error}"),
                    };
                    let source_count = plan.source_slice_count as usize;
                    let feed = plan_creation_feed(
                        plan.slice_size,
                        source_count,
                        &plan.recovery_exponents,
                        plan.sources.len(),
                        limit,
                        true,
                        ForwardKernel::Auto,
                        stripe,
                        TransformPolicy::Never,
                    )
                    .unwrap();
                    let Some(reads) = feed.beside else {
                        assert_eq!(feed.shape.passes, 1);
                        continue;
                    };
                    let windows = reads.window_bytes();
                    let (_, buffers) = select_kernel_for_memory(
                        slice_size,
                        recovery,
                        source_count,
                        limit - windows,
                        true,
                        ForwardKernel::Auto,
                        stripe,
                    )
                    .unwrap();
                    assert!(
                        buffers.memory_bytes + windows <= limit,
                        "{slice_size} {stripe:?} {limit}: planned {} + {windows}",
                        buffers.memory_bytes
                    );
                    let estimate = estimate_forward_memory(
                        plan.slice_size,
                        source_count,
                        &plan.recovery_exponents,
                        plan.sources.len(),
                        limit,
                        true,
                        ForwardKernel::Auto,
                        stripe,
                    )
                    .unwrap();
                    assert!(estimate.processing_peak_bytes >= buffers.memory_bytes + windows);
                    let planned = buffers.data_bytes + windows;
                    let (created, peaks) = phase_probe::peak_during(|| {
                        transform::test_policy::with(TransformPolicy::Never, || {
                            creator.create(&plan)
                        })
                    });
                    created.unwrap();
                    let peak = peaks.total;
                    assert!(
                        peak <= planned,
                        "{slice_size} {stripe:?} {limit}: create phase allocated {peak}, \
                         planned {} stripe + {windows} hashing ({reads:?})",
                        buffers.data_bytes
                    );
                    // The hashing runs on its own threads beside the encode,
                    // so the two sides need not peak together: each is held to
                    // its own plan. At least one read window and at most
                    // `tasks` are live at once: how many depends on how many
                    // workers the global pool has free beside the encode,
                    // which varies with the host.
                    let live = peaks.windows / reads.window.bytes;
                    assert!(
                        peaks.windows % reads.window.bytes == 0
                            && (1..=reads.tasks).contains(&live),
                        "{slice_size} {stripe:?} {limit}: hashing held {}, \
                         planned {} x {} ({reads:?})",
                        peaks.windows,
                        reads.tasks,
                        reads.window.bytes
                    );
                    // The plan rounds each staged lane up to 64 bytes, a buffer
                    // rounds once: they meet when the stripe is on that grid.
                    if buffers.aligned_chunk_len % 64 == 0 {
                        assert_eq!(
                            peaks.buffers, buffers.data_bytes,
                            "{slice_size} {stripe:?} {limit}: stripe buffers ({reads:?})"
                        );
                        exact += 1;
                    }
                    ladder_steps.insert((reads.tasks, reads.window.bytes));
                    println!(
                        "PHASE {slice_size} {stripe:?} {limit} held {peak} of {} + {} x {} (stripe {})",
                        buffers.data_bytes,
                        reads.tasks,
                        reads.window.bytes,
                        buffers.aligned_chunk_len
                    );
                }
            }
        }
        // The limits reach past the default windows into the smaller ones.
        assert!(
            ladder_steps.len() >= 2,
            "windows never shrank: {ladder_steps:?}"
        );
        assert!(exact > 0, "no set held its stripe on the 64-byte grid");
    }

    /// The memory limit covers the whole create phase, the hashing read beside
    /// a multi-pass encode included, at one and at several threads.
    #[test]
    fn create_phase_memory_is_planned_within_the_limit() {
        let exe = std::env::current_exe().unwrap();
        for threads in [1, 4] {
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "create::encode::tests::phase_memory_child",
                    "--ignored",
                    "--nocapture",
                    "--test-threads",
                    "1",
                ])
                .env("RARPAR_PAR2_CREATE_THREADS", threads.to_string())
                .env(PHASE_MEMORY_ENV, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "{threads}-thread child failed:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                stdout.lines().any(|line| line.contains(" held ")),
                "{threads}-thread child checked no set:\n{stdout}"
            );
        }
    }

    #[test]
    fn column_plan_covers_the_stripe_on_the_tile_grid() {
        let contract = KernelContract {
            stride: 64,
            input_grouping: DEFAULT_INPUT_GROUPING,
            tile_bytes: 4096,
            skewed_lanes: true,
            interleave_lanes: 1,
            packed_rounds: false,
            stripe_columns: false,
            packed_round_len: 0,
        };
        for aligned_len in [64usize, 4096, 4160, 70_016, 1 << 20, (1 << 22) + 128] {
            let Some(columns) = ColumnPlan::for_stripe(contract, aligned_len) else {
                // One worker, or a stripe of a single tile.
                assert!(configured_create_threads() == 1 || aligned_len <= 4096);
                continue;
            };
            assert!(columns.len.is_multiple_of(4096));
            assert!(columns.stride >= columns.len && columns.stride.is_multiple_of(64));
            assert!(columns.count > 1 && columns.count <= configured_create_threads());
            assert!(columns.count * columns.len >= aligned_len);
            assert!((columns.count - 1) * columns.len < aligned_len);
        }
        assert_eq!(
            ColumnPlan::for_stripe(
                KernelContract {
                    tile_bytes: UNTILED,
                    ..contract
                },
                1 << 20
            ),
            None
        );
    }

    #[test]
    fn large_slices_keep_the_family_shape_in_short_stripes() {
        let plan = |cap| {
            select_kernel_with_stripe_cap(
                LARGE_SLICE_BYTES,
                205,
                64,
                usize::MAX,
                ForwardKernel::Simd,
                runtime_kernel_capabilities(),
                cap,
            )
            .unwrap()
        };
        // A cache-sized stripe of a large slice is staged at the family shape.
        let (kernel, capped) = plan(Some(8 << 20));
        assert!(capped.chunk_len < LARGE_SLICE_BYTES);
        let contract = KernelContract::for_kernel(kernel, capped.shape_len);
        assert_eq!(contract.input_grouping, configured_input_grouping(0));
        assert_eq!(
            configured_staging_areas(capped.shape_len),
            configured_staging_areas(0)
        );
        // A whole large slice keeps the narrow shape.
        let (kernel, whole) = plan(None);
        assert_eq!(whole.chunk_len, LARGE_SLICE_BYTES);
        let contract = KernelContract::for_kernel(kernel, whole.shape_len);
        assert_eq!(
            contract.input_grouping,
            configured_input_grouping(LARGE_SLICE_BYTES)
        );
        assert_eq!(
            configured_staging_areas(whole.shape_len),
            configured_staging_areas(LARGE_SLICE_BYTES)
        );
    }

    #[test]
    fn a_stripe_cap_shrinks_the_chunk_to_the_floor_and_no_further() {
        let contract = KernelContract {
            stride: 64,
            input_grouping: DEFAULT_INPUT_GROUPING,
            tile_bytes: 4096,
            skewed_lanes: true,
            interleave_lanes: 1,
            packed_rounds: false,
            stripe_columns: false,
            packed_round_len: 0,
        };
        let plan = |rows, cap| {
            BufferPlan::new_with_reserved(1 << 20, rows, contract, usize::MAX, 0, 0, 0, cap)
                .unwrap()
        };
        // 205 rows under an 8 MiB cap: the working set fits the cap.
        let capped = plan(205, Some(8 << 20));
        assert!(capped.chunk_len < 1 << 20 && capped.chunk_len >= CACHE_STRIPE_MIN_CHUNK_BYTES);
        assert!(capped.data_bytes <= 8 << 20);
        assert_eq!(capped.columns, None);
        // 4000 rows cannot fit the cap at any useful length: the floor holds.
        let floored = plan(4000, Some(8 << 20));
        assert_eq!(floored.chunk_len, CACHE_STRIPE_MIN_CHUNK_BYTES);
        assert!(floored.data_bytes > 8 << 20);
        // A slice shorter than the floor is never cut by the cap.
        let short =
            BufferPlan::new_with_reserved(8192, 4000, contract, usize::MAX, 0, 0, 0, Some(1 << 20))
                .unwrap();
        assert_eq!(short.chunk_len, 8192);
        // The memory budget still wins below the floor.
        let tight = BufferPlan::new_with_reserved(
            1 << 20,
            4000,
            contract,
            floored.data_bytes / 2,
            0,
            0,
            0,
            Some(8 << 20),
        )
        .unwrap();
        assert!(tight.chunk_len < CACHE_STRIPE_MIN_CHUNK_BYTES);
        assert!(tight.data_bytes <= floored.data_bytes / 2);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn only_the_sse2_jit_width_raises_the_capped_chunk_floor() {
        use reedsolomon_rs::xor_jit::JitWidth;
        assert_eq!(
            jit_width_chunk_floor_bytes(JitWidth::Sse2),
            SSE2_JIT_MIN_CHUNK_BYTES
        );
        assert_eq!(
            jit_width_chunk_floor_bytes(JitWidth::Avx2),
            CACHE_STRIPE_MIN_CHUNK_BYTES
        );
    }

    #[test]
    fn a_jit_plan_stops_at_its_width_floor() {
        let contract = KernelContract {
            stride: 256,
            input_grouping: DEFAULT_INPUT_GROUPING,
            tile_bytes: UNTILED,
            skewed_lanes: false,
            interleave_lanes: 1,
            packed_rounds: false,
            stripe_columns: false,
            packed_round_len: 0,
        };
        let plan = |jit_bytes| {
            BufferPlan::new_with_reserved(
                1 << 20,
                103,
                contract,
                usize::MAX,
                0,
                jit_bytes,
                0,
                Some(2 << 20),
            )
            .unwrap()
        };
        // A 2 MiB cap cannot hold 103 rows at any useful length, so each plan
        // stops at its own floor.
        assert_eq!(plan(0).chunk_len, CACHE_STRIPE_MIN_CHUNK_BYTES);
        assert_eq!(plan(1 << 20).chunk_len, capped_chunk_floor_bytes(1 << 20));
    }

    #[test]
    fn every_available_kernel_streams_contiguous_unpadded_chunks() {
        struct Sink {
            chunks: Vec<(usize, RecoveryExponent, u64, Vec<u8>)>,
        }
        impl ForwardRecoverySink for Sink {
            fn write_recovery_chunk(
                &mut self,
                output_index: usize,
                exponent: RecoveryExponent,
                offset: u64,
                data: &[u8],
            ) -> Result<()> {
                self.chunks
                    .push((output_index, exponent, offset, data.to_vec()));
                Ok(())
            }
        }

        let sources = test_sources();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents = vec![4, 9];
        let encoder = ForwardEncoder::new(260, exponents.clone()).unwrap();
        let options = |kernel| ForwardEncoderOptions {
            memory_limit: Some(1024 * 1024),
            kernel,
            ..ForwardEncoderOptions::default()
        };
        let reference = encoder
            .encode(&refs, &options(ForwardKernel::Portable))
            .unwrap();

        for kernel in ForwardEncoder::available_kernels() {
            let actual = encoder.encode(&refs, &options(kernel)).unwrap();
            assert_eq!(actual, reference, "kernel {kernel:?} differs from portable");

            let mut sink = Sink { chunks: Vec::new() };
            encoder
                .encode_slices_to(&refs, &options(kernel), &mut sink)
                .unwrap();
            assert_eq!(
                sink.chunks.len(),
                exponents.len(),
                "one chunk per full slice"
            );
            let mut next_offset = vec![0u64; exponents.len()];
            for (position, (output_index, exponent, offset, data)) in sink.chunks.iter().enumerate()
            {
                assert_eq!(*output_index, position % exponents.len());
                assert_eq!(*exponent, exponents[*output_index]);
                assert_eq!(*offset, next_offset[*output_index]);
                assert!(*offset + data.len() as u64 <= encoder.slice_size() as u64);
                next_offset[*output_index] += data.len() as u64;
            }
            assert!(next_offset.iter().all(|&offset| offset == 260));
        }
    }

    #[test]
    fn insufficient_memory_rejects_without_zero_length_stripes() {
        let result = BufferPlan::new_with_reserved(
            260,
            1,
            KernelContract {
                stride: 32,
                input_grouping: DEFAULT_INPUT_GROUPING,
                tile_bytes: TABLE_TILE_BYTES,
                skewed_lanes: true,
                interleave_lanes: 1,
                packed_rounds: false,
                stripe_columns: false,
                packed_round_len: 0,
            },
            1,
            0,
            0,
            0,
            None,
        );
        assert!(matches!(
            result,
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn factor_workspace_does_not_scale_with_recovery_rows() {
        let one = estimate_forward_memory(
            4,
            MAX_TOTAL_INPUT_SLICES,
            &[0],
            1,
            3 * 1024 * 1024,
            true,
            ForwardKernel::Portable,
            StripePolicy::default(),
        )
        .unwrap();
        let many = estimate_forward_memory(
            4,
            MAX_TOTAL_INPUT_SLICES,
            &(0..MAX_TOTAL_INPUT_SLICES as u32).collect::<Vec<_>>(),
            1,
            3 * 1024 * 1024,
            true,
            ForwardKernel::Portable,
            StripePolicy::default(),
        )
        .unwrap();
        assert_eq!(one.factor_workspace_bytes, many.factor_workspace_bytes);
        assert!(one.factor_workspace_bytes < 128 * 1024);
        assert!(many.processing_peak_bytes <= 3 * 1024 * 1024);
    }

    #[test]
    fn low_memory_rejects_before_large_output_allocation() {
        let result = estimate_forward_memory(
            4096,
            MAX_TOTAL_INPUT_SLICES,
            &(0..MAX_TOTAL_INPUT_SLICES as u32).collect::<Vec<_>>(),
            1,
            64 * 1024,
            true,
            ForwardKernel::Portable,
            StripePolicy::default(),
        );
        assert!(matches!(
            result,
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn staging_zero_pads_an_odd_final_byte_as_a_low_byte_word() {
        let source = [0x11, 0x22, 0x33];
        let refs = [source.as_slice()];
        let mut provider = InMemorySourceProvider { sources: &refs };
        let mut staging = AlignedBuffer::new(DEFAULT_INPUT_GROUPING * 4);
        let mut transfer = AlignedBuffer::new(DEFAULT_INPUT_GROUPING * 64);
        fill_staging(
            ResolvedKernel::Portable,
            &mut staging,
            &mut transfer,
            &mut provider,
            0,
            0,
            3,
            4,
            KernelContract {
                stride: 2,
                input_grouping: DEFAULT_INPUT_GROUPING,
                tile_bytes: TABLE_TILE_BYTES,
                skewed_lanes: true,
                interleave_lanes: 1,
                packed_rounds: false,
                stripe_columns: false,
                packed_round_len: 0,
            },
            &mut [0usize; MAX_INPUT_GROUPING],
        )
        .unwrap();
        assert_eq!(&staging.as_bytes()[..4], &[0x11, 0x22, 0x33, 0]);
    }

    #[test]
    fn cancellation_is_observed_before_allocation() {
        let sources = test_sources();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let token = CancellationToken::new();
        token.cancel();
        let encoder = ForwardEncoder::new(256, vec![0]).unwrap();
        let error = encoder
            .encode(
                &refs,
                &ForwardEncoderOptions {
                    cancel: Some(token),
                    ..ForwardEncoderOptions::default()
                },
            )
            .unwrap_err();
        assert!(matches!(error, Par2Error::Cancelled));
    }

    #[test]
    fn payload_matches_vandermonde_definition() {
        let sources = test_sources();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents = [0, 31];
        let encoder = ForwardEncoder::new(256, exponents.to_vec()).unwrap();
        let actual = encoder
            .encode(
                &refs,
                &ForwardEncoderOptions {
                    kernel: ForwardKernel::Portable,
                    ..ForwardEncoderOptions::default()
                },
            )
            .unwrap();
        let constants = gf::input_slice_constants(refs.len());

        for (output, &exponent) in exponents.iter().enumerate() {
            let mut expected = vec![0u8; 256];
            for (source_index, source) in refs.iter().enumerate() {
                let factor = gf::pow(constants[source_index], exponent);
                for word in 0..128 {
                    let offset = word * 2;
                    let source_word = if offset < source.len() {
                        u16::from_le_bytes([
                            source[offset],
                            source.get(offset + 1).map_or(0, |byte| *byte),
                        ])
                    } else {
                        0
                    };
                    let output_word = u16::from_le_bytes([expected[offset], expected[offset + 1]])
                        ^ gf::mul(source_word, factor);
                    expected[offset..offset + 2].copy_from_slice(&output_word.to_le_bytes());
                }
            }
            assert_eq!(actual[output].data, expected);
        }
    }

    /// The stripe skew is a fixed rule of the stripe length: it moves the
    /// stride to 1 KiB modulo 4 KiB, capped at 1/8 of the stripe, and is zero
    /// when the stripe already sits at that residue.
    #[test]
    fn stripe_skew_follows_the_stripe_length() {
        assert_eq!(stripe_skew_bytes(2), 0);
        assert_eq!(stripe_skew_bytes(256), 0);
        assert_eq!(stripe_skew_bytes(1023), 0);
        assert_eq!(stripe_skew_bytes(1024), 0, "already 1 KiB mod 4 KiB");
        assert_eq!(stripe_skew_bytes(2048), 256, "wants 3 KiB, capped at 1/8");
        assert_eq!(stripe_skew_bytes(4096), 512, "wants 1 KiB, capped at 1/8");
        assert_eq!(stripe_skew_bytes(40_960), 1024);
        assert_eq!(stripe_skew_bytes(65_536), 1024);
        assert_eq!(stripe_skew_bytes(66_560), 0, "already 1 KiB mod 4 KiB");
        assert_eq!(
            stripe_skew_bytes(67_584),
            3072,
            "2 KiB residue moves to 1 KiB"
        );
        assert_eq!(stripe_skew_bytes(1 << 20), 1024);
        // Uncapped cases land exactly on the target residue.
        for aligned_len in [8192usize, 40_960, 65_536, 67_584, 1 << 20] {
            let stride = aligned_len + stripe_skew_bytes(aligned_len);
            assert_eq!(stride % 4096, 1024, "stride residue for {aligned_len}");
        }
        // The plan carries the skew into both strides at the shape the
        // benchmark corpus uses (64 KiB slices, 12-lane staging).
        let contract = KernelContract {
            stride: 2,
            input_grouping: DEFAULT_INPUT_GROUPING,
            tile_bytes: TABLE_TILE_BYTES,
            skewed_lanes: true,
            interleave_lanes: 1,
            packed_rounds: false,
            stripe_columns: false,
            packed_round_len: 0,
        };
        let plan =
            BufferPlan::new_with_reserved(65_536, 820, contract, usize::MAX, 0, 0, 0, ROW_BANDS)
                .unwrap();
        assert_eq!(plan.aligned_chunk_len, 65_536);
        assert_eq!(plan.row_stride, 65_536 + 1024);
        assert_eq!(plan.staging_bytes, DEFAULT_INPUT_GROUPING * (65_536 + 1024));
        assert_eq!(plan.output_bytes, 820 * (65_536 + 1024));
        assert_eq!(lane_stride(contract, 65_536), 65_536 + 1024);
        assert_eq!(
            lane_stride(
                KernelContract {
                    skewed_lanes: false,
                    ..contract
                },
                65_536
            ),
            65_536
        );
    }

    #[test]
    fn large_slice_headroom_keeps_a_nearly_fitting_pass_whole() {
        let slice = 10_000_000;
        let plan = |explicit| {
            select_kernel_for_memory(
                slice,
                38,
                190,
                usize::MAX,
                explicit,
                ForwardKernel::Portable,
                StripePolicy::SinglePass,
            )
            .unwrap()
            .1
        };
        let unlimited = plan(true);
        // Tuning overrides may change the input ring or limit the stripe size.
        if unlimited.chunk_len == slice
            && unlimited.memory_bytes <= LARGE_SLICE_BUFFER_LIMIT + SINGLE_PASS_HEADROOM
        {
            assert_eq!(plan(false).chunk_len, slice);
        }
    }

    #[test]
    fn large_slice_buffer_budget_splits_the_stripe_unless_explicitly_raised() {
        let slice = 15_000_000;
        let plan = |explicit| {
            select_kernel_for_memory(
                slice,
                92,
                461,
                usize::MAX,
                explicit,
                ForwardKernel::Portable,
                StripePolicy::SinglePass,
            )
            .unwrap()
            .1
        };
        let automatic = plan(false);
        assert!(automatic.memory_bytes <= LARGE_SLICE_BUFFER_LIMIT);
        assert!(automatic.chunk_len < slice);
        if configured_stripe_override().is_none() {
            assert_eq!(plan(true).chunk_len, slice);
        }
    }

    /// The slice-per-source families batch by kernel shape: sixteen on the
    /// aarch64 CLMUL family (two full eight-source passes), twelve elsewhere;
    /// the folded and packed XOR-JIT families are structurally twelve.
    /// The interleaved layout is the default only where the grouped NEON
    /// kernel runs; a 32-bit ARM core without it (or pinned off) stays
    /// lane-major.
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    #[test]
    fn arm_interleave_default_follows_the_neon_selection() {
        let neon = gf_simd::LinearBackend::Auto.kernel() == gf_simd::LinearKernel::Neon;
        let want = if neon {
            gf_simd::INPUT_BATCH_INTERLEAVE_LANES
        } else {
            1
        };
        assert_eq!(default_interleave_lanes(), want);
        if std::env::var_os("RARPAR_PAR2_CREATE_INTERLEAVE").is_none() {
            assert_eq!(configured_interleave_lanes(), want);
        }
        assert_eq!(simd_stride(), gf_simd::INPUT_BATCH_BLOCK_BYTES);
        eprintln!("arm: create interleave default {want} (NEON selected: {neon})");
    }

    #[test]
    fn input_grouping_follows_the_kernel_family() {
        let simd = KernelContract::for_kernel(ResolvedKernel::Simd, 512);
        let portable = KernelContract::for_kernel(ResolvedKernel::Portable, 512);
        assert_eq!(simd.input_grouping, portable.input_grouping);
        assert!((1..=MAX_INPUT_GROUPING).contains(&simd.input_grouping));
        if std::env::var_os("RARPAR_PAR2_CREATE_GROUPING").is_none() {
            #[cfg(any(
                target_arch = "aarch64",
                all(target_arch = "arm", target_endian = "little")
            ))]
            assert_eq!(simd.input_grouping, CLMUL_INPUT_GROUPING);
            #[cfg(not(any(
                target_arch = "aarch64",
                all(target_arch = "arm", target_endian = "little")
            )))]
            assert_eq!(simd.input_grouping, DEFAULT_INPUT_GROUPING);
        }
        #[cfg(target_arch = "x86_64")]
        for kernel in ForwardEncoder::available_kernels() {
            let resolved =
                resolve_kernel_with_capabilities(kernel, runtime_kernel_capabilities()).unwrap();
            if matches!(
                resolved,
                ResolvedKernel::Folded | ResolvedKernel::XorJitAvx2
            ) {
                assert_eq!(
                    KernelContract::for_kernel(resolved, 512).input_grouping,
                    DEFAULT_INPUT_GROUPING
                );
            }
        }
    }

    /// With the skew live (a 4 KiB stripe skews lanes and rows by 512 bytes),
    /// every runtime kernel must still produce exactly the Vandermonde
    /// definition — the layout moves bytes, never arithmetic. Sources are
    /// deliberately of unequal lengths so lane tails and the zero padding sit
    /// in the skewed positions too.
    #[test]
    fn skewed_stripe_layout_matches_vandermonde_definition_on_every_kernel() {
        const SLICE: usize = 4096;
        assert_eq!(stripe_skew_bytes(SLICE), 512, "the skew must be live here");
        let sources: Vec<Vec<u8>> = (0..27usize)
            .map(|source| {
                (0..(SLICE - source * 97))
                    .map(|index| (index.wrapping_mul(31) ^ (source * 53) ^ (index >> 7)) as u8)
                    .collect()
            })
            .collect();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents: [RecoveryExponent; 4] = [0, 1, 31, 100];
        let constants = gf::input_slice_constants(refs.len());
        let mut expected = Vec::new();
        for &exponent in &exponents {
            let mut block = vec![0u8; SLICE];
            for (source_index, source) in refs.iter().enumerate() {
                let factor = gf::pow(constants[source_index], exponent);
                for word in 0..SLICE / 2 {
                    let offset = word * 2;
                    let source_word = if offset < source.len() {
                        u16::from_le_bytes([
                            source[offset],
                            source.get(offset + 1).map_or(0, |byte| *byte),
                        ])
                    } else {
                        0
                    };
                    let output_word = u16::from_le_bytes([block[offset], block[offset + 1]])
                        ^ gf::mul(source_word, factor);
                    block[offset..offset + 2].copy_from_slice(&output_word.to_le_bytes());
                }
            }
            expected.push(block);
        }
        for kernel in ForwardEncoder::available_kernels() {
            let encoder = ForwardEncoder::new(SLICE, exponents.to_vec()).unwrap();
            let actual = encoder
                .encode(
                    &refs,
                    &ForwardEncoderOptions {
                        kernel,
                        ..ForwardEncoderOptions::default()
                    },
                )
                .unwrap();
            for (output, block) in expected.iter().enumerate() {
                assert_eq!(
                    &actual[output].data, block,
                    "kernel {kernel:?} output {output} diverged from the definition"
                );
            }
        }
    }

    /// The interleaved layout must place every lane inside the area the plan
    /// reserves, and must reduce to the lane-major addresses at width 1 — the
    /// two properties that let `BufferPlan` stay untouched by the interleave.
    #[test]
    fn staging_layout_fits_the_planned_area_at_every_width() {
        const BLOCK: usize = gf_simd::INPUT_BATCH_BLOCK_BYTES;
        for aligned_len in [BLOCK, 4096usize, 8192, 65_536] {
            for grouping in [1usize, 4, 12, 16] {
                let base = KernelContract {
                    stride: BLOCK,
                    input_grouping: grouping,
                    tile_bytes: TABLE_TILE_BYTES,
                    skewed_lanes: true,
                    interleave_lanes: 1,
                    packed_rounds: false,
                    stripe_columns: false,
                    packed_round_len: 0,
                };
                let stride = lane_stride(base, aligned_len);
                let planned = grouping * stride;
                for interleave in [1usize, 2, 4, 8, 16] {
                    let contract = KernelContract {
                        interleave_lanes: interleave,
                        ..base
                    };
                    let layout = StagingLayout::new(contract, aligned_len, stride);
                    let total = layout.total_bytes().expect("layout fits usize");
                    assert!(
                        total <= planned,
                        "layout {interleave}x{grouping} at {aligned_len} wants {total} of {planned}"
                    );
                    // Widths sum to the grouping, so no lane is dropped and no
                    // lane is counted twice.
                    let widths: usize = (0..layout.group_count())
                        .map(|group| layout.group_width(group))
                        .sum();
                    assert_eq!(widths, grouping, "every lane belongs to exactly one group");
                    // Every group's last tile stays inside the layout.
                    for group in 0..layout.group_count() {
                        let (_, end) = layout.group_tile(group, aligned_len - BLOCK, BLOCK);
                        assert!(end <= total, "group {group} tile runs past the layout");
                    }
                }
                // Width 1 is the pre-interleave layout, byte for byte.
                let lane_major = StagingLayout::new(base, aligned_len, stride);
                for lane in 0..grouping {
                    assert_eq!(lane_major.group_base(lane), lane * stride);
                }
            }
        }
    }

    /// A staging area shorter than the batch's layout is refused up front, as a
    /// resource error, rather than being discovered as a slice panic partway
    /// through the fill. One check covers every lane of every family.
    #[test]
    fn short_staging_is_refused_before_the_fill() {
        const BLOCK: usize = gf_simd::INPUT_BATCH_BLOCK_BYTES;
        let source = vec![0xA5u8; 512];
        let refs = [source.as_slice()];
        for interleave in [1usize, 8] {
            let contract = KernelContract {
                stride: BLOCK,
                input_grouping: 8,
                tile_bytes: TABLE_TILE_BYTES,
                skewed_lanes: true,
                interleave_lanes: interleave,
                packed_rounds: false,
                stripe_columns: false,
                packed_round_len: 0,
            };
            let stride = lane_stride(contract, 512);
            let needed = StagingLayout::new(contract, 512, stride)
                .total_bytes()
                .unwrap();
            let mut provider = InMemorySourceProvider { sources: &refs };
            let mut staging = AlignedBuffer::new(needed - 1);
            // Sized for the whole batch (one slot per lane), so the refusal
            // exercised here is the staging-layout check, not the transfer one.
            let mut transfer =
                AlignedBuffer::new(contract.input_grouping * transfer_slot_stride(512).unwrap());
            let mut slice_lens = [0usize; MAX_INPUT_GROUPING];
            let result = fill_staging(
                ResolvedKernel::Simd,
                &mut staging,
                &mut transfer,
                &mut provider,
                0,
                0,
                512,
                512,
                contract,
                &mut slice_lens,
            );
            assert!(
                matches!(result, Err(Par2Error::ResourceLimitExceeded { .. })),
                "interleave {interleave} accepted a short staging area"
            );
        }
    }

    /// The block-interleaved staging layout is a pure relocation of the same
    /// bytes: for every interleave width, every live-input count and every
    /// tile, the accumulated recovery bytes must equal the lane-major layout's
    /// — and must equal the word-wise `Portable` kernel's, so two broken
    /// layouts cannot agree their way to a pass.
    ///
    /// The live counts straddle the interleave boundary on purpose: eleven live
    /// inputs at width eight is one full group and one partly-live group, and
    /// three is the width at which dispatch leaves the CLMUL pass for the VTBL
    /// kernel, which reads the same layout.
    #[test]
    fn interleaved_staging_matches_lane_major_and_the_word_wise_kernel() {
        const BLOCK: usize = gf_simd::INPUT_BATCH_BLOCK_BYTES;
        // A whole number of blocks, not a whole number of tiles, with sources
        // shorter than the stripe so the zero padding is live.
        const SLICE: usize = 8 * 1024 + 96;
        let sources: Vec<Vec<u8>> = (0..MAX_INPUT_GROUPING)
            .map(|source| {
                (0..(SLICE - source * 37))
                    .map(|index| (index.wrapping_mul(31) ^ (source * 53) ^ (index >> 5)) as u8)
                    .collect()
            })
            .collect();
        let refs = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let exponents: Vec<RecoveryExponent> = vec![0, 1, 2, 31, 100];
        let simd = KernelContract::for_kernel(ResolvedKernel::Simd, 512);
        let aligned_len = round_up(SLICE, BLOCK).unwrap();

        let run = |kernel: ResolvedKernel, contract: KernelContract, live: usize| -> Vec<u8> {
            let mut provider = InMemorySourceProvider { sources: &refs };
            let mut staging =
                AlignedBuffer::new(contract.input_grouping * lane_stride(contract, aligned_len));
            let mut transfer = AlignedBuffer::new(
                contract.input_grouping * transfer_slot_stride(aligned_len).unwrap(),
            );
            let mut slice_lens = [0usize; MAX_INPUT_GROUPING];
            fill_staging(
                kernel,
                &mut staging,
                &mut transfer,
                &mut provider,
                0,
                0,
                SLICE,
                aligned_len,
                contract,
                &mut slice_lens,
            )
            .unwrap();
            let factors = FactorSource::new(refs.len());
            let mut output = AlignedBuffer::new(exponents.len() * aligned_len);
            #[cfg(target_arch = "x86_64")]
            let mut jit_workspaces: Vec<
                reedsolomon_rs::xor_jit::packed::PackedJitWorkspace,
            > = vec![Default::default()];
            accumulate_batch(
                kernel,
                output.as_bytes_mut(),
                &staging,
                &factors,
                &exponents,
                0,
                live,
                aligned_len,
                aligned_len,
                contract,
                exponents.len(),
                #[cfg(target_arch = "x86_64")]
                &mut jit_workspaces,
                #[cfg(target_arch = "x86_64")]
                usize::MAX,
            )
            .unwrap();
            output.as_bytes().to_vec()
        };

        // Groupings that are and are not multiples of the interleave: twelve
        // inputs eight-wide is a group of eight and a group of four, which is
        // the `RARPAR_PAR2_CREATE_GROUPING=12` pin's shape and the only one
        // where a group's width differs from the nominal interleave.
        for grouping in [12usize, 16, MAX_INPUT_GROUPING] {
            let portable = KernelContract {
                input_grouping: grouping,
                ..KernelContract::for_kernel(ResolvedKernel::Portable, 512)
            };
            for live in [1usize, 3, 8, 11, grouping] {
                let live = live.min(grouping).min(refs.len());
                let definition = run(ResolvedKernel::Portable, portable, live);
                for tile_bytes in [UNTILED, 8192usize, 2048] {
                    let mut lane_major: Option<Vec<u8>> = None;
                    for interleave in [1usize, 2, 4, 8, 16] {
                        let contract = KernelContract {
                            stride: BLOCK,
                            tile_bytes,
                            input_grouping: grouping,
                            interleave_lanes: interleave,
                            ..simd
                        };
                        let got = run(ResolvedKernel::Simd, contract, live);
                        let case = format!(
                            "grouping={grouping} interleave={interleave} \
                             tile={tile_bytes} live={live}"
                        );
                        assert_eq!(
                            got, definition,
                            "simd {case} diverged from the word-wise kernel"
                        );
                        match &lane_major {
                            None => lane_major = Some(got),
                            Some(expected) => assert_eq!(
                                &got, expected,
                                "simd {case} diverged from the lane-major layout"
                            ),
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn zero_input_produces_zero_recovery_blocks() {
        let encoder = ForwardEncoder::new(256, vec![0, 5]).unwrap();
        let blocks = encoder
            .encode(&[], &ForwardEncoderOptions::default())
            .unwrap();
        assert_eq!(blocks.len(), 2);
        assert!(
            blocks
                .iter()
                .all(|block| block.data.iter().all(|&byte| byte == 0))
        );
    }
}
