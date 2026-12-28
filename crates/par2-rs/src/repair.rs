//! PAR2 repair orchestration using Reed-Solomon decoding over GF(2^16).
//!
//! This module implements the full repair pipeline:
//! 1. Analyze verification results to identify missing/damaged slices
//! 2. Build a repair plan (decode matrix from Gaussian elimination)
//! 3. Execute repair by reading recovery data, XOR-ing out known contributions,
//!    and multiplying by the decode matrix to reconstruct missing slices
//! 4. Write repaired data back to files

use rayon::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::mem::MaybeUninit;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

use crate::cpu_repair_controller::{
    ControllerAddResult, ControllerAddStatus, ControllerExecutionEvent, ControllerExecutionTrace,
    ControllerFailurePhase, ControllerLayout, ControllerLifecycle, CpuControllerPlan,
    CpuMethodContract, CpuPrefetch, InputBatch,
};
use crate::error::{Par2Error, Result};
use crate::gf;
use crate::matrix;
use crate::par2_set::Par2FileSet;
use crate::types::{
    CancellationToken, FileId, MAX_SLICES_PER_FILE, MAX_TOTAL_INPUT_SLICES, ProgressCallback,
    ProgressPhase, ProgressStage, ProgressUpdate,
};
use crate::verify::{FileAccess, FileRangeReader, Repairability, VerificationResult};

/// Default repair workspace budget. It pays for the controller's streamed
/// data chunk and for whatever persistent state the selected arithmetic
/// method keeps, so it also sets how many passes a heavily damaged set costs:
/// at 64 MiB a 32768-slice set missing thousands of slices was down to a chunk
/// of a few kilobytes, and the XOR-JIT tier's compile-once codebook — the
/// shape that tier was tuned for — could not fit beside the data buffers at
/// all. At 128 MiB the transform arm could keep only half the workers of a
/// 16-thread pool busy on a 20 GiB set missing 9% of its slices; 512 MiB runs
/// every worker and nearly halves that repair, and is where the gain per
/// doubling flattens.
///
/// The default is an eighth of the host's memory (its cgroup limit when that
/// is smaller), held between [`REPAIR_MEMORY_LIMIT_MIN`] and
/// [`REPAIR_MEMORY_LIMIT_MAX`]: 512 MiB on a host with 4 GiB or more, 128 MiB
/// on one with 1 GiB or less or whose memory cannot be read.
pub(crate) fn default_repair_memory_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| repair_memory_limit_for(crate::create::host_memory()))
}

/// The smallest default repair budget, and the one a host of unknown size
/// gets.
pub(crate) const REPAIR_MEMORY_LIMIT_MIN: usize = 128 * 1024 * 1024;
/// The largest default repair budget.
pub(crate) const REPAIR_MEMORY_LIMIT_MAX: usize = 512 * 1024 * 1024;

fn repair_memory_limit_for(host_memory: Option<u64>) -> usize {
    host_memory
        .map(|bytes| usize::try_from(bytes / 8).unwrap_or(usize::MAX))
        .unwrap_or(REPAIR_MEMORY_LIMIT_MIN)
        .clamp(REPAIR_MEMORY_LIMIT_MIN, REPAIR_MEMORY_LIMIT_MAX)
}
/// The decode matrix is a transient planning workspace whose size is set by
/// the damage (missing^2 + missing*total words), not by streaming buffer
/// tuning. Give it its own budget floor so tight slice-buffer limits do not
/// refuse legitimately repairable sets; an explicitly larger `memory_limit`
/// raises it further. Bounded in practice by the 32768-slice spec cap.
const MATRIX_WORKSPACE_BUDGET_FLOOR: usize = 1024 * 1024 * 1024;
const XOR_OUT_PAR_CHUNK: usize = 16;
#[cfg(not(all(
    any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ),
    par2_bench_diagnostics
)))]
const CPU_CONTROLLER_BUDGET_INPUTS: usize = 12;
// A deliberately instrumented build may test the reference's 16-source
// grouping. Normal builds retain their 12-entry scratch and policy.
#[cfg(all(
    any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ),
    par2_bench_diagnostics
))]
const CPU_CONTROLLER_BUDGET_INPUTS: usize = 16;

/// A plan for repairing missing/damaged slices.
#[derive(Debug, Clone)]
pub struct RepairPlan {
    /// The missing input slices as (FileId, slice_index) pairs.
    pub missing_slices: Vec<(FileId, u32)>,
    /// Global indices of missing slices in the concatenated input slice ordering.
    pub missing_global_indices: Vec<usize>,
    /// Global indices of source slices that are already available and will be read as inputs.
    pub available_input_global_indices: Vec<usize>,
    /// Which recovery block exponents to use (one per missing slice).
    pub recovery_exponents: Vec<u32>,
    /// The inverted decode matrix rows (each row has `missing_slices.len()` entries).
    pub decode_matrix: matrix::Matrix,
    /// Full repair coefficients, built on first use: see
    /// [`RepairPlan::input_factors`].
    input_factors: std::sync::OnceLock<matrix::Matrix>,
    /// The PAR2 slice size in bytes.
    pub slice_size: u64,
    /// Constants for all input slices (needed for XOR-out step).
    pub constants: Vec<u16>,
    /// Total number of input slices across all files.
    pub total_input_slices: usize,
    /// Mapping from global slice index to (FileId, local_slice_index).
    pub global_to_file: Vec<(FileId, u32)>,
}

impl RepairPlan {
    /// Full repair coefficients, one row per missing slice, with columns
    /// ordered as `available_input_global_indices` followed by
    /// `recovery_exponents`.
    ///
    /// Only the dense executors read this matrix, and it is the plan's
    /// largest allocation (missing slices times every input slice, two bytes
    /// each), so it is built from `decode_matrix` on the first call rather
    /// than by [`plan_repair`]. A repair the transform arm completes never
    /// builds it.
    pub fn input_factors(&self) -> &matrix::Matrix {
        self.input_factors.get_or_init(|| {
            matrix::expand_repair_factors(
                &self.decode_matrix,
                &self.available_input_global_indices,
                &self.recovery_exponents,
                &self.constants,
            )
        })
    }
}

/// Plan a repair operation based on verification results.
///
/// Examines the verification result to find missing/damaged slices, selects
/// recovery blocks to use, and builds the decode matrix via Gaussian elimination.
pub fn plan_repair(
    par2_set: &Par2FileSet,
    verification: &VerificationResult,
) -> Result<RepairPlan> {
    plan_repair_with_memory_limit(par2_set, verification, Some(default_repair_memory_limit()))
}

/// Hands freed heap pages back to the system.
///
/// Verification's staging buffers are freed by the time a repair is planned,
/// but glibc keeps the pages of large freed blocks in its arenas, so they
/// would still count against the process while the repair workspace is
/// allocated beside them. Apple's allocator keeps them resident as well and
/// has no call that gives them up: `malloc_zone_pressure_relief` was measured
/// to leave the peak unchanged, so a repair there peaks at the workspace plus
/// what verification staged.
fn release_freed_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim` takes no pointers; it only returns free heap
    // pages to the system and is safe to call from any thread.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Plan a repair operation using an explicit repair workspace memory limit.
pub fn plan_repair_with_memory_limit(
    par2_set: &Par2FileSet,
    verification: &VerificationResult,
    memory_limit: Option<usize>,
) -> Result<RepairPlan> {
    // Check repairability.
    match &verification.repairable {
        Repairability::NotNeeded => {
            return Err(Par2Error::ReedSolomonError {
                reason: "no repair needed".to_string(),
            });
        }
        Repairability::Insufficient {
            blocks_needed,
            blocks_available,
            deficit,
        } => {
            return Err(Par2Error::InsufficientRecoveryData {
                needed: *blocks_needed,
                available: *blocks_available,
                deficit: *deficit,
            });
        }
        Repairability::IncompleteMetadata { file_ids } => {
            return Err(Par2Error::InsufficientCriticalData {
                reason: format!("missing File Description packets for {file_ids:?}"),
            });
        }
        Repairability::ResourceLimited { reason } => {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!("PAR2 verification is resource-limited: {reason}"),
            });
        }
        Repairability::Repairable { .. } => {}
    }
    crate::par2_set::checked_slice_len(par2_set.slice_size)?;

    // Verification is over and the repair workspace is not allocated yet.
    release_freed_memory();

    // A file without a description has an unknown slice count, so every file
    // after it would land at the wrong global slice index. Refuse whatever
    // the caller's verdict says.
    let undescribed: Vec<FileId> = par2_set
        .recovery_file_ids
        .iter()
        .copied()
        .filter(|id| par2_set.file_description(id).is_none())
        .collect();
    if !undescribed.is_empty() {
        return Err(Par2Error::InsufficientCriticalData {
            reason: format!("missing File Description packets for {undescribed:?}"),
        });
    }

    // Build the global slice index mapping.
    // Global ordering: files in order of recovery_file_ids, slices in order within each file.
    let mut global_to_file: Vec<(FileId, u32)> = Vec::new();
    for file_id in &par2_set.recovery_file_ids {
        if let Some(desc) = par2_set.file_description(file_id) {
            let slice_count =
                usize::try_from(par2_set.slice_count_for_file(desc.length)).map_err(|_| {
                    Par2Error::ResourceLimitExceeded {
                        reason: format!(
                            "file {} has more than {MAX_SLICES_PER_FILE} addressable PAR2 slices",
                            desc.filename
                        ),
                    }
                })?;
            if slice_count > MAX_SLICES_PER_FILE {
                return Err(Par2Error::ResourceLimitExceeded {
                    reason: format!(
                        "file {} has {slice_count} PAR2 slices; max is {MAX_SLICES_PER_FILE}",
                        desc.filename
                    ),
                });
            }
            for s in 0..slice_count {
                global_to_file.push((*file_id, s as u32));
            }
        }
    }
    let total_input_slices = global_to_file.len();
    if total_input_slices > MAX_TOTAL_INPUT_SLICES {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!(
                "recovery set has {total_input_slices} input slices; PAR2 supports at most {MAX_TOTAL_INPUT_SLICES}"
            ),
        });
    }

    // Identify missing slices (global indices).
    let mut missing_slices: Vec<(FileId, u32)> = Vec::new();
    let mut missing_global_indices: Vec<usize> = Vec::new();

    let mut global_idx = 0usize;
    for file_id in &par2_set.recovery_file_ids {
        let desc = match par2_set.file_description(file_id) {
            Some(d) => d,
            None => continue,
        };
        let slice_count =
            usize::try_from(par2_set.slice_count_for_file(desc.length)).map_err(|_| {
                Par2Error::ResourceLimitExceeded {
                    reason: format!(
                        "file {} has more than {MAX_SLICES_PER_FILE} addressable PAR2 slices",
                        desc.filename
                    ),
                }
            })?;
        if slice_count > MAX_SLICES_PER_FILE {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!(
                    "file {} has {slice_count} PAR2 slices; max is {MAX_SLICES_PER_FILE}",
                    desc.filename
                ),
            });
        }

        // Find this file's verification result.
        let file_verif = verification.files.iter().find(|fv| fv.file_id == *file_id);

        for s in 0..slice_count {
            let is_valid = file_verif
                .map(|fv| fv.valid_slices.get(s).copied().unwrap_or(false))
                .unwrap_or(false);

            if !is_valid {
                missing_slices.push((*file_id, s as u32));
                missing_global_indices.push(global_idx + s);
            }
        }
        global_idx += slice_count;
    }

    let missing_count = missing_slices.len();
    debug!("repair: {missing_count} missing slices identified");

    // Select recovery exponents. Try the first N available; if the decode
    // matrix is singular (bad recovery block), skip that exponent and retry
    // with the next available one.
    let mut all_exponents: Vec<u32> = par2_set.recovery_slices.keys().copied().collect();
    all_exponents.sort_unstable();

    if all_exponents.len() < missing_count {
        return Err(Par2Error::InsufficientRecoveryData {
            needed: missing_count as u32,
            available: all_exponents.len() as u32,
            deficit: (missing_count - all_exponents.len()) as u32,
        });
    }
    if let Some(reason) =
        repair_matrix_limit_reason(total_input_slices, missing_count, memory_limit)
    {
        return Err(Par2Error::ResourceLimitExceeded { reason });
    }

    // Compute constants for all input slices.
    let constants = gf::input_slice_constants(total_input_slices);
    let missing_set: HashSet<usize> = missing_global_indices.iter().copied().collect();
    let available_input_global_indices: Vec<usize> = (0..total_input_slices)
        .filter(|global_idx| !missing_set.contains(global_idx))
        .collect();

    // Try building the decode matrix, skipping corrupt or singular recovery
    // blocks. Payload validation is lazy: only selected blocks are hashed,
    // each at most once, so undamaged repairs never pay for unused volumes.
    let mut skip_set: HashSet<usize> = HashSet::new();
    let mut validated_exponents: HashMap<u32, bool> = HashMap::new();
    let (recovery_exponents, decode) = loop {
        let selected_indices: Vec<usize> = all_exponents
            .iter()
            .enumerate()
            .filter(|(i, _)| !skip_set.contains(i))
            .map(|(i, _)| i)
            .take(missing_count)
            .collect();
        let selected: Vec<u32> = selected_indices
            .iter()
            .map(|&idx| all_exponents[idx])
            .collect();

        if selected.len() < missing_count {
            return Err(Par2Error::InsufficientRecoveryData {
                needed: missing_count as u32,
                available: selected.len() as u32,
                deficit: (missing_count - selected.len()) as u32,
            });
        }

        let mut corrupt_selection = None;
        for (position, &exponent) in selected.iter().enumerate() {
            let valid = *validated_exponents.entry(exponent).or_insert_with(|| {
                let slice = &par2_set.recovery_slices[&exponent];
                match slice
                    .data
                    .validate_packet_hash(par2_set.recovery_set_id.as_bytes(), exponent)
                {
                    Ok(valid) => {
                        if !valid {
                            warn!(
                                "recovery block exponent {exponent} failed packet hash validation, skipping"
                            );
                        }
                        valid
                    }
                    Err(error) => {
                        warn!("recovery block exponent {exponent} is unreadable ({error}), skipping");
                        false
                    }
                }
            });
            if !valid {
                corrupt_selection = Some(selected_indices[position]);
                break;
            }
        }
        if let Some(skip_idx) = corrupt_selection {
            skip_set.insert(skip_idx);
            continue;
        }

        // Only the inverse is built here. The wide coefficient matrix is
        // expanded from it on demand: see `RepairPlan::input_factors`.
        match matrix::build_decode_matrix_with_bad_row(
            &missing_global_indices,
            &selected,
            &constants,
        ) {
            Ok(decode) => break (selected, decode),
            Err(matrix_error) => {
                let mut skip_idx = matrix_error
                    .bad_row
                    .and_then(|row| selected_indices.get(row).copied());
                if skip_idx.is_none() {
                    for candidate_idx in &selected_indices {
                        let trial: Vec<u32> = all_exponents
                            .iter()
                            .enumerate()
                            .filter(|(idx, _)| !skip_set.contains(idx) && idx != candidate_idx)
                            .map(|(_, &exponent)| exponent)
                            .take(missing_count)
                            .collect();
                        if trial.len() < missing_count {
                            continue;
                        }
                        if matrix::build_decode_matrix_with_bad_row(
                            &missing_global_indices,
                            &trial,
                            &constants,
                        )
                        .is_ok()
                        {
                            skip_idx = Some(*candidate_idx);
                            break;
                        }
                    }
                }
                let skip_idx = skip_idx.unwrap_or_else(|| {
                    *selected_indices
                        .last()
                        .expect("singular repair selection must contain at least one row")
                });
                warn!(
                    "recovery exponent {} produced singular matrix, skipping",
                    all_exponents[skip_idx]
                );
                skip_set.insert(skip_idx);
            }
        }
    };

    info!(
        "repair plan: {} missing slices, {} recovery blocks selected",
        missing_count,
        recovery_exponents.len()
    );

    Ok(RepairPlan {
        missing_slices,
        missing_global_indices,
        available_input_global_indices,
        recovery_exponents,
        decode_matrix: decode,
        input_factors: std::sync::OnceLock::new(),
        slice_size: par2_set.slice_size,
        constants,
        total_input_slices,
        global_to_file,
    })
}

pub(crate) fn repair_matrix_resource_limit_reason(
    par2_set: &Par2FileSet,
    verification: &VerificationResult,
    memory_limit: Option<usize>,
) -> Result<Option<String>> {
    if !matches!(verification.repairable, Repairability::Repairable { .. }) {
        return Ok(None);
    }

    let total_input_slices = total_input_slices_for_set(par2_set)?;
    let missing_count = verification.total_missing_blocks as usize;
    Ok(repair_matrix_limit_reason(
        total_input_slices,
        missing_count,
        memory_limit,
    ))
}

/// Options controlling repair execution.
pub struct RepairOptions {
    /// If set, repair will check this token and stop early if cancelled.
    pub cancel: Option<CancellationToken>,
    /// If set, called with progress updates during repair.
    pub progress: Option<ProgressCallback>,
    /// Maximum transient repair workspace size in bytes.
    ///
    /// The CPU repair controller sizes its streamed chunks from this budget.
    /// Caller-provided solvers supplied through [`execute_repair_with_solver`]
    /// retain their explicit in-memory contract.
    ///
    /// If `None`, the crate default is used: an eighth of the host's memory,
    /// no less than 128 MiB and no more than 512 MiB.
    pub memory_limit: Option<usize>,
    /// Whether, and against what, [`execute_repair_with_options`] checks each
    /// slice it rebuilds as it writes it. The default,
    /// [`RebuiltCheckMode::Off`], checks nothing and costs nothing.
    pub rebuilt_check: RebuiltCheckMode,
}

impl Default for RepairOptions {
    fn default() -> Self {
        Self {
            cancel: None,
            progress: None,
            memory_limit: Some(default_repair_memory_limit()),
            rebuilt_check: RebuiltCheckMode::Off,
        }
    }
}

/// The in-memory check [`execute_repair_with_options`] makes on each slice it
/// rebuilds, as the bytes are handed to [`FileAccess::write_file_range`].
///
/// A slice that fails stops the repair with
/// [`Par2Error::RebuiltSliceCheckFailed`], naming the file, the slice and the
/// [`RebuiltSliceCheck`](crate::RebuiltSliceCheck) that failed. The check
/// covers the bytes the repair wrote, not what the storage kept: it does not
/// read the file back. Durability and any read-back are the caller's concern.
#[derive(Clone, Default)]
pub enum RebuiltCheckMode {
    /// No check: the repair writes the rebuilt slices and returns, with no
    /// hashing, buffering or allocation for a check. For callers that verify
    /// the output themselves.
    #[default]
    Off,
    /// Each rebuilt slice's CRC32 and MD5, zero-padded to the slice size,
    /// must match the set's IFSC entry.
    Standard,
    /// Each rebuilt slice the index covers must match its BLAKE3 slice
    /// digest, in place of its CRC32 and MD5, neither of which is computed;
    /// a slice the index does not cover gets the standard check. Get the
    /// index from [`Blake3Verifier::index`](crate::Blake3Verifier::index).
    ///
    /// The repair writes only into the plan's missing slices and reads only
    /// the slices the plan treats as present, so after a
    /// [`RebuiltSliceCheck::Blake3`](crate::RebuiltSliceCheck::Blake3) failure
    /// the caller can run the same plan again with
    /// [`RebuiltCheckMode::Standard`]; if that passes, the index was wrong for
    /// that slice, not the rebuilt data.
    #[cfg(feature = "blake3")]
    Blake3(std::sync::Arc<crate::Blake3Index>),
}

#[derive(Clone, Copy)]
struct FactorIndex {
    factor: u16,
    input_idx: u16,
}

#[derive(Clone, Debug)]
pub(crate) struct RepairWriteTarget {
    pub(crate) file_id: FileId,
    pub(crate) filename: String,
    pub(crate) offset: u64,
    pub(crate) file_end: u64,
}

pub(crate) fn check_cancel(options: &RepairOptions) -> Result<()> {
    if let Some(ref cancel) = options.cancel
        && cancel.is_cancelled()
    {
        return Err(Par2Error::Cancelled);
    }
    Ok(())
}

fn recv_with_cancel<T>(
    receiver: &std::sync::mpsc::Receiver<T>,
    cancel: Option<&CancellationToken>,
    reason: &'static str,
) -> Result<T> {
    loop {
        match receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(value) => return Ok(value),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if cancel.is_some_and(|token| token.is_cancelled()) {
                    return Err(Par2Error::Cancelled);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(Par2Error::ReedSolomonError {
                    reason: reason.to_string(),
                });
            }
        }
    }
}

fn estimated_repair_matrix_bytes(total_inputs: usize, missing_rows: usize) -> usize {
    let working_words = missing_rows
        .saturating_mul(missing_rows)
        .saturating_add(missing_rows.saturating_mul(total_inputs));
    working_words.saturating_mul(std::mem::size_of::<u16>())
}

fn repair_memory_limit_bytes(memory_limit: Option<usize>) -> usize {
    memory_limit.unwrap_or_else(default_repair_memory_limit)
}

fn repair_matrix_limit_reason(
    total_input_slices: usize,
    missing_count: usize,
    memory_limit: Option<usize>,
) -> Option<String> {
    if total_input_slices > MAX_TOTAL_INPUT_SLICES {
        return Some(format!(
            "recovery set has {total_input_slices} input slices; PAR2 supports at most {MAX_TOTAL_INPUT_SLICES}"
        ));
    }
    let estimated = estimated_repair_matrix_bytes(total_input_slices, missing_count);
    let limit = repair_memory_limit_bytes(memory_limit).max(MATRIX_WORKSPACE_BUDGET_FLOOR);
    (estimated > limit).then(|| {
        format!(
            "repair matrix for {missing_count} missing slices would require {estimated} bytes, exceeding the {limit} byte matrix workspace budget"
        )
    })
}

fn total_input_slices_for_set(par2_set: &Par2FileSet) -> Result<usize> {
    let mut total = 0usize;
    for file_id in &par2_set.recovery_file_ids {
        let Some(desc) = par2_set.file_description(file_id) else {
            continue;
        };
        let slice_count =
            usize::try_from(par2_set.slice_count_for_file(desc.length)).map_err(|_| {
                Par2Error::ResourceLimitExceeded {
                    reason: format!(
                        "file {} has more than {MAX_SLICES_PER_FILE} addressable PAR2 slices",
                        desc.filename
                    ),
                }
            })?;
        if slice_count > MAX_SLICES_PER_FILE {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!(
                    "file {} has {slice_count} PAR2 slices; max is {MAX_SLICES_PER_FILE}",
                    desc.filename
                ),
            });
        }
        total = total.saturating_add(slice_count);
    }
    Ok(total)
}

fn cpu_controller_plan(
    current_slice_size: usize,
    output_count: usize,
    worker_count: usize,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] method: CpuMethodContract,
    allocated_staging_width: usize,
) -> CpuControllerPlan {
    CpuControllerPlan::new_with_input_grouping_and_staging_width(
        current_slice_size,
        output_count,
        worker_count,
        method,
        method.input_grouping(),
        allocated_staging_width,
    )
}

/// Largest chunk, in 16-bit words, whose controller allocation for `method`
/// fits `controller_budget`, capped at the slice's `word_count`. `None` when
/// even a single word does not fit.
///
/// `ControllerBufferAccounting` is one physical row length times a fixed row
/// count, and that row length only ever grows with the chunk, so the fit
/// predicate is monotone and a binary search lands on the exact largest
/// chunk. Halving instead leaves up to half the limit unspent, and the chunk
/// is what sets the pass count over the sources.
fn largest_fitting_chunk_words(
    word_count: usize,
    output_count: usize,
    workers: usize,
    method: CpuMethodContract,
    allocated_staging_width: usize,
    controller_budget: usize,
) -> Option<usize> {
    let fits = |chunk_words: usize| {
        cpu_controller_plan(
            chunk_words.saturating_mul(2),
            output_count,
            workers,
            method,
            allocated_staging_width,
        )
        .buffer_accounting()
        .total_bytes
            <= controller_budget
    };
    let word_count = word_count.max(1);
    if !fits(1) {
        return None;
    }
    if fits(word_count) {
        return Some(word_count);
    }
    // `low` always fits, `high` never does. The layout rounds the surviving
    // chunk up to the method's stride itself, so the answer needs no further
    // granule rounding for `CpuControllerPlan` to hold its alignment
    // invariants.
    let (mut low, mut high) = (1usize, word_count);
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if fits(mid) {
            low = mid;
        } else {
            high = mid;
        }
    }
    Some(low)
}

fn controller_execution_parameters(
    plan: &RepairPlan,
    options: &RepairOptions,
    method: CpuMethodContract,
    allocated_staging_width: usize,
    persistent_bytes: usize,
    workers: usize,
) -> Result<(usize, usize, CpuControllerPlan)> {
    let word_count = (plan.slice_size as usize / 2).max(1);
    let limit = options
        .memory_limit
        .unwrap_or_else(default_repair_memory_limit);
    let output_count = plan.missing_slices.len();
    let controller_budget = limit.checked_sub(persistent_bytes).ok_or_else(|| {
        Par2Error::ResourceLimitExceeded {
            reason: format!(
                "persistent CPU repair state needs {persistent_bytes} bytes, exceeding the {limit} byte memory limit"
            ),
        }
    })?;
    let chunk_words = largest_fitting_chunk_words(
        word_count,
        output_count,
        workers,
        method,
        allocated_staging_width,
        controller_budget,
    )
    .ok_or_else(|| {
        let minimum_bytes =
            cpu_controller_plan(2, output_count, workers, method, allocated_staging_width)
                .buffer_accounting()
                .total_bytes;
        Par2Error::ResourceLimitExceeded {
            reason: format!(
                "CPU repair controller needs at least {minimum_bytes} bytes, leaving {controller_budget} bytes after persistent state"
            ),
        }
    })?;
    let controller = cpu_controller_plan(
        chunk_words.saturating_mul(2),
        output_count,
        workers,
        method,
        allocated_staging_width,
    );
    Ok((chunk_words, limit, controller))
}

pub(crate) fn build_write_targets(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
) -> Result<Vec<RepairWriteTarget>> {
    plan.missing_slices
        .iter()
        .map(|(file_id, local_slice)| {
            let desc =
                par2_set
                    .file_description(file_id)
                    .ok_or_else(|| Par2Error::ReedSolomonError {
                        reason: format!("file description not found for {file_id}"),
                    })?;
            Ok(RepairWriteTarget {
                file_id: *file_id,
                filename: desc.filename.clone(),
                offset: *local_slice as u64 * plan.slice_size,
                file_end: desc.length,
            })
        })
        .collect()
}

fn grouped_input_factors(coefficients: &matrix::Matrix) -> Vec<Vec<FactorIndex>> {
    (0..coefficients.rows)
        .map(|row_idx| {
            coefficients
                .row(row_idx)
                .iter()
                .enumerate()
                .filter_map(|(input_idx, &factor)| {
                    if factor == 0 {
                        None
                    } else {
                        Some(FactorIndex {
                            factor,
                            input_idx: input_idx as u16,
                        })
                    }
                })
                .collect()
        })
        .collect()
}

// Cache-tile preferences are scheduling capabilities, not correctness limits.
const PLAIN_IDEAL_CHUNK_BYTES: usize = 32 * 1024;
const FOLDED_IDEAL_CHUNK_BYTES: usize = 8 * 1024;

/// The folded kernels' wide batch: six six-source groups over a 16 KiB tile.
/// The kernels read and write the destination tile once per call (one call
/// covers two groups on the 512-bit tiers, one group otherwise). When many
/// slices are rebuilt, the tiles of all of them together are far larger than
/// the core's own caches, so a call that starts a batch pays to bring its tile
/// in, and more groups per batch let the later calls find it still in L1.
/// Measured on a 512-bit GFNI core, 1536 sources to 512 missing 1 MiB slices
/// on one thread: 62.1 Gcycles at twelve sources over 8 KiB, 53.5 at
/// twenty-four, 51.4 at twenty-four over 16 KiB, and 49.0 at thirty-six over
/// 16 KiB; forty-eight gave no further gain.
const FOLDED_WIDE_INPUT_GROUPING: usize = 6 * crate::gf_simd::FOLDED_GROUP;
const FOLDED_WIDE_CHUNK_BYTES: usize = 16 * 1024;
/// The wide batch is taken only when the outputs' tiles together exceed this,
/// at the wide tile. Below it every output's tile stays cache-resident across
/// a batch, so the wide batch only stages more sources for no gain.
const FOLDED_WIDE_MIN_TILE_SET_BYTES: usize = 1024 * 1024;

/// Folded groups in one batch, bounding the compute worker's staging views.
const MAX_FOLDED_GROUPS: usize = FOLDED_WIDE_INPUT_GROUPING / crate::gf_simd::FOLDED_GROUP;

/// ParPar's aarch64 staging block: `sizeof(uint8x16x2_t)`, the `blockLen`
/// argument every aarch64 `GF_PREPARE_PACKED_FUNCS` invocation passes
/// (`parpar/gf16/gf16_clmul_neon.c:27`, `gf16_shuffle_neon.c`'s matching call).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
const NEON_PACKED_BLOCK_BYTES: usize = 32;

/// ParPar's aarch64 checksum width: `sizeof(uint8x16_t)`, the final
/// `GF_PREPARE_PACKED_FUNCS` argument, and the width
/// `gf16_checksum_block_neon` (`parpar/gf16/gf16_checksum_arm.h:35-45`)
/// accumulates into.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
const NEON_PACKED_CHECKSUM_BYTES: usize = 16;

/// Selection gate for [`CpuKernelKind::NeonPacked`]. `RARPAR_PAR2_NEON_PACKED=0`
/// pins the previous [`CpuKernelKind::Plain`] contract so the two staging
/// shapes can be A/B'd in one binary; the default is the oracle's shape.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "arm", target_endian = "little")
))]
fn neon_packed_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        #[cfg(target_arch = "arm")]
        if !arm_neon() {
            return false;
        }
        std::env::var_os("RARPAR_PAR2_NEON_PACKED").is_none_or(|v| v != "0")
    })
}
/// ParPar's XOR-JIT AVX2 compute tile (`gf16mul.cpp`), and the largest tile
/// the cache rule below may choose.
#[cfg(target_arch = "x86_64")]
const XORJIT_AVX2_IDEAL_CHUNK_BYTES: usize = 128 * 1024;

/// ParPar's XOR-JIT SSE2 compute tile (`gf16mul.cpp`: "JIT is a little slow,
/// so larger blocks make things faster").
#[cfg(target_arch = "x86_64")]
const XORJIT_SSE2_IDEAL_CHUNK_BYTES: usize = 64 * 1024;

/// The tile used when the L3 cache cannot be read from CPUID.
#[cfg(target_arch = "x86_64")]
const XORJIT_FALLBACK_CHUNK_BYTES: usize = 16 * 1024;

/// How many times smaller than its share of the L3 the XOR-JIT working set
/// is kept. For every output row the kernel rereads its input group, so the
/// tile's staging (`input group x tile`) of every thread on one L3 must stay
/// cached. The operating system does not spread a process's pages evenly over
/// the cache's sets: a Windows host with depleted free lists gave a repair
/// 8x fewer sets than an even spread would, and the shipped 128 KiB tile ran
/// 2-5x slower there. A working set at 1/16 of the L3 measured within 1.3x
/// of an unskewed run with 8x and 16x fewer sets on a Ryzen 5 3600.
#[cfg(target_arch = "x86_64")]
const XORJIT_L3_HEADROOM: usize = 16;

/// The XOR-JIT compute tile for an L3 of `l3_bytes` shared by `sharing`
/// logical processors, with `input_grouping` inputs staged per pass: every
/// sharing processor's staging together fills `1 / XORJIT_L3_HEADROOM` of
/// the cache, never more than ParPar's tile.
#[cfg(target_arch = "x86_64")]
fn xorjit_tile_for_l3(l3_bytes: usize, sharing: usize, input_grouping: usize) -> usize {
    let per_thread = XORJIT_L3_HEADROOM
        .saturating_mul(sharing.max(1))
        .saturating_mul(input_grouping.max(1));
    (l3_bytes / per_thread).clamp(1, XORJIT_AVX2_IDEAL_CHUNK_BYTES)
}

/// The L3 size and the logical processors that share one L3, from AMD's
/// cache topology leaf (CPUID `0x8000_001D`). XOR-JIT is selected only on
/// AMD families, all of which report it when `TOPOEXT` is set.
#[cfg(target_arch = "x86_64")]
fn amd_l3_topology() -> Option<(usize, usize)> {
    use std::arch::x86_64::{__cpuid, __cpuid_count};
    const TOPOLOGY_LEAF: u32 = 0x8000_001d;
    if __cpuid(0x8000_0000).eax < TOPOLOGY_LEAF || __cpuid(0x8000_0001).ecx & (1 << 22) == 0 {
        return None;
    }
    (0..16).find_map(|subleaf| {
        let leaf = __cpuid_count(TOPOLOGY_LEAF, subleaf);
        let kind = leaf.eax & 0x1f;
        let level = (leaf.eax >> 5) & 0x7;
        (kind == 3 && level == 3).then(|| {
            let line = (leaf.ebx & 0xfff) as usize + 1;
            let partitions = ((leaf.ebx >> 12) & 0x3ff) as usize + 1;
            let ways = (leaf.ebx >> 22) as usize + 1;
            let sets = leaf.ecx as usize + 1;
            let sharing = ((leaf.eax >> 14) & 0xfff) as usize + 1;
            (ways * partitions * line * sets, sharing)
        })
    })
}

#[cfg(all(test, target_arch = "x86_64"))]
thread_local! {
    static XORJIT_TILE_OVERRIDE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static XORJIT_WIDTH_OVERRIDE: std::cell::Cell<Option<reedsolomon_rs::xor_jit::JitWidth>> =
        const { std::cell::Cell::new(None) };
    static XORJIT_SELECTED_KERNEL: std::cell::Cell<Option<CpuKernelKind>> =
        const { std::cell::Cell::new(None) };
}

/// The XOR-JIT width repair runs with on this host: the AVX2 tier where it
/// is selected, otherwise the SSE2 width on processors without AVX2 or GFNI.
#[cfg(target_arch = "x86_64")]
fn repair_jit_width() -> Option<reedsolomon_rs::xor_jit::JitWidth> {
    #[cfg(test)]
    if let Some(width) = XORJIT_WIDTH_OVERRIDE.with(std::cell::Cell::get) {
        return Some(width);
    }
    reedsolomon_rs::xor_jit::JitWidth::detect()
        .or_else(reedsolomon_rs::xor_jit::JitWidth::detect_sse2)
}

/// The XOR-JIT compute tile for this host, read once.
#[cfg(target_arch = "x86_64")]
fn xorjit_ideal_chunk_bytes() -> usize {
    #[cfg(test)]
    if let Some(tile) = XORJIT_TILE_OVERRIDE.with(std::cell::Cell::get) {
        return tile;
    }
    static TILE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *TILE.get_or_init(|| {
        amd_l3_topology().map_or(XORJIT_FALLBACK_CHUNK_BYTES, |(l3, sharing)| {
            xorjit_tile_for_l3(
                l3,
                sharing,
                crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING,
            )
        })
    })
}

/// Compute workers for an XOR-JIT repair from a pool of `pool` threads on a
/// host with `logical` processors: two processors stay with the controller,
/// which builds each batch's code and reads, finishes and writes slices while
/// the workers compute. With every processor but one computing, the
/// controller waited for a processor and a Ryzen 5 3600 repair ran 6% longer.
#[cfg(target_arch = "x86_64")]
fn xorjit_compute_workers(pool: usize, logical: usize) -> usize {
    pool.min(logical.saturating_sub(2)).max(1)
}

/// 64-byte-aligned backing for the folded staging streams so every 32-byte
/// block sits cache-line aligned.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct StagingCell([u8; 64]);

fn staging_cells_for(bytes: usize) -> Vec<StagingCell> {
    vec![StagingCell([0u8; 64]); bytes.div_ceil(64)]
}

fn staging_bytes(cells: &[StagingCell]) -> &[u8] {
    // Safe: StagingCell is a plain 64-byte array with alignment 64; viewing
    // the contiguous cell storage as bytes narrows alignment only.
    unsafe { std::slice::from_raw_parts(cells.as_ptr() as *const u8, cells.len() * 64) }
}

fn staging_bytes_mut(cells: &mut [StagingCell]) -> &mut [u8] {
    unsafe { std::slice::from_raw_parts_mut(cells.as_mut_ptr() as *mut u8, cells.len() * 64) }
}

/// Persistent chunk-major controller output area.
///
/// Within each compute chunk, all output regions are contiguous, keeping the
/// active input/output working set local to the worker before the transfer
/// thread gathers one output for writing.
struct AlignedOutputArea {
    cells: Vec<StagingCell>,
}

impl AlignedOutputArea {
    fn new(output_count: usize, byte_len: usize) -> Self {
        Self {
            cells: staging_cells_for(output_count.saturating_mul(byte_len)),
        }
    }

    fn base(&mut self) -> usize {
        self.cells.as_mut_ptr() as *mut u8 as usize
    }
}

/// Lazily prepared multiply tables, one slot per distinct GF(2^16) factor.
/// Entries are boxed so references handed to worker threads stay valid; the
/// memo is fully populated before any parallel compute runs.
struct MemoEntry {
    prepared: crate::gf_simd::PreparedInputFactor,
    /// Affine matrix forms for the GFNI folded split-layout kernel; only built
    /// when that path is active.
    affine: Option<crate::gf_simd::AffineMulMatrices>,
    /// Shuffle2x table forms for the non-GFNI AVX2 folded kernel; only built
    /// when that path (AVX2 without GFNI) is active.
    shuffle2x: Option<crate::gf_simd::Shuffle2xTables>,
}

struct PreparedFactorMemo {
    slots: Vec<Option<Box<MemoEntry>>>,
}

impl PreparedFactorMemo {
    fn from_matrix(matrix: &matrix::Matrix, with_folded: bool) -> Self {
        let mut slots: Vec<Option<Box<MemoEntry>>> = (0..1usize << 16).map(|_| None).collect();
        // The folded split layout is shared; the GFNI affine kernel and the
        // non-GFNI shuffle2x kernel consume it with different coefficient
        // forms, so build whichever the active kernel needs.
        let uses_gfni = with_folded && crate::gf_simd::folded_uses_gfni();
        let uses_shuffle2x = with_folded && !uses_gfni;
        // Factor 0 backs the padding lanes of partially filled groups.
        let ensure = |factor: u16, slots: &mut Vec<Option<Box<MemoEntry>>>| {
            let slot = &mut slots[factor as usize];
            if slot.is_none() {
                *slot = Some(Box::new(MemoEntry {
                    prepared: crate::gf_simd::prepare_input_factor(factor),
                    affine: uses_gfni.then(|| crate::gf_simd::precompute_affine_matrices(factor)),
                    shuffle2x: uses_shuffle2x
                        .then(|| crate::gf_simd::precompute_shuffle2x_tables(factor)),
                }));
            }
        };
        ensure(0, &mut slots);
        for output_idx in 0..matrix.rows {
            for source_idx in 0..matrix.cols {
                ensure(matrix.get(output_idx, source_idx), &mut slots);
            }
        }
        Self { slots }
    }

    #[inline]
    fn get(&self, factor: u16) -> &crate::gf_simd::PreparedInputFactor {
        &self.slots[factor as usize]
            .as_deref()
            .expect("factor prepared during memo construction")
            .prepared
    }

    #[inline]
    fn get_affine(&self, factor: u16) -> &crate::gf_simd::AffineMulMatrices {
        self.slots[factor as usize]
            .as_deref()
            .expect("factor prepared during memo construction")
            .affine
            .as_ref()
            .expect("affine matrices built for the folded path")
    }

    #[inline]
    fn get_shuffle2x(&self, factor: u16) -> &crate::gf_simd::Shuffle2xTables {
        self.slots[factor as usize]
            .as_deref()
            .expect("factor prepared during memo construction")
            .shuffle2x
            .as_ref()
            .expect("shuffle2x tables built for the folded path")
    }
}

/// XOR-JIT tier (x86_64, AVX2- or AVX512-without-GFNI): packed dispatch for
/// every controller batch/output row. The normal bounded mode rotates two
/// strict-W^X arenas. AVX2 may instead retain one immutable repair codebook
/// when it fits without reducing the controller's data chunk.
#[cfg(target_arch = "x86_64")]
enum JitDispatchStorage {
    RepairCodebook(Arc<reedsolomon_rs::xor_jit::packed::Avx2Codebook>),
    ActiveArenas { arena_limit: usize },
}

#[cfg(target_arch = "x86_64")]
struct JitMemo {
    width: reedsolomon_rs::xor_jit::JitWidth,
    input_grouping: usize,
    output_count: usize,
    storage: JitDispatchStorage,
    reserved_bytes: usize,
}

#[cfg(target_arch = "x86_64")]
impl JitMemo {
    fn new(
        width: reedsolomon_rs::xor_jit::JitWidth,
        method: CpuMethodContract,
        output_count: usize,
        repair_factors: &[u16],
        codebook_limit: usize,
        available_bytes: usize,
    ) -> std::result::Result<Self, reedsolomon_rs::xor_jit::packed::PackedBuildError> {
        if !method.strict_wx_available {
            return Err(
                reedsolomon_rs::xor_jit::packed::PackedBuildError::InvalidInput(
                    "XOR-JIT method contract lacks strict W^X capability",
                ),
            );
        }
        let input_grouping = method.input_grouping();
        let codebook = matches!(width, reedsolomon_rs::xor_jit::JitWidth::Avx2)
            .then(|| {
                reedsolomon_rs::xor_jit::packed::Avx2Codebook::build(repair_factors, codebook_limit)
            })
            .transpose();
        let (storage, reserved_bytes) = match codebook {
            Ok(Some(codebook)) => {
                let retained_bytes = codebook.retained_bytes();
                (JitDispatchStorage::RepairCodebook(codebook), retained_bytes)
            }
            Ok(None) | Err(reedsolomon_rs::xor_jit::packed::PackedBuildError::Resource { .. }) => {
                // Each controller staging area owns one immutable active
                // arena and returns it to RW only after all workers finish.
                let arena_limit =
                    reedsolomon_rs::xor_jit::packed::PackedJitBatch::active_arena_upper_bound(
                        width,
                        output_count,
                        input_grouping,
                    )
                    .ok_or(
                        reedsolomon_rs::xor_jit::packed::PackedBuildError::Resource {
                            requested_bytes: usize::MAX,
                            limit_bytes: available_bytes,
                        },
                    )?;
                let reserved_bytes = arena_limit.checked_mul(2).ok_or(
                    reedsolomon_rs::xor_jit::packed::PackedBuildError::Resource {
                        requested_bytes: usize::MAX,
                        limit_bytes: available_bytes,
                    },
                )?;
                if reserved_bytes > available_bytes {
                    return Err(
                        reedsolomon_rs::xor_jit::packed::PackedBuildError::Resource {
                            requested_bytes: reserved_bytes,
                            limit_bytes: available_bytes,
                        },
                    );
                }
                (
                    JitDispatchStorage::ActiveArenas { arena_limit },
                    reserved_bytes,
                )
            }
            Err(error) => return Err(error),
        };

        Ok(Self {
            width,
            input_grouping,
            output_count,
            storage,
            reserved_bytes,
        })
    }

    #[inline]
    fn get<'a>(
        &self,
        batch: &'a reedsolomon_rs::xor_jit::packed::PackedJitBatch,
        output: usize,
    ) -> &'a reedsolomon_rs::xor_jit::packed::PackedJitCode {
        batch
            .row(output)
            .expect("packed JIT row exists for every controller output")
    }

    fn build_active_batch(
        &self,
        set: &StreamBatchSet,
        workspace: &mut reedsolomon_rs::xor_jit::packed::PackedJitWorkspace,
    ) -> std::result::Result<
        reedsolomon_rs::xor_jit::packed::PackedJitBatch,
        reedsolomon_rs::xor_jit::packed::PackedBuildError,
    > {
        if set.input_grouping != self.input_grouping
            || set.coefficients.len() != self.output_count.saturating_mul(self.input_grouping)
        {
            return Err(
                reedsolomon_rs::xor_jit::packed::PackedBuildError::InvalidInput(
                    "controller coefficient batch shape does not match the JIT memo",
                ),
            );
        }
        let rows = set
            .coefficients
            .chunks_exact(self.input_grouping)
            .collect::<Vec<_>>();
        match &self.storage {
            JitDispatchStorage::RepairCodebook(codebook) => codebook.build_batch(&rows),
            JitDispatchStorage::ActiveArenas { arena_limit } => {
                workspace.build(self.width, &rows, *arena_limit)
            }
        }
    }

    #[inline]
    fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    /// Which dispatch storage the reservation bought. The two differ in cost
    /// by orders of magnitude: the codebook compiles every factor body once
    /// for the whole repair, while the active arenas regenerate code for every
    /// (output, source batch) pair on every pass over the slice.
    fn storage_kind(&self) -> &'static str {
        match self.storage {
            JitDispatchStorage::RepairCodebook(_) => "codebook",
            JitDispatchStorage::ActiveArenas { .. } => "active-arenas",
        }
    }
}

/// The one repair shape the XOR-JIT selection rule reads: how much memory the
/// repair may use, and how large the controller it has to fill is.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct XorJitSelection {
    width: reedsolomon_rs::xor_jit::JitWidth,
    jit_method: CpuMethodContract,
    /// The non-JIT method this host would otherwise run.
    baseline_method: CpuMethodContract,
    output_count: usize,
    word_count: usize,
    workers: usize,
    budget: usize,
}

/// What each kernel's data chunk would be under the repair's memory limit.
///
/// The XOR-JIT reservation — a codebook, or the two active arenas, whose size
/// grows with the output count — is charged against the same limit as the
/// controller's data buffers, so it is paid for in passes over the sources.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct XorJitBudgetDecision {
    baseline_chunk_words: Option<usize>,
    jit_chunk_words: Option<usize>,
}

#[cfg(target_arch = "x86_64")]
impl XorJitBudgetDecision {
    /// The JIT tier is worth its reservation only when it costs no chunk: a
    /// faster kernel over a smaller chunk still reads the sources more times.
    fn accepted(self) -> bool {
        match (self.jit_chunk_words, self.baseline_chunk_words) {
            (Some(jit), Some(baseline)) => jit >= baseline,
            (Some(_), None) => true,
            (None, _) => false,
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl XorJitSelection {
    /// Compares the chunk an XOR-JIT controller would get after reserving
    /// `jit_reserved_bytes` against the chunk the non-JIT method would get
    /// from the whole limit.
    ///
    /// Pure size arithmetic: it allocates no data buffers and maps no W^X
    /// pages, so the selection rule is testable on its own.
    fn budget_decision(self, jit_reserved_bytes: usize) -> XorJitBudgetDecision {
        XorJitBudgetDecision {
            baseline_chunk_words: largest_fitting_chunk_words(
                self.word_count,
                self.output_count,
                self.workers,
                self.baseline_method,
                self.baseline_method.staging_width(),
                self.budget,
            ),
            jit_chunk_words: largest_fitting_chunk_words(
                self.word_count,
                self.output_count,
                self.workers,
                self.jit_method,
                self.jit_method.staging_width(),
                self.budget.saturating_sub(jit_reserved_bytes),
            ),
        }
    }

    /// Builds the XOR-JIT memo when the tier earns its reservation under this
    /// repair's memory limit, and returns `None` when it does not.
    ///
    /// Two outcomes are selection, not failure, and take the non-JIT kernel: a
    /// reservation that does not fit the limit at all
    /// (`PackedBuildError::Resource`, or a controller base already over the
    /// limit), and one that fits but would shrink the data chunk below what
    /// the non-JIT method gets. Every other construction failure —
    /// `InvalidInput`, `Io`, and the per-batch sealing at run time — stays a
    /// hard error: a W^X fault is a controller defect, never a silent
    /// downgrade to a different arithmetic method.
    fn select_memo(self, repair_factors: &[u16]) -> Result<Option<JitMemo>> {
        let Self {
            width,
            jit_method,
            output_count,
            word_count,
            workers,
            budget,
            ..
        } = self;
        let jit_staging_width = jit_method.staging_width();
        let minimum_controller_bytes =
            cpu_controller_plan(2, output_count, workers, jit_method, jit_staging_width)
                .buffer_accounting()
                .total_bytes;
        let Some(available_jit_bytes) = budget.checked_sub(minimum_controller_bytes) else {
            info!(
                ?width,
                minimum_controller_bytes,
                budget,
                "XOR-JIT controller base does not fit the repair memory limit; selecting the non-JIT kernel"
            );
            return Ok(None);
        };
        let full_controller_bytes = cpu_controller_plan(
            word_count.saturating_mul(2),
            output_count,
            workers,
            jit_method,
            jit_staging_width,
        )
        .buffer_accounting()
        .total_bytes;
        let codebook_limit = budget.saturating_sub(full_controller_bytes);
        let memo = match JitMemo::new(
            width,
            jit_method,
            output_count,
            repair_factors,
            codebook_limit,
            available_jit_bytes,
        ) {
            Ok(memo) => memo,
            Err(reedsolomon_rs::xor_jit::packed::PackedBuildError::Resource {
                requested_bytes,
                limit_bytes,
            }) => {
                info!(
                    ?width,
                    requested_bytes,
                    limit_bytes,
                    "XOR-JIT reservation does not fit the repair memory limit; selecting the non-JIT kernel"
                );
                return Ok(None);
            }
            Err(error) => {
                return Err(Par2Error::ReedSolomonError {
                    reason: format!("XOR-JIT controller capacity setup failed: {error}"),
                });
            }
        };
        let reserved_bytes = memo.reserved_bytes();
        let storage = memo.storage_kind();
        let decision = self.budget_decision(reserved_bytes);
        if !decision.accepted() {
            info!(
                ?width,
                storage,
                reserved_bytes,
                jit_chunk_words = ?decision.jit_chunk_words,
                baseline_chunk_words = ?decision.baseline_chunk_words,
                "XOR-JIT reservation would shrink the repair chunk; selecting the non-JIT kernel"
            );
            return Ok(None);
        }
        info!(
            ?width,
            storage,
            reserved_bytes,
            jit_chunk_words = ?decision.jit_chunk_words,
            baseline_chunk_words = ?decision.baseline_chunk_words,
            "XOR-JIT reservation costs no repair chunk; selecting the XOR-JIT kernel"
        );
        Ok(Some(memo))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CpuKernelKind {
    Plain,
    Folded,
    /// ParPar's aarch64 packed-prepare contract: 32-byte staging blocks with
    /// an *identity* block transform and a 16-byte checksum accumulator.
    ///
    /// This is not a different arithmetic kernel — the multiply is the same
    /// CLMUL/NEON ladder [`CpuKernelKind::Plain`] already dispatches to
    /// (`gf_simd::mul_acc_input_batch`'s aarch64 arm). It is the *staging*
    /// contract, and it exists because ParPar's aarch64 methods stage exactly
    /// this way:
    ///
    /// ```text
    /// GF_PREPARE_PACKED_FUNCS(gf16_clmul, _neon,
    ///     sizeof(uint8x16x2_t),        // blockLen == 32
    ///     gf16_prepare_block_neon,     // the block transform: a plain copy
    ///     ...,
    ///     gf16_checksum_block_neon,
    ///     ...,
    ///     sizeof(uint8x16_t))          // checksum width == 16
    /// ```
    ///
    /// `parpar/gf16/gf16_clmul_neon.c:27`, with `gf16_prepare_block_neon`
    /// defined at `parpar/gf16/gf16_neon_common.h:110-117` under the comment
    /// "copying prepare block for both shuffle/clmul" — i.e. on aarch64 the
    /// oracle does **no** altmap/deinterleave in memory. Its NEON kernels take
    /// linear bytes and deinterleave in-register with `LD2`/`ST2`, which is
    /// what rarpar's `clmul_load_planes` already does.
    ///
    /// So the faithful aarch64 staging is [`Self::Plain`]'s (identity) data
    /// path carrying [`Self::Folded`]'s block granularity. Adopting `Folded`
    /// itself would be *anti*-faithful twice over: it would impose a byte
    /// deinterleave the oracle does not perform, and its compute branch routes
    /// through the VTBL shuffle kernels, whereas ParPar's aarch64
    /// `default_method()` prefers CLMUL over `GF16_SHUFFLE_NEON` for every
    /// input count this controller batches (`parpar/gf16/gf16mul.cpp:1606-1624`;
    /// under `PARPAR_SLIM_GF16`, which par2cmdline-turbo's own build defines at
    /// `Makefile.am:330`, CLMUL is unconditional).
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    NeonPacked,
    #[cfg(target_arch = "x86_64")]
    XorJit(reedsolomon_rs::xor_jit::JitWidth),
}

impl CpuKernelKind {
    /// Complete method contract. Controller policy reads this value; the enum
    /// itself is only the arithmetic dispatch selector.
    fn method(self) -> CpuMethodContract {
        // Wasm keeps plain byte order, but folds two vectors per block
        // into eight independent GF(2^16) checksum lanes.
        const WASM_SIMD: bool = cfg!(all(target_arch = "wasm32", target_feature = "simd128"));
        match self {
            Self::Plain => CpuMethodContract {
                stride: if WASM_SIMD { 32 } else { 2 },
                alignment: 64,
                ideal_input_multiple: 1,
                preferred_input_grouping: crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING,
                staging_multiple: 1,
                ideal_chunk_size: PLAIN_IDEAL_CHUNK_BYTES,
                checksum_width: if WASM_SIMD { 16 } else { 2 },
                prefetch: CpuPrefetch {
                    inputs_per_invoke: 0,
                    input_distance_shift: 0,
                    output: false,
                },
                strict_wx_available: false,
            },
            Self::Folded => CpuMethodContract {
                stride: crate::gf_simd::SPLIT_BLOCK_BYTES,
                alignment: 64,
                ideal_input_multiple: crate::gf_simd::FOLDED_GROUP,
                preferred_input_grouping: crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING,
                staging_multiple: crate::gf_simd::FOLDED_GROUP,
                ideal_chunk_size: FOLDED_IDEAL_CHUNK_BYTES,
                checksum_width: crate::gf_simd::SPLIT_BLOCK_BYTES,
                prefetch: CpuPrefetch {
                    inputs_per_invoke: 0,
                    input_distance_shift: 0,
                    output: false,
                },
                strict_wx_available: false,
            },
            // Match the reference's packed block and checksum granularity.
            // The current controller still groups 12 inputs; the reference's
            // CLMUL idealInputMultiple=8 rounds that to 16. Batch width and
            // compute tile size are separate policy variables. Native A72
            // measurements retain 12 inputs: the 16-input control regressed.
            #[cfg(any(
                target_arch = "aarch64",
                all(target_arch = "arm", target_endian = "little")
            ))]
            Self::NeonPacked => CpuMethodContract {
                stride: NEON_PACKED_BLOCK_BYTES,
                alignment: 64,
                ideal_input_multiple: 1,
                preferred_input_grouping: crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING,
                staging_multiple: 1,
                ideal_chunk_size: PLAIN_IDEAL_CHUNK_BYTES,
                checksum_width: NEON_PACKED_CHECKSUM_BYTES,
                prefetch: CpuPrefetch {
                    inputs_per_invoke: 0,
                    input_distance_shift: 0,
                    output: false,
                },
                strict_wx_available: false,
            },
            #[cfg(target_arch = "x86_64")]
            // The reference's XOR methods: alignment is the vector width
            // (32 for AVX2, 16 for SSE2) and the stride sixteen of them.
            Self::XorJit(width) => CpuMethodContract {
                stride: width.block_bytes(),
                alignment: width.block_bytes() / 16,
                ideal_input_multiple: 1,
                preferred_input_grouping: crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING,
                staging_multiple: 1,
                ideal_chunk_size: match width {
                    reedsolomon_rs::xor_jit::JitWidth::Avx2 => xorjit_ideal_chunk_bytes(),
                    reedsolomon_rs::xor_jit::JitWidth::Sse2 => XORJIT_SSE2_IDEAL_CHUNK_BYTES,
                },
                checksum_width: width.block_bytes() / 16,
                prefetch: CpuPrefetch {
                    inputs_per_invoke: 1,
                    input_distance_shift: 1,
                    output: true,
                },
                strict_wx_available: reedsolomon_rs::xor_jit::strict_wx_available(),
            },
        }
    }

    /// The contract a repair rebuilding `output_count` slices runs with. The
    /// folded kernels take their wide batch and tile once the outputs' tiles
    /// together exceed `FOLDED_WIDE_MIN_TILE_SET_BYTES`; every other kernel,
    /// and a folded repair of fewer slices, runs `method()` unchanged.
    fn method_for_outputs(self, output_count: usize) -> CpuMethodContract {
        let method = self.method();
        match self {
            Self::Folded
                if output_count.saturating_mul(FOLDED_WIDE_CHUNK_BYTES)
                    > FOLDED_WIDE_MIN_TILE_SET_BYTES =>
            {
                CpuMethodContract {
                    preferred_input_grouping: FOLDED_WIDE_INPUT_GROUPING,
                    ideal_chunk_size: FOLDED_WIDE_CHUNK_BYTES,
                    ..method
                }
            }
            _ => method,
        }
    }
}

/// One double-buffered set of streamed source chunks. Which sources feed
/// which outputs is read directly from the decode matrix inside the compute
/// tasks — no gather lists are materialized.
struct StreamBatchSet {
    /// Per-source chunk buffers (generic kernel path).
    bufs: Vec<Vec<u8>>,
    /// XOR-JIT packed inputs in one persistent, aligned, chunk-major area.
    /// Each compute chunk contains contiguous source regions.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    packed: Vec<StagingCell>,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    packed_stride: usize,
    /// Folded path: per group of FOLDED_GROUP sources, their split-layout
    /// blocks interleaved at 32-byte granularity into one 64-byte-aligned
    /// stream.
    staging: Vec<Vec<StagingCell>>,
    /// Coefficients for this staged group, output-major with a fixed
    /// `input_grouping` stride. Unused lanes in a short final group are zero.
    coefficients: Vec<u16>,
    input_grouping: usize,
    start: usize,
    len: usize,
}

impl StreamBatchSet {
    fn new(
        max_byte_len: usize,
        input_grouping: usize,
        allocated_staging_width: usize,
        output_count: usize,
        folded: bool,
        xorjit: bool,
        gpu_staging: bool,
    ) -> Self {
        let groups = allocated_staging_width / crate::gf_simd::FOLDED_GROUP;
        let bufs = if gpu_staging || (!xorjit && !folded) {
            vec![vec![0u8; max_byte_len]; allocated_staging_width]
        } else {
            Vec::new()
        };
        let packed = if xorjit {
            staging_cells_for(allocated_staging_width.saturating_mul(max_byte_len))
        } else {
            Vec::new()
        };
        let staging = if folded {
            (0..groups)
                .map(|_| staging_cells_for(max_byte_len * crate::gf_simd::FOLDED_GROUP))
                .collect()
        } else {
            Vec::new()
        };
        Self {
            bufs,
            packed,
            packed_stride: max_byte_len,
            staging,
            coefficients: vec![0; output_count.saturating_mul(input_grouping)],
            input_grouping,
            start: 0,
            len: 0,
        }
    }

    #[inline]
    fn coefficient(&self, output: usize, lane: usize) -> u16 {
        self.coefficients[output * self.input_grouping + lane]
    }
}

/// Read one streamed source chunk (a present input slice range or a recovery
/// block range) into `dst`, zero-padding any short tail.
pub(crate) struct StreamSourceReader {
    file_id: FileId,
    reader: Box<dyn FileRangeReader>,
    /// Where the reader's cursor is after the last whole read, so a walk over
    /// consecutive slices of one file reads on without seeking to where it
    /// already is.
    position: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn read_stream_source_chunk(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    recovery_files: &mut HashMap<PathBuf, File>,
    source_reader: &mut Option<StreamSourceReader>,
    available_inputs: usize,
    source_idx: usize,
    byte_start: usize,
    dst: &mut [u8],
) -> Result<()> {
    if source_idx < available_inputs {
        let global_idx = plan.available_input_global_indices[source_idx];
        let (file_id, local_slice) = plan.global_to_file[global_idx];
        let offset = local_slice as u64 * plan.slice_size + byte_start as u64;
        let file_length = par2_set
            .file_description(&file_id)
            .ok_or_else(|| Par2Error::ReedSolomonError {
                reason: format!("file description not found for {file_id}"),
            })?
            .length;
        let expected_len = file_length.saturating_sub(offset).min(dst.len() as u64) as usize;
        if source_reader
            .as_ref()
            .is_none_or(|open| open.file_id != file_id)
        {
            *source_reader = file_access
                .open_range_reader(&file_id)
                .map_err(Par2Error::Io)?
                .map(|reader| StreamSourceReader {
                    file_id,
                    reader,
                    position: None,
                });
        }
        if let Some(open) = source_reader.as_mut() {
            let at = open.position.take();
            if at != Some(offset) {
                open.reader
                    .seek(SeekFrom::Start(offset))
                    .map_err(Par2Error::Io)?;
            }
            open.reader
                .read_exact(&mut dst[..expected_len])
                .map_err(Par2Error::Io)?;
            open.position = Some(offset + expected_len as u64);
        } else {
            let mut read_len = 0usize;
            while read_len < expected_len {
                let read = file_access
                    .read_file_range_into(
                        &file_id,
                        offset + read_len as u64,
                        &mut dst[read_len..expected_len],
                    )
                    .map_err(Par2Error::Io)?;
                if read == 0 {
                    return Err(Par2Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("source slice {file_id}:{local_slice} ended during repair"),
                    )));
                }
                read_len += read;
            }
        }
        dst[expected_len..].fill(0);
    } else {
        *source_reader = None;
        let exp = plan.recovery_exponents[source_idx - available_inputs];
        let rs = par2_set
            .recovery_slices
            .get(&exp)
            .ok_or_else(|| Par2Error::ReedSolomonError {
                reason: format!("recovery block with exponent {exp} not found"),
            })?;
        fill_recovery_chunk(&rs.data, exp, byte_start, dst, recovery_files, file_access)
            .map_err(Par2Error::Io)?;
    }
    Ok(())
}

fn prepare_stream_source(
    set: &mut StreamBatchSet,
    lane: usize,
    source: &[u8],
    aligned_len: usize,
    #[cfg(target_arch = "x86_64")] chunk_len: usize,
    #[cfg(not(target_arch = "x86_64"))] _chunk_len: usize,
    kernel: CpuKernelKind,
) {
    match kernel {
        #[cfg(target_arch = "x86_64")]
        CpuKernelKind::XorJit(width) => {
            let block = width.block_bytes();
            debug_assert_eq!(aligned_len % block, 0);
            debug_assert_eq!(chunk_len % block, 0);
            let num_chunks = aligned_len.div_ceil(chunk_len);
            let packed = staging_bytes_mut(&mut set.packed);
            for chunk in 0..num_chunks {
                let source_start = chunk * chunk_len;
                let source_len = (aligned_len - source_start).min(chunk_len);
                let lane_start = chunk
                    .saturating_mul(set.input_grouping)
                    .saturating_mul(chunk_len)
                    .saturating_add(lane.saturating_mul(source_len));
                packed[lane_start..lane_start + source_len].fill(0);
                for offset in (0..source_len).step_by(block) {
                    // SAFETY: XOR-JIT selection proves the required CPU
                    // features; source and destination are disjoint, aligned
                    // controller regions exactly one JIT block wide.
                    unsafe {
                        width.prepare_block(
                            &source[source_start + offset..source_start + offset + block],
                            &mut packed[lane_start + offset..lane_start + offset + block],
                        );
                    }
                }
            }
        }
        CpuKernelKind::Folded => {
            let group = lane / crate::gf_simd::FOLDED_GROUP;
            let group_lane = lane % crate::gf_simd::FOLDED_GROUP;
            crate::gf_simd::split_encode_scatter(
                &source[..aligned_len],
                staging_bytes_mut(&mut set.staging[group]),
                group_lane,
            );
        }
        // `gf16_prepare_block_neon` is a plain 32-byte copy
        // (`parpar/gf16/gf16_neon_common.h:110-117`), and the copy into
        // `set.bufs` below already is that copy. Nothing further to stage.
        #[cfg(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        ))]
        CpuKernelKind::NeonPacked => {}
        CpuKernelKind::Plain => {}
    }
    if !set.bufs.is_empty() {
        set.bufs[lane][..aligned_len].copy_from_slice(&source[..aligned_len]);
    }
}

#[inline]
fn gf16_mul2(value: u16) -> u16 {
    (value << 1) ^ if value & 0x8000 != 0 { 0x100b } else { 0 }
}

/// Four packed little-endian GF(2^16) lanes multiplied by 2 at once.
///
/// Per lane this is exactly [`gf16_mul2`]: shift left, and reduce by 0x100b
/// when the lane's top bit was set. Masking with `LANE_LO` before the shift
/// stops a lane's high bit from bleeding into its neighbour, and the reduction
/// term is built by a single multiply — safe across lanes because each lane's
/// carry bit is 0 or 1 and `0x100b` fits in 16 bits, so no product crosses a
/// lane boundary.
#[inline]
fn gf16_mul2_x4(v: u64) -> u64 {
    const LANE_HI: u64 = 0x8000_8000_8000_8000;
    const LANE_LO: u64 = 0x7fff_7fff_7fff_7fff;
    let carry = (v & LANE_HI) >> 15;
    ((v & LANE_LO) << 1) ^ carry.wrapping_mul(0x100b)
}

/// ParPar's NEON packed-checksum kernel, ported for aarch64.
///
/// # Which oracle routine this is
///
/// Every aarch64 method in par2cmdline-turbo's dispatch ladder points
/// `prepare_packed_cksum` at a `_neon` entry point:
///
/// * `parpar/gf16/gf16mul.cpp:1607-1624` — the aarch64 leg of
///   `GF16Mul::default_method()` returns only `GF16_CLMUL_SHA3`,
///   `GF16_SHUFFLE_NEON` or `GF16_CLMUL_NEON` once SVE/SVE2 are ruled out
///   (Apple silicon has neither).
/// * `parpar/gf16/gf16mul.cpp:771` — `GF16_SHUFFLE_NEON` sets
///   `prepare_packed_cksum = &gf16_shuffle_prepare_packed_cksum_neon`.
/// * `parpar/gf16/gf16mul.cpp:804` — `GF16_CLMUL_NEON` sets
///   `prepare_packed_cksum = &gf16_clmul_prepare_packed_cksum_neon`.
/// * `parpar/gf16/gf16mul.cpp:834` — `GF16_CLMUL_SHA3` reuses that same
///   `gf16_clmul_prepare_packed_cksum_neon`.
///
/// Those two symbols come from `GF_PREPARE_PACKED_FUNCS`, whose two
/// definitions (`parpar/gf16/gf16_global.h:376` and `:420`, the arms of
/// `#ifdef PARPAR_INCLUDE_BASIC_OPS` at `:374`) both expand the checksum
/// entry point through `GF_PREPARE_PACKED_CKSUM_FUNCS` (`:347`, body
/// `:348-350` feeding `gf16_prepare_packed`, `:85-219`). There are exactly two
/// NEON instantiations — `parpar/gf16/gf16_shuffle_neon.c:322` and
/// `parpar/gf16/gf16_clmul_neon.c:25` — and both pass the same checksum
/// quadruple: `gf16_checksum_block_neon, gf16_checksum_blocku_neon,
/// gf16_checksum_exp_neon, gf16_checksum_prepare_neon` with
/// `align = sizeof(uint8x16_t)`. So the block-level NEON mechanism is
/// `parpar/gf16/gf16_checksum_arm.h`, and nothing else on aarch64.
///
/// # The mechanism
///
/// * Accumulator arrangement: a single `uint8x16_t` held in a register across
///   the whole block loop (`gf16_checksum_arm.h:38-44`); `gf16_checksum_load` /
///   `gf16_checksum_store` are plain typed loads/stores on little-endian
///   (`:27-32`) precisely so the value stays in a register.
/// * mul2 idiom (`gf16_vec_mul2_neon`, `:6-15`): reinterpret as `int16x8_t`,
///   `vaddq_s16(v, v)` for the per-lane shift-left, `vshrq_n_s16(v, 15)` to
///   broadcast each lane's top bit into an all-ones mask, `vandq_s16` that mask
///   with a splat of `GF16_POLYNOMIAL & 0xffff` (`gf16_global.h:9` →
///   `0x100b`), and `veorq_s16` the two together.
/// * XOR reduction (`:41-42`): the block is walked in ascending
///   `sizeof(uint8x16_t)` steps, each `vld1q_u8` folded into the accumulator
///   with `veorq_u8`. One `mul2` per block, then pure XOR.
///
/// The generated code is the oracle's, checked on the `PLANES == 2` arm
/// (`--emit asm`, rustc 1.97.1, release): `dup.8h v2, #4107` hoisted out of
/// both loops, then per block `add.8h v3, v0, v0` / `cmlt.8h v0, v0, #0` /
/// `and.16b v0, v0, v2` / `eor.16b v0, v0, v3`, and per region
/// `ldp q3, q4, [x11]` + two `eor.16b`. Two LLVM canonicalizations, neither
/// semantic: `sshr #15` becomes the equivalent `cmlt #0` sign mask, and the
/// two `vld1q_u8` become one `ldp`. Accumulators stay in `v0`/`v1` across the
/// whole sweep, never spilling — the register residency the oracle relies on.
///
/// # Adaptation to rarpar's contract (deviations, called out)
///
/// * **Accumulator width.** ParPar's checksum is *always* one `uint8x16_t`;
///   rarpar's `CpuMethodContract::checksum_width` varies (2 for `Plain`, 32 for
///   `Folded`, 2/4 for x86 XOR-JIT). This port keeps one `uint8x16_t` per 16
///   bytes of contract width — `PLANES = checksum_width / 16` independent
///   accumulators, each running the oracle's exact instruction sequence over
///   its own 16-byte plane of every region. At `PLANES == 1` it is the oracle
///   instruction-for-instruction; at `PLANES > 1` it is the oracle replicated
///   per plane, which is the plane-permutation class of adaptation (zero
///   instruction changes, just more registers). `Folded`'s width 32 is
///   `PLANES == 2` — but see "Reachability" below for which widths aarch64
///   actually produces today.
/// * **Widths below 16 bytes have no oracle NEON form at all.** ParPar never
///   produces a sub-vector checksum, so `Plain`'s width 2 (and the x86-only
///   XOR-JIT widths) cannot be served faithfully and are left on the portable
///   arm. `fold` returns `None` for them rather than inventing a mechanism.
/// * **Driver, not kernel.** ParPar fuses the checksum into
///   `gf16_prepare_packed`'s block loop (`gf16_global.h:126`, `:153`) with the
///   accumulator as an always-inlined local; rarpar stages separately and calls
///   [`fold_packed_checksum`] over a whole buffer. Holding the accumulator in
///   registers for the entire sweep here is what the oracle's
///   `HEDLEY_ALWAYS_INLINE` + local `uint8x16_t checksum = vdupq_n_u8(0)`
///   (`gf16_shuffle_neon.c:322`, `cksumInit`) compiles to. No arithmetic
///   changes.
/// * **Not ported:** `gf16_checksum_blocku_neon` (`:47-62`),
///   `gf16_checksum_exp_neon` (`:64-77`) and `gf16_checksum_prepare_neon`
///   (`:79-94`). rarpar's staging is block-aligned and zero-padded before the
///   checksum runs, so the unaligned-tail and exponentiate-over-zero-fill paths
///   have no call site; there is nothing for them to be faithful *to*.
///
/// # Reachability on aarch64 — RESOLVED, read this before optimizing here
///
/// This arm used to be **inert in production on aarch64**. It is now live, and
/// the history is worth keeping because it records what the gap actually was.
///
/// Previously: [`CpuKernelKind::Folded`] was the only contract with a
/// 16-byte-multiple checksum width, and it is gated on
/// `gf_simd::altmap_supported()`, which is x86-only
/// (`gf_simd.rs:498-505`) because the split/altmap staging kernels exist only
/// for SSSE3/AVX2 (`gf_simd.rs:589-620`). aarch64 therefore selected
/// [`CpuKernelKind::Plain`] (`stride == 2`, `checksum_width == 2`), and tracing
/// every `fold_packed_checksum` call through the four par2 repair corpus cases
/// on an M5 confirmed 100% of swept bytes arrived as `(block_len 2, width 2)`.
///
/// The fix was *not* to build an aarch64 altmap tier. ParPar does not altmap on
/// aarch64 at all: `gf16_prepare_block_neon` is a plain 32-byte copy
/// (`parpar/gf16/gf16_neon_common.h:110-117`, comment "copying prepare block
/// for both shuffle/clmul"), and its NEON kernels deinterleave in-register with
/// `LD2`/`ST2`. What the oracle *does* stage on aarch64 is a 32-byte block with
/// a 16-byte checksum (`GF_PREPARE_PACKED_FUNCS(gf16_clmul, _neon,
/// sizeof(uint8x16x2_t), gf16_prepare_block_neon, …, sizeof(uint8x16_t))`,
/// `parpar/gf16/gf16_clmul_neon.c:27`). [`CpuKernelKind::NeonPacked`] is
/// exactly that contract, so this arm now runs at `PLANES == 1` — which is
/// the checksum recurrence reduced to `gf16_checksum_block_neon` verbatim.
///
/// (measured 5.05-6.61x over the portable arm at widths 16/32/64)
#[cfg(target_arch = "aarch64")]
mod parpar_neon_checksum {
    use std::arch::aarch64::*;

    /// `GF16_POLYNOMIAL & 0xffff` — `parpar/gf16/gf16_global.h:9` gives
    /// `0x1100b`, and `gf16_checksum_arm.h:11` masks it to 16 bits.
    const POLY: i16 = 0x100b;

    /// Verbatim `gf16_vec_mul2_neon`, `parpar/gf16/gf16_checksum_arm.h:6-15`.
    ///
    /// # Safety
    /// NEON is baseline on aarch64; no further preconditions.
    #[inline(always)]
    unsafe fn gf16_vec_mul2_neon(v: uint8x16_t) -> uint8x16_t {
        unsafe {
            // `_v` in the oracle; renamed only because a leading underscore
            // reads as "unused" in Rust.
            let vs = vreinterpretq_s16_u8(v);
            vreinterpretq_u8_s16(veorq_s16(
                vaddq_s16(vs, vs),
                vandq_s16(vdupq_n_s16(POLY), vshrq_n_s16::<15>(vs)),
            ))
        }
    }

    /// `gf16_checksum_block_neon`, `parpar/gf16/gf16_checksum_arm.h:35-45`,
    /// with the accumulator widened to `PLANES` vectors (see the module note).
    ///
    /// # Safety
    /// `src` must be readable for `block_len` bytes, and `block_len` must be a
    /// non-zero multiple of `PLANES * 16`.
    #[inline(always)]
    unsafe fn checksum_block<const PLANES: usize>(
        acc: &mut [uint8x16_t; PLANES],
        src: *const u8,
        block_len: usize,
    ) {
        unsafe {
            for lane in acc.iter_mut() {
                *lane = gf16_vec_mul2_neon(*lane);
            }
            let mut i = 0usize;
            while i < block_len {
                for (plane, lane) in acc.iter_mut().enumerate() {
                    *lane = veorq_u8(*lane, vld1q_u8(src.add(i + plane * 16)));
                }
                i += PLANES * 16;
            }
        }
    }

    /// The oracle's block loop with the accumulator register-resident across
    /// every block, which is what `gf16_prepare_packed` inlines to.
    ///
    /// # Safety
    /// `out` must be writable for `PLANES * 16` bytes, and `block_len` must be
    /// a non-zero multiple of `PLANES * 16`.
    #[inline(always)]
    unsafe fn fold_planes<const PLANES: usize>(data: &[u8], block_len: usize, out: &mut [u8]) {
        unsafe {
            let mut acc = [vdupq_n_u8(0); PLANES];
            let mut src = data.as_ptr();
            for _ in 0..(data.len() / block_len) {
                checksum_block::<PLANES>(&mut acc, src, block_len);
                src = src.add(block_len);
            }
            for (plane, lane) in acc.iter().enumerate() {
                vst1q_u8(out.as_mut_ptr().add(plane * 16), *lane);
            }
        }
    }

    /// Whole-buffer sweep. `None` when the shape has no oracle NEON form —
    /// the caller then uses the portable arm.
    pub(super) fn fold(data: &[u8], block_len: usize, checksum_width: usize) -> Option<[u8; 64]> {
        if checksum_width == 0
            || !checksum_width.is_multiple_of(16)
            || checksum_width > 64
            || block_len == 0
            || !block_len.is_multiple_of(checksum_width)
        {
            return None;
        }
        let mut out = [0u8; 64];
        // SAFETY: `out` is 64 bytes and `checksum_width <= 64`, so each arm
        // writes within bounds; `block_len` is a non-zero multiple of
        // `checksum_width == PLANES * 16`; the loop reads
        // `data.len() / block_len` whole blocks.
        unsafe {
            match checksum_width / 16 {
                1 => fold_planes::<1>(data, block_len, &mut out),
                2 => fold_planes::<2>(data, block_len, &mut out),
                3 => fold_planes::<3>(data, block_len, &mut out),
                4 => fold_planes::<4>(data, block_len, &mut out),
                _ => return None,
            }
        }
        Some(out)
    }

    /// Single-block form matching `gf16_checksum_block_neon`'s own signature
    /// (load accumulator, fold one block, store it back). Used by the fidelity
    /// tests, which drive the oracle contract block by block.
    ///
    /// `false` when the shape has no oracle NEON form.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn update_block(checksum: &mut [u8], block: &[u8]) -> bool {
        let width = checksum.len();
        if width == 0
            || !width.is_multiple_of(16)
            || width > 64
            || block.is_empty()
            || !block.len().is_multiple_of(width)
        {
            return false;
        }
        // SAFETY: `checksum` is `width == PLANES * 16` bytes and `block` is a
        // non-zero multiple of it, matching every arm's requirement.
        unsafe {
            match width / 16 {
                1 => update_planes::<1>(checksum, block),
                2 => update_planes::<2>(checksum, block),
                3 => update_planes::<3>(checksum, block),
                4 => update_planes::<4>(checksum, block),
                _ => return false,
            }
        }
        true
    }

    /// # Safety
    /// `checksum` must be exactly `PLANES * 16` bytes and `block.len()` a
    /// non-zero multiple of it.
    #[inline(always)]
    unsafe fn update_planes<const PLANES: usize>(checksum: &mut [u8], block: &[u8]) {
        unsafe {
            let mut acc = [vdupq_n_u8(0); PLANES];
            for (plane, lane) in acc.iter_mut().enumerate() {
                *lane = vld1q_u8(checksum.as_ptr().add(plane * 16));
            }
            checksum_block::<PLANES>(&mut acc, block.as_ptr(), block.len());
            for (plane, lane) in acc.iter().enumerate() {
                vst1q_u8(checksum.as_mut_ptr().add(plane * 16), *lane);
            }
        }
    }

    /// Selection gate. `RARPAR_PAR2_CKSUM_NEON=0` forces the portable arm,
    /// `=1` forces this port; the default is the measured winner.
    pub(super) fn enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| std::env::var_os("RARPAR_PAR2_CKSUM_NEON").is_none_or(|v| v != "0"))
    }
}

/// [`parpar_neon_checksum`] on 32-bit ARM: the same recurrence, one
/// whole-buffer assembly routine per accumulator width. Each 16-byte
/// accumulator plane is doubled per block (`vadd.i16`, `vshr.s16 #15`, `vand`
/// with 0x100b, `veor`), then every region of the block is XORed in.
#[cfg(all(target_arch = "arm", target_endian = "little"))]
mod parpar_neon_checksum {
    use std::arch::naked_asm;

    /// One routine per plane count: fold `blocks` blocks of `block_len`
    /// bytes from `data` into the accumulator at `acc` (read, then written).
    macro_rules! fold_routine {
        ($name:ident, $double:expr, $load:expr, $xor:expr, $acc_load:expr, $acc_store:expr, $step:literal) => {
            /// # Safety
            /// NEON must be available; `data` readable for `blocks * block_len`
            /// bytes, `block_len` a non-zero multiple of the plane bytes, `acc`
            /// the plane bytes.
            #[unsafe(naked)]
            unsafe extern "C" fn $name(
                data: *const u8,
                blocks: usize,
                block_len: usize,
                acc: *mut u8,
            ) {
                naked_asm!(
                    ".fpu neon",
                    $acc_load,
                    "movw r12, #0x100b",
                    "vdup.16 q8, r12",
                    "cmp r1, #0",
                    "beq 3f",
                    "1:",
                    $double,
                    "mov r12, r2",
                    "2:",
                    $load,
                    $xor,
                    concat!("subs r12, r12, #", $step),
                    "bne 2b",
                    "subs r1, r1, #1",
                    "bne 1b",
                    "3:",
                    $acc_store,
                    "bx lr",
                    ".fpu vfpv3-d16",
                )
            }
        };
    }

    macro_rules! double {
        ($q:literal) => {
            concat!(
                "vadd.i16 q9, ",
                $q,
                ", ",
                $q,
                "\n",
                "vshr.s16 q10, ",
                $q,
                ", #15\n",
                "vand q10, q10, q8\n",
                "veor ",
                $q,
                ", q9, q10\n",
            )
        };
    }

    fold_routine!(
        fold1,
        double!("q0"),
        "vld1.8 {{d24-d25}}, [r0]!",
        "veor q0, q0, q12",
        "vld1.8 {{d0-d1}}, [r3]",
        "vst1.8 {{d0-d1}}, [r3]",
        "16"
    );
    fold_routine!(
        fold2,
        concat!(double!("q0"), double!("q1")),
        "vld1.8 {{d24-d27}}, [r0]!",
        "veor q0, q0, q12\nveor q1, q1, q13",
        "vld1.8 {{d0-d3}}, [r3]",
        "vst1.8 {{d0-d3}}, [r3]",
        "32"
    );
    fold_routine!(
        fold3,
        concat!(double!("q0"), double!("q1"), double!("q2")),
        "vld1.8 {{d24-d27}}, [r0]!\nvld1.8 {{d28-d29}}, [r0]!",
        "veor q0, q0, q12\nveor q1, q1, q13\nveor q2, q2, q14",
        "vld1.8 {{d0-d3}}, [r3]\nadd r12, r3, #32\nvld1.8 {{d4-d5}}, [r12]",
        "vst1.8 {{d0-d3}}, [r3]\nadd r12, r3, #32\nvst1.8 {{d4-d5}}, [r12]",
        "48"
    );
    fold_routine!(
        fold4,
        concat!(double!("q0"), double!("q1"), double!("q2"), double!("q3")),
        "vld1.8 {{d24-d27}}, [r0]!\nvld1.8 {{d28-d31}}, [r0]!",
        "veor q0, q0, q12\nveor q1, q1, q13\nveor q2, q2, q14\nveor q3, q3, q15",
        "vld1.8 {{d0-d3}}, [r3]\nadd r12, r3, #32\nvld1.8 {{d4-d7}}, [r12]",
        "vst1.8 {{d0-d3}}, [r3]\nadd r12, r3, #32\nvst1.8 {{d4-d7}}, [r12]",
        "64"
    );

    /// Whether the CPU has NEON (`AT_HWCAP` bit 12), whatever the selection.
    pub(super) fn hardware_neon() -> bool {
        static NEON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        // SAFETY: getauxval only reads the auxiliary vector.
        *NEON.get_or_init(|| unsafe { libc::getauxval(libc::AT_HWCAP) } & (1 << 12) != 0)
    }

    /// Run the routine for `acc.len() / 16` planes. `false` for a shape the
    /// routines do not take, or without NEON.
    fn run(acc: &mut [u8], data: &[u8], block_len: usize) -> bool {
        let width = acc.len();
        if !hardware_neon()
            || width == 0
            || !width.is_multiple_of(16)
            || width > 64
            || block_len == 0
            || !block_len.is_multiple_of(width)
        {
            return false;
        }
        let blocks = data.len() / block_len;
        let routine = match width / 16 {
            1 => fold1,
            2 => fold2,
            3 => fold3,
            _ => fold4,
        };
        // SAFETY: the CPU has NEON; `data` holds `blocks` whole
        // blocks, `block_len` is a non-zero multiple of the plane bytes and
        // `acc` is exactly the plane bytes.
        unsafe { routine(data.as_ptr(), blocks, block_len, acc.as_mut_ptr()) };
        true
    }

    /// Whole-buffer sweep from a zero accumulator. `None` when the shape has
    /// no NEON form or the CPU has no NEON; the caller then uses the portable
    /// arm. Selection is [`enabled`]'s, as on aarch64.
    pub(super) fn fold(data: &[u8], block_len: usize, checksum_width: usize) -> Option<[u8; 64]> {
        let mut out = [0u8; 64];
        run(&mut out[..checksum_width.min(64)], data, block_len).then_some(out)
    }

    /// Fold one block into `checksum`. `false` when the shape has no NEON
    /// form or NEON is absent.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn update_block(checksum: &mut [u8], block: &[u8]) -> bool {
        !block.is_empty() && run(checksum, block, block.len())
    }

    /// Selection gate: NEON present, and `RARPAR_PAR2_CKSUM_NEON` not `0`.
    pub(super) fn enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            super::arm_neon() && std::env::var_os("RARPAR_PAR2_CKSUM_NEON").is_none_or(|v| v != "0")
        })
    }
}

/// Whether the 32-bit ARM NEON routines run here: the GF(2^16) dispatch's
/// own detection.
#[cfg(all(target_arch = "arm", target_endian = "little"))]
fn arm_neon() -> bool {
    crate::gf_simd::LinearBackend::Auto.kernel() == crate::gf_simd::LinearKernel::Neon
}

/// `checksum = gf16_mul2(checksum) XOR (XOR of every `width`-sized region of
/// `block`)`, per little-endian u16 lane.
///
/// Contract-identical to the scalar form it replaces, and to ParPar's
/// `gf16_checksum_block` (`parpar/gf16/gf16_checksum_x86.h:24-56`), which is
/// likewise "multiply the accumulator by two, then XOR the block in".
///
/// The previous shape walked one u16 lane at a time and re-strode the whole
/// block per lane — `width`/2 passes with a `width`-byte stride, which is both
/// unvectorizable and cache-hostile. XOR is associative and commutative, so
/// folding the regions in linear order and then applying the per-lane
/// multiply-by-two yields the same bytes while touching each input byte once
/// in ascending order.
fn update_packed_checksum(checksum: &mut [u8], block: &[u8]) {
    debug_assert_eq!(checksum.len() % 2, 0);
    debug_assert_eq!(block.len() % checksum.len(), 0);
    let width = checksum.len();

    // Narrow accumulators (Plain's width 2, XOR-JIT's 2 and 4) fold entirely
    // inside one register; going through the slice per region instead — as the
    // wide path below does — costs more than the vectorization saves.
    if width == 2 {
        let mut acc = gf16_mul2(u16::from_le_bytes([checksum[0], checksum[1]]));
        for region in block.as_chunks::<2>().0.iter() {
            acc ^= u16::from_le_bytes([region[0], region[1]]);
        }
        checksum.copy_from_slice(&acc.to_le_bytes());
        return;
    }
    if width <= 8 {
        let mut buf = [0u8; 8];
        buf[..width].copy_from_slice(checksum);
        let mut acc = gf16_mul2_x4(u64::from_le_bytes(buf));
        for region in block.chunks_exact(width) {
            let mut r = [0u8; 8];
            r[..width].copy_from_slice(region);
            acc ^= u64::from_le_bytes(r);
        }
        checksum.copy_from_slice(&acc.to_le_bytes()[..width]);
        return;
    }

    // Multiply the accumulator by two, eight bytes at a time.
    let mut lane = 0usize;
    while lane + 8 <= width {
        let v = u64::from_le_bytes(checksum[lane..lane + 8].try_into().unwrap());
        checksum[lane..lane + 8].copy_from_slice(&gf16_mul2_x4(v).to_le_bytes());
        lane += 8;
    }
    while lane < width {
        let v = u16::from_le_bytes([checksum[lane], checksum[lane + 1]]);
        checksum[lane..lane + 2].copy_from_slice(&gf16_mul2(v).to_le_bytes());
        lane += 2;
    }

    // Fold every region of the block into the accumulator in linear order.
    for region in block.chunks_exact(width) {
        let mut i = 0usize;
        while i + 8 <= width {
            let a = u64::from_le_bytes(checksum[i..i + 8].try_into().unwrap());
            let b = u64::from_le_bytes(region[i..i + 8].try_into().unwrap());
            checksum[i..i + 8].copy_from_slice(&(a ^ b).to_le_bytes());
            i += 8;
        }
        while i < width {
            checksum[i] ^= region[i];
            i += 1;
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
fn fold_packed_checksum_wasm(data: &[u8]) -> [u8; 64] {
    use core::arch::wasm32::{
        i16x8_add, i16x8_shr, i16x8_splat, v128_and, v128_load, v128_store, v128_xor,
    };

    let mut acc = i16x8_splat(0);
    for block in data.as_chunks::<32>().0 {
        // SAFETY: the two unaligned loads cover exactly one 32-byte block.
        let folded = unsafe {
            let p = block.as_ptr();
            v128_xor(v128_load(p.cast()), v128_load(p.add(16).cast()))
        };
        // Arithmetic shift broadcasts each lane's high bit as a mask.
        let reduce = v128_and(i16x8_shr(acc, 15), i16x8_splat(0x100b));
        acc = v128_xor(i16x8_add(acc, acc), v128_xor(reduce, folded));
    }
    let mut out = [0; 64];
    // SAFETY: the accumulator fills the first 16 bytes of the result.
    unsafe { v128_store(out.as_mut_ptr().cast(), acc) };
    out
}

/// Fold `data` into a zero-initialized `checksum_width`-byte accumulator,
/// block by block. Shared by the writer and the verifier so the two can never
/// drift.
///
/// The narrow widths keep their accumulator in a register for the whole sweep
/// rather than storing it back after every block — at `checksum_width == 2`
/// with `block_len == 2` that store/reload is the entire cost of the loop.
fn fold_packed_checksum(data: &[u8], block_len: usize, checksum_width: usize) -> [u8; 64] {
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    if (block_len, checksum_width) == (32, 16) {
        return fold_packed_checksum_wasm(data);
    }
    // 16-byte-multiple widths have a faithful ParPar NEON form; see
    // [`parpar_neon_checksum`]. Shapes it declines fall through. NOTE: aarch64
    // currently only ever reaches width 2 — see that module's "Reachability".
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    if parpar_neon_checksum::enabled()
        && let Some(out) = parpar_neon_checksum::fold(data, block_len, checksum_width)
    {
        return out;
    }
    let mut out = [0u8; 64];
    // Each block folds its regions into a fresh register before touching the
    // accumulator. That keeps the wide XOR reduction independent of the
    // serial multiply-by-two chain, which is what lets a block's lookups issue
    // in parallel; accumulating straight into `acc` instead would serialize
    // every region behind the previous block's multiply.
    if checksum_width == 2 {
        let mut acc = 0u16;
        for block in data.chunks_exact(block_len) {
            let mut folded = 0u16;
            for region in block.as_chunks::<2>().0.iter() {
                folded ^= u16::from_le_bytes([region[0], region[1]]);
            }
            acc = gf16_mul2(acc) ^ folded;
        }
        out[..2].copy_from_slice(&acc.to_le_bytes());
        return out;
    }
    if checksum_width == 4 {
        let mut acc = 0u64;
        for block in data.chunks_exact(block_len) {
            let mut folded = 0u64;
            for region in block.as_chunks::<4>().0.iter() {
                folded ^= u32::from_le_bytes(*region) as u64;
            }
            acc = gf16_mul2_x4(acc) ^ folded;
        }
        out[..4].copy_from_slice(&acc.to_le_bytes()[..4]);
        return out;
    }
    if checksum_width == 8 {
        let mut acc = 0u64;
        for block in data.chunks_exact(block_len) {
            let mut folded = 0u64;
            for region in block.as_chunks::<8>().0.iter() {
                folded ^= u64::from_le_bytes(*region);
            }
            acc = gf16_mul2_x4(acc) ^ folded;
        }
        out[..8].copy_from_slice(&acc.to_le_bytes());
        return out;
    }
    for block in data.chunks_exact(block_len) {
        update_packed_checksum(&mut out[..checksum_width], block);
    }
    out
}

fn write_packed_checksum(
    buffer: &mut [u8],
    data_len: usize,
    block_len: usize,
    checksum_width: usize,
) {
    debug_assert_eq!(data_len % block_len, 0);
    debug_assert!(checksum_width <= 64);
    debug_assert!(checksum_width <= block_len);
    debug_assert_eq!(block_len % checksum_width, 0);
    let (data, checksum_block) = buffer.split_at_mut(data_len);
    let checksum_block = &mut checksum_block[..block_len];
    checksum_block.fill(0);
    let folded = fold_packed_checksum(data, block_len, checksum_width);
    checksum_block[..checksum_width].copy_from_slice(&folded[..checksum_width]);
}

fn packed_checksum_matches(
    buffer: &[u8],
    data_len: usize,
    block_len: usize,
    checksum_width: usize,
) -> bool {
    debug_assert_eq!(data_len % block_len, 0);
    debug_assert!(checksum_width <= 64);
    debug_assert!(checksum_width <= block_len);
    let (data, checksum_block) = buffer.split_at(data_len);
    let checksum_block = &checksum_block[..block_len];
    let expected = fold_packed_checksum(data, block_len, checksum_width);
    checksum_block[..checksum_width] == expected[..checksum_width]
        && checksum_block[checksum_width..]
            .iter()
            .all(|byte| *byte == 0)
}

struct PrepareBatch {
    set: StreamBatchSet,
    aligned_len: usize,
    chunk_len: usize,
    layout: Option<Arc<ControllerLayout>>,
}

struct PreparedControllerBatch {
    set: StreamBatchSet,
}

struct SubmittedControllerBatch<'a> {
    batch: crate::cpu_repair_controller::InputBatch,
    ticket: CpuComputeTicket<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutputEncoding {
    Plain,
    CpuEncoded,
}

#[derive(Clone, Copy)]
enum OutputTransferSource {
    PlainContiguous(usize),
    CpuEncodedChunkInterleaved {
        base: usize,
        output: usize,
        output_count: usize,
        chunk_len: usize,
    },
}

impl OutputTransferSource {
    fn encoding(self) -> OutputEncoding {
        match self {
            Self::PlainContiguous(_) => OutputEncoding::Plain,
            Self::CpuEncodedChunkInterleaved { .. } => OutputEncoding::CpuEncoded,
        }
    }
}

enum OutputTransferLayout<'a> {
    PlainContiguous(&'a [usize]),
    CpuEncodedChunkInterleaved {
        base: usize,
        output_count: usize,
        chunk_len: usize,
    },
}

impl OutputTransferLayout<'_> {
    fn len(&self) -> usize {
        match self {
            Self::PlainContiguous(outputs) => outputs.len(),
            Self::CpuEncodedChunkInterleaved { output_count, .. } => *output_count,
        }
    }

    fn source(&self, output: usize) -> OutputTransferSource {
        match self {
            Self::PlainContiguous(outputs) => {
                OutputTransferSource::PlainContiguous(outputs[output])
            }
            Self::CpuEncodedChunkInterleaved {
                base,
                output_count,
                chunk_len,
            } => OutputTransferSource::CpuEncodedChunkInterleaved {
                base: *base,
                output,
                output_count: *output_count,
                chunk_len: *chunk_len,
            },
        }
    }
}

enum PreparationMessage {
    Begin(PrepareBatch),
    Input {
        lane: usize,
        coefficients: Vec<u16>,
        buffer: TransferBuffer,
        submitted: Option<crate::cpu_repair_controller::InputBatch>,
    },
    Flush {
        batch: crate::cpu_repair_controller::InputBatch,
    },
    #[cfg(target_arch = "x86_64")]
    RecycleJit {
        staging_area: usize,
        batch: reedsolomon_rs::xor_jit::packed::PackedJitBatch,
    },
    FinishOutput {
        index: usize,
        source: OutputTransferSource,
        aligned_len: usize,
        buffer: TransferBuffer,
    },
}

/// One of two controller-owned transfer buffers. The slot identity survives
/// preparation and output finishing so a completion cannot duplicate or
/// replace a checked-out buffer.
struct TransferBuffer {
    slot: usize,
    bytes: Vec<u8>,
}

struct FinishedOutput {
    index: usize,
    buffer: TransferBuffer,
    checksum_valid: bool,
    elapsed: Duration,
}

struct CpuInputPreparer<'a> {
    command_tx: std::sync::mpsc::SyncSender<PreparationMessage>,
    complete_rx: std::sync::mpsc::Receiver<TransferBuffer>,
    prepared_rx: std::sync::mpsc::Receiver<PreparedControllerBatch>,
    submitted_rx:
        std::sync::mpsc::Receiver<std::result::Result<SubmittedControllerBatch<'a>, String>>,
    finished_rx: std::sync::mpsc::Receiver<FinishedOutput>,
    transfer_buffers: [Option<TransferBuffer>; 2],
    transfer_buffer_len: usize,
    /// The preparation and compute worker loops, when this target cannot spawn
    /// them (see [`InlineControllerWorkers`]). Absent on native — the field
    /// itself does not exist there — and `None` on wasm targets that can spawn.
    #[cfg(target_family = "wasm")]
    inline: Option<std::cell::RefCell<InlineControllerWorkers<'a>>>,
}

impl<'a> CpuInputPreparer<'a> {
    /// Give the inline worker loops a turn.
    ///
    /// Compiles to nothing at all off wasm: the field it reads does not exist
    /// there, so every call site keeps the shape it had when the workers were
    /// unconditionally spawned.
    #[inline(always)]
    fn pump(&self) {
        #[cfg(target_family = "wasm")]
        if let Some(inline) = self.inline.as_ref() {
            inline.borrow_mut().run();
        }
    }

    /// Send one command to the preparation worker.
    ///
    /// Off the inline path this is `command_tx.send`. On it, the pump is what
    /// keeps the command queue at depth one, which is what makes the existing
    /// channel capacities sufficient for single-threaded execution.
    // The signature deliberately mirrors `SyncSender::send`, which this replaced
    // at every call site: each caller discards the undelivered message with
    // `.map_err(|_| ...)` exactly as it did before, so the large `Err` never
    // outlives the call and the generated code is unchanged.
    #[allow(clippy::result_large_err)]
    fn send_command(
        &self,
        message: PreparationMessage,
    ) -> std::result::Result<(), std::sync::mpsc::SendError<PreparationMessage>> {
        let result = self.command_tx.send(message);
        self.pump();
        result
    }

    /// Whether the inline preparation worker unwound — the inline counterpart of
    /// the spawned worker's `join().is_err()`. Always `false` when it was
    /// spawned, because that case is reported by the join itself.
    #[cfg(target_family = "wasm")]
    fn inline_preparation_panicked(&self) -> bool {
        self.inline
            .as_ref()
            .is_some_and(|inline| inline.borrow().preparation_panicked)
    }

    fn take_transfer_buffer(
        &mut self,
        cancel: Option<&CancellationToken>,
    ) -> Result<TransferBuffer> {
        if let Some(buffer) = self.transfer_buffers.iter_mut().find_map(Option::take) {
            return Ok(buffer);
        }

        self.pump();
        let buffer = recv_with_cancel(
            &self.complete_rx,
            cancel,
            "CPU repair preparation worker stopped unexpectedly",
        )?;
        self.validate_transfer_buffer(&buffer)?;
        Ok(buffer)
    }

    fn return_transfer_buffer(&mut self, buffer: TransferBuffer) -> Result<()> {
        self.validate_transfer_buffer(&buffer)?;
        let slot = buffer.slot;
        let Some(destination) = self.transfer_buffers.get_mut(slot) else {
            return Err(Par2Error::ReedSolomonError {
                reason: format!("CPU repair transfer buffer returned unknown slot {slot}"),
            });
        };
        if destination.is_some() {
            return Err(Par2Error::ReedSolomonError {
                reason: format!("CPU repair transfer buffer slot {slot} was returned twice"),
            });
        }
        *destination = Some(buffer);
        Ok(())
    }

    fn restore_transfer_buffers(&mut self, cancel: Option<&CancellationToken>) -> Result<()> {
        while self.transfer_buffers.iter().any(Option::is_none) {
            self.pump();
            let buffer = recv_with_cancel(
                &self.complete_rx,
                cancel,
                "CPU repair preparation worker stopped unexpectedly",
            )?;
            self.return_transfer_buffer(buffer)?;
        }
        Ok(())
    }

    fn validate_transfer_buffer(&self, buffer: &TransferBuffer) -> Result<()> {
        if buffer.slot >= self.transfer_buffers.len() {
            return Err(Par2Error::ReedSolomonError {
                reason: format!(
                    "CPU repair transfer buffer returned unknown slot {}",
                    buffer.slot
                ),
            });
        }
        if buffer.bytes.len() != self.transfer_buffer_len {
            return Err(Par2Error::ReedSolomonError {
                reason: format!(
                    "CPU repair transfer buffer slot {} has {} bytes; expected {}",
                    buffer.slot,
                    buffer.bytes.len(),
                    self.transfer_buffer_len
                ),
            });
        }
        Ok(())
    }
}

fn finalize_output_bytes(
    kernel: CpuKernelKind,
    method: CpuMethodContract,
    encoding: OutputEncoding,
    buffer: &mut [u8],
) -> bool {
    match encoding {
        OutputEncoding::Plain => return true,
        OutputEncoding::CpuEncoded => {}
    }

    match kernel {
        #[cfg(target_arch = "x86_64")]
        CpuKernelKind::XorJit(width) => {
            let block = width.block_bytes();
            debug_assert!(buffer.len().is_multiple_of(block));
            for bytes in buffer.chunks_exact_mut(block) {
                // SAFETY: XOR-JIT selection proves the required CPU features;
                // the controller provides one complete JIT block at a time.
                unsafe { width.finish_block(bytes) };
            }
        }
        CpuKernelKind::Folded => crate::gf_simd::altmap_decode(buffer),
        // Identity staging has no inverse to apply — see the variant's note.
        #[cfg(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        ))]
        CpuKernelKind::NeonPacked => {}
        CpuKernelKind::Plain => {}
    }

    packed_checksum_matches(
        buffer,
        buffer.len() - method.stride,
        method.stride,
        method.checksum_width,
    )
}

/// The preparation worker's loop *body* and the state it carries across
/// messages, factored out of [`run_preparation_worker`] so the identical body
/// can also run inline on the controller thread where no worker thread can be
/// spawned, as on WebAssembly without thread support.
struct PreparationWorker<'a> {
    complete_tx: std::sync::mpsc::SyncSender<TransferBuffer>,
    prepared_tx: std::sync::mpsc::SyncSender<PreparedControllerBatch>,
    submitted_tx:
        std::sync::mpsc::SyncSender<std::result::Result<SubmittedControllerBatch<'a>, String>>,
    finished_tx: std::sync::mpsc::SyncSender<FinishedOutput>,
    kernel: CpuKernelKind,
    method: CpuMethodContract,
    output_base: usize,
    output_count: usize,
    memo: &'a PreparedFactorMemo,
    #[cfg(target_arch = "x86_64")]
    jit_memo: Option<&'a JitMemo>,
    timings: &'a CpuControllerTimings,
    compute_submitter: CpuComputeSubmitter<'a>,
    trace: ControllerExecutionTrace,
    active: Option<PrepareBatch>,
    #[cfg(target_arch = "x86_64")]
    jit_workspaces: [reedsolomon_rs::xor_jit::packed::PackedJitWorkspace; 2],
}

impl<'a> PreparationWorker<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        complete_tx: std::sync::mpsc::SyncSender<TransferBuffer>,
        prepared_tx: std::sync::mpsc::SyncSender<PreparedControllerBatch>,
        submitted_tx: std::sync::mpsc::SyncSender<
            std::result::Result<SubmittedControllerBatch<'a>, String>,
        >,
        finished_tx: std::sync::mpsc::SyncSender<FinishedOutput>,
        kernel: CpuKernelKind,
        method: CpuMethodContract,
        output_base: usize,
        output_count: usize,
        memo: &'a PreparedFactorMemo,
        #[cfg(target_arch = "x86_64")] jit_memo: Option<&'a JitMemo>,
        timings: &'a CpuControllerTimings,
        compute_submitter: CpuComputeSubmitter<'a>,
        trace: ControllerExecutionTrace,
    ) -> Self {
        Self {
            complete_tx,
            prepared_tx,
            submitted_tx,
            finished_tx,
            kernel,
            method,
            output_base,
            output_count,
            memo,
            #[cfg(target_arch = "x86_64")]
            jit_memo,
            timings,
            compute_submitter,
            trace,
            active: None,
            #[cfg(target_arch = "x86_64")]
            jit_workspaces: [
                reedsolomon_rs::xor_jit::packed::PackedJitWorkspace::default(),
                reedsolomon_rs::xor_jit::packed::PackedJitWorkspace::default(),
            ],
        }
    }

    /// Handle one command. `Break` reproduces every `break` arm of the original
    /// loop; the worker is finished and must release its channel endpoints.
    fn step(&mut self, message: PreparationMessage) -> ControlFlow<()> {
        match message {
            PreparationMessage::Begin(batch) => {
                debug_assert!(self.active.is_none());
                self.active = Some(batch);
            }
            PreparationMessage::Input {
                lane,
                coefficients,
                mut buffer,
                submitted,
            } => {
                let Some(batch) = self.active.as_mut() else {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    return ControlFlow::Break(());
                };
                if coefficients.len() != batch.set.coefficients.len() / batch.set.input_grouping {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    return ControlFlow::Break(());
                }
                for (output, coefficient) in coefficients.into_iter().enumerate() {
                    batch.set.coefficients[output * batch.set.input_grouping + lane] = coefficient;
                }
                let checksum_block_len = self.method.stride;
                write_packed_checksum(
                    &mut buffer.bytes[..batch.aligned_len],
                    batch.aligned_len - checksum_block_len,
                    checksum_block_len,
                    self.method.checksum_width,
                );
                prepare_stream_source(
                    &mut batch.set,
                    lane,
                    &buffer.bytes,
                    batch.aligned_len,
                    batch.chunk_len,
                    self.kernel,
                );
                let mut stop_after_buffer = false;
                if let Some(submitted) = submitted {
                    let mut batch = self.active.take().expect("active preparation batch");
                    if submitted.input_len != lane + 1
                        || submitted.staging_area >= 2
                        || submitted.input_start != batch.set.start
                    {
                        self.trace.record(ControllerExecutionEvent::Failed {
                            phase: ControllerFailurePhase::Prepare,
                        });
                        return ControlFlow::Break(());
                    }
                    batch.set.len = submitted.input_len;
                    let submitted_info = submitted;
                    if batch.layout.is_some() {
                        let submitted = submit_prepared_controller_batch(
                            submitted,
                            batch,
                            self.output_base,
                            self.output_count,
                            self.memo,
                            #[cfg(target_arch = "x86_64")]
                            self.jit_memo,
                            #[cfg(target_arch = "x86_64")]
                            &mut self.jit_workspaces,
                            self.method,
                            self.timings,
                            &self.trace,
                            &mut self.compute_submitter,
                        );
                        stop_after_buffer = submitted.is_err();
                        if self.submitted_tx.send(submitted).is_err() {
                            self.trace.record(ControllerExecutionEvent::Failed {
                                phase: ControllerFailurePhase::Prepare,
                            });
                            return ControlFlow::Break(());
                        }
                    } else if self
                        .prepared_tx
                        .send(PreparedControllerBatch { set: batch.set })
                        .is_err()
                    {
                        self.trace.record(ControllerExecutionEvent::Failed {
                            phase: ControllerFailurePhase::Prepare,
                        });
                        return ControlFlow::Break(());
                    }
                    if !stop_after_buffer {
                        self.trace
                            .record(ControllerExecutionEvent::PreparationCompleted {
                                staging_area: submitted_info.staging_area,
                                input_len: submitted_info.input_len,
                            });
                    }
                }
                // Launch the completed group before resolving the input future;
                // compute is already queued when this buffer is returned.
                if self.complete_tx.send(buffer).is_err() {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    return ControlFlow::Break(());
                }
                if stop_after_buffer {
                    return ControlFlow::Break(());
                }
            }
            PreparationMessage::Flush { batch: submitted } => {
                let Some(mut batch) = self.active.take() else {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    return ControlFlow::Break(());
                };
                if submitted.input_len == 0
                    || submitted.input_len > batch.set.input_grouping
                    || submitted.staging_area >= 2
                    || submitted.input_start != batch.set.start
                {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    return ControlFlow::Break(());
                }
                batch.set.len = submitted.input_len;
                let submitted_info = submitted;
                let submitted = submit_prepared_controller_batch(
                    submitted,
                    batch,
                    self.output_base,
                    self.output_count,
                    self.memo,
                    #[cfg(target_arch = "x86_64")]
                    self.jit_memo,
                    #[cfg(target_arch = "x86_64")]
                    &mut self.jit_workspaces,
                    self.method,
                    self.timings,
                    &self.trace,
                    &mut self.compute_submitter,
                );
                let submit_failed = submitted.is_err();
                if self.submitted_tx.send(submitted).is_err() {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    return ControlFlow::Break(());
                }
                if submit_failed {
                    return ControlFlow::Break(());
                }
                self.trace
                    .record(ControllerExecutionEvent::PreparationCompleted {
                        staging_area: submitted_info.staging_area,
                        input_len: submitted_info.input_len,
                    });
            }
            #[cfg(target_arch = "x86_64")]
            PreparationMessage::RecycleJit {
                staging_area,
                batch,
            } => {
                if staging_area >= self.jit_workspaces.len()
                    || self.jit_workspaces[staging_area].recycle(batch).is_err()
                {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Compute,
                    });
                    return ControlFlow::Break(());
                }
            }
            PreparationMessage::FinishOutput {
                index,
                source,
                aligned_len,
                mut buffer,
            } => {
                let started = Instant::now();
                debug_assert!(self.active.is_none());
                let encoding = source.encoding();
                // SAFETY: output storage stays fixed until every queued finish
                // operation has completed and the transfer worker is joined.
                match source {
                    OutputTransferSource::PlainContiguous(source) => {
                        let source =
                            unsafe { std::slice::from_raw_parts(source as *const u8, aligned_len) };
                        buffer.bytes[..aligned_len].copy_from_slice(source);
                    }
                    OutputTransferSource::CpuEncodedChunkInterleaved {
                        base,
                        output,
                        output_count,
                        chunk_len,
                    } => {
                        let source = unsafe {
                            std::slice::from_raw_parts(
                                base as *const u8,
                                aligned_len.saturating_mul(output_count),
                            )
                        };
                        for chunk_start in (0..aligned_len).step_by(chunk_len) {
                            let len = (aligned_len - chunk_start).min(chunk_len);
                            let source_start = chunk_start * output_count + output * len;
                            buffer.bytes[chunk_start..chunk_start + len]
                                .copy_from_slice(&source[source_start..source_start + len]);
                        }
                    }
                }
                let checksum_valid = finalize_output_bytes(
                    self.kernel,
                    self.method,
                    encoding,
                    &mut buffer.bytes[..aligned_len],
                );
                if self
                    .finished_tx
                    .send(FinishedOutput {
                        index,
                        buffer,
                        checksum_valid,
                        elapsed: started.elapsed(),
                    })
                    .is_err()
                {
                    self.trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::OutputTransfer,
                    });
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    }
}

#[allow(clippy::too_many_arguments)]
fn run_preparation_worker<'a>(
    command_rx: std::sync::mpsc::Receiver<PreparationMessage>,
    complete_tx: std::sync::mpsc::SyncSender<TransferBuffer>,
    prepared_tx: std::sync::mpsc::SyncSender<PreparedControllerBatch>,
    submitted_tx: std::sync::mpsc::SyncSender<
        std::result::Result<SubmittedControllerBatch<'a>, String>,
    >,
    finished_tx: std::sync::mpsc::SyncSender<FinishedOutput>,
    kernel: CpuKernelKind,
    method: CpuMethodContract,
    output_base: usize,
    output_count: usize,
    memo: &'a PreparedFactorMemo,
    #[cfg(target_arch = "x86_64")] jit_memo: Option<&'a JitMemo>,
    timings: &'a CpuControllerTimings,
    compute_submitter: CpuComputeSubmitter<'a>,
    trace: ControllerExecutionTrace,
) {
    let mut worker = PreparationWorker::new(
        complete_tx,
        prepared_tx,
        submitted_tx,
        finished_tx,
        kernel,
        method,
        output_base,
        output_count,
        memo,
        #[cfg(target_arch = "x86_64")]
        jit_memo,
        timings,
        compute_submitter,
        trace,
    );
    while let Ok(message) = command_rx.recv() {
        if worker.step(message).is_break() {
            break;
        }
    }
}

/// Run the preparation worker and report whether it panicked — the value the
/// controller's `join()` interprets. Factored out of the `scope.spawn` closure
/// only so the two spawning arms below can share one definition.
#[allow(clippy::too_many_arguments)]
fn run_guarded_preparation_worker<'a>(
    command_rx: std::sync::mpsc::Receiver<PreparationMessage>,
    complete_tx: std::sync::mpsc::SyncSender<TransferBuffer>,
    prepared_tx: std::sync::mpsc::SyncSender<PreparedControllerBatch>,
    submitted_tx: std::sync::mpsc::SyncSender<
        std::result::Result<SubmittedControllerBatch<'a>, String>,
    >,
    finished_tx: std::sync::mpsc::SyncSender<FinishedOutput>,
    kernel: CpuKernelKind,
    method: CpuMethodContract,
    output_base: usize,
    output_count: usize,
    memo: &'a PreparedFactorMemo,
    #[cfg(target_arch = "x86_64")] jit_memo: Option<&'a JitMemo>,
    timings: &'a CpuControllerTimings,
    compute_submitter: CpuComputeSubmitter<'a>,
    trace: ControllerExecutionTrace,
) -> bool {
    let panic_trace = trace.clone();
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_preparation_worker(
            command_rx,
            complete_tx,
            prepared_tx,
            submitted_tx,
            finished_tx,
            kernel,
            method,
            output_base,
            output_count,
            memo,
            #[cfg(target_arch = "x86_64")]
            jit_memo,
            timings,
            compute_submitter,
            trace,
        );
    }))
    .is_err()
    {
        panic_trace.record(ControllerExecutionEvent::Failed {
            phase: ControllerFailurePhase::Prepare,
        });
        true
    } else {
        false
    }
}

// ── Inline (spawn-less) controller execution ───────────────────────────────
//
// `wasm32-wasip1` cannot spawn a thread at all: `std::thread::Builder::spawn`
// returns `Unsupported` (errno 58), so the `std::thread::scope` the streamed
// controller is built on aborts the process before any repair arithmetic runs.
// There, the controller keeps its exact shape — same staging areas, same
// channels, same backpressure accounting, same cancellation checks — and runs
// the preparation and compute worker *loop bodies* (`PreparationWorker::step`
// and `ComputeWorker::step`, the very ones the spawned workers run) on the
// controller thread, pumped from every point where the controller touches a
// worker channel. It is the same repair path at width one, not a second one.
//
// Why the existing bounded channels cannot deadlock when both ends are on one
// thread:
//
//  * Every controller-thread send goes through `CpuInputPreparer::send_command`,
//    which pumps immediately afterwards, and every controller-thread receive is
//    preceded by a pump. At most one command is therefore queued when the pump
//    runs, so one pump produces at most one item per preparation→controller
//    channel — within the capacity of even the tightest of them (`submitted`,
//    capacity 1).
//  * `run_ready_compute` empties every compute worker's job queue *before* the
//    preparation worker is handed its next command, so a submission of one job
//    per worker always fits the per-worker capacity of 1.
//  * The pumped graph is acyclic — commands feed preparation, preparation feeds
//    compute, compute feeds completions, and only the controller thread
//    consumes what comes back — so a pump always runs out of work and returns.
//
// A worker that stops drops its channel endpoints, exactly as a worker thread
// returning from its loop does, so the controller sees the same `Disconnected`
// failures it already handles instead of waiting forever.
#[cfg(target_family = "wasm")]
struct InlineComputeWorker<'a> {
    receiver: std::sync::mpsc::Receiver<CpuComputeJob<'a>>,
    completion_tx: std::sync::mpsc::SyncSender<CpuComputeCompletion>,
    state: ComputeWorker,
}

#[cfg(target_family = "wasm")]
impl<'a> InlineComputeWorker<'a> {
    fn new(
        worker: usize,
        receiver: std::sync::mpsc::Receiver<CpuComputeJob<'a>>,
        completion_tx: std::sync::mpsc::SyncSender<CpuComputeCompletion>,
    ) -> Self {
        Self {
            receiver,
            completion_tx,
            state: ComputeWorker::new(worker),
        }
    }
}

#[cfg(target_family = "wasm")]
struct InlineControllerWorkers<'a> {
    /// Dropped together with `preparation` when the preparation worker stops,
    /// so the controller's next `command_tx.send` fails just as it would if the
    /// worker thread had returned.
    command_rx: Option<std::sync::mpsc::Receiver<PreparationMessage>>,
    /// `None` once stopped; dropping it releases every preparation-side sender.
    preparation: Option<PreparationWorker<'a>>,
    /// One slot per compute worker; `None` once that worker has stopped.
    compute: Vec<Option<InlineComputeWorker<'a>>>,
    /// The inline equivalent of the preparation worker's `join().is_err()`.
    preparation_panicked: bool,
}

#[cfg(target_family = "wasm")]
impl<'a> InlineControllerWorkers<'a> {
    fn new(
        command_rx: std::sync::mpsc::Receiver<PreparationMessage>,
        preparation: PreparationWorker<'a>,
        compute: Vec<InlineComputeWorker<'a>>,
    ) -> Self {
        Self {
            command_rx: Some(command_rx),
            preparation: Some(preparation),
            compute: compute.into_iter().map(Some).collect(),
            preparation_panicked: false,
        }
    }

    /// Give every worker loop a turn, until none of them can make progress.
    fn run(&mut self) {
        loop {
            self.run_ready_compute();
            let message = match self.command_rx.as_ref() {
                Some(command_rx) => match command_rx.try_recv() {
                    Ok(message) => message,
                    Err(_) => break,
                },
                None => return,
            };
            let Some(preparation) = self.preparation.as_mut() else {
                return;
            };
            let panic_trace = preparation.trace.clone();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                preparation.step(message)
            })) {
                Ok(ControlFlow::Continue(())) => {}
                Ok(ControlFlow::Break(())) => {
                    self.stop_preparation();
                    break;
                }
                Err(_) => {
                    // Identical to what `run_guarded_preparation_worker` records
                    // when the spawned worker unwinds.
                    panic_trace.record(ControllerExecutionEvent::Failed {
                        phase: ControllerFailurePhase::Prepare,
                    });
                    self.preparation_panicked = true;
                    self.stop_preparation();
                    break;
                }
            }
        }
        self.run_ready_compute();
    }

    /// Run every queued compute job. Emptying the queues here is what keeps the
    /// per-worker channel capacity of 1 sufficient for the next submission.
    fn run_ready_compute(&mut self) {
        for slot in &mut self.compute {
            let Some(worker) = slot.as_mut() else {
                continue;
            };
            while let Ok(job) = worker.receiver.try_recv() {
                if worker.state.step(job, &worker.completion_tx).is_break() {
                    *slot = None;
                    break;
                }
            }
        }
    }

    fn stop_preparation(&mut self) {
        self.preparation = None;
        self.command_rx = None;
    }
}

fn queue_output_finish(
    preparer: &mut CpuInputPreparer,
    index: usize,
    source: OutputTransferSource,
    aligned_len: usize,
    buffer: TransferBuffer,
    trace: &ControllerExecutionTrace,
) -> Result<()> {
    preparer
        .send_command(PreparationMessage::FinishOutput {
            index,
            source,
            aligned_len,
            buffer,
        })
        .map_err(|_| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::OutputTransfer,
            });
            Par2Error::ReedSolomonError {
                reason: "CPU repair transfer worker stopped unexpectedly".to_string(),
            }
        })
}

#[allow(clippy::too_many_arguments)]
fn finish_and_write_stream_outputs(
    preparer: &mut CpuInputPreparer,
    outputs: OutputTransferLayout<'_>,
    aligned_len: usize,
    byte_start: usize,
    byte_len: usize,
    write_targets: &[RepairWriteTarget],
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
    timings: &CpuControllerTimings,
    trace: &ControllerExecutionTrace,
) -> Result<()> {
    debug_assert_eq!(outputs.len(), write_targets.len());
    let initially_queued = outputs.len().min(2);
    for index in 0..initially_queued {
        let buffer = preparer.take_transfer_buffer(options.cancel.as_ref())?;
        queue_output_finish(
            preparer,
            index,
            outputs.source(index),
            aligned_len,
            buffer,
            trace,
        )?;
        trace.record(ControllerExecutionEvent::OutputTransferQueued { output: index });
    }

    let mut next_to_queue = initially_queued;
    for expected in 0..outputs.len() {
        preparer.pump();
        let FinishedOutput {
            index,
            buffer,
            checksum_valid,
            elapsed,
        } = recv_with_cancel(
            &preparer.finished_rx,
            options.cancel.as_ref(),
            "CPU repair transfer worker stopped unexpectedly",
        )
        .inspect_err(|_| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::OutputTransfer,
            });
        })?;
        if index != expected {
            return Err(Par2Error::ReedSolomonError {
                reason: "CPU repair output transfer arrived out of order".to_string(),
            });
        }
        CpuControllerTimings::record(&timings.finish_ns, elapsed);
        check_cancel(options)?;
        if !checksum_valid {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::OutputTransfer,
            });
            preparer.return_transfer_buffer(buffer)?;
            return Err(Par2Error::ReedSolomonError {
                reason: format!("CPU repair output {index} failed its packed checksum"),
            });
        }

        let target = &write_targets[index];
        let write_offset = target.offset + byte_start as u64;
        let remaining = target.file_end.saturating_sub(write_offset);
        let write_len = remaining.min(byte_len as u64) as usize;
        let write_started = Instant::now();
        if write_len != 0
            && let Err(error) = file_access.write_file_range(
                &target.file_id,
                write_offset,
                &buffer.bytes[..write_len],
            )
        {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Write,
            });
            return Err(Par2Error::RepairWriteFailed {
                filename: target.filename.clone(),
                offset: write_offset,
                source: error,
            });
        }
        CpuControllerTimings::record(&timings.write_ns, write_started.elapsed());
        trace.record(ControllerExecutionEvent::OutputWritten { output: index });

        if next_to_queue < outputs.len() {
            queue_output_finish(
                preparer,
                next_to_queue,
                outputs.source(next_to_queue),
                aligned_len,
                buffer,
                trace,
            )?;
            trace.record(ControllerExecutionEvent::OutputTransferQueued {
                output: next_to_queue,
            });
            next_to_queue += 1;
        } else {
            preparer.return_transfer_buffer(buffer)?;
        }
    }
    Ok(())
}

/// Read one complete GPU input group through the transfer worker. The CPU
/// controller uses the live per-source dispatcher below instead.
#[allow(clippy::too_many_arguments)]
fn fill_gpu_stream_batch(
    preparer: &mut CpuInputPreparer,
    mut set: StreamBatchSet,
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    recovery_files: &mut HashMap<PathBuf, File>,
    source_reader: &mut Option<StreamSourceReader>,
    available_inputs: usize,
    batch_start: usize,
    batch_len: usize,
    byte_start: usize,
    byte_len: usize,
    aligned_len: usize,
    chunk_len: usize,
    chunk_count: usize,
    options: &RepairOptions,
    timings: &CpuControllerTimings,
) -> Result<StreamBatchSet> {
    set.start = batch_start;
    set.len = batch_len;
    set.packed_stride = chunk_len;
    debug_assert_eq!(chunk_count, aligned_len.div_ceil(chunk_len));
    set.coefficients.fill(0);

    let started = Instant::now();
    preparer
        .send_command(PreparationMessage::Begin(PrepareBatch {
            set,
            aligned_len,
            chunk_len,
            layout: None,
        }))
        .map_err(|_| Par2Error::ReedSolomonError {
            reason: "CPU repair preparation worker stopped unexpectedly".to_string(),
        })?;
    for lane in 0..batch_len {
        check_cancel(options)?;
        let mut buffer = preparer.take_transfer_buffer(options.cancel.as_ref())?;
        read_stream_source_chunk(
            plan,
            par2_set,
            file_access,
            recovery_files,
            source_reader,
            available_inputs,
            batch_start + lane,
            byte_start,
            &mut buffer.bytes[..byte_len],
        )?;
        buffer.bytes[byte_len..aligned_len].fill(0);
        let coefficients = (0..plan.input_factors().rows)
            .map(|output| plan.input_factors().get(output, batch_start + lane))
            .collect();
        preparer
            .send_command(PreparationMessage::Input {
                lane,
                coefficients,
                buffer,
                submitted: (lane + 1 == batch_len).then_some(
                    crate::cpu_repair_controller::InputBatch {
                        staging_area: 0,
                        input_start: batch_start,
                        input_len: batch_len,
                        add: false,
                        reason: crate::cpu_repair_controller::BatchSubmitReason::GroupFull,
                    },
                ),
            })
            .map_err(|_| Par2Error::ReedSolomonError {
                reason: "CPU repair preparation worker stopped unexpectedly".to_string(),
            })?;
    }
    preparer.restore_transfer_buffers(options.cancel.as_ref())?;
    preparer.pump();
    let result = recv_with_cancel(
        &preparer.prepared_rx,
        options.cancel.as_ref(),
        "CPU repair preparation worker stopped unexpectedly",
    );
    CpuControllerTimings::record(&timings.read_prepare_ns, started.elapsed());
    result.map(|prepared| prepared.set)
}

/// Start one controller staging area. Inputs are admitted individually by
/// [`queue_live_stream_input`] rather than filling a group before the
/// lifecycle sees it.
fn begin_live_stream_batch(
    preparer: &CpuInputPreparer,
    mut set: StreamBatchSet,
    input_start: usize,
    aligned_len: usize,
    chunk_len: usize,
    layout: Arc<ControllerLayout>,
    trace: &ControllerExecutionTrace,
) -> Result<()> {
    set.start = input_start;
    set.len = 0;
    set.packed_stride = chunk_len;
    set.coefficients.fill(0);
    preparer
        .send_command(PreparationMessage::Begin(PrepareBatch {
            set,
            aligned_len,
            chunk_len,
            layout: Some(layout),
        }))
        .map_err(|_| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Prepare,
            });
            Par2Error::ReedSolomonError {
                reason: "CPU repair preparation worker stopped unexpectedly".to_string(),
            }
        })
}

/// Fill one transfer buffer before waiting for the destination staging area.
/// This keeps disk work overlapped with the older active batch.
#[allow(clippy::too_many_arguments)]
fn read_live_stream_input(
    preparer: &mut CpuInputPreparer,
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    recovery_files: &mut HashMap<PathBuf, File>,
    source_reader: &mut Option<StreamSourceReader>,
    available_inputs: usize,
    source_index: usize,
    mut buffer: TransferBuffer,
    staging_area: usize,
    byte_start: usize,
    byte_len: usize,
    aligned_len: usize,
    options: &RepairOptions,
    trace: &ControllerExecutionTrace,
) -> Result<TransferBuffer> {
    check_cancel(options)?;
    if let Err(error) = read_stream_source_chunk(
        plan,
        par2_set,
        file_access,
        recovery_files,
        source_reader,
        available_inputs,
        source_index,
        byte_start,
        &mut buffer.bytes[..byte_len],
    ) {
        trace.record(ControllerExecutionEvent::Failed {
            phase: ControllerFailurePhase::Read,
        });
        preparer.return_transfer_buffer(buffer)?;
        return Err(error);
    }
    buffer.bytes[byte_len..aligned_len].fill(0);
    trace.record(ControllerExecutionEvent::SourceRead {
        source_index,
        staging_area,
    });
    Ok(buffer)
}

/// Admit and dispatch a source whose transfer-buffer read has already
/// completed. The caller has cleared any controller backpressure first.
fn queue_live_stream_input(
    preparer: &mut CpuInputPreparer,
    lifecycle: &mut ControllerLifecycle,
    plan: &RepairPlan,
    source_index: usize,
    buffer: TransferBuffer,
    trace: &ControllerExecutionTrace,
) -> Result<(usize, Option<InputBatch>)> {
    let expected_area = lifecycle.current_staging_area;
    let ControllerAddResult::Accepted {
        staging_area,
        slot,
        submitted,
    } = lifecycle.add_input(false)
    else {
        preparer.return_transfer_buffer(buffer)?;
        return Err(Par2Error::ReedSolomonError {
            reason: "CPU repair controller accepted a source while its staging area was full"
                .to_string(),
        });
    };
    if staging_area != expected_area {
        preparer.return_transfer_buffer(buffer)?;
        return Err(Par2Error::ReedSolomonError {
            reason: format!(
                "CPU repair controller changed staging area while admitting source {source_index}"
            ),
        });
    }
    let coefficients = (0..plan.input_factors().rows)
        .map(|output| plan.input_factors().get(output, source_index))
        .collect();
    preparer
        .send_command(PreparationMessage::Input {
            lane: slot,
            coefficients,
            buffer,
            submitted,
        })
        .map_err(|_| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Prepare,
            });
            Par2Error::ReedSolomonError {
                reason: "CPU repair preparation worker stopped unexpectedly".to_string(),
            }
        })?;
    trace.record(ControllerExecutionEvent::InputQueued {
        source_index,
        staging_area,
        slot,
    });
    Ok((staging_area, submitted))
}

fn flush_live_stream_batch(
    preparer: &CpuInputPreparer,
    batch: InputBatch,
    trace: &ControllerExecutionTrace,
) -> Result<()> {
    preparer
        .send_command(PreparationMessage::Flush { batch })
        .map_err(|_| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Prepare,
            });
            Par2Error::ReedSolomonError {
                reason: "CPU repair preparation worker stopped unexpectedly".to_string(),
            }
        })
}

enum FoldedBatchCoefficients<'a> {
    None,
    Gfni(Vec<[&'a crate::gf_simd::AffineMulMatrices; crate::gf_simd::FOLDED_GROUP]>),
    Shuffle2x(Vec<[&'a crate::gf_simd::Shuffle2xTables; crate::gf_simd::FOLDED_GROUP]>),
}

impl<'a> FoldedBatchCoefficients<'a> {
    fn prepare(set: &StreamBatchSet, memo: &'a PreparedFactorMemo, output_count: usize) -> Self {
        if set.staging.is_empty() {
            return Self::None;
        }
        let groups = set.len.div_ceil(crate::gf_simd::FOLDED_GROUP);
        if crate::gf_simd::folded_uses_gfni() {
            let mut matrices = Vec::with_capacity(output_count * groups);
            for output in 0..output_count {
                for group in 0..groups {
                    matrices.push(std::array::from_fn(|lane| {
                        let input = group * crate::gf_simd::FOLDED_GROUP + lane;
                        memo.get_affine(if input < set.len {
                            set.coefficient(output, input)
                        } else {
                            0
                        })
                    }));
                }
            }
            Self::Gfni(matrices)
        } else {
            let mut tables = Vec::with_capacity(output_count * groups);
            for output in 0..output_count {
                for group in 0..groups {
                    tables.push(std::array::from_fn(|lane| {
                        let input = group * crate::gf_simd::FOLDED_GROUP + lane;
                        memo.get_shuffle2x(if input < set.len {
                            set.coefficient(output, input)
                        } else {
                            0
                        })
                    }));
                }
            }
            Self::Shuffle2x(tables)
        }
    }
}

struct CpuComputeContext<'a> {
    output_base: usize,
    output_count: usize,
    set: StreamBatchSet,
    memo: &'a PreparedFactorMemo,
    #[cfg(target_arch = "x86_64")]
    jit_memo: Option<&'a JitMemo>,
    #[cfg(target_arch = "x86_64")]
    jit_batch: Option<reedsolomon_rs::xor_jit::packed::PackedJitBatch>,
    layout: Arc<ControllerLayout>,
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    method: CpuMethodContract,
    trace: ControllerExecutionTrace,
    folded_coefficients: FoldedBatchCoefficients<'a>,
    add: bool,
}

#[inline]
unsafe fn interleaved_output_ptr(
    base: usize,
    output_count: usize,
    output: usize,
    chunk_start: usize,
    chunk_len: usize,
) -> *mut u8 {
    unsafe { (base as *mut u8).add(chunk_start * output_count + output * chunk_len) }
}

#[derive(Clone, Copy)]
struct CpuPlainSource {
    factor: u16,
    src: *const u8,
    len: usize,
}

#[derive(Clone, Copy)]
struct CpuFoldedStaging {
    src: *const u8,
    len: usize,
}

#[derive(Default)]
struct CpuWorkerScratch {
    active_inputs: Vec<usize>,
    plain_sources: Vec<CpuPlainSource>,
    folded_stagings: Vec<CpuFoldedStaging>,
    #[cfg(target_arch = "x86_64")]
    packed_scratch: reedsolomon_rs::xor_jit::packed::PackedScratch,
}

#[inline]
fn xor_into(dst: &mut [u8], source: &[u8]) {
    for (out, input) in dst.iter_mut().zip(source.iter().copied()) {
        *out ^= input;
    }
}

#[inline]
fn xor_folded_group_into(dst: &mut [u8], staging: &[u8], active_lanes: usize) {
    debug_assert_eq!(staging.len(), dst.len() * crate::gf_simd::FOLDED_GROUP);
    debug_assert!(active_lanes <= crate::gf_simd::FOLDED_GROUP);
    for (block, dst_block) in dst
        .as_chunks_mut::<{ crate::gf_simd::SPLIT_BLOCK_BYTES }>()
        .0
        .iter_mut()
        .enumerate()
    {
        let staging_block =
            block * crate::gf_simd::FOLDED_GROUP * crate::gf_simd::SPLIT_BLOCK_BYTES;
        for lane in 0..active_lanes {
            let start = staging_block + lane * crate::gf_simd::SPLIT_BLOCK_BYTES;
            xor_into(
                dst_block,
                &staging[start..start + crate::gf_simd::SPLIT_BLOCK_BYTES],
            );
        }
    }
}

fn run_cpu_worker(
    worker: usize,
    context: &CpuComputeContext<'_>,
    scratch: &mut CpuWorkerScratch,
) -> std::result::Result<(), String> {
    scratch.plain_sources.clear();
    scratch.folded_stagings.clear();
    #[cfg(target_arch = "x86_64")]
    if let Some(jit_memo) = context.jit_memo {
        let width = jit_memo.width;
        let jit_batch = context
            .jit_batch
            .as_ref()
            .expect("XOR-JIT compute context owns an active coefficient batch");
        let packed = staging_bytes(&context.set.packed).as_ptr();
        debug_assert_eq!(context.layout.aligned_len % width.block_bytes(), 0);
        debug_assert_eq!(context.layout.chunk_len, context.set.packed_stride);
        let packed_regions = context.set.input_grouping;
        let packed_chunk_bytes = packed_regions * context.set.packed_stride;
        for work in context
            .layout
            .assignments
            .iter()
            .filter(|work| work.worker == worker)
        {
            let work_end = work.byte_start + work.byte_len;
            let mut byte_start = work.byte_start;
            while byte_start < work_end {
                let chunk_index = byte_start / context.layout.chunk_len;
                let chunk_len = (work_end - byte_start).min(context.layout.chunk_len);
                let packed_chunk = unsafe { packed.add(chunk_index * packed_chunk_bytes) };
                let local_output_count = work.output_len;
                let prefetch = context.method.prefetch;
                let ideal_input_multiple = context.method.ideal_input_multiple.max(1);
                let pf_factor = prefetch.input_distance_shift;
                let mut inputs_prefetched_per_invoke = (context.set.len / ideal_input_multiple)
                    .saturating_mul(prefetch.inputs_per_invoke);
                let mut input_prefetch_out_offset = local_output_count.saturating_sub(1);
                if inputs_prefetched_per_invoke > 0
                    && inputs_prefetched_per_invoke > (1usize << pf_factor)
                {
                    inputs_prefetched_per_invoke -= 1usize << pf_factor;
                    inputs_prefetched_per_invoke <<= 3 - pf_factor;
                    let input_prefetch_passes =
                        (context.set.len << 3).div_ceil(inputs_prefetched_per_invoke);
                    input_prefetch_out_offset =
                        local_output_count.saturating_sub(input_prefetch_passes);
                }
                // Prefetch input only between rounds owned by this worker
                // request, never across an assignment boundary.
                let next_packed_chunk = (byte_start + chunk_len < work_end)
                    .then(|| unsafe { packed.add((chunk_index + 1) * packed_chunk_bytes) });
                for (local_output, output) in
                    (work.output_start..work.output_start + work.output_len).enumerate()
                {
                    let dst = unsafe {
                        interleaved_output_ptr(
                            context.output_base,
                            context.output_count,
                            output,
                            byte_start,
                            chunk_len,
                        )
                    };
                    if !context.add {
                        unsafe { std::slice::from_raw_parts_mut(dst, chunk_len) }.fill(0);
                    }
                    let prefetch_in = if local_output >= input_prefetch_out_offset {
                        next_packed_chunk.map(|next| unsafe {
                            next.add(
                                (inputs_prefetched_per_invoke
                                    .saturating_mul(local_output - input_prefetch_out_offset)
                                    .saturating_mul(chunk_len))
                                    >> 3,
                            )
                        })
                    } else {
                        None
                    };
                    let prefetch_out = (prefetch.output && local_output + 1 < work.output_len)
                        .then(|| unsafe { dst.add(chunk_len) as *const u8 });
                    unsafe {
                        jit_memo
                            .get(jit_batch, output)
                            .try_run_with_scratch(
                            &mut scratch.packed_scratch,
                            reedsolomon_rs::xor_jit::packed::PackedRun {
                                packed_regions,
                                live_regions: context.set.len,
                                dst,
                                src: packed_chunk,
                                len: chunk_len,
                                prefetch_in,
                                prefetch_out,
                            },
                        )
                        .map_err(|error| {
                            format!(
                                "XOR-JIT packed dispatch failed in worker {worker}, output {output}: {error}"
                            )
                        })?;
                    }
                }
                byte_start += chunk_len;
            }
        }
        return Ok(());
    }

    if !matches!(&context.folded_coefficients, FoldedBatchCoefficients::None) {
        let groups = context.set.len.div_ceil(crate::gf_simd::FOLDED_GROUP);
        for work in context
            .layout
            .assignments
            .iter()
            .filter(|work| work.worker == worker)
        {
            let work_end = work.byte_start + work.byte_len;
            let mut byte_start = work.byte_start;
            while byte_start < work_end {
                let chunk_len = (work_end - byte_start).min(context.layout.chunk_len);
                let byte_end = byte_start + chunk_len;
                scratch.folded_stagings.clear();
                for staging in &context.set.staging[..groups] {
                    let staging = &staging_bytes(staging)[byte_start * crate::gf_simd::FOLDED_GROUP
                        ..byte_end * crate::gf_simd::FOLDED_GROUP];
                    scratch.folded_stagings.push(CpuFoldedStaging {
                        src: staging.as_ptr(),
                        len: staging.len(),
                    });
                }
                debug_assert!(groups <= MAX_FOLDED_GROUPS);
                let mut staging_views: [&[u8]; MAX_FOLDED_GROUPS] = [&[]; MAX_FOLDED_GROUPS];
                for (group, source) in scratch.folded_stagings.iter().enumerate() {
                    staging_views[group] =
                        unsafe { std::slice::from_raw_parts(source.src, source.len) };
                }
                for output in work.output_start..work.output_start + work.output_len {
                    let dst = unsafe {
                        std::slice::from_raw_parts_mut(
                            interleaved_output_ptr(
                                context.output_base,
                                context.output_count,
                                output,
                                byte_start,
                                chunk_len,
                            ),
                            chunk_len,
                        )
                    };
                    if !context.add {
                        dst.fill(0);
                    }
                    if (0..context.set.len).all(|input| context.set.coefficient(output, input) == 1)
                    {
                        for (group, source) in scratch.folded_stagings.iter().enumerate() {
                            let staging =
                                unsafe { std::slice::from_raw_parts(source.src, source.len) };
                            let active_lanes = context
                                .set
                                .len
                                .saturating_sub(group * crate::gf_simd::FOLDED_GROUP)
                                .min(crate::gf_simd::FOLDED_GROUP);
                            xor_folded_group_into(dst, staging, active_lanes);
                        }
                    } else {
                        match &context.folded_coefficients {
                            FoldedBatchCoefficients::Gfni(matrices) => {
                                let matrix_start = output * groups;
                                crate::gf_simd::mul_acc_folded_batch(
                                    dst,
                                    &staging_views[..groups],
                                    &matrices[matrix_start..matrix_start + groups],
                                );
                            }
                            FoldedBatchCoefficients::Shuffle2x(tables) => {
                                let table_start = output * groups;
                                crate::gf_simd::mul_acc_shuffle2x_batch(
                                    dst,
                                    &staging_views[..groups],
                                    &tables[table_start..table_start + groups],
                                );
                            }
                            FoldedBatchCoefficients::None => unreachable!(),
                        }
                    }
                }
                byte_start = byte_end;
            }
        }
        scratch.folded_stagings.clear();
        return Ok(());
    }

    for work in context
        .layout
        .assignments
        .iter()
        .filter(|work| work.worker == worker)
    {
        let work_end = work.byte_start + work.byte_len;
        let mut byte_start = work.byte_start;
        while byte_start < work_end {
            let chunk_len = (work_end - byte_start).min(context.layout.chunk_len);
            let byte_end = byte_start + chunk_len;
            for output in work.output_start..work.output_start + work.output_len {
                scratch.plain_sources.clear();
                scratch.active_inputs.clear();
                scratch.active_inputs.extend(
                    (0..context.set.len)
                        .filter(|input| context.set.coefficient(output, *input) != 0),
                );
                for &input in &scratch.active_inputs {
                    let factor = context.set.coefficient(output, input);
                    let source = &context.set.bufs[input][byte_start..byte_end];
                    scratch.plain_sources.push(CpuPlainSource {
                        factor,
                        src: source.as_ptr(),
                        len: source.len(),
                    });
                }
                let dst = unsafe {
                    std::slice::from_raw_parts_mut(
                        interleaved_output_ptr(
                            context.output_base,
                            context.output_count,
                            output,
                            byte_start,
                            chunk_len,
                        ),
                        chunk_len,
                    )
                };
                if !context.add {
                    dst.fill(0);
                }
                if !scratch.plain_sources.is_empty() {
                    let all_one = scratch
                        .active_inputs
                        .iter()
                        .all(|&input| context.set.coefficient(output, input) == 1);
                    if all_one {
                        for source in &scratch.plain_sources {
                            let source =
                                unsafe { std::slice::from_raw_parts(source.src, source.len) };
                            xor_into(dst, source);
                        }
                    } else {
                        debug_assert!(scratch.plain_sources.len() <= CPU_CONTROLLER_BUDGET_INPUTS);
                        let mut prepared: [MaybeUninit<crate::gf_simd::PreparedFactorSrc<'_>>;
                            CPU_CONTROLLER_BUDGET_INPUTS] =
                            std::array::from_fn(|_| MaybeUninit::uninit());
                        for (index, source) in scratch.plain_sources.iter().enumerate() {
                            let source_bytes =
                                unsafe { std::slice::from_raw_parts(source.src, source.len) };
                            prepared[index].write(crate::gf_simd::PreparedFactorSrc {
                                prepared: context.memo.get(source.factor),
                                src: source_bytes,
                            });
                        }
                        // SAFETY: every prefix element is initialized above, and
                        // the view lives only for this backend call.
                        let prepared = unsafe {
                            std::slice::from_raw_parts(
                                prepared
                                    .as_ptr()
                                    .cast::<crate::gf_simd::PreparedFactorSrc<'_>>(),
                                scratch.plain_sources.len(),
                            )
                        };
                        crate::gf_simd::mul_acc_input_batch_prepared(dst, prepared);
                    }
                }
            }
            byte_start = byte_end;
        }
    }
    scratch.plain_sources.clear();
    Ok(())
}

struct CpuComputeJob<'a> {
    id: u64,
    context: Arc<CpuComputeContext<'a>>,
}

struct CpuComputeCompletion {
    id: u64,
    worker: usize,
    elapsed: Duration,
    failure: Option<String>,
}

struct CpuComputeTicket<'a> {
    id: u64,
    expected: usize,
    submission_failure: Option<String>,
    context: Arc<CpuComputeContext<'a>>,
}

struct CpuComputeSubmitter<'a> {
    senders: Vec<std::sync::mpsc::SyncSender<CpuComputeJob<'a>>>,
    next_id: u64,
}

struct CpuComputePool<'a> {
    completion_rx: std::sync::mpsc::Receiver<CpuComputeCompletion>,
    deferred: HashMap<u64, Vec<CpuComputeCompletion>>,
    _lifetime: std::marker::PhantomData<&'a ()>,
}

impl<'a> CpuComputeSubmitter<'a> {
    fn submit(&mut self, context: CpuComputeContext<'a>) -> CpuComputeTicket<'a> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let context = Arc::new(context);
        let active_workers = context
            .layout
            .assignments
            .iter()
            .map(|work| work.worker)
            .max()
            .map_or(0, |worker| worker + 1);
        let mut expected = 0usize;
        let mut submission_failure = None;
        for sender in self.senders.iter().take(active_workers) {
            if sender
                .send(CpuComputeJob {
                    id,
                    context: Arc::clone(&context),
                })
                .is_err()
            {
                submission_failure =
                    Some("CPU repair compute worker stopped unexpectedly".to_string());
                break;
            }
            expected += 1;
        }
        CpuComputeTicket {
            id,
            expected,
            submission_failure,
            context,
        }
    }
}

impl<'a> CpuComputePool<'a> {
    fn wait(
        &mut self,
        ticket: CpuComputeTicket<'a>,
        cancel: Option<&CancellationToken>,
        timings: &CpuControllerTimings,
    ) -> Result<CpuComputeContext<'a>> {
        let CpuComputeTicket {
            id,
            expected,
            submission_failure,
            context,
        } = ticket;
        let mut max_elapsed = Duration::ZERO;
        let mut failure = submission_failure;
        let mut cancelled = cancel.is_some_and(|token| token.is_cancelled());
        let mut completions = self.deferred.remove(&id).unwrap_or_default();
        while completions.len() < expected {
            let completion = loop {
                match self.completion_rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(completion) => break completion,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        cancelled |= cancel.is_some_and(|token| token.is_cancelled());
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(Par2Error::ReedSolomonError {
                            reason: "CPU repair compute workers stopped unexpectedly".to_string(),
                        });
                    }
                }
            };
            if completion.id == id {
                completions.push(completion);
            } else {
                self.deferred
                    .entry(completion.id)
                    .or_default()
                    .push(completion);
            }
        }
        for completion in completions {
            cancelled |= cancel.is_some_and(|token| token.is_cancelled());
            max_elapsed = max_elapsed.max(completion.elapsed);
            if let Some(reason) = completion.failure {
                failure.get_or_insert_with(|| {
                    format!("CPU repair worker {} failed: {reason}", completion.worker)
                });
            }
        }
        CpuControllerTimings::record(&timings.compute_ns, max_elapsed);
        if cancelled {
            Err(Par2Error::Cancelled)
        } else if let Some(reason) = failure {
            Err(Par2Error::ReedSolomonError { reason })
        } else {
            Arc::try_unwrap(context).map_err(|_| Par2Error::ReedSolomonError {
                reason: "CPU repair batch remained active after worker completion".to_string(),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn submit_prepared_controller_batch<'a>(
    batch: InputBatch,
    prepared: PrepareBatch,
    output_base: usize,
    output_count: usize,
    memo: &'a PreparedFactorMemo,
    #[cfg(target_arch = "x86_64")] jit_memo: Option<&'a JitMemo>,
    #[cfg(target_arch = "x86_64")] jit_workspaces: &mut [reedsolomon_rs::xor_jit::packed::PackedJitWorkspace;
             2],
    method: CpuMethodContract,
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
    timings: &CpuControllerTimings,
    trace: &ControllerExecutionTrace,
    compute_submitter: &mut CpuComputeSubmitter<'a>,
) -> std::result::Result<SubmittedControllerBatch<'a>, String> {
    let staging_area = batch.staging_area;
    let layout = prepared
        .layout
        .ok_or_else(|| "CPU repair batch is missing its controller layout".to_string())?;
    let folded_coefficients = FoldedBatchCoefficients::prepare(&prepared.set, memo, output_count);
    #[cfg(target_arch = "x86_64")]
    let jit_batch = if let Some(jit_memo) = jit_memo {
        let started = Instant::now();
        let built = jit_memo.build_active_batch(&prepared.set, &mut jit_workspaces[staging_area]);
        CpuControllerTimings::record(&timings.jit_prepare_ns, started.elapsed());
        Some(built.map_err(|error| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Compute,
            });
            format!("XOR-JIT packed batch generation failed: {error}")
        })?)
    } else {
        None
    };
    let compute_context = CpuComputeContext {
        output_base,
        output_count,
        set: prepared.set,
        memo,
        #[cfg(target_arch = "x86_64")]
        jit_memo,
        #[cfg(target_arch = "x86_64")]
        jit_batch,
        layout,
        method,
        trace: trace.clone(),
        folded_coefficients,
        add: batch.add,
    };
    let ticket = compute_submitter.submit(compute_context);
    trace.record(ControllerExecutionEvent::ComputeSubmitted {
        staging_area,
        add: batch.add,
    });
    Ok(SubmittedControllerBatch { batch, ticket })
}

#[derive(Clone, Copy)]
enum SubmittedReceiveMode {
    ReadyOnly,
    Wait,
}

fn receive_submitted_controller_batch<'a>(
    mode: SubmittedReceiveMode,
    preparer: &CpuInputPreparer<'a>,
    options: &RepairOptions,
    pending_prepared: &mut [Option<InputBatch>; 2],
    preparing: &mut [bool; 2],
    trace: &ControllerExecutionTrace,
    active: &mut [Option<CpuComputeTicket<'a>>; 2],
) -> Result<bool> {
    preparer.pump();
    let submitted = match mode {
        SubmittedReceiveMode::ReadyOnly => match preparer.submitted_rx.try_recv() {
            Ok(submitted) => submitted,
            Err(std::sync::mpsc::TryRecvError::Empty) => return Ok(false),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                trace.record(ControllerExecutionEvent::Failed {
                    phase: ControllerFailurePhase::Prepare,
                });
                return Err(Par2Error::ReedSolomonError {
                    reason: "CPU repair preparation worker stopped unexpectedly".to_string(),
                });
            }
        },
        SubmittedReceiveMode::Wait => recv_with_cancel(
            &preparer.submitted_rx,
            options.cancel.as_ref(),
            "CPU repair preparation worker stopped unexpectedly",
        )
        .inspect_err(|_| {
            trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Prepare,
            });
        })?,
    }
    .map_err(|reason| Par2Error::ReedSolomonError { reason })?;

    let staging_area = submitted.batch.staging_area;
    let expected = pending_prepared
        .get_mut(staging_area)
        .and_then(Option::take)
        .ok_or_else(|| Par2Error::ReedSolomonError {
            reason: format!(
                "CPU repair preparation completed unsubmitted staging area {staging_area}"
            ),
        })?;
    if submitted.batch != expected || !preparing[staging_area] {
        return Err(Par2Error::ReedSolomonError {
            reason: format!(
                "CPU repair preparation completed an unexpected batch for staging area {staging_area}"
            ),
        });
    }
    if active[staging_area].is_some() {
        return Err(Par2Error::ReedSolomonError {
            reason: format!("CPU repair controller submitted occupied staging area {staging_area}"),
        });
    }
    preparing[staging_area] = false;
    active[staging_area] = Some(submitted.ticket);
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn complete_active_controller_batch<'a>(
    staging_area: usize,
    preparer: &CpuInputPreparer<'a>,
    compute_pool: &mut CpuComputePool<'a>,
    active: &mut [Option<CpuComputeTicket<'a>>; 2],
    batch_sets: &mut [Option<StreamBatchSet>; 2],
    lifecycle: &mut ControllerLifecycle,
    options: &RepairOptions,
    timings: &CpuControllerTimings,
    trace: &ControllerExecutionTrace,
) -> Result<()> {
    // Inline execution runs the queued compute jobs here; the wait below then
    // finds their completions already delivered, exactly as it would with
    // worker threads that had finished first.
    preparer.pump();
    #[allow(unused_mut)]
    let mut finished = compute_pool.wait(
        active[staging_area]
            .take()
            .expect("active controller staging area has a ticket"),
        options.cancel.as_ref(),
        timings,
    )?;
    #[cfg(target_arch = "x86_64")]
    if let Some(jit_batch) = finished.jit_batch.take()
        && jit_batch.requires_workspace_recycle()
    {
        preparer
            .send_command(PreparationMessage::RecycleJit {
                staging_area,
                batch: jit_batch,
            })
            .map_err(|_| Par2Error::ReedSolomonError {
                reason: "CPU repair preparation worker stopped before recycling XOR-JIT state"
                    .to_string(),
            })?;
    }
    batch_sets[staging_area] = Some(finished.set);
    lifecycle.complete_batch(staging_area);
    trace.record(ControllerExecutionEvent::ComputeCompleted { staging_area });
    Ok(())
}

/// One compute worker's loop *body*, factored out of [`run_compute_worker`] so
/// the identical body can also run inline on the controller thread where no
/// worker thread can be spawned, as on WebAssembly without thread support.
struct ComputeWorker {
    worker: usize,
    scratch: CpuWorkerScratch,
}

impl ComputeWorker {
    fn new(worker: usize) -> Self {
        Self {
            worker,
            scratch: CpuWorkerScratch::default(),
        }
    }

    /// Run one job and report its completion. `Break` reproduces the two `break`
    /// arms of the original loop: a closed completion channel, or a failed job.
    fn step(
        &mut self,
        job: CpuComputeJob<'_>,
        completion_tx: &std::sync::mpsc::SyncSender<CpuComputeCompletion>,
    ) -> ControlFlow<()> {
        let CpuComputeJob { id, context } = job;
        let started = Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_cpu_worker(self.worker, &context, &mut self.scratch)
        }));
        let failure = match result {
            Ok(Ok(())) => None,
            Ok(Err(reason)) => Some(reason),
            Err(_) => Some("kernel panicked".to_string()),
        };
        if failure.is_some() {
            context.trace.record(ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Compute,
            });
        }
        self.scratch.plain_sources.clear();
        self.scratch.folded_stagings.clear();
        // The completion means this worker has released every reference to
        // the staging area, so the controller may safely reuse it.
        drop(context);
        if completion_tx
            .send(CpuComputeCompletion {
                id,
                worker: self.worker,
                elapsed: started.elapsed(),
                failure: failure.clone(),
            })
            .is_err()
        {
            return ControlFlow::Break(());
        }
        if failure.is_some() {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

fn run_compute_worker<'a>(
    worker: usize,
    receiver: std::sync::mpsc::Receiver<CpuComputeJob<'a>>,
    completion_tx: std::sync::mpsc::SyncSender<CpuComputeCompletion>,
) {
    let mut state = ComputeWorker::new(worker);
    while let Ok(job) = receiver.recv() {
        if state.step(job, &completion_tx).is_break() {
            break;
        }
    }
}

fn xor_out_known_data(
    recovery_buffers: &mut [Vec<u8>],
    recovery_factors: &[u16],
    data: &[u8],
    chunk_words: usize,
) {
    assert_eq!(
        recovery_buffers.len(),
        recovery_factors.len(),
        "recovery factor count must match recovery buffer count"
    );
    assert!(
        data.len().is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );

    let word_count = data.len() / 2;
    let chunk_words = chunk_words.max(1).min(word_count.max(1));
    let word_chunks: Vec<usize> = (0..word_count.max(1)).step_by(chunk_words).collect();
    let recovery_ptrs: Vec<usize> = recovery_buffers
        .iter_mut()
        .map(|recovery| recovery.as_mut_ptr() as usize)
        .collect();

    word_chunks.par_iter().for_each(|&chunk_start| {
        let chunk_end = (chunk_start + chunk_words).min(word_count);
        let byte_start = chunk_start * 2;
        let byte_len = (chunk_end - chunk_start) * 2;
        let src = &data[byte_start..byte_start + byte_len];

        for factor_start in (0..recovery_factors.len()).step_by(XOR_OUT_PAR_CHUNK) {
            let factor_end = (factor_start + XOR_OUT_PAR_CHUNK).min(recovery_factors.len());
            let mut pairs: Vec<crate::gf_simd::FactorDst<'_>> =
                Vec::with_capacity(factor_end - factor_start);

            for idx in factor_start..factor_end {
                let factor = recovery_factors[idx];
                if factor == 0 {
                    continue;
                }

                let dst = unsafe {
                    let ptr = recovery_ptrs[idx] as *mut u8;
                    std::slice::from_raw_parts_mut(ptr.add(byte_start), byte_len)
                };
                pairs.push(crate::gf_simd::FactorDst { factor, dst });
            }

            if !pairs.is_empty() {
                crate::gf_simd::mul_acc_multi_region(&mut pairs, src);
            }
        }
    });
}

fn read_exact_at_cached(
    files: &mut HashMap<PathBuf, File>,
    path: &Path,
    offset: u64,
    dst: &mut [u8],
) -> io::Result<()> {
    let file = if let Some(file) = files.get_mut(path) {
        file
    } else {
        files.insert(path.to_path_buf(), File::open(path)?);
        files.get_mut(path).expect("cached file should exist")
    };
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(dst)
}

/// Fill `dst` with the payload bytes of recovery block `exponent` from
/// `start`, zero past the payload's end: from memory, from its volume's file,
/// or, for a [`RecoverySliceData::Provided`] payload, from the caller's
/// `file_access`. This is the one place repair reads recovery bytes.
///
/// [`RecoverySliceData::Provided`]: crate::packet::RecoverySliceData::Provided
pub(crate) fn fill_recovery_chunk(
    data: &crate::packet::RecoverySliceData,
    exponent: u32,
    start: usize,
    dst: &mut [u8],
    file_cache: &mut HashMap<PathBuf, File>,
    file_access: &dyn FileAccess,
) -> io::Result<()> {
    use crate::packet::RecoverySliceData;

    let read_len = dst.len().min(data.len().saturating_sub(start));
    let (dst, tail) = dst.split_at_mut(read_len);
    tail.fill(0);
    if read_len == 0 {
        return Ok(());
    }
    match data {
        RecoverySliceData::InMemory(bytes) => {
            dst.copy_from_slice(&bytes[start..start + read_len]);
            Ok(())
        }
        RecoverySliceData::FileBacked {
            path,
            offset: base_offset,
            ..
        } => read_exact_at_cached(file_cache, path, base_offset + start as u64, dst),
        RecoverySliceData::Provided { .. } => {
            file_access.read_recovery_range_into(exponent, start as u64, dst)
        }
    }
}

/// Execute a repair plan, reading recovery data and writing repaired slices.
///
/// The algorithm:
/// 1. For each recovery block, read its data
/// 2. XOR out contributions from all *known* input slices
/// 3. Multiply the adjusted recovery data by the decode matrix to get missing slices
/// 4. Write repaired slices back to files
pub fn execute_repair(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
) -> Result<()> {
    execute_repair_with_options(plan, par2_set, file_access, &RepairOptions::default())
}

/// Load recovery block data into buffers, one per selected recovery exponent.
/// Each buffer is resized to `plan.slice_size`.
///
/// This takes no [`FileAccess`], so a
/// [`RecoverySliceData::Provided`](crate::packet::RecoverySliceData::Provided)
/// payload fails with an `Unsupported` I/O error.
pub fn prepare_recovery_buffers(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    options: &RepairOptions,
) -> Result<Vec<Vec<u8>>> {
    let n = plan.missing_slices.len();
    let slice_size = plan.slice_size as usize;

    let mut recovery_data: Vec<Vec<u8>> = Vec::with_capacity(n);
    for (i, &exp) in plan.recovery_exponents.iter().enumerate() {
        if let Some(ref cancel) = options.cancel
            && cancel.is_cancelled()
        {
            return Err(Par2Error::Cancelled);
        }
        let rs = par2_set
            .recovery_slices
            .get(&exp)
            .ok_or_else(|| Par2Error::ReedSolomonError {
                reason: format!("recovery block with exponent {exp} not found"),
            })?;
        let mut data = rs.data.to_vec().map_err(Par2Error::Io)?;
        data.resize(slice_size, 0);
        recovery_data.push(data);

        if let Some(ref progress) = options.progress {
            progress(ProgressUpdate {
                stage: ProgressStage::ReadingRecovery,
                current: i as u32 + 1,
                total: n as u32,
                bytes_processed: (i + 1) as u64 * slice_size as u64,
                total_bytes: None,
                phase: ProgressPhase::Whole,
            });
        }
    }

    Ok(recovery_data)
}

/// XOR-out a single known-good input slice's contribution from all recovery buffers.
///
/// `global_idx` is the slice's position in the global input ordering.
/// `input_data` is the slice data (will be zero-padded to `plan.slice_size` if shorter).
pub fn xor_out_slice(
    recovery_buffers: &mut [Vec<u8>],
    plan: &RepairPlan,
    global_idx: usize,
    input_data: &[u8],
) {
    let slice_size = plan.slice_size as usize;
    assert!(
        slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );

    // Pad input data to slice_size if needed.
    let padded;
    let data = if input_data.len() < slice_size {
        padded = {
            let mut v = input_data.to_vec();
            v.resize(slice_size, 0);
            v
        };
        &padded[..]
    } else {
        &input_data[..slice_size]
    };

    let recovery_factors: Vec<u16> = plan
        .recovery_exponents
        .iter()
        .map(|&exp| gf::pow(plan.constants[global_idx], exp))
        .collect();

    xor_out_known_data(
        recovery_buffers,
        &recovery_factors,
        &data[..slice_size],
        slice_size / 2,
    );
}

/// This legacy whole-buffer entry point is retained as an API symbol, but
/// native repair is exclusively driven by the streamed CPU controller.
pub fn reconstruct_and_write(
    _plan: &RepairPlan,
    _par2_set: &Par2FileSet,
    _recovery_buffers: Vec<Vec<u8>>,
    _file_access: &mut dyn FileAccess,
    _chunk_words: usize,
    _options: &RepairOptions,
) -> Result<()> {
    Err(Par2Error::ReedSolomonError {
        reason:
            "legacy in-memory PAR2 reconstruction is quarantined; use execute_repair_with_options"
                .to_string(),
    })
}

// Kept only for differential experimentation in unit builds. Production
// targets compile one authoritative CPU repair controller.
#[cfg(test)]
#[allow(dead_code)]
fn legacy_reconstruct_and_write(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    recovery_buffers: Vec<Vec<u8>>,
    file_access: &mut dyn FileAccess,
    chunk_words: usize,
    options: &RepairOptions,
) -> Result<()> {
    let n = plan.missing_slices.len();
    if n == 0 {
        return Ok(());
    }

    let slice_size = plan.slice_size as usize;
    assert!(
        slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );
    let word_count = slice_size / 2;

    // Step 2: Multiply adjusted recovery data by decode matrix.
    info!("reconstructing {} missing slices", n);

    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("gfni") && is_x86_feature_detected!("avx2") {
        return reconstruct_and_write_grouped_inputs(
            plan,
            par2_set,
            recovery_buffers,
            file_access,
            chunk_words,
            options,
        );
    }

    let mut repaired_slices: Vec<Vec<u8>> = vec![vec![0u8; slice_size]; n];

    let total_chunks_usize = word_count.div_ceil(chunk_words);
    let total_chunks = total_chunks_usize.min(u32::MAX as usize) as u32;
    let repair_total_bytes = (word_count as u64).saturating_mul(2);
    let write_total_bytes = (n as u64).saturating_mul(slice_size as u64);
    let operation_total_bytes = repair_total_bytes.saturating_add(write_total_bytes);

    check_cancel(options)?;

    let completed_chunks = AtomicU32::new(0);
    let repaired_ptrs: Vec<usize> = repaired_slices
        .iter_mut()
        .map(|slice| slice.as_mut_ptr() as usize)
        .collect();

    (0..total_chunks_usize)
        .into_par_iter()
        .try_for_each(|chunk_idx| -> Result<()> {
            check_cancel(options)?;

            let chunk_start = chunk_idx * chunk_words;
            let chunk_end = (chunk_start + chunk_words).min(word_count);
            let chunk_len = chunk_end - chunk_start;
            let byte_start = chunk_start * 2;
            let byte_len = chunk_len * 2;

            // Transposed loop: iterate recovery buffers in the outer loop so each
            // buffer is loaded into cache once and reused for all N output slices.
            // Uses multi-region kernel to read src once per SIMD chunk across all
            // destinations. GF addition is commutative — accumulation order doesn't
            // matter.
            for (r, recovery) in recovery_buffers.iter().enumerate() {
                let src = &recovery[byte_start..byte_start + byte_len];
                let mut pairs: Vec<crate::gf_simd::FactorDst<'_>> = (0..n)
                    .filter_map(|j| {
                        let factor = plan.decode_matrix.get(j, r);
                        if factor != 0 {
                            // Safe because each chunk task writes a disjoint byte
                            // range within every repaired slice, and the slices
                            // themselves live in distinct Vec allocations.
                            let dst = unsafe {
                                let ptr = repaired_ptrs[j] as *mut u8;
                                std::slice::from_raw_parts_mut(ptr.add(byte_start), byte_len)
                            };
                            Some(crate::gf_simd::FactorDst { factor, dst })
                        } else {
                            None
                        }
                    })
                    .collect();
                if !pairs.is_empty() {
                    crate::gf_simd::mul_acc_multi_region(&mut pairs, src);
                }
            }

            if let Some(ref progress) = options.progress {
                let current = completed_chunks.fetch_add(1, Ordering::Relaxed) + 1;
                progress(ProgressUpdate {
                    stage: ProgressStage::Repairing,
                    current,
                    total: total_chunks,
                    bytes_processed: (current as u64)
                        .saturating_mul(chunk_words as u64)
                        .saturating_mul(2)
                        .min(repair_total_bytes),
                    total_bytes: Some(operation_total_bytes),
                    phase: ProgressPhase::Whole,
                });
            }

            Ok(())
        })?;

    check_cancel(options)?;

    // Step 3: Write repaired slices back to files.
    info!("writing repaired slices to files");
    let write_targets = build_write_targets(plan, par2_set)?;

    for (j, target) in write_targets.iter().enumerate() {
        check_cancel(options)?;

        let slice_end = target.offset + plan.slice_size;
        let write_len = if slice_end > target.file_end {
            (target.file_end - target.offset) as usize
        } else {
            slice_size
        };

        file_access
            .write_file_range(
                &target.file_id,
                target.offset,
                &repaired_slices[j][..write_len],
            )
            .map_err(|e| Par2Error::RepairWriteFailed {
                filename: target.filename.clone(),
                offset: target.offset,
                source: e,
            })?;

        debug!(
            "repaired slice {} of file {} ({write_len} bytes at offset {})",
            plan.missing_slices[j].1, target.filename, target.offset
        );

        if let Some(ref progress) = options.progress {
            progress(ProgressUpdate {
                stage: ProgressStage::WritingRepaired,
                current: j as u32 + 1,
                total: n as u32,
                bytes_processed: repair_total_bytes
                    .saturating_add((j + 1) as u64 * slice_size as u64),
                total_bytes: Some(operation_total_bytes),
                phase: ProgressPhase::Whole,
            });
        }
    }

    info!("repair complete: {} slices restored", n);
    Ok(())
}

#[cfg(all(test, target_arch = "x86_64"))]
#[allow(dead_code)]
fn reconstruct_and_write_grouped_inputs(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    recovery_buffers: Vec<Vec<u8>>,
    file_access: &mut dyn FileAccess,
    chunk_words: usize,
    options: &RepairOptions,
) -> Result<()> {
    let n = plan.missing_slices.len();
    if n == 0 {
        return Ok(());
    }

    let slice_size = plan.slice_size as usize;
    assert!(
        slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );
    let word_count = slice_size / 2;
    let total_chunks_usize = word_count.div_ceil(chunk_words);
    let output_inputs = grouped_input_factors(&plan.decode_matrix);
    // Deduplicate prepared multiply tables per distinct factor value; see the
    // in-memory repair path for rationale.
    let mut factor_slots: HashMap<u16, usize> = HashMap::new();
    let mut prepared_factors: Vec<crate::gf_simd::PreparedInputFactor> = Vec::new();
    let prepared_output_inputs: Vec<Vec<(u16, usize)>> = output_inputs
        .iter()
        .map(|inputs| {
            inputs
                .iter()
                .map(|factor_input| {
                    let slot = *factor_slots.entry(factor_input.factor).or_insert_with(|| {
                        prepared_factors
                            .push(crate::gf_simd::prepare_input_factor(factor_input.factor));
                        prepared_factors.len() - 1
                    });
                    (factor_input.input_idx, slot)
                })
                .collect()
        })
        .collect();

    let mut repaired_slices: Vec<Vec<u8>> = vec![vec![0u8; slice_size]; n];
    let completed_outputs = AtomicU32::new(0);
    let repair_total_bytes = (n as u64).saturating_mul(slice_size as u64);
    let write_total_bytes = (n as u64).saturating_mul(slice_size as u64);
    let operation_total_bytes = repair_total_bytes.saturating_add(write_total_bytes);

    repaired_slices.par_iter_mut().enumerate().try_for_each(
        |(output_idx, repaired)| -> Result<()> {
            check_cancel(options)?;

            let decode_inputs = &prepared_output_inputs[output_idx];
            let mut chunk_inputs = Vec::with_capacity(decode_inputs.len());

            for chunk_idx in 0..total_chunks_usize {
                let chunk_start = chunk_idx * chunk_words;
                let chunk_end = (chunk_start + chunk_words).min(word_count);
                let byte_start = chunk_start * 2;
                let byte_len = (chunk_end - chunk_start) * 2;

                chunk_inputs.clear();
                for (input_idx, factor_slot) in decode_inputs {
                    chunk_inputs.push(crate::gf_simd::PreparedFactorSrc {
                        prepared: &prepared_factors[*factor_slot],
                        src: &recovery_buffers[*input_idx as usize]
                            [byte_start..byte_start + byte_len],
                    });
                }

                crate::gf_simd::mul_acc_input_batch_prepared(
                    &mut repaired[byte_start..byte_start + byte_len],
                    &chunk_inputs,
                );
            }

            if let Some(ref progress) = options.progress {
                let current = completed_outputs.fetch_add(1, Ordering::Relaxed) + 1;
                progress(ProgressUpdate {
                    stage: ProgressStage::Repairing,
                    current,
                    total: n as u32,
                    bytes_processed: current as u64 * slice_size as u64,
                    total_bytes: Some(operation_total_bytes),
                    phase: ProgressPhase::Whole,
                });
            }

            Ok(())
        },
    )?;

    check_cancel(options)?;

    info!("writing repaired slices to files");
    let write_targets = build_write_targets(plan, par2_set)?;

    for (j, target) in write_targets.iter().enumerate() {
        check_cancel(options)?;

        let slice_end = target.offset + plan.slice_size;
        let write_len = if slice_end > target.file_end {
            (target.file_end - target.offset) as usize
        } else {
            slice_size
        };

        file_access
            .write_file_range(
                &target.file_id,
                target.offset,
                &repaired_slices[j][..write_len],
            )
            .map_err(|e| Par2Error::RepairWriteFailed {
                filename: target.filename.clone(),
                offset: target.offset,
                source: e,
            })?;

        if let Some(ref progress) = options.progress {
            progress(ProgressUpdate {
                stage: ProgressStage::WritingRepaired,
                current: j as u32 + 1,
                total: n as u32,
                bytes_processed: repair_total_bytes
                    .saturating_add((j + 1) as u64 * slice_size as u64),
                total_bytes: Some(operation_total_bytes),
                phase: ProgressPhase::Whole,
            });
        }
    }

    info!("repair complete: {} slices restored", n);
    Ok(())
}

/// One engaged GPU session. Metal (native, unified memory) has precedence on
/// Apple Silicon; the wgpu backend (Vulkan/DX12/Metal) covers the remaining
/// platforms. Both expose the identical begin/accumulate/finish protocol.
#[cfg(any(
    all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
    feature = "wgpu"
))]
enum GpuSession {
    #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
    Metal(reedsolomon_rs::metal_gf16::MetalGf16Session),
    #[cfg(feature = "wgpu")]
    Wgpu(reedsolomon_rs::wgpu_gf16::WgpuGf16Session),
}

#[cfg(any(
    all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
    feature = "wgpu"
))]
impl GpuSession {
    fn try_new(outputs: usize, max_byte_len: usize, effective_bytes: u64) -> Option<Self> {
        #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
        if let Some(session) = reedsolomon_rs::metal_gf16::MetalGf16Session::try_new(
            outputs,
            max_byte_len,
            effective_bytes,
        ) {
            return Some(GpuSession::Metal(session));
        }
        #[cfg(feature = "wgpu")]
        if let Some(session) = reedsolomon_rs::wgpu_gf16::WgpuGf16Session::try_new(
            outputs,
            max_byte_len,
            effective_bytes,
        ) {
            return Some(GpuSession::Wgpu(session));
        }
        None
    }

    fn begin_chunk(&mut self, byte_len: usize) -> std::result::Result<(), &'static str> {
        match self {
            #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
            GpuSession::Metal(s) => s.begin_chunk(byte_len),
            #[cfg(feature = "wgpu")]
            GpuSession::Wgpu(s) => s.begin_chunk(byte_len),
        }
    }

    fn accumulate(
        &mut self,
        srcs: &[&[u8]],
        factor: impl Fn(usize, usize) -> u16,
    ) -> std::result::Result<(), &'static str> {
        match self {
            #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
            GpuSession::Metal(s) => s.accumulate(srcs, factor),
            #[cfg(feature = "wgpu")]
            GpuSession::Wgpu(s) => s.accumulate(srcs, factor),
        }
    }

    fn finish_chunk(&mut self, rows: &mut [Vec<u8>]) -> std::result::Result<(), &'static str> {
        match self {
            #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
            GpuSession::Metal(s) => s.finish_chunk(rows),
            #[cfg(feature = "wgpu")]
            GpuSession::Wgpu(s) => s.finish_chunk(rows),
        }
    }

    fn device_name(&self) -> String {
        match self {
            #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
            GpuSession::Metal(s) => s.device_name(),
            #[cfg(feature = "wgpu")]
            GpuSession::Wgpu(s) => s.device_name(),
        }
    }

    fn backend_name(&self) -> &'static str {
        match self {
            #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
            GpuSession::Metal(_) => "metal",
            #[cfg(feature = "wgpu")]
            GpuSession::Wgpu(_) => "wgpu",
        }
    }
}

/// Optional GPU arm of the streaming compute. All platform gating lives
/// here: without a GPU feature every method is a no-op and the CPU path
/// runs unchanged; otherwise a session engages only when a device is
/// present and the repair is large enough to amortize dispatch (see
/// `reedsolomon_rs::{metal_gf16, wgpu_gf16}`). Any GPU error
/// permanently disables the arm and the caller redoes the affected chunk
/// on the CPU.
struct GpuComputeArm {
    #[cfg(any(
        all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
        feature = "wgpu"
    ))]
    session: Option<GpuSession>,
}

impl GpuComputeArm {
    fn is_engaged(&self) -> bool {
        #[cfg(any(
            all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
            feature = "wgpu"
        ))]
        return self.session.is_some();

        #[cfg(not(any(
            all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
            feature = "wgpu"
        )))]
        false
    }

    fn disable(&mut self) {
        #[cfg(any(
            all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
            feature = "wgpu"
        ))]
        {
            self.session = None;
        }
    }

    #[cfg(any(
        all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
        feature = "wgpu"
    ))]
    fn engage(enabled: bool, outputs: usize, max_byte_len: usize, effective_bytes: u64) -> Self {
        // The GPU arm consumes the plain staging shape. GPU policy is separate
        // from CPU method selection: an available XOR-JIT method remains the
        // CPU fallback if this arm declines or fails.
        let session = enabled
            .then(|| GpuSession::try_new(outputs, max_byte_len, effective_bytes))
            .flatten();
        if let Some(session) = &session {
            info!(
                backend = session.backend_name(),
                device = %session.device_name(),
                outputs,
                "gpu gf16 tier engaged for streaming repair"
            );
        }
        // A headless box whose only Vulkan ICD is llvmpipe has an adapter and
        // still gets the CPU tier; say so rather than leaving the operator to
        // wonder. Cheap: this never probes an adapter that was not probed.
        #[cfg(feature = "wgpu")]
        if session.is_none() && reedsolomon_rs::wgpu_gf16::auto_refused_cpu_adapter() {
            debug!("wgpu adapter is a cpu rasterizer; keeping the cpu gf16 tier");
        }
        Self { session }
    }

    #[cfg(not(any(
        all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
        feature = "wgpu"
    )))]
    fn engage(
        _enabled: bool,
        _outputs: usize,
        _max_byte_len: usize,
        _effective_bytes: u64,
    ) -> Self {
        Self {}
    }

    /// True when the GPU owns this chunk's accumulation.
    fn begin_chunk(&mut self, _byte_len: usize) -> bool {
        #[cfg(any(
            all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
            feature = "wgpu"
        ))]
        {
            if let Some(session) = self.session.as_mut() {
                match session.begin_chunk(_byte_len) {
                    Ok(()) => return true,
                    Err(reason) => {
                        warn!(reason, "gpu gf16 begin_chunk failed; using CPU path");
                        self.session = None;
                    }
                }
            }
        }
        false
    }

    /// Queue one source batch. `Err` means the GPU arm died mid-chunk and
    /// the caller must redo the chunk on the CPU.
    fn accumulate(
        &mut self,
        _set: &StreamBatchSet,
        _plan: &RepairPlan,
        _byte_len: usize,
    ) -> std::result::Result<(), ()> {
        #[cfg(any(
            all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
            feature = "wgpu"
        ))]
        {
            let Some(session) = self.session.as_mut() else {
                return Err(());
            };
            let srcs: Vec<&[u8]> = _set.bufs[.._set.len]
                .iter()
                .map(|buf| &buf[.._byte_len])
                .collect();
            let matrix = _plan.input_factors();
            let start = _set.start;
            if let Err(reason) = session.accumulate(&srcs, |j, s| matrix.get(j, start + s)) {
                warn!(reason, "gpu gf16 accumulate failed; redoing chunk on CPU");
                self.session = None;
                return Err(());
            }
            return Ok(());
        }
        #[allow(unreachable_code)]
        Err(())
    }

    /// Drain the chunk's dispatches into the output rows.
    fn finish_chunk(
        &mut self,
        _rows: &mut [Vec<u8>],
        _byte_len: usize,
    ) -> std::result::Result<(), ()> {
        #[cfg(any(
            all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
            feature = "wgpu"
        ))]
        {
            let Some(session) = self.session.as_mut() else {
                return Err(());
            };
            if let Err(reason) = session.finish_chunk(_rows) {
                warn!(reason, "gpu gf16 finish_chunk failed; redoing chunk on CPU");
                self.session = None;
                return Err(());
            }
            return Ok(());
        }
        #[allow(unreachable_code)]
        Err(())
    }
}

#[derive(Default)]
struct CpuControllerTimings {
    read_prepare_ns: AtomicU64,
    jit_prepare_ns: AtomicU64,
    compute_ns: AtomicU64,
    finish_ns: AtomicU64,
    write_ns: AtomicU64,
}

impl CpuControllerTimings {
    fn record(counter: &AtomicU64, elapsed: Duration) {
        let nanos = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        counter.fetch_add(nanos, Ordering::Relaxed);
    }

    fn micros(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed) / 1_000
    }

    fn duration_micros(elapsed: Duration) -> u64 {
        elapsed.as_micros().min(u64::MAX as u128) as u64
    }
}

fn execute_repair_streaming(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
    budget: usize,
) -> Result<()> {
    execute_repair_streaming_with_trace(
        plan,
        par2_set,
        file_access,
        options,
        budget,
        ControllerExecutionTrace::default(),
    )
}

fn execute_repair_streaming_with_trace(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
    budget: usize,
    trace: ControllerExecutionTrace,
) -> Result<()> {
    check_cancel(options)?;
    let controller_started = Instant::now();
    let n = plan.missing_slices.len();
    if n == 0 {
        return Ok(());
    }

    let slice_size = plan.slice_size as usize;
    assert!(
        slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );
    let word_count = slice_size / 2;
    let operation_total_bytes = (word_count as u64).saturating_mul(2);
    let write_targets = build_write_targets(plan, par2_set)?;
    let mut recovery_files: HashMap<PathBuf, File> = HashMap::new();
    let available_inputs = plan.available_input_global_indices.len();
    let total_sources = available_inputs + plan.recovery_exponents.len();
    // The folded path keeps every buffer in split byte-plane layout end to
    // end: sources are encoded and group-interleaved as they are read,
    // accumulation runs plane-wise with register-resident folded matrices,
    // and outputs decode once per chunk before writing.
    // Select the CPU method from capability alone. Slice size and GPU policy
    // influence controller allocation and whether the separate GPU arm runs;
    // neither may silently replace a supported CPU method.
    let effective_bytes = (n as u64)
        .saturating_mul(total_sources as u64)
        .saturating_mul(plan.slice_size);
    // RARPAR_GF16_WGPU=1 forces the wgpu GPU arm: the x86 CPU fast tiers are
    // disabled for the run so the batch sets take the plain shape the GPU arm
    // consumes (`bufs`), with the universal CPU tier as the fallback.
    #[cfg(feature = "wgpu")]
    let gpu_forced = reedsolomon_rs::wgpu_gf16::force_requested();
    #[cfg(not(feature = "wgpu"))]
    let gpu_forced = false;
    // A discrete GPU claims accumulation from the x86 fast tiers on its own
    // (see `discrete_auto_candidate` for the measurements and why integrated
    // GPUs don't). The probe runs only where its answer can change the shape —
    // a host that would otherwise take an AVX2 fast tier — so aarch64/macOS
    // never initialize the wgpu stack here and keep their Metal precedence.
    //
    // Decision table (adapter class × gate, when an x86 fast tier exists):
    //   RARPAR_GF16_WGPU=1                → GPU owns accumulation (any adapter)
    //   auto + DiscreteGpu + ≥ size gate  → GPU owns accumulation
    //   auto + Integrated/Virtual/Cpu/…   → fast tier keeps it
    //   RARPAR_GF16_WGPU=0                → fast tier keeps it
    // With no fast tier, `engage` below keeps its own (CPU-rasterizer-only)
    // refusal, unchanged.
    #[cfg(feature = "wgpu")]
    let gpu_discrete_auto = !gpu_forced
        && crate::gf_simd::altmap_supported()
        && reedsolomon_rs::wgpu_gf16::discrete_auto_candidate(effective_bytes);
    #[cfg(not(feature = "wgpu"))]
    let gpu_discrete_auto = false;
    let gpu_preferred = gpu_forced || gpu_discrete_auto;
    // Select AVX2 XOR-JIT only on tuned CPU families, and only when its
    // persistent reservation leaves the controller a data chunk at least as
    // large as the non-JIT method would get; other machines, and every shape
    // where the reservation would cost a pass over the sources, retain the
    // non-JIT controller. x86-64 processors without AVX2 or GFNI take the
    // SSE2 width under the same rule, as creation does and as the reference
    // repairs with the method it creates with. `RARPAR_PAR2_XORJIT=0` pins the
    // non-JIT kernel.
    #[cfg(target_arch = "x86_64")]
    let jit_width = repair_jit_width()
        .filter(|_| std::env::var_os("RARPAR_PAR2_XORJIT").is_none_or(|v| v != "0"));
    let pool_workers = rayon::current_num_threads().max(1);
    // The SSE2 width computes on every pool thread, as the reference does;
    // the processors kept back for the controller are the AVX2 tier's rule.
    #[cfg(target_arch = "x86_64")]
    let jit_workers = match jit_width {
        Some(reedsolomon_rs::xor_jit::JitWidth::Sse2) => pool_workers,
        _ => xorjit_compute_workers(
            pool_workers,
            std::thread::available_parallelism().map_or(pool_workers, usize::from),
        ),
    };
    // The non-JIT kernel this host would otherwise run, and the chunk the
    // XOR-JIT tier has to match to be selected. The comparison uses the
    // folded family's twelve-source, 8 KiB contract the XOR-JIT selection was
    // tuned against, never its wide batch, so that batch does not move where
    // that tier engages.
    #[cfg(target_arch = "x86_64")]
    let baseline_method = if crate::gf_simd::altmap_supported() {
        CpuKernelKind::Folded.method()
    } else {
        CpuKernelKind::Plain.method()
    };
    // Shape the JIT controller from its selected method contract. The cached
    // strict-W^X capability was established by the Reed-Solomon supported()
    // gate; sealing each active batch remains fallible.
    #[cfg(target_arch = "x86_64")]
    let jit_setup_started = Instant::now();
    #[cfg(target_arch = "x86_64")]
    let jit_memo = match jit_width {
        Some(width) => XorJitSelection {
            width,
            jit_method: CpuKernelKind::XorJit(width).method(),
            baseline_method,
            output_count: n,
            word_count,
            workers: jit_workers,
            budget,
        }
        .select_memo(&plan.input_factors().data)?,
        None => None,
    };
    #[cfg(target_arch = "x86_64")]
    let jit_setup = jit_setup_started.elapsed();
    #[cfg(not(target_arch = "x86_64"))]
    let jit_setup = Duration::ZERO;
    #[cfg(target_arch = "x86_64")]
    let use_xorjit = jit_memo.is_some();
    #[cfg(not(target_arch = "x86_64"))]
    let use_xorjit = false;
    #[cfg(target_arch = "x86_64")]
    let workers = if use_xorjit {
        jit_workers
    } else {
        pool_workers
    };
    #[cfg(not(target_arch = "x86_64"))]
    let workers = pool_workers;
    let use_folded = crate::gf_simd::altmap_supported() && !use_xorjit;
    let cpu_kernel = if use_folded {
        CpuKernelKind::Folded
    } else {
        CpuKernelKind::Plain
    };
    // aarch64 can never reach `Folded` (`altmap_supported()` is x86-only), and
    // `Plain`'s 2-byte contract is not what the oracle stages on ARM. Take the
    // oracle's own packed contract instead. NEON is baseline on aarch64, so
    // there is no feature to detect; `RARPAR_PAR2_NEON_PACKED=0` pins the old
    // 2-byte contract for A/B.
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    let cpu_kernel = if neon_packed_enabled() {
        CpuKernelKind::NeonPacked
    } else {
        cpu_kernel
    };
    #[cfg(target_arch = "x86_64")]
    let cpu_kernel = jit_memo
        .as_ref()
        .map_or(cpu_kernel, |memo| CpuKernelKind::XorJit(memo.width));
    #[cfg(all(test, target_arch = "x86_64"))]
    XORJIT_SELECTED_KERNEL.with(|cell| cell.set(Some(cpu_kernel)));
    let method = cpu_kernel.method_for_outputs(n);
    // Only a deliberately instrumented build accepts the experiment override.
    // Shipped builds retain their established preferences pending broader
    // validation. This changes compute tiles, not the I/O chunk or budget.
    #[cfg(par2_bench_diagnostics)]
    let method = CpuMethodContract {
        ideal_chunk_size: match std::env::var("RARPAR_BENCH_COMPUTE_KIB").ok().as_deref() {
            Some("8") => 8 * 1024,
            Some("16") => 16 * 1024,
            Some("32") => 32 * 1024,
            _ => method.ideal_chunk_size,
        },
        #[cfg(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        ))]
        ideal_input_multiple: match std::env::var("RARPAR_BENCH_SOURCE_BATCH").ok().as_deref() {
            Some("12") => 1,
            Some("16") => 8,
            _ => method.ideal_input_multiple,
        },
        ..method
    };
    let input_grouping = method.input_grouping();
    #[cfg(target_arch = "x86_64")]
    let persistent_jit_bytes = jit_memo.as_ref().map_or(0, JitMemo::reserved_bytes);
    #[cfg(not(target_arch = "x86_64"))]
    let persistent_jit_bytes = 0;
    let staging_width = method.staging_width();
    let (mut chunk_words, selected_budget, mut max_controller) = controller_execution_parameters(
        plan,
        options,
        method,
        staging_width,
        persistent_jit_bytes,
        workers,
    )?;
    debug_assert_eq!(selected_budget, budget);
    let max_byte_len = chunk_words * 2;
    // A GPU session owns output rows and consumes ordinary source rows. When
    // the selected CPU method uses packed or folded rows, reserve a second
    // pair of staging areas so a failed GPU chunk can fall back to that same
    // CPU method without rereading sources or escaping the repair limit.
    let mut gpu = GpuComputeArm::engage(
        gpu_preferred || (!use_folded && !use_xorjit),
        n,
        max_byte_len,
        effective_bytes,
    );
    let mut gpu_staging = gpu.is_engaged();
    if gpu_staging {
        let extra_gpu_output_bytes = n
            .checked_mul(max_controller.layout().aligned_len)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "GPU output allocation overflowed".to_string(),
            })?;
        let extra_gpu_staging_bytes = if use_folded || use_xorjit {
            max_controller
                .buffer_accounting()
                .staging_area_bytes
                .checked_mul(2)
                .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                    reason: "GPU fallback staging allocation overflowed".to_string(),
                })?
        } else {
            0
        };
        let gpu_state_bytes = extra_gpu_output_bytes
            .checked_add(extra_gpu_staging_bytes)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "GPU state accounting overflowed".to_string(),
            })?;
        let persistent_with_gpu_state = persistent_jit_bytes
            .checked_add(gpu_state_bytes)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "GPU state accounting overflowed".to_string(),
            })?;
        match controller_execution_parameters(
            plan,
            options,
            method,
            staging_width,
            persistent_with_gpu_state,
            workers,
        ) {
            Ok((words, _, controller)) => {
                chunk_words = words;
                max_controller = controller;
            }
            Err(error) => {
                warn!(reason = %error, "GPU state exceeds the repair memory limit; keeping the CPU controller");
                gpu.disable();
                gpu_staging = false;
            }
        }
    }
    let total_chunks_usize = word_count.div_ceil(chunk_words);
    let total_chunks = total_chunks_usize.min(u32::MAX as usize) as u32;
    debug_assert_eq!(max_controller.input_grouping(), input_grouping);
    #[cfg(any(
        all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
        feature = "wgpu"
    ))]
    let max_aligned_len = max_controller.layout().aligned_len;
    let physical_row_len = max_controller.buffer_accounting().physical_row_len;
    let factor_setup_started = Instant::now();
    let memo = PreparedFactorMemo::from_matrix(plan.input_factors(), use_folded);
    let factor_setup = factor_setup_started.elapsed();
    let buffer_setup_started = Instant::now();
    let mut batch_sets = [
        Some(StreamBatchSet::new(
            physical_row_len,
            input_grouping,
            staging_width,
            n,
            use_folded,
            use_xorjit,
            gpu_staging,
        )),
        Some(StreamBatchSet::new(
            physical_row_len,
            input_grouping,
            staging_width,
            n,
            use_folded,
            use_xorjit,
            gpu_staging,
        )),
    ];
    let mut cpu_output_area = AlignedOutputArea::new(n, physical_row_len);
    let output_base = cpu_output_area.base();
    #[cfg(any(
        all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
        feature = "wgpu"
    ))]
    let mut gpu_chunk_output: Vec<Vec<u8>> = vec![vec![0u8; max_aligned_len]; n];
    #[cfg(not(any(
        all(feature = "metal", target_os = "macos", target_arch = "aarch64"),
        feature = "wgpu"
    )))]
    let mut gpu_chunk_output: Vec<Vec<u8>> = Vec::new();
    let gpu_output_ptrs: Vec<usize> = gpu_chunk_output
        .iter_mut()
        .map(|output| output.as_mut_ptr() as usize)
        .collect();
    let buffer_setup = buffer_setup_started.elapsed();
    let timings = CpuControllerTimings::default();

    info!(
        missing_slices = n,
        chunk_bytes = chunk_words * 2,
        budget_bytes = budget,
        source_batch = input_grouping,
        workers,
        backend = ?cpu_kernel,
        "repairing with CPU-controller streamed path"
    );

    let repair_result = std::thread::scope(|scope| -> Result<()> {
        let (command_tx, command_rx) = std::sync::mpsc::sync_channel(2);
        let (complete_tx, complete_rx) = std::sync::mpsc::sync_channel(2);
        let (prepared_tx, prepared_rx) = std::sync::mpsc::sync_channel(1);
        let (submitted_tx, submitted_rx) = std::sync::mpsc::sync_channel(1);
        let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(2);
        let (compute_completion_tx, compute_completion_rx) =
            std::sync::mpsc::sync_channel(workers.saturating_mul(2).max(1));
        let mut compute_senders = Vec::with_capacity(workers);
        let mut compute_workers = Vec::with_capacity(workers);
        // `parallel_enabled()` const-folds to `true` off wasm, so this decision
        // — and every statement guarded by it below — exists only on wasm. On
        // `wasm32-wasip1` it is `false` and the worker loops run inline on this
        // thread; on `wasm32-wasip1-threads` it is `true` and everything below
        // is the spawning path, unchanged.
        #[cfg(target_family = "wasm")]
        let inline_execution = !reedsolomon_rs::threading::parallel_enabled();
        #[cfg(target_family = "wasm")]
        let mut inline_compute = Vec::with_capacity(workers);
        for worker_index in 0..workers {
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            let completion_tx = compute_completion_tx.clone();
            compute_senders.push(sender);
            #[cfg(target_family = "wasm")]
            if inline_execution {
                inline_compute.push(InlineComputeWorker::new(
                    worker_index,
                    receiver,
                    completion_tx,
                ));
                continue;
            }
            compute_workers.push(scope.spawn(move || {
                run_compute_worker(worker_index, receiver, completion_tx);
            }));
        }
        drop(compute_completion_tx);
        let compute_submitter = CpuComputeSubmitter {
            senders: compute_senders,
            next_id: 0,
        };
        let mut compute_pool = CpuComputePool {
            completion_rx: compute_completion_rx,
            deferred: HashMap::new(),
            _lifetime: std::marker::PhantomData,
        };
        let preparation_trace = trace.clone();
        let preparation_memo = &memo;
        let preparation_timings = &timings;
        #[cfg(target_arch = "x86_64")]
        let preparation_jit_memo = jit_memo.as_ref();
        #[cfg(not(target_family = "wasm"))]
        let preparation_worker = scope.spawn(move || {
            run_guarded_preparation_worker(
                command_rx,
                complete_tx,
                prepared_tx,
                submitted_tx,
                finished_tx,
                cpu_kernel,
                method,
                output_base,
                n,
                preparation_memo,
                #[cfg(target_arch = "x86_64")]
                preparation_jit_memo,
                preparation_timings,
                compute_submitter,
                preparation_trace,
            )
        });
        // Same worker, same arguments; the only difference is who runs its loop.
        #[cfg(target_family = "wasm")]
        let (preparation_worker, inline_workers) = if inline_execution {
            (
                None,
                Some(std::cell::RefCell::new(InlineControllerWorkers::new(
                    command_rx,
                    PreparationWorker::new(
                        complete_tx,
                        prepared_tx,
                        submitted_tx,
                        finished_tx,
                        cpu_kernel,
                        method,
                        output_base,
                        n,
                        preparation_memo,
                        preparation_timings,
                        compute_submitter,
                        preparation_trace,
                    ),
                    inline_compute,
                ))),
            )
        } else {
            (
                Some(scope.spawn(move || {
                    run_guarded_preparation_worker(
                        command_rx,
                        complete_tx,
                        prepared_tx,
                        submitted_tx,
                        finished_tx,
                        cpu_kernel,
                        method,
                        output_base,
                        n,
                        preparation_memo,
                        preparation_timings,
                        compute_submitter,
                        preparation_trace,
                    )
                })),
                None,
            )
        };
        let mut preparer = CpuInputPreparer {
            command_tx,
            complete_rx,
            prepared_rx,
            submitted_rx,
            finished_rx,
            transfer_buffers: std::array::from_fn(|slot| {
                Some(TransferBuffer {
                    slot,
                    bytes: vec![0u8; physical_row_len],
                })
            }),
            transfer_buffer_len: physical_row_len,
            #[cfg(target_family = "wasm")]
            inline: inline_workers,
        };

        let repair_result = (|| -> Result<()> {
            let mut chunk_idx = 0usize;
            let mut source_reader = None;
            while chunk_idx < total_chunks_usize {
                check_cancel(options)?;

                let chunk_start = chunk_idx * chunk_words;
                let chunk_end = (chunk_start + chunk_words).min(word_count);
                let chunk_len = chunk_end - chunk_start;
                let byte_start = chunk_start * 2;
                let byte_len = chunk_len * 2;
                let controller = cpu_controller_plan(byte_len, n, workers, method, staging_width);
                let controller_layout = Arc::new(controller.layout().clone());
                info!(
                    chunk = chunk_idx,
                    aligned_bytes = controller.layout().aligned_len,
                    compute_chunk_bytes = controller.layout().chunk_len,
                    compute_chunks = controller.layout().num_chunks,
                    assignments = ?controller.layout().assignments,
                    input_grouping = controller.input_grouping(),
                    "CPU repair controller plan"
                );
                let gpu_chunk = gpu.begin_chunk(byte_len);
                let mut gpu_failed = false;
                if gpu_chunk {
                    // GPU dispatch remains on its existing two-set pipeline.
                    // A GPU failure redoes this whole outer chunk on the CPU.
                    let mut current_area = 0usize;
                    let first_len = total_sources.min(controller.input_grouping());
                    let mut current = fill_gpu_stream_batch(
                        &mut preparer,
                        batch_sets[current_area]
                            .take()
                            .expect("controller staging area available"),
                        plan,
                        par2_set,
                        file_access,
                        &mut recovery_files,
                        &mut source_reader,
                        available_inputs,
                        0,
                        first_len,
                        byte_start,
                        byte_len,
                        controller.layout().aligned_len,
                        controller.layout().chunk_len,
                        controller.layout().num_chunks,
                        options,
                        &timings,
                    )?;
                    let mut spare = batch_sets[1 - current_area].take();
                    let mut batch_start = 0usize;
                    while batch_start < total_sources {
                        check_cancel(options)?;
                        if gpu.accumulate(&current, plan, byte_len).is_err() {
                            gpu_failed = true;
                            break;
                        }
                        batch_start += current.len;
                        if batch_start < total_sources {
                            let next_len =
                                (total_sources - batch_start).min(controller.input_grouping());
                            let next = fill_gpu_stream_batch(
                                &mut preparer,
                                spare.take().expect("controller staging area available"),
                                plan,
                                par2_set,
                                file_access,
                                &mut recovery_files,
                                &mut source_reader,
                                available_inputs,
                                batch_start,
                                next_len,
                                byte_start,
                                byte_len,
                                controller.layout().aligned_len,
                                controller.layout().chunk_len,
                                controller.layout().num_chunks,
                                options,
                                &timings,
                            )?;
                            spare = Some(current);
                            current = next;
                            current_area = 1 - current_area;
                        }
                    }
                    batch_sets[current_area] = Some(current);
                    batch_sets[1 - current_area] = spare;
                } else {
                    // A transfer buffer is filled while the older staging area
                    // is still active; controller backpressure gates admission,
                    // not disk I/O.
                    let mut lifecycle = ControllerLifecycle::new(controller.input_grouping())
                        .with_execution_trace(trace.clone());
                    let mut active: [Option<CpuComputeTicket<'_>>; 2] = [None, None];
                    let mut batch_order = VecDeque::<usize>::with_capacity(2);
                    let mut preparing = [false; 2];
                    let mut pending_prepared: [Option<InputBatch>; 2] = [None, None];

                    let mut input_start = 0usize;
                    while input_start < total_sources {
                        check_cancel(options)?;
                        while receive_submitted_controller_batch(
                            SubmittedReceiveMode::ReadyOnly,
                            &preparer,
                            options,
                            &mut pending_prepared,
                            &mut preparing,
                            &trace,
                            &mut active,
                        )? {}

                        let read_area = lifecycle.current_staging_area;
                        let buffer = preparer.take_transfer_buffer(options.cancel.as_ref())?;
                        // The preparation worker dispatches compute before it
                        // releases the transfer buffer. Accept that ticket before
                        // touching controller backpressure for the newly read input.
                        while receive_submitted_controller_batch(
                            SubmittedReceiveMode::ReadyOnly,
                            &preparer,
                            options,
                            &mut pending_prepared,
                            &mut preparing,
                            &trace,
                            &mut active,
                        )? {}
                        let buffer = read_live_stream_input(
                            &mut preparer,
                            plan,
                            par2_set,
                            file_access,
                            &mut recovery_files,
                            &mut source_reader,
                            available_inputs,
                            input_start,
                            buffer,
                            read_area,
                            byte_start,
                            byte_len,
                            controller.layout().aligned_len,
                            options,
                            &trace,
                        )?;

                        if lifecycle.can_add() == ControllerAddStatus::Full {
                            lifecycle.observe_backpressure();
                            lifecycle.wait_for_add();
                            let expected_area = lifecycle.current_staging_area;
                            let completed_area = batch_order.front().copied().ok_or_else(|| {
                                Par2Error::ReedSolomonError {
                                    reason: "CPU repair controller reached backpressure without a submitted batch"
                                        .to_string(),
                                }
                            })?;
                            if completed_area != expected_area {
                                return Err(Par2Error::ReedSolomonError {
                                    reason: format!(
                                        "CPU repair staging order mismatch: expected area {expected_area}, completed area {completed_area}"
                                    ),
                                });
                            }
                            while active[completed_area].is_none() {
                                receive_submitted_controller_batch(
                                    SubmittedReceiveMode::Wait,
                                    &preparer,
                                    options,
                                    &mut pending_prepared,
                                    &mut preparing,
                                    &trace,
                                    &mut active,
                                )?;
                            }
                            batch_order.pop_front();
                            complete_active_controller_batch(
                                completed_area,
                                &preparer,
                                &mut compute_pool,
                                &mut active,
                                &mut batch_sets,
                                &mut lifecycle,
                                options,
                                &timings,
                                &trace,
                            )?;
                        }

                        let staging_area = lifecycle.current_staging_area;
                        debug_assert_eq!(staging_area, read_area);
                        if !preparing[staging_area] {
                            begin_live_stream_batch(
                                &preparer,
                                batch_sets[staging_area]
                                    .take()
                                    .expect("controller staging area available"),
                                input_start,
                                controller.layout().aligned_len,
                                controller.layout().chunk_len,
                                Arc::clone(&controller_layout),
                                &trace,
                            )?;
                            preparing[staging_area] = true;
                        }
                        let (accepted_area, submitted) = queue_live_stream_input(
                            &mut preparer,
                            &mut lifecycle,
                            plan,
                            input_start,
                            buffer,
                            &trace,
                        )?;
                        debug_assert_eq!(accepted_area, staging_area);
                        input_start += 1;
                        if let Some(batch) = submitted {
                            if batch.staging_area != staging_area
                                || pending_prepared[staging_area].replace(batch).is_some()
                            {
                                return Err(Par2Error::ReedSolomonError {
                                    reason: format!(
                                        "CPU repair controller resubmitted staging area {staging_area} before completion"
                                    ),
                                });
                            }
                            batch_order.push_back(staging_area);
                        }
                    }

                    if let Some(batch) = lifecycle.end_input() {
                        let staging_area = batch.staging_area;
                        flush_live_stream_batch(&preparer, batch, &trace)?;
                        if pending_prepared[staging_area].replace(batch).is_some() {
                            return Err(Par2Error::ReedSolomonError {
                                reason: format!(
                                    "CPU repair controller flushed occupied staging area {staging_area}"
                                ),
                            });
                        }
                        batch_order.push_back(staging_area);
                    }

                    while let Some(staging_area) = batch_order.pop_front() {
                        while active[staging_area].is_none() {
                            receive_submitted_controller_batch(
                                SubmittedReceiveMode::Wait,
                                &preparer,
                                options,
                                &mut pending_prepared,
                                &mut preparing,
                                &trace,
                                &mut active,
                            )?;
                        }
                        complete_active_controller_batch(
                            staging_area,
                            &preparer,
                            &mut compute_pool,
                            &mut active,
                            &mut batch_sets,
                            &mut lifecycle,
                            options,
                            &timings,
                            &trace,
                        )?;
                    }
                    debug_assert!(preparing.iter().all(|active| !active));
                    debug_assert!(pending_prepared.iter().all(Option::is_none));
                    lifecycle.processing_finished();
                }
                if gpu_chunk
                    && !gpu_failed
                    && gpu.finish_chunk(&mut gpu_chunk_output, byte_len).is_err()
                {
                    gpu_failed = true;
                }
                if gpu_failed {
                    // The arm is disabled; redo this chunk from batch zero on the
                    // CPU path.
                    continue;
                }

                finish_and_write_stream_outputs(
                    &mut preparer,
                    if gpu_chunk {
                        OutputTransferLayout::PlainContiguous(gpu_output_ptrs.as_slice())
                    } else {
                        OutputTransferLayout::CpuEncodedChunkInterleaved {
                            base: output_base,
                            output_count: n,
                            chunk_len: controller.layout().chunk_len,
                        }
                    },
                    controller.layout().aligned_len,
                    byte_start,
                    byte_len,
                    &write_targets,
                    file_access,
                    options,
                    &timings,
                    &trace,
                )?;

                if let Some(ref progress) = options.progress {
                    progress(ProgressUpdate {
                        stage: ProgressStage::Repairing,
                        current: chunk_idx as u32 + 1,
                        total: total_chunks,
                        bytes_processed: ((chunk_idx + 1) as u64)
                            .saturating_mul(chunk_words as u64)
                            .saturating_mul(2)
                            .min(operation_total_bytes),
                        total_bytes: Some(operation_total_bytes),
                        phase: ProgressPhase::Whole,
                    });
                }
                chunk_idx += 1;
            }
            Ok(())
        })();
        // Read before the preparer — which owns the inline workers — is dropped.
        #[cfg(target_family = "wasm")]
        let inline_preparation_panicked = preparer.inline_preparation_panicked();
        drop(compute_pool);
        drop(preparer);
        let mut compute_panicked = false;
        for worker in compute_workers {
            compute_panicked |= worker.join().is_err();
        }
        if compute_panicked && repair_result.is_ok() {
            return Err(Par2Error::ReedSolomonError {
                reason: "CPU repair compute worker panicked".to_string(),
            });
        }
        #[cfg(not(target_family = "wasm"))]
        let preparation_panicked = preparation_worker.join().unwrap_or(true);
        // Inline compute panics need no equivalent: `ComputeWorker::step`
        // catches them itself and reports them as a job failure on both paths,
        // so the empty `compute_workers` join above is the whole answer.
        #[cfg(target_family = "wasm")]
        let preparation_panicked = preparation_worker
            .map_or(inline_preparation_panicked, |worker| {
                worker.join().unwrap_or(true)
            });
        if preparation_panicked && repair_result.is_ok() {
            return Err(Par2Error::ReedSolomonError {
                reason: "CPU repair preparation worker panicked".to_string(),
            });
        }
        repair_result
    });
    repair_result?;

    info!(
        missing_slices = n,
        total_us = CpuControllerTimings::duration_micros(controller_started.elapsed()),
        jit_setup_us = CpuControllerTimings::duration_micros(jit_setup),
        jit_prepare_work_us = CpuControllerTimings::micros(&timings.jit_prepare_ns),
        factor_setup_us = CpuControllerTimings::duration_micros(factor_setup),
        buffer_setup_us = CpuControllerTimings::duration_micros(buffer_setup),
        read_prepare_work_us = CpuControllerTimings::micros(&timings.read_prepare_ns),
        compute_work_us = CpuControllerTimings::micros(&timings.compute_ns),
        finish_us = CpuControllerTimings::micros(&timings.finish_ns),
        write_us = CpuControllerTimings::micros(&timings.write_ns),
        "streaming repair complete"
    );
    Ok(())
}

// ── Host-agnostic repair-solver seam (RFC 123 WP2.5) ───────────────────────
//
// The Reed-Solomon reconstruct (`out[j] = XOR over sources s of
// gf::mul(coeff[j][s], src[s])`) is the one step that cannot run under
// single-threaded `wasm32-wasip1`: weaver parallelises it with rayon, which
// cannot spawn a pool there, and the decode-matrix build wants a large native
// stack. This seam lets a host inject a non-rayon solver (e.g. one that
// marshals the solve to native host threads) WITHOUT par2-rs depending on
// any host ABI. `RepairProblem` is a plain description of the solve — the same
// fields the frozen "PAR2 v2" host descriptor carries — so a wasm consumer can
// marshal it, while the native default keeps the current rayon behaviour.

/// A host-agnostic description of a Reed-Solomon repair reconstruct.
///
/// Sources are ordered available inputs first (in `available_indices` order),
/// then the selected recovery blocks (in `recovery_exponents` order) — the same
/// column ordering as [`RepairPlan::input_factors`]. Each source and output
/// region is `word_count * 2` bytes; output regions are pairwise disjoint. A
/// solver reconstructs every `outputs[j]` in place, in `missing_indices` order.
///
/// This carries no pre-built matrix and no weaver-specific types: it is exactly
/// the data a host needs to (re)build the repair coefficient matrix (via
/// [`reedsolomon_rs::matrix::build_repair_matrix`]) and run the GF matmul.
pub struct RepairProblem<'a> {
    /// Total input slices in the recovery set (indexes `constants`).
    pub total_inputs: usize,
    /// `u16` words per slice; each region is `word_count * 2` bytes.
    pub word_count: usize,
    /// Global indices of the missing slices (one per output row).
    pub missing_indices: &'a [usize],
    /// Global indices of the available input slices (source columns first).
    pub available_indices: &'a [usize],
    /// Recovery-block exponents used, one per missing slice (source columns last).
    pub recovery_exponents: &'a [u32],
    /// PAR2 input-slice constants for every input slice in the recovery set.
    pub constants: &'a [u16],
    /// Source byte-regions: available inputs then recovery blocks.
    pub sources: &'a [&'a [u8]],
    /// Output byte-regions for the reconstructed missing slices (disjoint).
    pub outputs: &'a mut [&'a mut [u8]],
}

impl RepairProblem<'_> {
    /// Bytes per source/output region (`word_count * 2`).
    #[inline]
    pub fn slice_bytes(&self) -> usize {
        self.word_count * 2
    }
}

/// Failure returned by a [`RepairSolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolverError {
    /// The selected recovery exponents form a singular (non-invertible) matrix.
    Singular {
        /// Index into `recovery_exponents` of the unusable row, when known.
        bad_row: Option<usize>,
    },
    /// The problem's dimensions were inconsistent with the solver.
    Dimensions(String),
    /// The solve was cancelled cooperatively.
    Cancelled,
    /// An opaque host-side failure (e.g. a wasm host-fn error code).
    Host(String),
}

impl std::fmt::Display for SolverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SolverError::Singular { bad_row: Some(row) } => {
                write!(f, "repair matrix is singular (recovery row {row})")
            }
            SolverError::Singular { bad_row: None } => write!(f, "repair matrix is singular"),
            SolverError::Dimensions(reason) => write!(f, "repair problem dimensions: {reason}"),
            SolverError::Cancelled => write!(f, "repair reconstruct cancelled"),
            SolverError::Host(reason) => write!(f, "repair solver host failure: {reason}"),
        }
    }
}

impl std::error::Error for SolverError {}

impl From<SolverError> for Par2Error {
    fn from(error: SolverError) -> Self {
        match error {
            SolverError::Cancelled => Par2Error::Cancelled,
            other => Par2Error::ReedSolomonError {
                reason: other.to_string(),
            },
        }
    }
}

/// The injectable reconstruct step of a PAR2 repair.
///
/// par2-rs calls this once per repair, at whole-reconstruct granularity;
/// the hot per-element GF loop lives entirely inside an implementation, so the
/// native default ([`NativeRepairSolver`]) is monomorphised with no dynamic
/// dispatch on that loop. A host (e.g. a wasm plugin) implements this to run
/// the solve off the rayon path — for example by marshaling `problem` to a
/// native host-thread solver — without par2-rs knowing any host ABI.
pub trait RepairSolver {
    /// Reconstruct every `problem.outputs[j]` in place from `problem.sources`.
    fn reconstruct(&self, problem: &mut RepairProblem<'_>) -> std::result::Result<(), SolverError>;
}

/// The native default solver: weaver's rayon GF(2^16) matmul over the plan's
/// pre-built `input_factors`. Byte-identical to the pre-seam in-memory
/// reconstruct, and the path exercised by the crate's own repair tests.
pub struct NativeRepairSolver<'a> {
    input_factors: &'a matrix::Matrix,
    chunk_words: usize,
    cancel: Option<CancellationToken>,
}

impl<'a> NativeRepairSolver<'a> {
    /// Build a solver over the plan's repair coefficient matrix. `chunk_words`
    /// is the per-output word tiling used by the rayon kernel.
    pub fn new(input_factors: &'a matrix::Matrix, chunk_words: usize) -> Self {
        Self {
            input_factors,
            chunk_words,
            cancel: None,
        }
    }

    /// Attach a cancellation token, checked once per output row.
    pub fn with_cancellation(mut self, cancel: Option<CancellationToken>) -> Self {
        self.cancel = cancel;
        self
    }
}

impl RepairSolver for NativeRepairSolver<'_> {
    fn reconstruct(&self, problem: &mut RepairProblem<'_>) -> std::result::Result<(), SolverError> {
        let n = problem.outputs.len();
        if n == 0 {
            return Ok(());
        }
        if self.input_factors.rows != n {
            return Err(SolverError::Dimensions(format!(
                "input_factors has {} rows but {n} outputs",
                self.input_factors.rows
            )));
        }
        if self.input_factors.cols != problem.sources.len() {
            return Err(SolverError::Dimensions(format!(
                "input_factors has {} cols but {} sources",
                self.input_factors.cols,
                problem.sources.len()
            )));
        }

        let word_count = problem.word_count;
        let chunk_words = self.chunk_words.max(1);
        let total_chunks_usize = word_count.div_ceil(chunk_words);

        // Deduplicate prepared multiply tables per distinct factor value; a
        // dense decode matrix repeats factors across (output, input) pairs, and
        // preparing one table per pair would multiply memory by outputs*inputs.
        let output_inputs = grouped_input_factors(self.input_factors);
        let mut factor_slots: HashMap<u16, usize> = HashMap::new();
        let mut prepared_factors: Vec<crate::gf_simd::PreparedInputFactor> = Vec::new();
        let prepared_output_inputs: Vec<Vec<(u16, usize)>> = output_inputs
            .iter()
            .map(|inputs| {
                inputs
                    .iter()
                    .map(|factor_input| {
                        let slot = *factor_slots.entry(factor_input.factor).or_insert_with(|| {
                            prepared_factors
                                .push(crate::gf_simd::prepare_input_factor(factor_input.factor));
                            prepared_factors.len() - 1
                        });
                        (factor_input.input_idx, slot)
                    })
                    .collect()
            })
            .collect();

        let sources = problem.sources;
        let prepared_factors = &prepared_factors;
        let prepared_output_inputs = &prepared_output_inputs;
        let cancel = self.cancel.as_ref();
        let outputs = &mut *problem.outputs;

        outputs.par_iter_mut().enumerate().try_for_each(
            |(output_idx, out)| -> std::result::Result<(), SolverError> {
                if let Some(cancel) = cancel
                    && cancel.is_cancelled()
                {
                    return Err(SolverError::Cancelled);
                }
                let out: &mut [u8] = out;
                let decode_inputs = &prepared_output_inputs[output_idx];
                let mut chunk_inputs = Vec::with_capacity(decode_inputs.len());

                for chunk_idx in 0..total_chunks_usize {
                    let chunk_start = chunk_idx * chunk_words;
                    let chunk_end = (chunk_start + chunk_words).min(word_count);
                    let byte_start = chunk_start * 2;
                    let byte_len = (chunk_end - chunk_start) * 2;

                    chunk_inputs.clear();
                    for (input_idx, factor_slot) in decode_inputs {
                        chunk_inputs.push(crate::gf_simd::PreparedFactorSrc {
                            prepared: &prepared_factors[*factor_slot],
                            src: &sources[*input_idx as usize][byte_start..byte_start + byte_len],
                        });
                    }

                    crate::gf_simd::mul_acc_input_batch_prepared(
                        &mut out[byte_start..byte_start + byte_len],
                        &chunk_inputs,
                    );
                }

                Ok(())
            },
        )
    }
}

/// The wasm-only whole-buffer solver seam. Native targets compile and execute
/// only the streamed controller.
#[cfg(target_arch = "wasm32")]
fn run_in_memory_repair<S: RepairSolver + ?Sized>(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
    solver: &S,
) -> Result<()> {
    let n = plan.missing_slices.len();
    if n == 0 {
        return Ok(());
    }

    let slice_size = plan.slice_size as usize;
    assert!(
        slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );
    let word_count = slice_size / 2;
    let available_inputs = plan.available_input_global_indices.len();
    let total_inputs = available_inputs + plan.recovery_exponents.len();
    let total_inputs_u32 = total_inputs.min(u32::MAX as usize) as u32;
    let read_total_bytes = (total_inputs as u64).saturating_mul(slice_size as u64);
    let repair_total_bytes = (n as u64).saturating_mul(slice_size as u64);
    let write_total_bytes = (n as u64).saturating_mul(slice_size as u64);
    let operation_total_bytes = read_total_bytes
        .saturating_add(repair_total_bytes)
        .saturating_add(write_total_bytes);
    let mut input_buffers: Vec<Vec<u8>> = vec![vec![0u8; slice_size]; total_inputs];
    let mut repaired_slices: Vec<Vec<u8>> = vec![vec![0u8; slice_size]; n];

    for (input_idx, &global_idx) in plan.available_input_global_indices.iter().enumerate() {
        if input_idx % 64 == 0 {
            check_cancel(options)?;
        }

        let (file_id, local_slice) = plan.global_to_file[global_idx];
        let offset = local_slice as u64 * plan.slice_size;
        let read_len = file_access
            .read_file_range_into(&file_id, offset, &mut input_buffers[input_idx])
            .map_err(Par2Error::Io)?;
        input_buffers[input_idx][read_len..].fill(0);

        if let Some(ref progress) = options.progress {
            progress(ProgressUpdate {
                stage: ProgressStage::Repairing,
                current: input_idx as u32 + 1,
                total: total_inputs_u32,
                bytes_processed: (input_idx + 1) as u64 * slice_size as u64,
                total_bytes: Some(operation_total_bytes),
                phase: ProgressPhase::Whole,
            });
        }
    }

    let mut recovery_files: HashMap<PathBuf, File> = HashMap::new();
    for (recovery_idx, &exp) in plan.recovery_exponents.iter().enumerate() {
        check_cancel(options)?;
        let rs = par2_set
            .recovery_slices
            .get(&exp)
            .ok_or_else(|| Par2Error::ReedSolomonError {
                reason: format!("recovery block with exponent {exp} not found"),
            })?;
        fill_recovery_chunk(
            &rs.data,
            exp,
            0,
            &mut input_buffers[available_inputs + recovery_idx],
            &mut recovery_files,
            file_access,
        )
        .map_err(Par2Error::Io)?;

        if let Some(ref progress) = options.progress {
            let current = available_inputs + recovery_idx + 1;
            progress(ProgressUpdate {
                stage: ProgressStage::Repairing,
                current: current.min(u32::MAX as usize) as u32,
                total: total_inputs_u32,
                bytes_processed: current as u64 * slice_size as u64,
                total_bytes: Some(operation_total_bytes),
                phase: ProgressPhase::Whole,
            });
        }
    }

    check_cancel(options)?;

    // Reconstruct through the solver seam. The borrows of `input_buffers` and
    // `repaired_slices` are scoped so the slices are free to write afterwards.
    {
        let source_refs: Vec<&[u8]> = input_buffers.iter().map(|b| b.as_slice()).collect();
        let mut output_refs: Vec<&mut [u8]> = repaired_slices
            .iter_mut()
            .map(|b| b.as_mut_slice())
            .collect();
        let mut problem = RepairProblem {
            total_inputs: plan.total_input_slices,
            word_count,
            missing_indices: &plan.missing_global_indices,
            available_indices: &plan.available_input_global_indices,
            recovery_exponents: &plan.recovery_exponents,
            constants: &plan.constants,
            sources: &source_refs,
            outputs: &mut output_refs,
        };
        solver.reconstruct(&mut problem)?;
    }

    if let Some(ref progress) = options.progress {
        progress(ProgressUpdate {
            stage: ProgressStage::Repairing,
            current: n as u32,
            total: n as u32,
            bytes_processed: read_total_bytes.saturating_add(repair_total_bytes),
            total_bytes: Some(operation_total_bytes),
            phase: ProgressPhase::Whole,
        });
    }

    check_cancel(options)?;
    info!("writing repaired slices to files");
    let write_targets = build_write_targets(plan, par2_set)?;
    for (j, target) in write_targets.iter().enumerate() {
        check_cancel(options)?;

        let slice_end = target.offset + plan.slice_size;
        let write_len = if slice_end > target.file_end {
            (target.file_end - target.offset) as usize
        } else {
            slice_size
        };

        file_access
            .write_file_range(
                &target.file_id,
                target.offset,
                &repaired_slices[j][..write_len],
            )
            .map_err(|e| Par2Error::RepairWriteFailed {
                filename: target.filename.clone(),
                offset: target.offset,
                source: e,
            })?;

        if let Some(ref progress) = options.progress {
            progress(ProgressUpdate {
                stage: ProgressStage::WritingRepaired,
                current: j as u32 + 1,
                total: n as u32,
                bytes_processed: read_total_bytes
                    .saturating_add(repair_total_bytes)
                    .saturating_add((j + 1) as u64 * slice_size as u64),
                total_bytes: Some(operation_total_bytes),
                phase: ProgressPhase::Whole,
            });
        }
    }

    info!("repair complete: {} slices restored", n);
    Ok(())
}

/// Execute a repair plan through a caller-provided [`RepairSolver`].
///
/// WebAssembly hosts may use this adapter to provide their own reconstruction
/// runtime. Native repair is exclusively driven by the streamed controller.
pub fn execute_repair_with_solver<S: RepairSolver + ?Sized>(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
    solver: &S,
) -> Result<()> {
    let n = plan.missing_slices.len();
    if n == 0 {
        return Ok(());
    }
    #[cfg(target_arch = "wasm32")]
    return run_in_memory_repair(plan, par2_set, file_access, options, solver);

    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (par2_set, file_access, options, solver);
        Err(Par2Error::ReedSolomonError {
            reason: "caller-provided in-memory PAR2 solvers are only supported on wasm32; native repair uses the streamed controller"
                .to_string(),
        })
    }
}

/// Execute a repair plan with cancellation, progress, and memory budget support.
///
/// [`RepairOptions::rebuilt_check`] selects the in-memory check made on each
/// rebuilt slice as it is written. With the default,
/// [`RebuiltCheckMode::Off`], nothing is checked: the caller verifies the
/// output. With [`RebuiltCheckMode::Standard`] each slice's CRC32 and MD5
/// must match the set's IFSC entry; with [`RebuiltCheckMode::Blake3`] each
/// slice the index covers must match its BLAKE3 digest instead.
///
/// A slice that fails stops the repair with
/// [`Par2Error::RebuiltSliceCheckFailed`] naming the file, the slice and the
/// check. Bytes already written stay where they are, so the caller discards
/// the output as it does for any failed repair. The check covers the bytes
/// handed to [`FileAccess::write_file_range`]; it does not read the file
/// back, so a write the storage stack loses or changes is not seen.
/// Durability and any read-back are the caller's concern.
pub fn execute_repair_with_options(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
) -> Result<()> {
    let expected = match &options.rebuilt_check {
        RebuiltCheckMode::Off => {
            return execute_repair_unchecked(plan, par2_set, file_access, options);
        }
        RebuiltCheckMode::Standard => None,
        #[cfg(feature = "blake3")]
        RebuiltCheckMode::Blake3(index) => {
            Some(crate::blake3_extension::rebuilt_slice_expectations(
                index,
                par2_set,
                &build_write_targets(plan, par2_set)?,
            ))
        }
    };
    execute_repair_checked(plan, par2_set, file_access, options, expected.as_ref())?
        .map(drop)
        .map_err(crate::rebuilt_check::RebuiltSliceMismatch::into_error)
}

/// The repair with no check of the rebuilt slices: no checker, no wrapper
/// around `file_access`, no hashing.
fn execute_repair_unchecked(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
) -> Result<()> {
    if plan.missing_slices.is_empty() {
        return Ok(());
    }

    // Repair re-reads payload it already verified; evicting between those
    // passes forces physical re-reads (dominant on network block storage).
    let _cache_retention = crate::file_cache::CacheEvictionDeferral::acquire();

    assert!(
        plan.slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );

    let budget = options
        .memory_limit
        .unwrap_or_else(default_repair_memory_limit);

    // See `execute_repair_checked` for the transform arm's outcomes.
    match crate::repair_transform::try_execute(plan, par2_set, file_access, options, budget)? {
        crate::repair_transform::TransformOutcome::Executed => return Ok(()),
        crate::repair_transform::TransformOutcome::Declined(reason) => {
            debug!(reason, "repair transform arm declined");
        }
        crate::repair_transform::TransformOutcome::Diverged => {
            warn!("repair transform arm diverged; rerunning the repair on the dense path");
        }
    }

    execute_repair_streaming(plan, par2_set, file_access, options, budget)
}

/// Run the repair with every rebuilt slice checked as it is written: against
/// `blake3` where it covers the slice, otherwise CRC32 and MD5, regardless
/// of `options.rebuilt_check`. The inner result is the slices
/// checked, or the first slice that failed; the outer error is any other
/// failure of the repair.
pub(crate) fn execute_repair_checked(
    plan: &RepairPlan,
    par2_set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
    blake3: Option<&crate::rebuilt_check::Blake3Expected>,
) -> Result<
    std::result::Result<
        crate::rebuilt_check::RebuiltSlices,
        crate::rebuilt_check::RebuiltSliceMismatch,
    >,
> {
    use crate::rebuilt_check::{CheckingAccess, RebuiltSliceChecker};
    use crate::repair_transform::TransformOutcome;

    if plan.missing_slices.is_empty() {
        return Ok(Ok(Default::default()));
    }

    // Repair re-reads payload it already verified; evicting between those
    // passes forces physical re-reads (dominant on network block storage).
    let _cache_retention = crate::file_cache::CacheEvictionDeferral::acquire();

    assert!(
        plan.slice_size.is_multiple_of(2),
        "PAR2 slice_size must be a multiple of 2"
    );

    let budget = options
        .memory_limit
        .unwrap_or_else(default_repair_memory_limit);
    let targets = build_write_targets(plan, par2_set)?;

    // The transform arm is an alternative to the same CPU arithmetic the
    // streamed controller runs, under the same memory limit and the same write
    // path. It declines - writing nothing - whenever it is not admissible or
    // does not beat the dense fold count by a margin. `Diverged` means its own
    // per-band probe caught a disagreement: the dense executor then reruns the
    // whole plan, rewriting every band from sources the arm never wrote to, so
    // its slices are checked afresh.
    let mut checker = RebuiltSliceChecker::new(&targets, par2_set, blake3, budget);
    let outcome = crate::repair_transform::try_execute(
        plan,
        par2_set,
        &mut CheckingAccess {
            inner: &mut *file_access,
            checker: &mut checker,
        },
        options,
        budget,
    );
    match outcome {
        Err(error) => {
            return match checker.take_failure() {
                Some(failure) => Ok(Err(failure)),
                None => Err(error),
            };
        }
        Ok(TransformOutcome::Executed) => return Ok(checker.finish()),
        Ok(TransformOutcome::Declined(reason)) => {
            debug!(reason, "repair transform arm declined");
        }
        Ok(TransformOutcome::Diverged) => {
            warn!("repair transform arm diverged; rerunning the repair on the dense path");
            checker = RebuiltSliceChecker::new(&targets, par2_set, blake3, budget);
        }
    }

    let outcome = execute_repair_streaming(
        plan,
        par2_set,
        &mut CheckingAccess {
            inner: file_access,
            checker: &mut checker,
        },
        options,
        budget,
    );
    match outcome {
        Err(error) => match checker.take_failure() {
            Some(failure) => Ok(Err(failure)),
            None => Err(error),
        },
        Ok(()) => Ok(checker.finish()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::checksum::{self, SliceChecksumState};
    use crate::packet::header;
    use crate::par2_set::{Par2FileSet, RecoverySlice};
    use crate::types::SliceChecksum;
    use crate::verify::{self, FileStatus, FileVerification, MemoryFileAccess};
    use bytes::Bytes;
    use md5::{Digest, Md5};
    use tempfile::tempdir;

    #[test]
    fn plain_output_bypasses_every_cpu_finalizer() {
        let assert_plain = |kernel| {
            let mut output: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            let expected = output.clone();
            assert!(finalize_output_bytes(
                kernel,
                kernel.method(),
                OutputTransferSource::PlainContiguous(0).encoding(),
                &mut output,
            ));
            assert_eq!(output, expected, "plain output changed under {kernel:?}");
        };

        for kernel in [CpuKernelKind::Plain, CpuKernelKind::Folded] {
            assert_plain(kernel);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(width) = repair_jit_width() {
            assert_plain(CpuKernelKind::XorJit(width));
        }
    }

    struct FailingReadAccess {
        inner: MemoryFileAccess,
        fail_after: usize,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl FileAccess for FailingReadAccess {
        fn read_file_range(
            &self,
            file_id: &FileId,
            offset: u64,
            len: u64,
        ) -> std::io::Result<Vec<u8>> {
            self.inner.read_file_range(file_id, offset, len)
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> std::io::Result<usize> {
            let read = self
                .reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if read >= self.fail_after {
                return Err(std::io::Error::other("injected controller read failure"));
            }
            self.inner.read_file_range_into(file_id, offset, dst)
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.inner.file_exists(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.inner.file_length(file_id)
        }

        fn read_file(&self, file_id: &FileId) -> std::io::Result<Vec<u8>> {
            self.inner.read_file(file_id)
        }

        fn write_file_range(
            &mut self,
            file_id: &FileId,
            offset: u64,
            data: &[u8],
        ) -> std::io::Result<()> {
            self.inner.write_file_range(file_id, offset, data)
        }
    }

    struct CountingRangeAccess {
        inner: MemoryFileAccess,
        range_opens: std::sync::atomic::AtomicUsize,
        fallback_reads: std::sync::atomic::AtomicUsize,
    }

    impl FileAccess for CountingRangeAccess {
        fn read_file_range(
            &self,
            file_id: &FileId,
            offset: u64,
            len: u64,
        ) -> std::io::Result<Vec<u8>> {
            self.inner.read_file_range(file_id, offset, len)
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> std::io::Result<usize> {
            self.fallback_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.read_file_range_into(file_id, offset, dst)
        }

        fn open_range_reader(
            &self,
            file_id: &FileId,
        ) -> std::io::Result<Option<Box<dyn FileRangeReader>>> {
            self.range_opens
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Some(Box::new(std::io::Cursor::new(
                self.inner.read_file(file_id)?,
            ))))
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.inner.file_exists(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.inner.file_length(file_id)
        }

        fn read_file(&self, file_id: &FileId) -> std::io::Result<Vec<u8>> {
            self.inner.read_file(file_id)
        }

        fn write_file_range(
            &mut self,
            file_id: &FileId,
            offset: u64,
            data: &[u8],
        ) -> std::io::Result<()> {
            self.inner.write_file_range(file_id, offset, data)
        }
    }

    struct FailingWriteAccess {
        inner: MemoryFileAccess,
    }

    impl FileAccess for FailingWriteAccess {
        fn read_file_range(
            &self,
            file_id: &FileId,
            offset: u64,
            len: u64,
        ) -> std::io::Result<Vec<u8>> {
            self.inner.read_file_range(file_id, offset, len)
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> std::io::Result<usize> {
            self.inner.read_file_range_into(file_id, offset, dst)
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.inner.file_exists(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.inner.file_length(file_id)
        }

        fn read_file(&self, file_id: &FileId) -> std::io::Result<Vec<u8>> {
            self.inner.read_file(file_id)
        }

        fn write_file_range(
            &mut self,
            _file_id: &FileId,
            _offset: u64,
            _data: &[u8],
        ) -> std::io::Result<()> {
            Err(std::io::Error::other("injected controller write failure"))
        }
    }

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

    /// Create a PAR2 file set with known data and recovery blocks.
    ///
    /// Returns (par2_set, original_file_data, file_id).
    pub(crate) fn setup_repairable_set(
        file_data: &[u8],
        slice_size: u64,
        num_recovery: usize,
    ) -> (Par2FileSet, FileId) {
        let file_length = file_data.len() as u64;
        let hash_full = checksum::md5(file_data);
        let hash_16k_data = &file_data[..file_data.len().min(16384)];
        let hash_16k = checksum::md5(hash_16k_data);

        let filename = b"testfile.dat";
        let mut id_input = Vec::new();
        id_input.extend_from_slice(&hash_16k);
        id_input.extend_from_slice(&file_length.to_le_bytes());
        id_input.extend_from_slice(filename);
        let file_id_bytes: [u8; 16] = Md5::digest(&id_input).into();
        let file_id = FileId::from_bytes(file_id_bytes);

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

        // Build packets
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

        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(&file_id_bytes);
        for cs in &checksums {
            ifsc_body.extend_from_slice(&cs.md5);
            ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, &ifsc_body, rsid));

        let mut set = Par2FileSet::from_files(&[&stream]).unwrap();

        // Generate recovery blocks using the PAR2 encoding formula.
        let constants = gf::input_slice_constants(num_slices);
        let ss = slice_size as usize;
        let word_count = ss / 2;

        // Pad file data to full slices.
        let mut padded = file_data.to_vec();
        padded.resize(num_slices * ss, 0);

        for r in 0..num_recovery {
            let exp = r as u32;
            let mut recovery = vec![0u8; ss];

            for (i, &constant) in constants.iter().enumerate() {
                let factor = gf::pow(constant, exp);
                for w in 0..word_count {
                    let input_word =
                        u16::from_le_bytes([padded[i * ss + w * 2], padded[i * ss + w * 2 + 1]]);
                    let contribution = gf::mul(input_word, factor);
                    let rec_word = u16::from_le_bytes([recovery[w * 2], recovery[w * 2 + 1]]);
                    let new_val = gf::add(rec_word, contribution);
                    let bytes = new_val.to_le_bytes();
                    recovery[w * 2] = bytes[0];
                    recovery[w * 2 + 1] = bytes[1];
                }
            }

            set.recovery_slices.insert(
                exp,
                RecoverySlice {
                    exponent: exp,
                    data: Bytes::from(recovery).into(),
                },
            );
        }

        (set, file_id)
    }

    fn spill_recovery_slices_to_disk(set: &mut Par2FileSet) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        for (exp, slice) in &mut set.recovery_slices {
            let path = dir.path().join(format!("recovery_{exp}.bin"));
            let bytes = slice.data.to_vec().unwrap();
            std::fs::write(&path, &bytes).unwrap();
            slice.data = crate::packet::RecoverySliceData::file_backed(path, 0, bytes.len());
        }
        dir
    }

    /// Like [`spill_recovery_slices_to_disk`], but records the PAR2 packet
    /// hash the streaming scanner would have captured, enabling lazy payload
    /// validation.
    fn spill_recovery_slices_to_disk_with_hashes(set: &mut Par2FileSet) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let rsid = *set.recovery_set_id.as_bytes();
        for (exp, slice) in &mut set.recovery_slices {
            let path = dir.path().join(format!("recovery_{exp}.bin"));
            let bytes = slice.data.to_vec().unwrap();
            std::fs::write(&path, &bytes).unwrap();

            let mut hash_input = Vec::new();
            hash_input.extend_from_slice(&rsid);
            hash_input.extend_from_slice(header::TYPE_RECOVERY);
            hash_input.extend_from_slice(&exp.to_le_bytes());
            hash_input.extend_from_slice(&bytes);
            let packet_hash: [u8; 16] = Md5::digest(&hash_input).into();

            slice.data = crate::packet::RecoverySliceData::file_backed_with_hash(
                path,
                0,
                bytes.len(),
                packet_hash,
            );
        }
        dir
    }

    /// Serves sources from memory and recovery payloads on request, logging
    /// every recovery request as `(exponent, offset, len)`.
    struct ProvidedRecoveryAccess {
        inner: MemoryFileAccess,
        payloads: HashMap<u32, Bytes>,
        requests: std::cell::RefCell<Vec<(u32, u64, usize)>>,
    }

    impl FileAccess for ProvidedRecoveryAccess {
        fn read_file_range(
            &self,
            file_id: &FileId,
            offset: u64,
            len: u64,
        ) -> std::io::Result<Vec<u8>> {
            self.inner.read_file_range(file_id, offset, len)
        }

        fn read_file_range_into(
            &self,
            file_id: &FileId,
            offset: u64,
            dst: &mut [u8],
        ) -> std::io::Result<usize> {
            self.inner.read_file_range_into(file_id, offset, dst)
        }

        fn file_exists(&self, file_id: &FileId) -> bool {
            self.inner.file_exists(file_id)
        }

        fn file_length(&self, file_id: &FileId) -> Option<u64> {
            self.inner.file_length(file_id)
        }

        fn read_file(&self, file_id: &FileId) -> std::io::Result<Vec<u8>> {
            self.inner.read_file(file_id)
        }

        fn write_file_range(
            &mut self,
            file_id: &FileId,
            offset: u64,
            data: &[u8],
        ) -> std::io::Result<()> {
            self.inner.write_file_range(file_id, offset, data)
        }

        fn read_recovery_range_into(
            &self,
            exponent: u32,
            offset: u64,
            dst: &mut [u8],
        ) -> std::io::Result<()> {
            self.requests
                .borrow_mut()
                .push((exponent, offset, dst.len()));
            let payload = &self.payloads[&exponent];
            let start = offset as usize;
            dst.copy_from_slice(&payload[start..start + dst.len()]);
            Ok(())
        }
    }

    /// Turn every recovery payload of `set` into a provided one, returning the
    /// bytes the caller now holds.
    fn provide_recovery_slices(set: &mut Par2FileSet) -> HashMap<u32, Bytes> {
        set.recovery_slices
            .iter_mut()
            .map(|(&exp, slice)| {
                let bytes = Bytes::from(slice.data.to_vec().unwrap());
                slice.data = crate::packet::RecoverySliceData::provided(bytes.len());
                (exp, bytes)
            })
            .collect()
    }

    fn damage(data: &[u8], slice_size: usize, slices: &[usize]) -> Vec<u8> {
        let mut broken = data.to_vec();
        for &slice in slices {
            let end = ((slice + 1) * slice_size).min(broken.len());
            broken[slice * slice_size..end].fill(0xA5);
        }
        broken
    }

    /// Plan and run one repair of `set` through `access` with the transform
    /// arm forced to `arm`, returning the result and how many repairs the arm
    /// completed.
    fn repair_with_arm(
        arm: crate::repair_transform::TransformArm,
        set: &Par2FileSet,
        access: &mut dyn FileAccess,
        memory_limit: Option<usize>,
    ) -> (Result<()>, u64) {
        use crate::repair_transform::{set_transform_arm_override, transform_arm_stats};
        let verification = verify::verify_all(set, &*access);
        let plan = plan_repair_with_memory_limit(set, &verification, memory_limit).expect("plan");
        set_transform_arm_override(Some(arm));
        let before = transform_arm_stats().executed;
        let result = execute_repair_with_options(
            &plan,
            set,
            access,
            &RepairOptions {
                cancel: None,
                progress: None,
                memory_limit,
                ..RepairOptions::default()
            },
        );
        let executed = transform_arm_stats().executed - before;
        set_transform_arm_override(None);
        (result, executed)
    }

    #[test]
    fn provided_recovery_is_read_in_chunks_the_memory_limit_allows() {
        use crate::repair_transform::TransformArm;
        // Three missing slices of 512 KiB under a 1 MiB limit: one chunk of
        // every output cannot hold a whole slice, so both arms must walk each
        // recovery payload in pieces.
        let slice_size = 512 * 1024usize;
        let limit = 1024 * 1024usize;
        let damaged = [1usize, 4, 6];
        let data: Vec<u8> = (0..slice_size * 8)
            .map(|i| (i.wrapping_mul(31) ^ (i >> 9)) as u8)
            .collect();
        let (mut set, file_id) = setup_repairable_set(&data, slice_size as u64, 5);
        let payloads = provide_recovery_slices(&mut set);

        for arm in [TransformArm::Off, TransformArm::On] {
            let mut inner = MemoryFileAccess::new();
            inner.add_file(file_id, damage(&data, slice_size, &damaged));
            let mut access = ProvidedRecoveryAccess {
                inner,
                payloads: payloads.clone(),
                requests: std::cell::RefCell::new(Vec::new()),
            };
            let (result, executed) = repair_with_arm(arm, &set, &mut access, Some(limit));
            result.expect("repair");
            assert_eq!(executed, u64::from(arm == TransformArm::On), "{arm:?}");
            assert_eq!(access.inner.read_file(&file_id).unwrap(), data, "{arm:?}");

            let requests = access.requests.into_inner();
            assert!(!requests.is_empty(), "{arm:?}");
            let mut by_exponent: HashMap<u32, Vec<(u64, usize)>> = HashMap::new();
            for &(exp, offset, len) in &requests {
                assert!(len > 0, "{arm:?}: empty request");
                assert!(
                    len.saturating_mul(damaged.len()) <= limit,
                    "{arm:?}: a {len} byte request leaves no room for {} outputs in {limit}",
                    damaged.len()
                );
                assert!(
                    offset as usize + len <= slice_size,
                    "{arm:?}: request past the payload's end"
                );
                by_exponent.entry(exp).or_default().push((offset, len));
            }
            assert_eq!(by_exponent.len(), damaged.len(), "{arm:?}");
            for (exp, mut ranges) in by_exponent {
                ranges.sort_unstable();
                let mut covered = 0u64;
                for (offset, len) in ranges {
                    assert!(offset <= covered, "{arm:?}: gap in exponent {exp}");
                    covered = covered.max(offset + len as u64);
                }
                assert_eq!(covered, slice_size as u64, "{arm:?}: exponent {exp}");
            }
        }
    }

    #[test]
    fn in_memory_file_backed_and_provided_recovery_repair_identically() {
        use crate::repair_transform::TransformArm;
        let slice_size = 4096usize;
        let damaged = [0usize, 5, 9];
        let data: Vec<u8> = (0..slice_size * 12 - 100)
            .map(|i| (i.wrapping_mul(131) ^ (i >> 7)) as u8)
            .collect();
        let (in_memory, file_id) = setup_repairable_set(&data, slice_size as u64, 6);
        let mut file_backed = in_memory.clone();
        let _spill = spill_recovery_slices_to_disk_with_hashes(&mut file_backed);
        let mut provided = in_memory.clone();
        let payloads = provide_recovery_slices(&mut provided);

        for arm in [TransformArm::Off, TransformArm::On] {
            let mut outputs = Vec::new();
            for set in [&in_memory, &file_backed, &provided] {
                let mut inner = MemoryFileAccess::new();
                inner.add_file(file_id, damage(&data, slice_size, &damaged));
                let mut access = ProvidedRecoveryAccess {
                    inner,
                    payloads: payloads.clone(),
                    requests: std::cell::RefCell::new(Vec::new()),
                };
                let (result, executed) = repair_with_arm(arm, set, &mut access, Some(1024 * 1024));
                result.expect("repair");
                assert_eq!(executed, u64::from(arm == TransformArm::On), "{arm:?}");
                outputs.push(access.inner.read_file(&file_id).unwrap());
            }
            assert_eq!(outputs[0], data, "{arm:?}");
            assert_eq!(outputs[1], outputs[0], "{arm:?}: file-backed");
            assert_eq!(outputs[2], outputs[0], "{arm:?}: provided");
        }
    }

    #[test]
    fn provided_recovery_without_a_reader_fails_and_writes_nothing() {
        use crate::repair_transform::TransformArm;
        let slice_size = 4096usize;
        let damaged = [2usize, 7];
        let data: Vec<u8> = (0..slice_size * 10).map(|i| (i * 7 + 3) as u8).collect();
        let (mut set, file_id) = setup_repairable_set(&data, slice_size as u64, 4);
        provide_recovery_slices(&mut set);
        let broken = damage(&data, slice_size, &damaged);

        for arm in [TransformArm::Off, TransformArm::On] {
            // A plain memory access: it would take any write, so an unchanged
            // file proves the repair wrote nothing.
            let mut access = MemoryFileAccess::new();
            access.add_file(file_id, broken.clone());
            let (result, _) = repair_with_arm(arm, &set, &mut access, Some(1024 * 1024));
            match result {
                Err(Par2Error::Io(error)) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported, "{arm:?}");
                    assert!(
                        error.to_string().contains("does not read recovery data"),
                        "{arm:?}: {error}"
                    );
                }
                other => panic!("{arm:?}: expected the unsupported read, got {other:?}"),
            }
            assert_eq!(access.read_file(&file_id).unwrap(), broken, "{arm:?}");
        }
    }

    #[test]
    fn prepare_recovery_buffers_refuses_provided_recovery() {
        let slice_size = 64usize;
        let data: Vec<u8> = (0..slice_size * 4).map(|i| i as u8).collect();
        let (mut set, file_id) = setup_repairable_set(&data, slice_size as u64, 2);
        provide_recovery_slices(&mut set);
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damage(&data, slice_size, &[1]));
        let verification = verify::verify_all(&set, &access);
        let plan = plan_repair(&set, &verification).expect("a provided-only set plans");
        match prepare_recovery_buffers(&plan, &set, &RepairOptions::default()) {
            Err(Par2Error::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
            }
            other => panic!("expected the unsupported read, got {other:?}"),
        }
    }

    #[test]
    fn plan_repair_skips_recovery_blocks_with_corrupt_payloads() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..256u32).map(|i| ((i * 11 + 3) % 256) as u8).collect();
        let (mut par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 4);
        let spill_dir = spill_recovery_slices_to_disk_with_hashes(&mut par2_set);

        // Corrupt the payloads of the two lowest exponents on disk. Selection
        // prefers low exponents, so the plan must detect the damage and fall
        // back to the clean blocks.
        for exp in [0u32, 1] {
            let path = spill_dir.path().join(format!("recovery_{exp}.bin"));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[7] ^= 0xFF;
            std::fs::write(&path, &bytes).unwrap();
        }

        let mut damaged = file_data.clone();
        damaged[..64].fill(0);
        damaged[128..192].fill(0);

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 2);

        let plan = plan_repair(&par2_set, &result).unwrap();
        assert!(!plan.recovery_exponents.contains(&0));
        assert!(!plan.recovery_exponents.contains(&1));

        execute_repair(&plan, &par2_set, &mut access).unwrap();
        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data);
    }

    #[test]
    fn plan_repair_fails_when_all_recovery_payloads_are_corrupt() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..256u32).map(|i| ((i * 5 + 1) % 256) as u8).collect();
        let (mut par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);
        let spill_dir = spill_recovery_slices_to_disk_with_hashes(&mut par2_set);

        for exp in [0u32, 1] {
            let path = spill_dir.path().join(format!("recovery_{exp}.bin"));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[0] ^= 0x01;
            std::fs::write(&path, &bytes).unwrap();
        }

        let mut damaged = file_data.clone();
        damaged[..64].fill(0);

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        let err = plan_repair(&par2_set, &result).unwrap_err();
        assert!(matches!(err, Par2Error::InsufficientRecoveryData { .. }));
    }

    #[test]
    fn end_to_end_repair_single_damaged_slice() {
        // Create a file with 4 slices of 64 bytes each (256 bytes total).
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..256u32).map(|i| (i % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);

        // Set up access with damaged data (corrupt slice 2).
        let mut damaged = file_data.clone();
        for item in damaged.iter_mut().take(192).skip(128) {
            *item ^= 0xFF;
        }

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        // Verify.
        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 1);
        assert!(matches!(
            result.repairable,
            Repairability::Repairable { .. }
        ));

        // Plan repair.
        let plan = plan_repair(&par2_set, &result).unwrap();
        assert_eq!(plan.missing_slices.len(), 1);
        assert_eq!(plan.missing_slices[0], (file_id, 2));

        // Execute repair.
        execute_repair(&plan, &par2_set, &mut access).unwrap();

        // Verify the repaired data matches original.
        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data, "repaired data should match original");
    }

    #[test]
    fn end_to_end_repair_multiple_damaged_slices() {
        let slice_size = 32u64;
        let file_data: Vec<u8> = (0..128u32).map(|i| ((i * 7 + 13) % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 3);

        // Damage slices 0 and 3 (out of 4 total).
        let mut damaged = file_data.clone();
        for item in damaged.iter_mut().take(32) {
            *item = 0;
        }
        for item in damaged.iter_mut().take(128).skip(96) {
            *item = 0;
        }

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 2);

        let plan = plan_repair(&par2_set, &result).unwrap();
        assert_eq!(plan.missing_slices.len(), 2);

        execute_repair(&plan, &par2_set, &mut access).unwrap();

        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data);
    }

    #[test]
    fn end_to_end_repair_missing_file() {
        // Test repairing a completely missing file.
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..128u32).map(|i| (i % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 4);

        // File is completely missing -- create with zeros so write_file_range works.
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, vec![0u8; 128]);

        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 2); // 2 slices, both damaged

        let plan = plan_repair(&par2_set, &result).unwrap();
        assert_eq!(plan.missing_slices.len(), 2);

        execute_repair(&plan, &par2_set, &mut access).unwrap();

        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data);
    }

    #[test]
    fn plan_repair_not_needed() {
        let slice_size = 64u64;
        let file_data = vec![0xABu8; 128];
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, file_data);

        let result = verify::verify_all(&par2_set, &access);
        let err = plan_repair(&par2_set, &result).unwrap_err();
        assert!(matches!(err, Par2Error::ReedSolomonError { .. }));
    }

    #[test]
    fn plan_repair_insufficient() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..256u32).map(|i| (i % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 1);

        // Damage 2 slices but only 1 recovery block.
        let mut damaged = file_data.clone();
        for item in damaged.iter_mut().take(64) {
            *item = 0;
        }
        for item in damaged.iter_mut().take(128).skip(64) {
            *item = 0;
        }

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        let err = plan_repair(&par2_set, &result).unwrap_err();
        assert!(matches!(err, Par2Error::InsufficientRecoveryData { .. }));
    }

    #[test]
    fn plan_repair_rejects_resource_limited_verification() {
        let slice_size = 64u64;
        let file_data = vec![0xABu8; 128];
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);
        let result = VerificationResult {
            files: vec![FileVerification {
                file_id,
                filename: "testfile.dat".to_string(),
                status: FileStatus::Damaged(0),
                valid_slices: Vec::new(),
                missing_slice_count: 0,
            }],
            recovery_blocks_available: 2,
            total_missing_blocks: 0,
            repairable: Repairability::ResourceLimited {
                reason: "file testfile.dat exceeds verifier slice limits".to_string(),
            },
        };

        let err = plan_repair(&par2_set, &result).unwrap_err();
        assert!(matches!(err, Par2Error::ResourceLimitExceeded { .. }));
    }

    #[test]
    fn plan_repair_refuses_a_slice_size_no_buffer_can_hold() {
        let slice_size = 64u64;
        let file_data = vec![0xABu8; 128];
        let (mut par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 1);
        let mut damaged = file_data.clone();
        damaged[..64].fill(0);
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);
        let result = verify::verify_all(&par2_set, &access);
        assert!(matches!(
            result.repairable,
            Repairability::Repairable { .. }
        ));
        // A set built field by field skips the loader's check.
        par2_set.slice_size = !3u64;
        let err = plan_repair(&par2_set, &result).unwrap_err();
        assert!(matches!(err, Par2Error::ResourceLimitExceeded { .. }));
    }

    #[test]
    fn matrix_memory_budget_has_floor_but_still_caps() {
        // A tiny slice-buffer limit no longer starves the transient decode
        // matrix: planning small repairs succeeds even at absurd limits.
        assert!(repair_matrix_limit_reason(4, 2, Some(8)).is_none());

        // A matrix that exceeds even the budget floor is still refused...
        let missing = 20_000usize;
        let reason = repair_matrix_limit_reason(32_768, missing, Some(8)).unwrap();
        assert!(reason.contains("matrix workspace budget"));

        // ...unless the caller raises the limit explicitly.
        let needed = estimated_repair_matrix_bytes(32_768, missing);
        assert!(repair_matrix_limit_reason(32_768, missing, Some(needed)).is_none());

        // Sets beyond the PAR2 total-slice cap are reported as such.
        let reason = repair_matrix_limit_reason(40_000, 1, None).unwrap();
        assert!(reason.contains("at most"));
    }

    #[test]
    fn plan_repair_succeeds_with_tiny_configured_memory_limit() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..256u32).map(|i| (i % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 3);

        let mut damaged = file_data.clone();
        damaged[..64].fill(0);
        damaged[64..128].fill(0);

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 2);

        let plan = plan_repair_with_memory_limit(&par2_set, &result, Some(8)).unwrap();
        assert_eq!(plan.missing_slices.len(), 2);
    }

    #[test]
    fn plan_repair_rejects_sets_over_total_slice_limit() {
        let slice_size = 4u64;
        let slices_per_file = 20_000u64;
        let mut files = HashMap::new();
        let mut recovery_file_ids = Vec::new();
        let mut verifications = Vec::new();
        for index in 0..2u8 {
            let file_id = FileId::from_bytes([index + 1; 16]);
            recovery_file_ids.push(file_id);
            files.insert(
                file_id,
                crate::par2_set::FileDescription {
                    file_id,
                    hash_full: [0; 16],
                    hash_16k: [0; 16],
                    length: slice_size * slices_per_file,
                    par2_name: format!("big{index}.dat"),
                    filename: format!("big{index}.dat"),
                },
            );
            let mut valid_slices = vec![true; slices_per_file as usize];
            if index == 0 {
                valid_slices[0] = false;
            }
            verifications.push(FileVerification {
                file_id,
                filename: format!("big{index}.dat"),
                status: if index == 0 {
                    FileStatus::Damaged(1)
                } else {
                    FileStatus::Complete
                },
                missing_slice_count: u32::from(index == 0),
                valid_slices,
            });
        }

        let mut recovery_slices = std::collections::BTreeMap::new();
        recovery_slices.insert(
            0,
            RecoverySlice {
                exponent: 0,
                data: Bytes::from(vec![0u8; slice_size as usize]).into(),
            },
        );
        let par2_set = Par2FileSet {
            recovery_set_id: crate::types::RecoverySetId::from_bytes([9; 16]),
            slice_size,
            recovery_file_ids,
            non_recovery_file_ids: Vec::new(),
            files,
            slice_checksums: HashMap::new(),
            recovery_slices,
            creator: None,
            unicode_names: Default::default(),
            extension: Default::default(),
        };
        let result = VerificationResult {
            files: verifications,
            recovery_blocks_available: 1,
            total_missing_blocks: 1,
            repairable: Repairability::Repairable {
                blocks_needed: 1,
                blocks_available: 1,
            },
        };

        let err = plan_repair(&par2_set, &result).unwrap_err();
        assert!(matches!(err, Par2Error::ResourceLimitExceeded { .. }));
    }

    #[test]
    fn repair_with_partial_last_slice() {
        // File size not a multiple of slice_size.
        let slice_size = 64u64;
        // 100 bytes = 2 slices (64 + 36), last slice padded to 64 for RS.
        let file_data: Vec<u8> = (0..100u32).map(|i| ((i * 3 + 5) % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);

        // Damage the last slice.
        let mut damaged = file_data.clone();
        for item in damaged.iter_mut().take(100).skip(64) {
            *item = 0;
        }

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 1);

        let plan = plan_repair(&par2_set, &result).unwrap();
        execute_repair(&plan, &par2_set, &mut access).unwrap();

        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data);
    }

    #[test]
    fn repair_with_tiny_memory_limit_still_succeeds() {
        let slice_size = 128u64;
        let file_data: Vec<u8> = (0..384u32).map(|i| ((i * 9 + 17) % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 3);

        let mut damaged = file_data.clone();
        for item in damaged.iter_mut().take(128) {
            *item = 0;
        }
        for item in damaged.iter_mut().take(384).skip(256) {
            *item = 0;
        }

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        let plan = plan_repair(&par2_set, &result).unwrap();

        execute_repair_with_options(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(constrained_memory_limit_for_test(&plan)),
                ..RepairOptions::default()
            },
        )
        .unwrap();

        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data);
    }

    #[test]
    fn streaming_controller_rotates_two_full_groups_and_flushes_partial_group() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..25 * slice_size as u32)
            .map(|i| ((i * 29 + 7) % 251) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 4);

        let mut damaged = file_data.clone();
        for slice in [0usize, 12, 24] {
            let start = slice * slice_size as usize;
            damaged[start..start + slice_size as usize].fill(0);
        }
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let verification = verify::verify_all(&par2_set, &access);
        let plan = plan_repair(&par2_set, &verification).unwrap();
        assert_eq!(plan.input_factors().cols, 25);
        let trace = ControllerExecutionTrace::capture();
        execute_repair_streaming_with_trace(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(constrained_memory_limit_for_test(&plan)),
                ..RepairOptions::default()
            },
            constrained_memory_limit_for_test(&plan),
            trace.clone(),
        )
        .unwrap();

        assert_eq!(access.read_file(&file_id).unwrap(), file_data);
        let events = trace.events();
        let reads = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::SourceRead { .. }))
            .count();
        let queued = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::InputQueued { .. }))
            .count();
        let prepared = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::PreparationCompleted { .. }))
            .count();
        let submitted = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::ComputeSubmitted { .. }))
            .count();
        let completed = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::ComputeCompleted { .. }))
            .count();
        let lifecycle_submitted = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::BatchSubmitted { .. }))
            .count();
        let rotations = events
            .iter()
            .filter(|event| matches!(event, ControllerExecutionEvent::StagingRotated { .. }))
            .count();
        assert!(reads > 12);
        assert_eq!(reads, queued);
        assert!(prepared > 2);
        assert_eq!(prepared, submitted);
        assert_eq!(submitted, completed);
        assert_eq!(lifecycle_submitted, submitted);
        assert_eq!(rotations, lifecycle_submitted);
        assert!(
            events
                .iter()
                .all(|event| !matches!(event, ControllerExecutionEvent::Failed { .. }))
        );
        for staging_area in 0..2 {
            let prepared = events
                .iter()
                .position(|event| matches!(event, ControllerExecutionEvent::PreparationCompleted { staging_area: area, .. } if *area == staging_area));
            let submitted = events
                .iter()
                .position(|event| matches!(event, ControllerExecutionEvent::ComputeSubmitted { staging_area: area, .. } if *area == staging_area));
            if let (Some(prepared), Some(submitted)) = (prepared, submitted) {
                assert!(submitted < prepared);
            }
        }
        let first_wait = events
            .iter()
            .position(|event| matches!(event, ControllerExecutionEvent::WaitForAdd { .. }))
            .expect("two active staging areas trigger waitForAdd");
        assert!(
            events[..first_wait]
                .iter()
                .filter(|event| matches!(event, ControllerExecutionEvent::BatchSubmitted { .. }))
                .count()
                >= 2,
            "the live controller must not wait after submitting only one staging area"
        );
        assert!(events[..first_wait].iter().any(|event| matches!(
            event,
            ControllerExecutionEvent::SourceRead {
                source_index: 24,
                staging_area: 0,
            }
        )));
        let input_ended = events
            .iter()
            .position(|event| matches!(event, ControllerExecutionEvent::InputEnded { .. }))
            .expect("input lifecycle ended");
        let processing_finished = events
            .iter()
            .position(|event| matches!(event, ControllerExecutionEvent::ProcessingFinished))
            .expect("processing lifecycle finished");
        assert!(input_ended < processing_finished);
    }

    #[test]
    fn streaming_controller_read_failure_does_not_accept_partial_batch() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..25 * slice_size as u32)
            .map(|i| ((i * 17 + 5) % 251) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 4);
        let mut damaged = file_data.clone();
        for slice in [0usize, 12, 24] {
            let start = slice * slice_size as usize;
            damaged[start..start + slice_size as usize].fill(0);
        }

        let mut verification_access = MemoryFileAccess::new();
        verification_access.add_file(file_id, damaged.clone());
        let verification = verify::verify_all(&par2_set, &verification_access);
        let plan = plan_repair(&par2_set, &verification).unwrap();

        let mut inner = MemoryFileAccess::new();
        inner.add_file(file_id, damaged.clone());
        let mut access = FailingReadAccess {
            inner,
            fail_after: 1,
            reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let trace = ControllerExecutionTrace::capture();
        let error = execute_repair_streaming_with_trace(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(constrained_memory_limit_for_test(&plan)),
                ..RepairOptions::default()
            },
            constrained_memory_limit_for_test(&plan),
            trace.clone(),
        )
        .unwrap_err();

        assert!(matches!(error, Par2Error::Io(_)));
        assert_eq!(access.read_file(&file_id).unwrap(), damaged);
        assert!(trace.events().iter().any(|event| matches!(
            event,
            ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Read
            }
        )));
    }

    #[test]
    fn streaming_controller_honors_cancellation_before_mutation() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..13 * slice_size as u32)
            .map(|i| ((i * 13 + 11) % 251) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);
        let mut damaged = file_data.clone();
        damaged[..slice_size as usize].fill(0);

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged.clone());
        let verification = verify::verify_all(&par2_set, &access);
        let plan = plan_repair(&par2_set, &verification).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let error = execute_repair_with_options(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(256),
                cancel: Some(cancel),
                ..RepairOptions::default()
            },
        )
        .unwrap_err();

        assert!(matches!(error, Par2Error::Cancelled));
        assert_eq!(access.read_file(&file_id).unwrap(), damaged);
    }

    #[test]
    fn streaming_controller_reuses_seekable_source_reader() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..25 * slice_size as u32)
            .map(|i| ((i * 7 + 19) % 251) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 4);
        let mut damaged = file_data.clone();
        for slice in [0usize, 12, 24] {
            let start = slice * slice_size as usize;
            damaged[start..start + slice_size as usize].fill(0);
        }

        let mut verification_access = MemoryFileAccess::new();
        verification_access.add_file(file_id, damaged.clone());
        let verification = verify::verify_all(&par2_set, &verification_access);
        let plan = plan_repair(&par2_set, &verification).unwrap();

        let mut inner = MemoryFileAccess::new();
        inner.add_file(file_id, damaged);
        let mut access = CountingRangeAccess {
            inner,
            range_opens: std::sync::atomic::AtomicUsize::new(0),
            fallback_reads: std::sync::atomic::AtomicUsize::new(0),
        };
        execute_repair_with_options(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(constrained_memory_limit_for_test(&plan)),
                ..RepairOptions::default()
            },
        )
        .unwrap();

        assert!(
            access
                .range_opens
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        );
        assert_eq!(
            access
                .fallback_reads
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(access.read_file(&file_id).unwrap(), file_data);
    }

    #[test]
    fn streaming_controller_output_failure_is_not_accepted() {
        let slice_size = 64u64;
        let file_data: Vec<u8> = (0..13 * slice_size as u32)
            .map(|i| ((i * 31 + 3) % 251) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 2);
        let mut damaged = file_data.clone();
        damaged[..slice_size as usize].fill(0);

        let mut verification_access = MemoryFileAccess::new();
        verification_access.add_file(file_id, damaged.clone());
        let verification = verify::verify_all(&par2_set, &verification_access);
        let plan = plan_repair(&par2_set, &verification).unwrap();

        let mut inner = MemoryFileAccess::new();
        inner.add_file(file_id, damaged.clone());
        let mut access = FailingWriteAccess { inner };
        let trace = ControllerExecutionTrace::capture();
        let error = execute_repair_streaming_with_trace(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(constrained_memory_limit_for_test(&plan)),
                ..RepairOptions::default()
            },
            constrained_memory_limit_for_test(&plan),
            trace.clone(),
        )
        .unwrap_err();

        assert!(matches!(error, Par2Error::RepairWriteFailed { .. }));
        assert_eq!(access.read_file(&file_id).unwrap(), damaged);
        assert!(trace.events().iter().any(|event| matches!(
            event,
            ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Write
            }
        )));
    }

    #[test]
    fn compute_worker_failure_is_reported_before_output_transfer() {
        let factors = matrix::Matrix::identity(1);
        let memo = PreparedFactorMemo::from_matrix(&factors, false);
        let mut set = StreamBatchSet::new(2, 1, 1, 1, false, false, false);
        set.len = 1;
        set.coefficients[0] = 1;
        let layout = ControllerLayout {
            aligned_len: 4,
            chunk_len: 4,
            num_chunks: 1,
            assignments: vec![crate::cpu_repair_controller::WorkAssignment {
                worker: 0,
                byte_start: 0,
                byte_len: 4,
                output_start: 0,
                output_len: 1,
            }],
            worker_count: 1,
            stride: 2,
        };
        let mut output = vec![0x5au8; 4];
        let trace = ControllerExecutionTrace::capture();
        let context = Arc::new(CpuComputeContext {
            output_base: output.as_mut_ptr() as usize,
            output_count: 1,
            set,
            memo: &memo,
            #[cfg(target_arch = "x86_64")]
            jit_memo: None,
            #[cfg(target_arch = "x86_64")]
            jit_batch: None,
            layout: Arc::new(layout),
            method: CpuKernelKind::Plain.method(),
            trace: trace.clone(),
            folded_coefficients: FoldedBatchCoefficients::None,
            add: false,
        });

        std::thread::scope(|scope| {
            let (job_tx, job_rx) = std::sync::mpsc::sync_channel(1);
            let (completion_tx, completion_rx) = std::sync::mpsc::sync_channel(1);
            let worker = scope.spawn(move || run_compute_worker(0, job_rx, completion_tx));
            job_tx
                .send(CpuComputeJob {
                    id: 7,
                    context: Arc::clone(&context),
                })
                .unwrap();
            drop(job_tx);
            let completion = completion_rx.recv().unwrap();
            assert_eq!(completion.id, 7);
            assert!(completion.failure.is_some());
            worker.join().unwrap();
        });
        assert_eq!(output, vec![0x5a; 4]);
        assert!(trace.events().iter().any(|event| matches!(
            event,
            ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Compute
            }
        )));
    }

    #[test]
    fn folded_coefficient_one_add_preserves_split_blocks() {
        let mut destination = vec![0x11; crate::gf_simd::SPLIT_BLOCK_BYTES * 2];
        let mut staging = vec![0u8; destination.len() * crate::gf_simd::FOLDED_GROUP];
        for (index, byte) in staging.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let expected = destination
            .iter()
            .enumerate()
            .map(|(index, byte)| {
                (0..crate::gf_simd::FOLDED_GROUP).fold(*byte, |value, lane| {
                    value
                        ^ staging[index / crate::gf_simd::SPLIT_BLOCK_BYTES
                            * crate::gf_simd::FOLDED_GROUP
                            * crate::gf_simd::SPLIT_BLOCK_BYTES
                            + (index % crate::gf_simd::SPLIT_BLOCK_BYTES)
                            + lane * crate::gf_simd::SPLIT_BLOCK_BYTES]
                })
            })
            .collect::<Vec<_>>();
        xor_folded_group_into(&mut destination, &staging, crate::gf_simd::FOLDED_GROUP);
        assert_eq!(destination, expected);
    }

    #[test]
    fn compute_wait_drains_workers_before_returning_cancelled() {
        let (completion_tx, completion_rx) = std::sync::mpsc::sync_channel(2);
        for worker in 0..2 {
            completion_tx
                .send(CpuComputeCompletion {
                    id: 17,
                    worker,
                    elapsed: Duration::ZERO,
                    failure: None,
                })
                .unwrap();
        }
        let cancel = CancellationToken::new();
        cancel.cancel();
        let factors = matrix::Matrix::identity(1);
        let memo = PreparedFactorMemo::from_matrix(&factors, false);
        let context = Arc::new(CpuComputeContext {
            output_base: std::ptr::NonNull::<u8>::dangling().as_ptr() as usize,
            output_count: 0,
            set: StreamBatchSet::new(2, 1, 1, 1, false, false, false),
            memo: &memo,
            #[cfg(target_arch = "x86_64")]
            jit_memo: None,
            #[cfg(target_arch = "x86_64")]
            jit_batch: None,
            layout: Arc::new(ControllerLayout {
                aligned_len: 2,
                chunk_len: 2,
                num_chunks: 1,
                assignments: Vec::new(),
                worker_count: 1,
                stride: 2,
            }),
            method: CpuKernelKind::Plain.method(),
            trace: ControllerExecutionTrace::default(),
            folded_coefficients: FoldedBatchCoefficients::None,
            add: false,
        });
        let mut pool = CpuComputePool {
            completion_rx,
            deferred: HashMap::new(),
            _lifetime: std::marker::PhantomData,
        };
        let error = match pool.wait(
            CpuComputeTicket {
                id: 17,
                expected: 2,
                submission_failure: None,
                context,
            },
            Some(&cancel),
            &CpuControllerTimings::default(),
        ) {
            Ok(_) => panic!("cancelled compute wait unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(matches!(error, Par2Error::Cancelled));
    }

    #[test]
    fn preparation_failure_closes_batch_without_output() {
        let set = StreamBatchSet::new(64, 12, 12, 1, false, false, false);
        let trace = ControllerExecutionTrace::capture();
        let worker_trace = trace.clone();
        let factors = matrix::Matrix::identity(1);
        let memo = PreparedFactorMemo::from_matrix(&factors, false);
        let timings = CpuControllerTimings::default();
        std::thread::scope(|scope| {
            let (command_tx, command_rx) = std::sync::mpsc::sync_channel(2);
            let (complete_tx, complete_rx) = std::sync::mpsc::sync_channel(2);
            let (prepared_tx, prepared_rx) = std::sync::mpsc::sync_channel(1);
            let (submitted_tx, submitted_rx) = std::sync::mpsc::sync_channel(1);
            let (finished_tx, _finished_rx) = std::sync::mpsc::sync_channel(1);
            let compute_submitter = CpuComputeSubmitter {
                senders: Vec::new(),
                next_id: 0,
            };
            let worker_memo = &memo;
            let worker_timings = &timings;
            let worker = scope.spawn(move || {
                run_preparation_worker(
                    command_rx,
                    complete_tx,
                    prepared_tx,
                    submitted_tx,
                    finished_tx,
                    CpuKernelKind::Plain,
                    CpuKernelKind::Plain.method(),
                    std::ptr::NonNull::<u8>::dangling().as_ptr() as usize,
                    1,
                    worker_memo,
                    #[cfg(target_arch = "x86_64")]
                    None,
                    worker_timings,
                    compute_submitter,
                    worker_trace,
                );
            });
            command_tx
                .send(PreparationMessage::Begin(PrepareBatch {
                    set,
                    aligned_len: 64,
                    chunk_len: 64,
                    layout: None,
                }))
                .unwrap();
            command_tx
                .send(PreparationMessage::Input {
                    lane: 0,
                    coefficients: Vec::new(),
                    buffer: TransferBuffer {
                        slot: 0,
                        bytes: vec![0u8; 64],
                    },
                    submitted: Some(InputBatch {
                        staging_area: 0,
                        input_start: 0,
                        input_len: 1,
                        add: false,
                        reason: crate::cpu_repair_controller::BatchSubmitReason::GroupFull,
                    }),
                })
                .unwrap();
            drop(command_tx);
            assert!(worker.join().is_ok());
            assert!(complete_rx.recv().is_err());
            assert!(prepared_rx.recv().is_err());
            assert!(submitted_rx.recv().is_err());
        });
        assert!(trace.events().iter().any(|event| matches!(
            event,
            ControllerExecutionEvent::Failed {
                phase: ControllerFailurePhase::Prepare
            }
        )));
    }

    #[test]
    fn controller_transfer_buffers_are_a_fixed_two_slot_protocol() {
        let (command_tx, _command_rx) = std::sync::mpsc::sync_channel(1);
        let (complete_tx, complete_rx) = std::sync::mpsc::sync_channel(2);
        let (_prepared_tx, prepared_rx) = std::sync::mpsc::sync_channel(1);
        let (_submitted_tx, submitted_rx) = std::sync::mpsc::sync_channel(1);
        let (_finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
        let mut preparer = CpuInputPreparer {
            command_tx,
            complete_rx,
            prepared_rx,
            submitted_rx,
            finished_rx,
            transfer_buffers: std::array::from_fn(|_| None),
            transfer_buffer_len: 8,
            // Present only on wasm (see the field's doc); `None` is the
            // can-spawn shape, and this test exercises the transfer-buffer
            // protocol alone, which needs no inline workers.
            #[cfg(target_family = "wasm")]
            inline: None,
        };

        complete_tx
            .send(TransferBuffer {
                slot: 0,
                bytes: vec![0; 8],
            })
            .unwrap();
        complete_tx
            .send(TransferBuffer {
                slot: 1,
                bytes: vec![0; 8],
            })
            .unwrap();
        preparer.restore_transfer_buffers(None).unwrap();

        let first = preparer.take_transfer_buffer(None).unwrap();
        let second = preparer.take_transfer_buffer(None).unwrap();
        assert_eq!((first.slot, second.slot), (0, 1));
        assert!(preparer.transfer_buffers.iter().all(Option::is_none));

        preparer.return_transfer_buffer(first).unwrap();
        let duplicate = TransferBuffer {
            slot: 0,
            bytes: vec![0; 8],
        };
        assert!(preparer.return_transfer_buffer(duplicate).is_err());
        assert!(
            preparer
                .return_transfer_buffer(TransferBuffer {
                    slot: 2,
                    bytes: vec![0; 8],
                })
                .is_err()
        );
        assert!(
            preparer
                .return_transfer_buffer(TransferBuffer {
                    slot: 1,
                    bytes: vec![0; 7],
                })
                .is_err()
        );

        preparer.return_transfer_buffer(second).unwrap();
        assert!(preparer.transfer_buffers.iter().all(Option::is_some));
    }

    #[test]
    fn controller_output_area_is_aligned_and_stable() {
        let mut area = AlignedOutputArea::new(3, 65_537);
        let first = area.base();
        let second = area.base();
        assert_eq!(first, second);
        assert_eq!(first % 64, 0);
        assert!(area.cells.len() * std::mem::size_of::<StagingCell>() >= 3 * 65_537);
    }

    #[test]
    fn packed_checksum_is_linear_and_rejects_mutation() {
        const DATA_LEN: usize = 96;
        const BLOCK_LEN: usize = 32;
        let mut left = vec![0u8; DATA_LEN + BLOCK_LEN];
        let mut right = vec![0u8; DATA_LEN + BLOCK_LEN];
        for (index, byte) in left[..DATA_LEN].iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(17).wrapping_add(3);
        }
        for (index, byte) in right[..DATA_LEN].iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(29).wrapping_add(11);
        }
        write_packed_checksum(&mut left, DATA_LEN, BLOCK_LEN, BLOCK_LEN);
        write_packed_checksum(&mut right, DATA_LEN, BLOCK_LEN, BLOCK_LEN);

        let mut combined: Vec<u8> = left
            .iter()
            .zip(&right)
            .map(|(left, right)| left ^ right)
            .collect();
        assert!(packed_checksum_matches(
            &combined,
            BLOCK_LEN * 3,
            BLOCK_LEN,
            BLOCK_LEN
        ));

        combined[41] ^= 0x80;
        assert!(!packed_checksum_matches(
            &combined,
            BLOCK_LEN * 3,
            BLOCK_LEN,
            BLOCK_LEN
        ));
    }

    /// The packed checksum feeds verification, so the accelerated kernel must
    /// be byte-identical to the lane-strided form it replaced — not merely
    /// "also a valid checksum". This holds the current implementation against
    /// a literal transcription of the original algorithm across every width
    /// and block shape the method contracts produce.
    #[test]
    fn packed_checksum_matches_original_scalar_algorithm() {
        /// Verbatim the pre-optimization kernel.
        fn reference(checksum: &mut [u8], block: &[u8]) {
            let width = checksum.len();
            for lane in (0..width).step_by(2) {
                let mut folded = 0u16;
                for region in block.chunks_exact(width) {
                    folded ^= u16::from_le_bytes([region[lane], region[lane + 1]]);
                }
                let previous = u16::from_le_bytes([checksum[lane], checksum[lane + 1]]);
                checksum[lane..lane + 2]
                    .copy_from_slice(&(gf16_mul2(previous) ^ folded).to_le_bytes());
            }
        }

        // (checksum_width, block_len) pairs: Plain (2,2), Folded (32,32),
        // NeonPacked (16,32) — the aarch64 production shape, and ParPar's own
        // `sizeof(uint8x16_t)` over `sizeof(uint8x16x2_t)` — XOR-JIT AVX2
        // (2,32) and AVX-512 (4,64), plus widths that exercise the 8-byte word
        // loop's tail.
        let shapes = [
            (2usize, 2usize),
            (2, 32),
            (4, 64),
            (6, 12),
            (16, 32),
            (16, 128),
            (32, 32),
            (32, 96),
            (64, 64),
            (64, 256),
        ];
        // The NEON port must clear the same bar. Counted so a port that
        // silently declined every shape cannot pass vacuously.
        #[cfg(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        ))]
        let mut neon_shapes_covered = 0usize;

        for (width, block_len) in shapes {
            for blocks in [1usize, 2, 7] {
                let data_len = block_len * blocks;
                let data: Vec<u8> = (0..data_len)
                    .map(|i| ((i * 37 + width * 5 + 1) % 256) as u8)
                    .collect();

                let mut got = vec![0u8; width];
                let mut want = vec![0u8; width];
                for block in data.chunks_exact(block_len) {
                    update_packed_checksum(&mut got, block);
                    reference(&mut want, block);
                }
                assert_eq!(
                    got, want,
                    "checksum differs width={width} block_len={block_len} blocks={blocks}"
                );
                assert_eq!(
                    &fold_packed_checksum(&data, block_len, width)[..width],
                    want,
                    "whole checksum differs width={width} block_len={block_len} blocks={blocks}"
                );

                #[cfg(any(
                    target_arch = "aarch64",
                    all(target_arch = "arm", target_endian = "little")
                ))]
                if neon_checksum_runs() {
                    // Block-at-a-time, matching `gf16_checksum_block_neon`'s
                    // own load/mul2/xor/store contract.
                    let mut neon = vec![0u8; width];
                    let mut neon_ran = true;
                    for block in data.chunks_exact(block_len) {
                        neon_ran &= parpar_neon_checksum::update_block(&mut neon, block);
                    }
                    // Whole-sweep form, with the accumulator held in registers
                    // across blocks — the shape production actually calls.
                    let swept = parpar_neon_checksum::fold(&data, block_len, width);

                    if width % 16 == 0 {
                        assert!(
                            neon_ran && swept.is_some(),
                            "NEON port declined a 16-byte-multiple shape \
                             width={width} block_len={block_len}"
                        );
                        assert_eq!(
                            neon, want,
                            "NEON per-block differs width={width} \
                             block_len={block_len} blocks={blocks}"
                        );
                        assert_eq!(
                            &swept.expect("swept")[..width],
                            &want[..],
                            "NEON sweep differs width={width} \
                             block_len={block_len} blocks={blocks}"
                        );
                        neon_shapes_covered += 1;
                    } else {
                        // Sub-vector widths have no oracle NEON form; the port
                        // must decline rather than invent one.
                        assert!(
                            !neon_ran && swept.is_none(),
                            "NEON port accepted a shape ParPar has no form for: \
                             width={width} block_len={block_len}"
                        );
                    }
                }
            }
        }

        #[cfg(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        ))]
        if neon_checksum_runs() {
            assert_eq!(
                neon_shapes_covered, 18,
                "NEON coverage went vacuous: expected all six 16-byte-multiple \
                 shapes across three block counts"
            );
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        )))]
        eprintln!("SKIP: NEON checksum arm not covered — target is not aarch64 or arm");
    }

    /// Whether the NEON checksum routines can run on this CPU, whatever the
    /// selection.
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    fn neon_checksum_runs() -> bool {
        #[cfg(target_arch = "arm")]
        {
            parpar_neon_checksum::hardware_neon()
        }
        #[cfg(target_arch = "aarch64")]
        {
            true
        }
    }

    /// The NEON `mul2` idiom is a different construction from the scalar one
    /// (arithmetic-shift mask instead of a branch), so it is pinned over the
    /// whole 16-bit domain, including the 0x8000 reduction boundary.
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    #[test]
    fn parpar_neon_vec_mul2_matches_scalar_exhaustively() {
        if !neon_checksum_runs() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        // Drive it through the public block form: a width-16 accumulator XORed
        // with a zero block is exactly one `gf16_vec_mul2_neon` application.
        let zero_block = [0u8; 16];
        for base in (0..=0xFFFFu32).step_by(8) {
            let lanes: [u16; 8] = std::array::from_fn(|i| (base + i as u32) as u16);
            let mut checksum = [0u8; 16];
            for (i, lane) in lanes.iter().enumerate() {
                checksum[i * 2..i * 2 + 2].copy_from_slice(&lane.to_le_bytes());
            }
            assert!(parpar_neon_checksum::update_block(
                &mut checksum,
                &zero_block
            ));
            for (i, lane) in lanes.iter().enumerate() {
                assert_eq!(
                    &checksum[i * 2..i * 2 + 2],
                    &gf16_mul2(*lane).to_le_bytes(),
                    "lane {lane:#06x} differs"
                );
            }
        }
    }

    /// NEON checksum sweep against the portable one on 32-bit ARM, 1 MiB at
    /// each width, one thread. Run in release with `--ignored --nocapture`.
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    #[test]
    #[ignore = "throughput measurement"]
    fn arm_checksum_throughput_vs_portable() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};
        let thread_cpu = || {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid, writable timespec for the call.
            let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
            assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID)");
            Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
        };
        let data: Vec<u8> = (0..1usize << 20).map(|i| (i * 131 + 7) as u8).collect();
        for (width, block_len) in [(16usize, 32usize), (32, 32), (64, 256)] {
            // NEON is side 0, portable side 1.
            let call = |neon: bool| {
                if neon {
                    black_box(parpar_neon_checksum::fold(
                        black_box(&data),
                        block_len,
                        width,
                    ));
                } else {
                    let mut acc = [0u8; 64];
                    for block in black_box(&data).chunks_exact(block_len) {
                        update_packed_checksum(&mut acc[..width], block);
                    }
                    black_box(acc);
                }
            };
            let calls = [true, false].map(|neon| {
                let mut calls = 1usize;
                loop {
                    let start = thread_cpu();
                    for _ in 0..calls {
                        call(neon);
                    }
                    if thread_cpu() - start >= Duration::from_millis(50) {
                        break calls;
                    }
                    calls *= 2;
                }
            });
            let mut best = [Duration::MAX; 2];
            let mut share = 1.0f64;
            for _ in 0..6 {
                for (side, neon) in [true, false].into_iter().enumerate() {
                    let wall = Instant::now();
                    let start = thread_cpu();
                    for _ in 0..calls[side] {
                        call(neon);
                    }
                    let cpu = thread_cpu() - start;
                    share = share.min(cpu.as_secs_f64() / wall.elapsed().as_secs_f64());
                    best[side] = best[side].min(cpu);
                }
            }
            let rate = |side: usize| {
                data.len() as f64 * calls[side] as f64 / best[side].as_secs_f64() / 1e6
            };
            eprintln!(
                "arm par2 checksum w{width} block {block_len:<3}            neon {:>9.1} MB/s  scalar {:>8.1} MB/s  x{:>5.2}  cpu/wall {:.0}%",
                rate(0),
                rate(1),
                rate(0) / rate(1),
                share * 100.0
            );
        }
    }

    /// The whole-sweep NEON arm must agree byte-for-byte with the portable arm
    /// it displaces, over every plane count (1-4) and a zero-block edge case.
    /// Both arms are called directly, so this holds regardless of which one the
    /// `RARPAR_PAR2_CKSUM_NEON` gate happens to select.
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    #[test]
    fn parpar_neon_fold_agrees_with_portable_arm() {
        if !neon_checksum_runs() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        // `(16, 32)` is the aarch64 production shape — `NeonPacked`, and
        // ParPar's own `sizeof(uint8x16_t)` checksum over a
        // `sizeof(uint8x16x2_t)` block.
        for (width, block_len) in [
            (16usize, 16usize),
            (16, 32),
            (16, 128),
            (32, 32),
            (32, 96),
            (48, 96),
            (64, 256),
        ] {
            for blocks in [0usize, 1, 3, 9] {
                let data: Vec<u8> = (0..block_len * blocks)
                    .map(|i| ((i * 131 + width * 7 + 5) % 256) as u8)
                    .collect();
                let neon = parpar_neon_checksum::fold(&data, block_len, width)
                    .expect("NEON arm handles 16-byte-multiple widths");
                let mut portable = [0u8; 64];
                for block in data.chunks_exact(block_len) {
                    update_packed_checksum(&mut portable[..width], block);
                }
                assert_eq!(
                    &neon[..width],
                    &portable[..width],
                    "width={width} block_len={block_len} blocks={blocks}"
                );
            }
        }
    }

    /// The aarch64 staging contract is ParPar's, and it is what production
    /// selects. Both halves are pinned: a regression in the numbers *or* a
    /// silent return to `Plain` would put `parpar_neon_checksum` back to being
    /// dead code, which is the failure this whole arm exists to prevent.
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little")
    ))]
    #[test]
    fn neon_packed_is_the_oracle_contract_and_reaches_the_checksum_port() {
        if !neon_checksum_runs() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let method = CpuKernelKind::NeonPacked.method();
        // `GF_PREPARE_PACKED_FUNCS(gf16_clmul, _neon, sizeof(uint8x16x2_t),
        // gf16_prepare_block_neon, …, sizeof(uint8x16_t))` —
        // parpar/gf16/gf16_clmul_neon.c:27.
        assert_eq!(method.stride, 32, "oracle blockLen is sizeof(uint8x16x2_t)");
        assert_eq!(
            method.checksum_width, 16,
            "oracle checksum width is sizeof(uint8x16_t)"
        );
        assert_eq!(
            method.checksum_width / 16,
            1,
            "PLANES == 1 is gf16_checksum_block_neon verbatim, not a widened form"
        );

        // Identity staging: the batch shape stays exactly `Plain`'s, because
        // the oracle's prepare is a plain copy. Only the granularity moves.
        let plain = CpuKernelKind::Plain.method();
        assert_eq!(method.ideal_input_multiple, plain.ideal_input_multiple);
        assert_eq!(method.staging_multiple, plain.staging_multiple);
        assert_eq!(method.alignment, plain.alignment);
        assert_eq!(method.ideal_chunk_size, plain.ideal_chunk_size);

        // The contract must land on a shape the NEON checksum port accepts —
        // this is the reachability that `Plain` never had.
        assert!(
            parpar_neon_checksum::fold(&[0u8; 128], method.stride, method.checksum_width).is_some(),
            "NeonPacked must reach the NEON checksum port"
        );
        assert!(
            parpar_neon_checksum::fold(&[0u8; 128], plain.stride, plain.checksum_width).is_none(),
            "Plain's 2-byte contract has no oracle NEON form — that was the gap"
        );

        // And it must be the default selection where the NEON tier runs; a
        // 32-bit ARM core without it (or pinned off) keeps `Plain`.
        #[cfg(target_arch = "aarch64")]
        let neon_tier = true;
        #[cfg(target_arch = "arm")]
        let neon_tier = arm_neon();
        if std::env::var_os("RARPAR_PAR2_NEON_PACKED").is_none() {
            assert_eq!(
                neon_packed_enabled(),
                neon_tier,
                "NeonPacked must be default-on when the pin is unset and NEON runs"
            );
        }
    }

    #[test]
    fn folded_repair_widens_its_batch_only_for_a_large_tile_set() {
        let narrow = CpuKernelKind::Folded.method_for_outputs(64);
        assert_eq!(narrow, CpuKernelKind::Folded.method());
        assert_eq!(narrow.input_grouping(), 12);
        assert_eq!(narrow.ideal_chunk_size, 8192);
        let wide = CpuKernelKind::Folded.method_for_outputs(65);
        assert_eq!(wide.input_grouping(), 36);
        assert_eq!(wide.ideal_chunk_size, 16384);
        assert_eq!(wide.staging_width(), 36);
        assert_eq!(
            CpuKernelKind::Plain.method_for_outputs(512),
            CpuKernelKind::Plain.method()
        );
    }

    #[test]
    fn established_cpu_chunk_preferences_are_unchanged() {
        assert_eq!(CpuKernelKind::Plain.method().ideal_chunk_size, 32768);
        assert_eq!(CpuKernelKind::Folded.method().ideal_chunk_size, 8192);
        #[cfg(any(
            target_arch = "aarch64",
            all(target_arch = "arm", target_endian = "little")
        ))]
        assert_eq!(CpuKernelKind::NeonPacked.method().ideal_chunk_size, 32768);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            CpuKernelKind::XorJit(reedsolomon_rs::xor_jit::JitWidth::Avx2)
                .method()
                .ideal_chunk_size,
            xorjit_ideal_chunk_bytes()
        );
        #[cfg(target_arch = "x86_64")]
        {
            let sse2 = CpuKernelKind::XorJit(reedsolomon_rs::xor_jit::JitWidth::Sse2).method();
            assert_eq!(sse2.ideal_chunk_size, 64 * 1024);
            assert_eq!((sse2.alignment, sse2.stride), (16, 256));
        }
    }

    /// Repair on the SSE2 XOR-JIT width selects it, runs it, and restores
    /// the original bytes. Hosts without AVX2 or GFNI select
    /// the width on their own; elsewhere the test pins it.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sse2_xorjit_repair_is_selected_and_matches_the_non_jit_kernel() {
        use reedsolomon_rs::xor_jit::JitWidth;
        if !reedsolomon_rs::xor_jit::strict_wx_available() {
            return;
        }
        let slice_size = 192 * 1024u64;
        let slices = 20u32;
        let file_data: Vec<u8> = (0..slice_size as u32 * slices)
            .map(|i| (i.wrapping_mul(2_246_822_519) >> 11) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 7);
        let mut damaged = file_data.clone();
        for slice in [1usize, 2, 9, 13, 19] {
            let start = slice * slice_size as usize;
            damaged[start..start + slice_size as usize].fill(0x77);
        }
        let repair_with = |pinned: Option<JitWidth>| {
            let mut access = MemoryFileAccess::new();
            access.add_file(file_id, damaged.clone());
            let result = verify::verify_all(&par2_set, &access);
            let plan = plan_repair(&par2_set, &result).unwrap();
            assert_eq!(plan.missing_slices.len(), 5);
            XORJIT_WIDTH_OVERRIDE.with(|cell| cell.set(pinned));
            XORJIT_SELECTED_KERNEL.with(|cell| cell.set(None));
            let outcome = execute_repair(&plan, &par2_set, &mut access);
            XORJIT_WIDTH_OVERRIDE.with(|cell| cell.set(None));
            outcome.unwrap();
            let kernel = XORJIT_SELECTED_KERNEL.with(std::cell::Cell::get);
            (kernel, access.read_file(&file_id).unwrap())
        };
        let (kernel, repaired) = repair_with(Some(JitWidth::Sse2));
        assert_eq!(kernel, Some(CpuKernelKind::XorJit(JitWidth::Sse2)));
        assert!(
            repaired == file_data,
            "SSE2 XOR-JIT repair changed the bytes"
        );
        if JitWidth::detect().is_none() && JitWidth::detect_sse2().is_some() {
            let (kernel, repaired) = repair_with(None);
            assert_eq!(kernel, Some(CpuKernelKind::XorJit(JitWidth::Sse2)));
            assert!(repaired == file_data);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_tile_keeps_the_l3_working_set_at_a_sixteenth() {
        // Ryzen 5 3600: 16 MiB per core complex, six logical processors.
        assert_eq!(xorjit_tile_for_l3(16 << 20, 6, 12), 14_563);
        // Ryzen 9 7950X: 32 MiB per complex, sixteen logical processors.
        assert_eq!(xorjit_tile_for_l3(32 << 20, 16, 12), 10_922);
        // A cache this large never raises the tile past ParPar's.
        assert_eq!(
            xorjit_tile_for_l3(1 << 30, 2, 12),
            XORJIT_AVX2_IDEAL_CHUNK_BYTES
        );
        assert_eq!(xorjit_tile_for_l3(0, 0, 0), 1);
        for (l3, sharing) in [(16usize << 20, 6usize), (32 << 20, 16), (8 << 20, 8)] {
            let tile = xorjit_tile_for_l3(l3, sharing, 12);
            assert!(XORJIT_L3_HEADROOM * sharing * 12 * tile <= l3);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_tile_comes_from_the_host_l3_or_the_fallback() {
        let tile = xorjit_ideal_chunk_bytes();
        match amd_l3_topology() {
            Some((l3, sharing)) => {
                assert!(l3 > 0 && sharing > 0);
                assert_eq!(tile, xorjit_tile_for_l3(l3, sharing, 12));
            }
            None => assert_eq!(tile, XORJIT_FALLBACK_CHUNK_BYTES),
        }
        assert!(tile <= XORJIT_AVX2_IDEAL_CHUNK_BYTES);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_workers_leave_two_processors_to_the_controller() {
        assert_eq!(xorjit_compute_workers(11, 12), 10);
        assert_eq!(xorjit_compute_workers(12, 12), 10);
        assert_eq!(xorjit_compute_workers(4, 16), 4);
        assert_eq!(xorjit_compute_workers(8, 2), 1);
        assert_eq!(xorjit_compute_workers(1, 1), 1);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_repair_is_identical_at_parpar_and_cache_tiles() {
        let slice_size = 256 * 1024u64;
        let slices = 24u32;
        let file_data: Vec<u8> = (0..slice_size as u32 * slices)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 8);
        let mut damaged = file_data.clone();
        for slice in [0usize, 5, 6, 11, 17, 23] {
            let start = slice * slice_size as usize;
            damaged[start..start + slice_size as usize].fill(0);
        }
        let mut repaired = Vec::new();
        for tile in [XORJIT_AVX2_IDEAL_CHUNK_BYTES, 14_563, 4096] {
            let mut access = MemoryFileAccess::new();
            access.add_file(file_id, damaged.clone());
            let result = verify::verify_all(&par2_set, &access);
            let plan = plan_repair(&par2_set, &result).unwrap();
            assert_eq!(plan.missing_slices.len(), 6);
            XORJIT_TILE_OVERRIDE.with(|cell| cell.set(Some(tile)));
            let outcome = execute_repair(&plan, &par2_set, &mut access);
            XORJIT_TILE_OVERRIDE.with(|cell| cell.set(None));
            outcome.unwrap();
            repaired.push(access.read_file(&file_id).unwrap());
        }
        for bytes in &repaired {
            assert!(bytes == &file_data, "a tile changed the repaired bytes");
        }
    }

    /// The four-lane multiply-by-two must agree with the scalar one on every
    /// 16-bit value, including the 0x8000 reduction boundary.
    #[test]
    fn gf16_mul2_x4_matches_scalar_exhaustively() {
        for base in (0..=0xFFFFu32).step_by(4) {
            let lanes: [u16; 4] = [
                base as u16,
                (base + 1) as u16,
                (base + 2) as u16,
                (base + 3) as u16,
            ];
            let mut packed = [0u8; 8];
            for (i, lane) in lanes.iter().enumerate() {
                packed[i * 2..i * 2 + 2].copy_from_slice(&lane.to_le_bytes());
            }
            let got = gf16_mul2_x4(u64::from_le_bytes(packed)).to_le_bytes();
            for (i, lane) in lanes.iter().enumerate() {
                let want = gf16_mul2(*lane).to_le_bytes();
                assert_eq!(&got[i * 2..i * 2 + 2], &want, "lane {lane:#06x} differs");
            }
        }
    }

    #[test]
    fn repair_with_file_backed_recovery_streaming_succeeds() {
        let slice_size = 128u64;
        let file_data: Vec<u8> = (0..384u32).map(|i| ((i * 9 + 17) % 256) as u8).collect();
        let (mut par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 3);
        let _spill_dir = spill_recovery_slices_to_disk(&mut par2_set);

        let mut damaged = file_data.clone();
        for item in damaged.iter_mut().take(128) {
            *item = 0;
        }
        for item in damaged.iter_mut().take(384).skip(256) {
            *item = 0;
        }

        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        let plan = plan_repair(&par2_set, &result).unwrap();

        execute_repair_with_options(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions {
                memory_limit: Some(constrained_memory_limit_for_test(&plan)),
                ..RepairOptions::default()
            },
        )
        .unwrap();

        let repaired = access.read_file(&file_id).unwrap();
        assert_eq!(repaired, file_data);
    }

    fn synthetic_plan(missing_slices: usize, slice_size: u64) -> RepairPlan {
        RepairPlan {
            missing_slices: (0..missing_slices)
                .map(|i| (FileId::from_bytes([i as u8; 16]), i as u32))
                .collect(),
            missing_global_indices: (0..missing_slices).collect(),
            available_input_global_indices: Vec::new(),
            recovery_exponents: (0..missing_slices as u32).collect(),
            decode_matrix: matrix::Matrix {
                rows: missing_slices,
                cols: missing_slices,
                data: vec![1; missing_slices.saturating_mul(missing_slices)],
            },
            input_factors: std::sync::OnceLock::from(matrix::Matrix {
                rows: missing_slices,
                cols: missing_slices,
                data: vec![1; missing_slices.saturating_mul(missing_slices)],
            }),
            slice_size,
            constants: vec![1; missing_slices],
            total_input_slices: missing_slices,
            global_to_file: (0..missing_slices)
                .map(|i| (FileId::from_bytes([i as u8; 16]), i as u32))
                .collect(),
        }
    }

    fn minimum_controller_bytes_for_test(plan: &RepairPlan, kernel: CpuKernelKind) -> usize {
        let method = kernel.method();
        cpu_controller_plan(
            2,
            plan.missing_slices.len(),
            rayon::current_num_threads().max(1),
            method,
            method.staging_width(),
        )
        .buffer_accounting()
        .total_bytes
    }

    fn constrained_memory_limit_for_test(plan: &RepairPlan) -> usize {
        let required = minimum_controller_bytes_for_test(plan, CpuKernelKind::Plain).max(
            minimum_controller_bytes_for_test(plan, CpuKernelKind::Folded),
        );
        #[cfg(target_arch = "x86_64")]
        let mut required = required;
        #[cfg(target_arch = "x86_64")]
        if let Some(width) = repair_jit_width() {
            let kernel = CpuKernelKind::XorJit(width);
            let controller_bytes = minimum_controller_bytes_for_test(plan, kernel);
            let memo = JitMemo::new(
                width,
                kernel.method(),
                plan.missing_slices.len(),
                &plan.input_factors().data,
                0,
                usize::MAX,
            )
            .expect("detected XOR-JIT method has bounded controller accounting");
            required = required.max(controller_bytes.saturating_add(memo.reserved_bytes()));
        }
        required
    }

    #[test]
    fn controller_budget_below_physical_minimum_is_rejected_without_mutation() {
        let plan = synthetic_plan(1, 64);
        let kernel = CpuKernelKind::Plain;
        let method = kernel.method();
        let minimum = minimum_controller_bytes_for_test(&plan, kernel);
        assert!(minimum > 0);
        let error = controller_execution_parameters(
            &plan,
            &RepairOptions {
                memory_limit: Some(minimum - 1),
                ..RepairOptions::default()
            },
            method,
            method.staging_width(),
            0,
            rayon::current_num_threads().max(1),
        )
        .unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    #[test]
    fn controller_parameters_shrink_chunks_to_a_tight_budget() {
        let plan = synthetic_plan(450, 1024 * 1024);
        let kernel = CpuKernelKind::Plain;
        let method = kernel.method();
        let (chunk_words, budget, _) = controller_execution_parameters(
            &plan,
            &RepairOptions {
                memory_limit: Some(50 * 1024 * 1024),
                ..RepairOptions::default()
            },
            method,
            method.staging_width(),
            0,
            4,
        )
        .unwrap();
        assert_eq!(budget, 50 * 1024 * 1024);
        assert!(chunk_words < plan.slice_size as usize / 2);
    }

    #[test]
    fn cpu_controller_keeps_kernel_grouping_for_small_source_sets() {
        let method = CpuKernelKind::Plain.method();
        let expected_grouping = method.input_grouping();
        for sources in [1, 2, 3, 4, 5, 23, 24] {
            let controller = cpu_controller_plan(4096, 2, 4, method, expected_grouping);
            assert_eq!(controller.input_grouping(), expected_grouping);
            assert_eq!(
                crate::cpu_repair_controller::ControllerLifecycle::simulate(
                    sources,
                    controller.input_grouping(),
                )
                .batches
                .iter()
                .map(|batch| batch.input_len)
                .sum::<usize>(),
                sources
            );
            let set = StreamBatchSet::new(
                controller.layout().aligned_len,
                controller.input_grouping(),
                controller.input_grouping(),
                2,
                false,
                false,
                false,
            );
            assert_eq!(set.bufs.len(), expected_grouping);
        }
    }

    #[test]
    fn gpu_staging_keeps_plain_sources_for_packed_cpu_fallback() {
        let set = StreamBatchSet::new(256, 6, 6, 2, false, true, true);
        assert_eq!(set.bufs.len(), 6);
        assert!(!set.packed.is_empty());
    }

    fn controller_bytes_for_test(
        chunk_words: usize,
        output_count: usize,
        workers: usize,
        method: CpuMethodContract,
    ) -> usize {
        cpu_controller_plan(
            chunk_words.saturating_mul(2),
            output_count,
            workers,
            method,
            method.staging_width(),
        )
        .buffer_accounting()
        .total_bytes
    }

    #[test]
    fn chunk_sizing_takes_the_largest_chunk_the_budget_holds() {
        let method = CpuKernelKind::Plain.method();
        let word_count = 64 * 1024 / 2;
        let workers = 12;
        let budget = 64 * 1024 * 1024;
        for output_count in [1usize, 512, 3000] {
            let chunk = largest_fitting_chunk_words(
                word_count,
                output_count,
                workers,
                method,
                method.staging_width(),
                budget,
            )
            .expect("a 64 MiB budget holds at least one word");
            assert!(controller_bytes_for_test(chunk, output_count, workers, method) <= budget);
            assert!(
                chunk == word_count
                    || controller_bytes_for_test(chunk + 1, output_count, workers, method) > budget,
                "chunk {chunk} for {output_count} outputs is not the largest fit"
            );
            // The old sizing halved the slice until it fit; that answer can
            // never beat the exact one.
            let mut halved = word_count;
            while controller_bytes_for_test(halved, output_count, workers, method) > budget {
                halved = halved.div_ceil(2);
            }
            assert!(
                halved <= chunk,
                "halving beat the exact fit at {output_count}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn xorjit_selection_for_test(output_count: usize, budget: usize) -> XorJitSelection {
        let width = reedsolomon_rs::xor_jit::JitWidth::Avx2;
        XorJitSelection {
            width,
            jit_method: CpuKernelKind::XorJit(width).method(),
            baseline_method: CpuKernelKind::Folded.method(),
            output_count,
            word_count: 64 * 1024 / 2,
            workers: 12,
            budget,
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn active_arena_reservation_for_test(selection: XorJitSelection) -> usize {
        reedsolomon_rs::xor_jit::packed::PackedJitBatch::active_arena_upper_bound(
            selection.width,
            selection.output_count,
            selection.jit_method.input_grouping(),
        )
        .expect("the AVX2 arena bound is finite")
            * 2
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_declines_when_its_active_arenas_cost_a_repair_chunk() {
        // The arena mode regenerates code every pass, so a chunk it shrinks is
        // paid for twice over. 64 MiB is the old default, 128 MiB the smallest
        // current one; neither buys these shapes their chunk back.
        for budget in [64 * 1024 * 1024, REPAIR_MEMORY_LIMIT_MIN] {
            for output_count in [2048usize, 3000] {
                let selection = xorjit_selection_for_test(output_count, budget);
                let decision =
                    selection.budget_decision(active_arena_reservation_for_test(selection));
                assert!(
                    !decision.accepted(),
                    "{output_count} missing slices at {budget} bytes: {decision:?}"
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_is_selected_when_its_reservation_costs_no_chunk() {
        let selection = xorjit_selection_for_test(4, REPAIR_MEMORY_LIMIT_MIN);
        let decision = selection.budget_decision(active_arena_reservation_for_test(selection));
        assert!(decision.accepted(), "{decision:?}");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_capacity_shortfall_selects_the_non_jit_kernel() {
        // Past 5462 outputs the arena bound saturates at one body per distinct
        // factor, about 80 MiB an arena; two of them cannot fit 128 MiB.
        let mut selection = xorjit_selection_for_test(8192, REPAIR_MEMORY_LIMIT_MIN);
        assert!(active_arena_reservation_for_test(selection) > selection.budget);
        // Capacity is what this test exercises; the strict-W^X precondition is
        // a host capability `JitMemo::new` checks first, so pin it on.
        selection.jit_method.strict_wx_available = true;
        let selected = selection
            .select_memo(&[1u16, 2, 3])
            .expect("a capacity shortfall is a selection outcome, not an error");
        assert!(selected.is_none());
    }

    /// The codebook mode is admitted only within `budget - full_controller`,
    /// so wherever it fits it leaves the whole slice as the chunk. The same
    /// rule accepts it that declines the arenas above.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_codebook_sized_reservation_keeps_the_whole_slice() {
        let selection = xorjit_selection_for_test(3000, 512 * 1024 * 1024);
        let full_controller_bytes = controller_bytes_for_test(
            selection.word_count,
            selection.output_count,
            selection.workers,
            selection.jit_method,
        );
        let decision =
            selection.budget_decision(selection.budget.saturating_sub(full_controller_bytes));
        assert_eq!(decision.jit_chunk_words, Some(selection.word_count));
        assert!(decision.accepted(), "{decision:?}");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn xorjit_selects_the_codebook_at_a_large_limit() {
        if !reedsolomon_rs::xor_jit::strict_wx_available() {
            // No strict W^X here (a translated process, for one): the codebook
            // cannot be compiled, and its selection is not what fails.
            return;
        }
        let selection = xorjit_selection_for_test(3000, 512 * 1024 * 1024);
        let factors = (1u16..=3000).collect::<Vec<_>>();
        let memo = selection
            .select_memo(&factors)
            .expect("a codebook that fits is not a failure")
            .expect("512 MiB holds the codebook beside a full-slice chunk");
        assert_eq!(memo.storage_kind(), "codebook");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_jit_memo_accounts_two_active_batch_arenas() {
        let method = CpuMethodContract {
            stride: 32,
            alignment: 64,
            ideal_input_multiple: 1,
            preferred_input_grouping: crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING,
            staging_multiple: 1,
            ideal_chunk_size: XORJIT_AVX2_IDEAL_CHUNK_BYTES,
            checksum_width: 2,
            prefetch: CpuPrefetch {
                inputs_per_invoke: 1,
                input_distance_shift: 1,
                output: true,
            },
            strict_wx_available: true,
        };
        let area = reedsolomon_rs::xor_jit::packed::PackedJitBatch::active_arena_upper_bound(
            reedsolomon_rs::xor_jit::JitWidth::Avx2,
            1,
            method.input_grouping(),
        )
        .unwrap();
        let required = area * 2;
        let memo = JitMemo::new(
            reedsolomon_rs::xor_jit::JitWidth::Avx2,
            method,
            1,
            &[1],
            0,
            required,
        )
        .unwrap();
        assert_eq!(memo.reserved_bytes(), required);
        assert!(
            JitMemo::new(
                reedsolomon_rs::xor_jit::JitWidth::Avx2,
                method,
                1,
                &[1],
                0,
                required - 1,
            )
            .is_err()
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_jit_memo_uses_codebook_only_with_full_chunk_headroom() {
        let method = CpuKernelKind::XorJit(reedsolomon_rs::xor_jit::JitWidth::Avx2).method();
        let factors = [1u16, 2, 3, 2, 1];
        let measured =
            reedsolomon_rs::xor_jit::packed::Avx2Codebook::build(&factors, usize::MAX).unwrap();
        let codebook_limit = measured.build_peak_bytes();
        let retained_bytes = measured.retained_bytes();
        drop(measured);

        let memo = JitMemo::new(
            reedsolomon_rs::xor_jit::JitWidth::Avx2,
            method,
            1,
            &factors,
            codebook_limit,
            usize::MAX,
        )
        .unwrap();
        assert!(matches!(
            &memo.storage,
            JitDispatchStorage::RepairCodebook(_)
        ));
        assert_eq!(memo.reserved_bytes(), retained_bytes);
    }

    #[test]
    fn controller_parameters_use_a_full_slice_when_budget_allows() {
        let plan = synthetic_plan(8, 64 * 1024);
        let kernel = CpuKernelKind::Plain;
        let method = kernel.method();
        let (chunk_words, budget, _) = controller_execution_parameters(
            &plan,
            &RepairOptions {
                memory_limit: Some(16 * 1024 * 1024),
                ..RepairOptions::default()
            },
            method,
            method.staging_width(),
            0,
            4,
        )
        .unwrap();
        assert_eq!(budget, 16 * 1024 * 1024);
        assert_eq!(chunk_words, plan.slice_size as usize / 2);
    }

    // ── Repair-solver seam (RFC 123 WP2.5) ─────────────────────────────────

    /// Assemble the in-memory sources for a plan (available inputs then recovery
    /// blocks) exactly as `run_in_memory_repair` does, drawing the available
    /// slices from the known-good padded original.
    fn seam_sources(
        plan: &RepairPlan,
        par2_set: &Par2FileSet,
        padded_original: &[u8],
        slice_size: usize,
    ) -> Vec<Vec<u8>> {
        let mut sources = Vec::new();
        for &global_idx in &plan.available_input_global_indices {
            let (_file_id, local) = plan.global_to_file[global_idx];
            let start = local as usize * slice_size;
            sources.push(padded_original[start..start + slice_size].to_vec());
        }
        for &exp in &plan.recovery_exponents {
            let mut data = par2_set.recovery_slices[&exp].data.to_vec().unwrap();
            data.resize(slice_size, 0);
            sources.push(data);
        }
        sources
    }

    /// Naive per-word serial GF(2^16) reconstruction used as an independent
    /// reference for every parallel controller path.
    fn serial_reconstruct(
        input_factors: &matrix::Matrix,
        sources: &[Vec<u8>],
        word_count: usize,
    ) -> Vec<Vec<u8>> {
        (0..input_factors.rows)
            .map(|j| {
                let mut out = vec![0u8; word_count * 2];
                for (s, src) in sources.iter().enumerate() {
                    let factor = input_factors.get(j, s);
                    if factor == 0 {
                        continue;
                    }
                    for w in 0..word_count {
                        let sv = u16::from_le_bytes([src[w * 2], src[w * 2 + 1]]);
                        let cur = u16::from_le_bytes([out[w * 2], out[w * 2 + 1]]);
                        let nv = gf::add(cur, gf::mul(factor, sv));
                        let b = nv.to_le_bytes();
                        out[w * 2] = b[0];
                        out[w * 2 + 1] = b[1];
                    }
                }
                out
            })
            .collect()
    }

    /// The seam's native default reconstruct must equal both an independent
    /// serial GF reference and the original bytes — the same property the PoC's
    /// `host_side_reconstruct_recovers_original` checks, but through the real
    /// `NativeRepairSolver` over a `RepairProblem`.
    #[test]
    fn seam_native_solver_matches_serial_reference_and_original() {
        let slice_size = 128u64;
        let ss = slice_size as usize;
        let file_data: Vec<u8> = (0..512u32).map(|i| ((i * 7 + 3) % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 4);

        // Damage slices 1 and 3 (of 4).
        let mut damaged = file_data.clone();
        damaged[128..256].fill(0);
        damaged[384..512].fill(0);
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        let plan = plan_repair(&par2_set, &result).unwrap();
        let n = plan.missing_slices.len();
        assert_eq!(n, 2);

        let word_count = ss / 2;
        let num_slices = file_data.len() / ss;
        let mut padded = file_data.clone();
        padded.resize(num_slices * ss, 0);
        let sources = seam_sources(&plan, &par2_set, &padded, ss);
        let expected = serial_reconstruct(plan.input_factors(), &sources, word_count);

        let source_refs: Vec<&[u8]> = sources.iter().map(|s| s.as_slice()).collect();
        let mut outputs: Vec<Vec<u8>> = vec![vec![0u8; ss]; n];
        {
            let mut out_refs: Vec<&mut [u8]> =
                outputs.iter_mut().map(|o| o.as_mut_slice()).collect();
            let mut problem = RepairProblem {
                total_inputs: plan.total_input_slices,
                word_count,
                missing_indices: &plan.missing_global_indices,
                available_indices: &plan.available_input_global_indices,
                recovery_exponents: &plan.recovery_exponents,
                constants: &plan.constants,
                sources: &source_refs,
                outputs: &mut out_refs,
            };
            NativeRepairSolver::new(plan.input_factors(), word_count)
                .reconstruct(&mut problem)
                .unwrap();
        }

        assert_eq!(
            outputs, expected,
            "seam reconstruct must match the serial GF reference byte-for-byte"
        );
        for (j, &(_, local)) in plan.missing_slices.iter().enumerate() {
            let start = local as usize * ss;
            assert_eq!(
                outputs[j],
                &padded[start..start + ss],
                "missing slice {local} not recovered"
            );
        }
    }

    /// A stand-in for Agent P's wasm solver: it ignores the plan's pre-built
    /// matrix and instead rebuilds the coefficient matrix from the `RepairProblem`
    /// raw spec using ONLY the `reedsolomon-rs` host API, then reconstructs
    /// via `mul_acc_region`. Proves the injection path recovers the original.
    struct HostStyleSolver;

    impl RepairSolver for HostStyleSolver {
        fn reconstruct(
            &self,
            problem: &mut RepairProblem<'_>,
        ) -> std::result::Result<(), SolverError> {
            let coeffs = reedsolomon_rs::matrix::build_repair_matrix(
                problem.available_indices,
                problem.missing_indices,
                problem.recovery_exponents,
                problem.constants,
            )
            .map_err(|e| SolverError::Singular { bad_row: e.bad_row })?;
            let sources = problem.sources;
            for (j, out) in problem.outputs.iter_mut().enumerate() {
                let out: &mut [u8] = out;
                out.fill(0);
                for (s, src) in sources.iter().enumerate() {
                    reedsolomon_rs::gf_simd::mul_acc_region(coeffs.get(j, s), src, out);
                }
            }
            Ok(())
        }
    }

    /// Native builds reject the quarantined in-memory solver seam before it
    /// can mutate repaired output.
    #[test]
    fn execute_repair_with_solver_is_quarantined_on_native_targets() {
        let slice_size = 128u64;
        let file_data: Vec<u8> = (0..640u32).map(|i| ((i * 11 + 5) % 256) as u8).collect();
        let (par2_set, file_id) = setup_repairable_set(&file_data, slice_size, 3);

        // Damage slices 0 and 2 (of 5).
        let mut damaged = file_data.clone();
        damaged[..128].fill(0);
        damaged[256..384].fill(0);
        let mut access = MemoryFileAccess::new();
        access.add_file(file_id, damaged);

        let result = verify::verify_all(&par2_set, &access);
        assert_eq!(result.total_missing_blocks, 2);
        let plan = plan_repair(&par2_set, &result).unwrap();

        let error = execute_repair_with_solver(
            &plan,
            &par2_set,
            &mut access,
            &RepairOptions::default(),
            &HostStyleSolver,
        )
        .unwrap_err();

        assert!(matches!(error, Par2Error::ReedSolomonError { .. }));
        assert_ne!(access.read_file(&file_id).unwrap(), file_data);
    }

    /// The host-side repair matrix (`reedsolomon-rs`) must be byte-identical
    /// to the coefficient matrix par2-rs builds natively, so a host solve
    /// equals a native weaver repair.
    #[test]
    fn reedsolomon_rs_repair_matrix_matches_par2_rs() {
        let total = 20usize;
        let constants = gf::input_slice_constants(total);
        let missing = vec![3usize, 7, 11, 15];
        let exps: Vec<u32> = vec![0, 1, 2, 3];
        let avail: Vec<usize> = (0..total).filter(|i| !missing.contains(i)).collect();

        let (weaver_repair, _decode) =
            matrix::build_repair_matrix_with_bad_row(&avail, &missing, &exps, &constants).unwrap();
        let host = reedsolomon_rs::matrix::build_repair_matrix(&avail, &missing, &exps, &constants)
            .unwrap();

        assert_eq!(weaver_repair.rows, host.rows);
        assert_eq!(weaver_repair.cols, host.cols);
        assert_eq!(
            weaver_repair.data, host.data,
            "host repair matrix must be byte-identical to par2-rs's"
        );
    }

    #[test]
    fn the_default_is_an_eighth_of_host_memory_between_its_bounds() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(
            super::repair_memory_limit_for(None),
            REPAIR_MEMORY_LIMIT_MIN
        );
        assert_eq!(
            super::repair_memory_limit_for(Some(GIB / 2)),
            REPAIR_MEMORY_LIMIT_MIN
        );
        assert_eq!(
            super::repair_memory_limit_for(Some(GIB)),
            REPAIR_MEMORY_LIMIT_MIN
        );
        assert_eq!(
            super::repair_memory_limit_for(Some(2 * GIB)),
            256 * 1024 * 1024
        );
        assert_eq!(
            super::repair_memory_limit_for(Some(4 * GIB)),
            super::REPAIR_MEMORY_LIMIT_MAX
        );
        assert_eq!(
            super::repair_memory_limit_for(Some(64 * GIB)),
            super::REPAIR_MEMORY_LIMIT_MAX
        );
        assert_eq!(
            super::repair_memory_limit_for(Some(u64::MAX)),
            super::REPAIR_MEMORY_LIMIT_MAX
        );
    }
}
