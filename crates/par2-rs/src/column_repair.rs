//! Column repair: rebuild only the damaged bytes the caller can name.
//!
//! PAR2's Reed-Solomon code works on each 16-bit word position of a slice on
//! its own: word `w` of every recovery block is computed from word `w` of
//! every source slice and nothing else. When the caller knows which byte
//! ranges of which files are damaged, each word position (a *column*) needs
//! only as many recovery blocks as there are slices damaged at that column.
//! A set therefore needs the largest number of damaged slices that overlap at
//! any one column, not the number of damaged slices, and only the damaged
//! columns are computed. Nothing in the set's format changes; this works on
//! any existing set.
//!
//! The usual sequence:
//!
//! 1. Describe the damage in a [`DamageMap`]: byte ranges, whole slices that
//!    failed their checksum with no known location, and files that are
//!    missing altogether.
//! 2. [`column_repair_need`] takes only the set's layout and the damage, and
//!    says how many recovery blocks the repair needs, so a downloader can
//!    decide how many volumes to fetch before it holds any.
//! 3. [`plan_column_repair`] chooses recovery blocks from those the set
//!    holds, or fails with [`Par2Error::InsufficientRecoveryData`] naming how
//!    many are needed and how many are held.
//!    [`ColumnRepairPlan::cost_estimate`] then says whether ordinary repair of
//!    the same damage is expected to cost no more under a memory limit, for the
//!    caller to run instead.
//! 4. [`execute_column_repair`] reads once, from every source slice, only
//!    the columns the damaged columns depend on, rebuilds the damaged
//!    columns, checks every rebuilt slice against the set's MD5 and CRC32,
//!    and only then writes the rebuilt ranges, one write per damaged range.
//!    When many recovery blocks serve the same columns, it computes their
//!    syndromes with the same multiplicative transform as ordinary repair:
//!    for every row, for the rows beside those covering whole slices, or for
//!    every row over the leading columns ([`ColumnRepairStrategy`]). Those
//!    columns may be read in more than one pass.
//!
//! ```no_run
//! use par2_rs::{DamageMap, DiskFileAccess, FileId, Par2FileSet, RepairOptions};
//! use par2_rs::{column_repair_need, execute_column_repair, plan_column_repair};
//!
//! fn repair_known_damage(set: &Par2FileSet, file: FileId) -> Result<(), Box<dyn std::error::Error>> {
//!     let mut damage = DamageMap::new();
//!     damage.add_range(file, 1_000_000..1_716_800); // bytes known to be bad
//!     damage.add_slice(file, 40); // a slice that failed its checksum
//!     let need = column_repair_need(set, &damage)?; // layout only, no recovery data
//!     println!("{} recovery blocks needed", need.recovery_blocks);
//!
//!     let limit = Some(1 << 30);
//!     let plan = plan_column_repair(set, &damage, limit)?;
//!     let mut files = DiskFileAccess::new("/downloads/release".into(), set);
//!     let options = RepairOptions { memory_limit: limit, ..Default::default() };
//!     execute_column_repair(&plan, set, &mut files, &options)?;
//!     Ok(())
//! }
//! ```
//!
//! # The damage rule
//!
//! Ranges may over-report damage but must not under-report it. A range that
//! names intact bytes only costs work: those bytes are rebuilt and written
//! back unchanged. Damage that no range names is read as if it were intact.
//! Every rebuilt slice that depends on it then fails its checksum, and the
//! repair fails with [`Par2Error::DamageNotCovered`] having written nothing.
//! Damage that no rebuilt slice depends on (an unreported damaged slice with
//! no reported damage at the same columns) is left in place, which the
//! verification that should follow every repair finds.
//!
//! Ranges are rounded out to whole 16-bit words of their slices, and clipped
//! to the file's described length.
//!
//! # Limits
//!
//! Column repair does not lift PAR2's limit of 32,768 source slices, and it
//! helps only when the damage locations are known: a slice whose damage is
//! not located is a whole-slice erasure, exactly as in ordinary repair. Every
//! rebuilt byte is held in memory until all of them are checked, and the
//! syndromes they are solved from are held until the solve, so the repair
//! memory limit must cover about twice the damaged bytes (see
//! [`ColumnRepairNeed::rebuilt_bytes`]) plus a working area of a few slices.
//! The limit also covers the plan and the buffer rebuilt slices are checked
//! in and written from; it does not cover the process's own memory or the
//! allocator's overhead. Column repair writes the damaged ranges in place; it does not truncate a
//! file longer than its description.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rayon::prelude::*;
use reedsolomon_rs::gf16_dft::{DftPlan, DftScratch};

use crate::error::{Par2Error, Result};
use crate::gf;
use crate::gf_simd;
use crate::matrix::Matrix;
use crate::par2_set::Par2FileSet;
use crate::repair::{RepairOptions, default_repair_memory_limit, fill_recovery_chunk};
use crate::types::{
    FileId, MAX_TOTAL_INPUT_SLICES, ProgressPhase, ProgressStage, ProgressUpdate, RecoverySetId,
};
use crate::verify::{FileAccess, FileRangeReader, check_slices};

/// Sources multiplied per pass by the folded (split-layout) kernels: the wide
/// batch the streamed repair uses for large repairs on those kernels.
const FOLDED_BATCH: usize = 6 * gf_simd::FOLDED_GROUP;
/// Sources multiplied per pass by the prepared-factor kernels.
const PREPARED_BATCH: usize = crate::cpu_repair_controller::DEFAULT_INPUT_GROUPING;
/// Columns one unit of work covers on the folded kernels (the streamed
/// repair's wide tile).
const FOLDED_UNIT: u64 = 16 * 1024;
/// Columns one unit of work covers on the prepared-factor kernels.
const PREPARED_UNIT: u64 = 32 * 1024;
/// Rebuilt slices checked per verification batch when they are read again.
const VERIFY_BATCH: usize = 32;
/// Columns no unit needs are skipped when reading a slice only when the gap
/// is at least this long; shorter gaps are read through, one read instead of
/// two.
const READ_GAP: u64 = 64 * 1024;
/// Columns one solve step covers: the syndromes of every row of a class over
/// this many columns stay in cache while one output row is computed.
const SOLVE_TILE: usize = 4 * 1024;
/// Accumulation tasks per worker thread: rows over one column window are
/// split only as far as this needs.
const TASKS_PER_THREAD: usize = 4;
/// When the plan prices its strategies, a fold of the syndrome transform
/// counts as this many halves of an accumulation fold. Measured on Apple
/// M1 Max and M5 Max over whole slices and narrow ranges, a transform fold
/// cost 1.0 to 1.35 accumulation folds.
const TRANSFORM_FOLD_HALVES: u64 = 3;
/// Each read call the plan adds beyond the accumulation's one per source and
/// read window is priced as this many accumulation folds: a few microseconds
/// of system time.
const READ_CALL_FOLDS: u64 = 1 << 16;
/// How far the transform's exponent range may exceed the rows it serves.
const TRANSFORM_RANGE_MULTIPLE: usize = 4;
/// Stripe lengths the transform tries, longest first.
const TRANSFORM_STRIPES: [usize; 7] = [16384, 8192, 4096, 2048, 1024, 512, 256];
/// Shortest band of columns the transform reads from every source in a pass.
const TRANSFORM_MIN_BAND: u64 = 2048;
/// Most passes over the sources a forced transform makes. A transform the
/// plan chooses itself makes no more read calls than ordinary repair of the
/// same damage would, or than the per-row accumulation when that is more.
const TRANSFORM_MAX_PASSES: u64 = 256;
/// The largest single write; longer damaged ranges are written in pieces of
/// this size.
const WRITE_PIECE: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Damage description
// ---------------------------------------------------------------------------

/// What the caller knows to be damaged, per file of a recovery set.
///
/// Files are named by their [`FileId`]; only files of the set's recovery
/// set may be named. See the [module documentation](self) for the rule that
/// ranges may over-report but must not under-report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DamageMap {
    files: BTreeMap<FileId, FileDamage>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FileDamage {
    missing: bool,
    ranges: Vec<Range<u64>>,
    slices: Vec<u32>,
}

impl DamageMap {
    /// An empty damage map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes `range` of `file` are damaged. The range is rounded out to whole
    /// 16-bit words of its slices and clipped to the file's length; empty
    /// ranges and ranges past the end are ignored.
    pub fn add_range(&mut self, file: FileId, range: Range<u64>) -> &mut Self {
        self.files.entry(file).or_default().ranges.push(range);
        self
    }

    /// Slice `slice` of `file` is damaged somewhere unknown, as when it fails
    /// its checksum: the whole slice is rebuilt. Indexes past the file's last
    /// slice are ignored.
    pub fn add_slice(&mut self, file: FileId, slice: u32) -> &mut Self {
        self.files.entry(file).or_default().slices.push(slice);
        self
    }

    /// `file` is missing or unusable: every slice of it is rebuilt and none of
    /// it is read.
    pub fn add_missing_file(&mut self, file: FileId) -> &mut Self {
        self.files.entry(file).or_default().missing = true;
        self
    }

    /// Whether nothing has been reported damaged.
    pub fn is_empty(&self) -> bool {
        self.files
            .values()
            .all(|d| !d.missing && d.ranges.is_empty() && d.slices.is_empty())
    }
}

/// What a column repair of some damage needs, from the set's layout alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColumnRepairNeed {
    /// Recovery blocks a column repair needs: the most damaged slices at any
    /// one 16-bit column.
    pub recovery_blocks: u32,
    /// Slices with any damage. This is what a whole-slice repair of the same
    /// damage needs in recovery blocks.
    pub damaged_slices: u32,
    /// Bytes the repair rebuilds: the damaged columns of every damaged slice,
    /// after rounding to whole words. Column repair holds all of them in
    /// memory until they are checked.
    pub rebuilt_bytes: u64,
}

/// What [`execute_column_repair`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColumnRepairOutcome {
    /// Slices with rebuilt columns, every one checked against the set.
    pub slices_rebuilt: u32,
    /// Bytes written to the files.
    pub bytes_written: u64,
    /// Calls to [`FileAccess::write_file_range`].
    pub writes: u32,
    /// Source slices read as inputs, each once and only at the columns the
    /// rebuilt columns depend on.
    pub source_slices_read: u32,
    /// Damaged slices read a second time to be checked, because holding them
    /// from the first read did not fit the memory limit.
    pub damaged_slices_reread: u32,
    /// Recovery blocks read, each once.
    pub recovery_blocks_read: u32,
    /// Sources multiplied per pass: a batch, or every source read when the
    /// syndromes were transformed.
    pub batch_sources: u32,
    /// Bytes of working memory the repair planned for under the limit.
    pub planned_memory_bytes: u64,
    /// How the syndromes were computed.
    pub strategy: ColumnRepairStrategy,
}

/// How a column repair computes its syndromes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnRepairStrategy {
    /// Every row by per-row accumulation: sources read in batches, each
    /// batch multiplied into every row's columns.
    Accumulate,
    /// Every row by the syndrome transform: a band of columns of every source
    /// at once, in as many bands as the memory limit requires.
    Transform,
    /// The rows that cover the most columns by per-row accumulation, and the
    /// others by the transform over the columns they need. As many of those
    /// columns as the memory limit holds are copied from the accumulation's
    /// reads; the rest are read after it, a band of every source at a time.
    SplitRows,
    /// Every row by the transform up to a column, and by per-row
    /// accumulation after it: the band of transformed columns nearest that
    /// column is copied from the accumulation's reads, the others read after
    /// it, as many as the read-call ceiling allows.
    SplitColumns,
}

/// Plan-time cost estimates of column repair and of ordinary repair of the
/// same damage under one memory limit, from
/// [`ColumnRepairPlan::cost_estimate`].
///
/// Costs are in accumulation folds: one byte passed through a multiply
/// kernel for one input. A fold of the syndrome transform counts one and a
/// half, and each source read call counts 65,536. They come from the plan's
/// model, not from a measurement, and compare the two repairs' CPU work only:
/// hashing, the check of rebuilt slices and recovery-block reads are left
/// out of both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepairCostEstimate {
    /// Column repair under the strategy it would use, or `None` when it does
    /// not fit the limit.
    pub column: Option<u64>,
    /// Source read calls column repair would make, when it fits.
    pub column_read_calls: Option<u64>,
    /// Ordinary repair rebuilding every damaged slice whole, or `None` when
    /// the model has no estimate for it: when a GPU may take ordinary repair,
    /// or when the set holds fewer recovery blocks than damaged slices.
    pub ordinary: Option<u64>,
    /// Source read calls ordinary repair would make, when estimated.
    pub ordinary_read_calls: Option<u64>,
    /// Ordinary repair is expected to cost no more: both are estimated and
    /// ordinary's is not higher. The estimates tie when every damaged slice
    /// is damaged whole and both repairs accumulate, and ordinary repair then
    /// does the same work without holding the syndromes. Ordinary repair's
    /// own memory needs are not modelled.
    pub ordinary_cheaper: bool,
}

/// How a column repair computes its syndromes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyndromeMethod {
    /// Per-row accumulation over batches of sources.
    Accumulate,
    /// The syndrome transform over every source.
    Transform,
}

/// A set of recovery rows a column repair computes the same way, from
/// [`ColumnRepairPlan::regions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ColumnRepairRegion {
    /// Recovery rows in the region.
    pub rows: usize,
    /// Syndrome bytes the region computes, summed over its rows.
    pub syndrome_bytes: u64,
    /// How the region's syndromes are computed.
    pub method: SyndromeMethod,
    /// Estimated cost: bytes passed through the multiply kernels, the
    /// region's columns times the sources (accumulation) or times the
    /// transform's region folds.
    pub folds: u64,
}

// ---------------------------------------------------------------------------
// Layout and damage resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Span {
    /// Index into `Par2FileSet::recovery_file_ids`.
    file: usize,
    local: u32,
    start: u64,
    len: u64,
}

impl Span {
    /// Columns of the slice that hold file bytes, rounded up to a word. The
    /// columns past it are padding, zero by definition.
    fn width(&self) -> u64 {
        self.len.next_multiple_of(2)
    }
}

#[derive(Debug, Clone)]
struct Layout {
    slice: u64,
    spans: Vec<Span>,
    first: HashMap<FileId, usize>,
    ids: Vec<FileId>,
}

fn layout(set: &Par2FileSet) -> Result<Layout> {
    let slice = set.slice_size;
    if slice == 0 || !slice.is_multiple_of(2) {
        return Err(Par2Error::InsufficientCriticalData {
            reason: format!("slice size {slice} is not a positive multiple of 2"),
        });
    }
    crate::par2_set::checked_slice_len(slice)?;
    let mut spans = Vec::new();
    let mut first = HashMap::new();
    for (file, id) in set.recovery_file_ids.iter().enumerate() {
        let desc = set
            .file_description(id)
            .ok_or_else(|| Par2Error::InsufficientCriticalData {
                reason: format!("missing File Description packet for {id:?}"),
            })?;
        first.insert(*id, spans.len());
        let count = desc.length.div_ceil(slice);
        if spans.len() as u64 + count > MAX_TOTAL_INPUT_SLICES as u64 {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: format!("recovery set has more than {MAX_TOTAL_INPUT_SLICES} input slices"),
            });
        }
        for local in 0..count {
            let start = local * slice;
            spans.push(Span {
                file,
                local: local as u32,
                start,
                len: (desc.length - start).min(slice),
            });
        }
    }
    Ok(Layout {
        slice,
        spans,
        first,
        ids: set.recovery_file_ids.clone(),
    })
}

/// One damaged slice: its global index and its damaged columns, merged,
/// word-aligned and within the slice's width.
#[derive(Debug, Clone)]
struct Damaged {
    global: usize,
    cols: Vec<(u64, u64)>,
}

impl Damaged {
    fn whole(&self, span: &Span) -> bool {
        self.cols.len() == 1 && self.cols[0] == (0, span.width())
    }
}

fn resolve(layout: &Layout, set: &Par2FileSet, damage: &DamageMap) -> Result<Vec<Damaged>> {
    let slice = layout.slice;
    let mut cols: BTreeMap<usize, Vec<(u64, u64)>> = BTreeMap::new();
    for (id, file) in &damage.files {
        let Some(&base) = layout.first.get(id) else {
            return Err(Par2Error::InsufficientCriticalData {
                reason: format!("damage names {id:?}, which is not a recovery file of this set"),
            });
        };
        let length = set.file_description(id).map_or(0, |d| d.length);
        let count = length.div_ceil(slice) as usize;
        let whole = |local: usize, cols: &mut BTreeMap<usize, Vec<(u64, u64)>>| {
            let span = layout.spans[base + local];
            if span.width() > 0 {
                cols.entry(base + local)
                    .or_default()
                    .push((0, span.width()));
            }
        };
        if file.missing {
            for local in 0..count {
                whole(local, &mut cols);
            }
            continue;
        }
        for &local in &file.slices {
            if (local as usize) < count {
                whole(local as usize, &mut cols);
            }
        }
        for range in &file.ranges {
            let end = range.end.min(length);
            let mut pos = range.start;
            while pos < end {
                let local = (pos / slice) as usize;
                let span = layout.spans[base + local];
                let to = end.min(span.start + span.len);
                let from_col = (pos - span.start) & !1;
                let to_col = (to - span.start).next_multiple_of(2);
                cols.entry(base + local)
                    .or_default()
                    .push((from_col, to_col));
                pos = span.start + slice;
            }
        }
    }
    Ok(cols
        .into_iter()
        .map(|(global, mut intervals)| {
            intervals.sort_unstable();
            let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
            for (a, b) in intervals {
                match merged.last_mut() {
                    Some(last) if a <= last.1 => last.1 = last.1.max(b),
                    _ => merged.push((a, b)),
                }
            }
            Damaged {
                global,
                cols: merged,
            }
        })
        .collect())
}

/// A run of columns that erases one set of slices.
#[derive(Debug, Clone)]
struct Segment {
    from: u64,
    to: u64,
    erased: Vec<usize>,
}

fn segments(damaged: &[Damaged]) -> Vec<Segment> {
    let mut events: Vec<(u64, bool, usize)> = Vec::new();
    for d in damaged {
        for &(a, b) in &d.cols {
            events.push((a, true, d.global));
            events.push((b, false, d.global));
        }
    }
    events.sort_unstable();
    let mut active: BTreeSet<usize> = BTreeSet::new();
    let mut out: Vec<Segment> = Vec::new();
    let mut i = 0;
    while i < events.len() {
        let col = events[i].0;
        while i < events.len() && events[i].0 == col {
            let (_, start, global) = events[i];
            if start {
                active.insert(global);
            } else {
                active.remove(&global);
            }
            i += 1;
        }
        if active.is_empty() || i == events.len() {
            continue;
        }
        let next = events[i].0;
        let erased: Vec<usize> = active.iter().copied().collect();
        match out.last_mut() {
            Some(last) if last.to == col && last.erased == erased => last.to = next,
            _ => out.push(Segment {
                from: col,
                to: next,
                erased,
            }),
        }
    }
    out
}

struct Analysis {
    layout: Layout,
    damaged: Vec<Damaged>,
    segments: Vec<Segment>,
    need: ColumnRepairNeed,
}

fn analyse(set: &Par2FileSet, damage: &DamageMap) -> Result<Analysis> {
    let layout = layout(set)?;
    let damaged = resolve(&layout, set, damage)?;
    let segments = segments(&damaged);
    let need = ColumnRepairNeed {
        recovery_blocks: segments.iter().map(|s| s.erased.len()).max().unwrap_or(0) as u32,
        damaged_slices: damaged.len() as u32,
        rebuilt_bytes: segments
            .iter()
            .map(|s| (s.to - s.from) * s.erased.len() as u64)
            .sum(),
    };
    Ok(Analysis {
        layout,
        damaged,
        segments,
        need,
    })
}

/// How many recovery blocks a column repair of `damage` needs, from the
/// set's layout alone: no recovery block has to be held.
///
/// Fails when the set lacks a file description, or when `damage` names a
/// file that is not one of the set's recovery files.
pub fn column_repair_need(set: &Par2FileSet, damage: &DamageMap) -> Result<ColumnRepairNeed> {
    Ok(analyse(set, damage)?.need)
}

// ---------------------------------------------------------------------------
// Kernels and memory shape
// ---------------------------------------------------------------------------

/// The arithmetic the streamed repair runs on this host when it does not
/// take the XOR-JIT tier: the folded split-layout kernels (GFNI affine or
/// shuffle tables) where the split layout is supported, the prepared-factor
/// batch kernels everywhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kernel {
    Folded { gfni: bool },
    Prepared,
}

impl Kernel {
    fn host() -> Self {
        if gf_simd::altmap_supported() {
            Self::Folded {
                gfni: gf_simd::folded_uses_gfni(),
            }
        } else {
            Self::Prepared
        }
    }

    fn align(self) -> u64 {
        match self {
            Self::Folded { .. } => gf_simd::SPLIT_BLOCK_BYTES as u64,
            Self::Prepared => 2,
        }
    }

    fn unit(self) -> u64 {
        match self {
            Self::Folded { .. } => FOLDED_UNIT,
            Self::Prepared => PREPARED_UNIT,
        }
    }

    fn batch(self) -> usize {
        match self {
            Self::Folded { .. } => FOLDED_BATCH,
            Self::Prepared => PREPARED_BATCH,
        }
    }

    fn table_bytes(self) -> usize {
        match self {
            Self::Folded { gfni: true } => std::mem::size_of::<gf_simd::AffineMulMatrices>(),
            Self::Folded { gfni: false } => std::mem::size_of::<gf_simd::Shuffle2xTables>(),
            Self::Prepared => std::mem::size_of::<gf_simd::PreparedInputFactor>(),
        }
    }

    /// Bytes each batched source costs: two batch sets (one computing, one
    /// being read) and its factor table for each of `rows`.
    fn per_source(self, slice_alloc: u64, rows: usize) -> u64 {
        2 * slice_alloc + (rows * self.table_bytes()) as u64
    }
}

/// The memory a repair works in, given a limit.
#[derive(Debug, Clone, Copy)]
struct Shape {
    batch: usize,
    retain: bool,
    bytes: u64,
}

/// The memory the syndrome transform works in, given a limit.
#[derive(Debug, Clone, Copy)]
struct TransformShape {
    /// Columns one transform call covers.
    stripe: usize,
    /// Columns read from every source in one pass.
    band: u64,
    bytes: u64,
    /// Passes over the sources.
    passes: u64,
}

/// How the syndromes are computed.
#[derive(Debug, Clone, Copy)]
enum Arm {
    /// Sources in batches, each multiplied into every row's columns.
    Dense(Shape),
    /// A band of every source at once, through the transform.
    Transform(TransformShape),
    /// The split's accumulated rows in batches, and its transformed rows
    /// from their columns of every source, copied from the same reads.
    SplitRows(Shape, SplitShape),
    /// Every row's columns before `cut` by the transform, copied from the
    /// batches' reads and read again in bands; the rest in batches.
    SplitColumns(Shape, SplitShape),
}

impl Arm {
    fn bytes(self) -> u64 {
        match self {
            Self::Dense(shape) => shape.bytes,
            Self::Transform(shape) => shape.bytes,
            Self::SplitRows(shape, split) | Self::SplitColumns(shape, split) => {
                shape.bytes + split.bytes
            }
        }
    }

    fn strategy(self) -> ColumnRepairStrategy {
        match self {
            Self::Dense(_) => ColumnRepairStrategy::Accumulate,
            Self::Transform(_) => ColumnRepairStrategy::Transform,
            Self::SplitRows(..) => ColumnRepairStrategy::SplitRows,
            Self::SplitColumns(..) => ColumnRepairStrategy::SplitColumns,
        }
    }
}

/// The memory a split's transformed rows work in beside its batches.
#[derive(Debug, Clone, Copy)]
struct SplitShape {
    stripe: usize,
    /// Columns of every source held at once; the first this many are taken
    /// from the batches' reads.
    cap: u64,
    bytes: u64,
    /// Passes over the sources after the batches.
    passes: u64,
    /// The column every row is transformed before; `u64::MAX` when the
    /// split is by rows.
    cut: u64,
}

/// Rows divided by how many columns they cover: those covering more than
/// half the most any row covers are accumulated, the rest transformed.
#[derive(Debug, Clone)]
struct Split {
    /// Per row of `rows_used`: accumulated.
    wide: Vec<bool>,
    wide_rows: usize,
    /// The columns the transformed rows need, merged without gaps.
    windows: Vec<(u64, u64)>,
    dft: Arc<DftPlan>,
    /// Folds of the accumulated rows.
    wide_folds: u64,
    /// Folds of the transformed rows by the transform.
    narrow_transform_folds: u64,
}

/// What ordinary repair of the same damage does, for the read-call ceiling
/// and the cost estimate: every damaged slice rebuilt whole from the others.
#[derive(Debug, Clone, Copy)]
struct Ordinary {
    present: usize,
    rows: usize,
    /// Folds per slice byte of its dense path: every output row from every
    /// present slice and recovery block.
    dense_per_byte: u64,
    /// Its transform, when one could take the repair at some limit.
    transform: Option<OrdinaryTransform>,
}

#[derive(Debug, Clone, Copy)]
struct OrdinaryTransform {
    range: usize,
    plan_bytes: usize,
    /// Transform scratch per stripe byte.
    scratch: usize,
    /// Folds per slice byte: the transform's region folds plus the solve.
    per_byte: u64,
    /// Whether it clears ordinary repair's fold margin.
    margin: bool,
}

impl Ordinary {
    /// The model for `damaged` of `layout`, when the CPU takes ordinary
    /// repair and the set holds a recovery block per damaged slice.
    fn build(set: &Par2FileSet, layout: &Layout, damaged: &[Damaged]) -> Option<Self> {
        let rows = damaged.len();
        if crate::repair_transform::GPU_ARM_POSSIBLE || rows == 0 {
            return None;
        }
        // Ordinary repair spends the lowest held exponents.
        let exponents: Vec<u32> = set.recovery_slices.keys().copied().take(rows).collect();
        let (&first, &last) = (exponents.first()?, exponents.last()?);
        if exponents.len() < rows {
            return None;
        }
        let erased: BTreeSet<usize> = damaged.iter().map(|d| d.global).collect();
        let present = layout.spans.len() - erased.len();
        let dense_per_byte = (rows * (present + rows)) as u64;
        let range = (last - first) as usize + 1;
        let transform = (rows >= crate::repair_transform::MIN_MISSING_WITH_HEADROOM
            && last < 65535
            && range <= rows * TRANSFORM_RANGE_MULTIPLE)
            .then(|| {
                let constants = gf::input_slice_constants(layout.spans.len());
                let slots: Vec<u16> = (0..layout.spans.len())
                    .filter(|g| !erased.contains(g))
                    .map(|g| gf::log(constants[g]))
                    .collect();
                DftPlan::build(&slots, first..last + 1).ok()
            })
            .flatten()
            .map(|dft| {
                let per_byte = dft.region_folds() + (rows * rows) as u64;
                OrdinaryTransform {
                    range,
                    plan_bytes: dft.plan_bytes(),
                    scratch: dft.scratch_bytes(1),
                    per_byte,
                    margin: per_byte * crate::repair_transform::FOLD_MARGIN <= dense_per_byte,
                }
            });
        Some(Self {
            present,
            rows,
            dense_per_byte,
            transform,
        })
    }

    /// Estimated cost of ordinary repair under `limit`, in the units of
    /// [`RepairCostEstimate`], and its source read calls. Its transform when
    /// that would take the repair, else its dense path, which reads every
    /// present slice once.
    fn cost(&self, slice: u64, limit: usize, threads: usize) -> (u64, u64) {
        match (self.transform, self.reads(slice, limit, threads)) {
            (Some(transform), Some(reads)) => (
                transform.per_byte * slice * TRANSFORM_FOLD_HALVES / 2 + reads * READ_CALL_FOLDS,
                reads,
            ),
            _ => {
                let reads = self.present as u64;
                (self.dense_per_byte * slice + reads * READ_CALL_FOLDS, reads)
            }
        }
    }

    /// Source read calls ordinary repair makes under `limit` when its
    /// transform takes the repair; `None` when it would not. The model leaves
    /// out the solver's scratch, so it never counts more calls than ordinary
    /// repair makes.
    fn reads(&self, slice: u64, limit: usize, threads: usize) -> Option<u64> {
        let transform = self.transform?;
        if !transform.margin || self.rows < crate::repair_transform::min_missing(limit) {
            return None;
        }
        let descriptors = (self.present + self.rows) * std::mem::size_of::<&[u8]>();
        let geometry = crate::repair_transform::plan_geometry(
            slice as usize,
            self.present,
            self.rows,
            transform.range,
            threads,
            transform.plan_bytes,
            &|stripe| transform.scratch * stripe + descriptors,
            limit,
        )?;
        Some((geometry.passes * self.present) as u64)
    }
}

struct Sizes {
    kernel: Kernel,
    slice_alloc: u64,
    rebuilt_alloc: u64,
    syndrome_alloc: u64,
    max_rows: usize,
    rows_used: usize,
    retained: u64,
    /// The buffer rebuilt slices are checked in and written from: a verify
    /// batch of slices, or a write piece when that is larger and some range
    /// can need it.
    check: u64,
    /// The plan's own heap.
    plan: u64,
    /// Most sources one read batch may hold.
    max_batch: usize,
}

impl Sizes {
    fn shape(&self, limit: usize, threads: usize) -> Option<Shape> {
        let limit = limit as u64;
        // Each solving worker prepares one row of its class's inverse.
        let solve =
            (threads * self.max_rows * std::mem::size_of::<gf_simd::PreparedInputFactor>()) as u64;
        // The plan, the rebuilt columns, the syndromes they are solved from,
        // the check buffer, the solve's factors and one read buffer.
        let base = self.plan
            + self.rebuilt_alloc
            + self.syndrome_alloc
            + self.check
            + solve
            + self.slice_alloc;
        let per = self.kernel.per_source(self.slice_alloc, self.rows_used);
        let unit = self.kernel.batch();
        let widest = self.max_batch.max(1) as u64;
        // Damaged slices are kept from their first read whenever that fits
        // beside one kernel batch: reading them again costs read calls, which
        // count before the CPU a wider batch saves. What memory is left widens
        // the batch, in whole kernel batches.
        let retain = base + self.retained + per * (unit as u64).min(widest) <= limit;
        let kept = if retain { self.retained } else { 0 };
        let fit = (limit.checked_sub(base + kept)? / per).min(widest) as usize;
        if fit == 0 {
            return None;
        }
        let mut batch = fit;
        if batch > unit {
            batch -= batch % unit;
        } else if let Kernel::Folded { .. } = self.kernel
            && batch >= gf_simd::FOLDED_GROUP
        {
            batch -= batch % gf_simd::FOLDED_GROUP;
        }
        Some(Shape {
            batch,
            retain,
            bytes: base + kept + per * batch as u64,
        })
    }
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// One set of erased slices and the recovery rows that solve it.
#[derive(Debug, Clone)]
struct Class {
    /// Global indexes of the erased slices, sorted.
    erased: Vec<usize>,
    /// Recovery exponents, one per erased slice.
    rows: Vec<u32>,
    /// Index of each row in `ColumnRepairPlan::rows_used`.
    slots: Vec<usize>,
    /// `inverse[i][r]` takes syndrome `r` to erased slice `i`.
    inverse: Matrix,
}

/// A piece of a segment computed as one unit of work.
#[derive(Debug, Clone, Copy)]
struct Unit {
    class: usize,
    /// The columns this unit rebuilds.
    from: u64,
    to: u64,
    /// The kernel-aligned window it computes, a superset of `from..to`.
    lo: u64,
    hi: u64,
}

impl Unit {
    fn window(&self) -> usize {
        (self.hi - self.lo) as usize
    }
}

/// A run of columns whose syndromes one recovery row holds, at `offset` in
/// that row's syndrome buffer.
#[derive(Debug, Clone, Copy)]
struct Run {
    lo: u64,
    hi: u64,
    offset: usize,
}

/// A piece of one row's syndrome run computed as one unit of work.
#[derive(Debug, Clone, Copy)]
struct Chunk {
    slot: usize,
    lo: u64,
    hi: u64,
}

/// Merge column windows that overlap or touch, in order.
fn merge_windows(mut windows: Vec<(u64, u64)>, gap: u64) -> Vec<(u64, u64)> {
    windows.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(windows.len());
    for (lo, hi) in windows {
        match merged.last_mut() {
            Some(last) if lo <= last.1 + gap => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

/// The syndrome transform over `inputs` for the exponent range of
/// `rows_used`, with the folds (column bytes times sources) the per-row
/// accumulation makes instead.
fn transform_plan(
    rows_used: &[u32],
    runs: &[Vec<Run>],
    inputs: &[usize],
    slices: usize,
) -> Option<(DftPlan, u64)> {
    let (&first, &last) = (rows_used.first()?, rows_used.last()?);
    if (last - first) as usize >= rows_used.len() * TRANSFORM_RANGE_MULTIPLE {
        return None;
    }
    let dense = runs.iter().flatten().map(|r| r.hi - r.lo).sum::<u64>() * inputs.len() as u64;
    let constants = gf::input_slice_constants(slices);
    let exponents: Vec<u16> = inputs.iter().map(|&g| gf::log(constants[g])).collect();
    let dft = DftPlan::build(&exponents, first..last + 1).ok()?;
    Some((dft, dense))
}

/// Folds (column bytes times region folds) the transform makes over `reads`.
fn transform_folds(dft: &DftPlan, reads: &[(u64, u64)]) -> u64 {
    dft.region_folds() * reads.iter().map(|&(lo, hi)| hi - lo).sum::<u64>()
}

/// Divide the rows into those covering more than half the most columns any
/// row covers and the rest, when both are present and the transform can
/// serve the rest.
fn split_plan(
    rows_used: &[u32],
    runs: &[Vec<Run>],
    inputs: &[usize],
    slices: usize,
) -> Option<Split> {
    let bytes: Vec<u64> = runs
        .iter()
        .map(|r| r.iter().map(|run| run.hi - run.lo).sum())
        .collect();
    let most = *bytes.iter().max()?;
    let wide: Vec<bool> = bytes.iter().map(|&b| 2 * b > most).collect();
    let wide_rows = wide.iter().filter(|&&w| w).count();
    if wide_rows == rows_used.len() {
        return None;
    }
    let narrow = |slot: &usize| !wide[*slot];
    let slots: Vec<usize> = (0..rows_used.len()).filter(narrow).collect();
    let rows: Vec<u32> = slots.iter().map(|&s| rows_used[s]).collect();
    let narrow_runs: Vec<Vec<Run>> = slots.iter().map(|&s| runs[s].clone()).collect();
    let windows = merge_windows(
        narrow_runs.iter().flatten().map(|r| (r.lo, r.hi)).collect(),
        0,
    );
    let (dft, _) = transform_plan(&rows, &narrow_runs, inputs, slices)?;
    let narrow_transform_folds = transform_folds(&dft, &windows);
    let wide_folds = (0..rows_used.len())
        .filter(|s| wide[*s])
        .map(|s| bytes[s])
        .sum::<u64>()
        * inputs.len() as u64;
    Some(Split {
        wide,
        wide_rows,
        windows,
        dft: Arc::new(dft),
        wide_folds,
        narrow_transform_folds,
    })
}

/// A column repair from [`plan_column_repair`], ready to execute.
#[derive(Debug, Clone)]
pub struct ColumnRepairPlan {
    recovery_set_id: RecoverySetId,
    layout: Layout,
    damaged: Vec<Damaged>,
    classes: Vec<Class>,
    units: Vec<Unit>,
    rows_used: Vec<u32>,
    /// Per row of `rows_used`: the columns whose syndromes it computes, the
    /// windows of every unit whose class uses the row, merged.
    runs: Vec<Vec<Run>>,
    /// The runs cut into units of work, in row order.
    chunks: Vec<Chunk>,
    /// Indexes into `chunks`, grouped by the unit-aligned column window they
    /// fall in, so every row over one window of sources runs while it is in
    /// cache.
    windows: Vec<Vec<u32>>,
    /// Whether every window holds the same number of chunks, so whole
    /// windows make tasks of equal size.
    uniform_windows: bool,
    /// The columns read from each source slice: every run, merged across
    /// gaps shorter than [`READ_GAP`].
    reads: Vec<(u64, u64)>,
    /// Global indexes of the source slices read as inputs: every slice not
    /// wholly damaged.
    inputs: Vec<usize>,
    /// The syndrome transform over `inputs` and the exponent range of
    /// `rows_used`, when one can be built.
    dft: Option<Arc<DftPlan>>,
    /// Folds of every row by accumulation and by `dft`.
    dense_folds: u64,
    transform_folds: u64,
    /// The rows divided between accumulation and the transform.
    split: Option<Split>,
    /// Ordinary repair of the same damage, for the read-call ceiling.
    ordinary: Option<Ordinary>,
    /// A strategy chosen by the caller in place of the plan's.
    forced: Option<ColumnRepairStrategy>,
    need: ColumnRepairNeed,
    kernel: Kernel,
    singular_retries: u32,
    rebuilt_alloc: u64,
    syndrome_alloc: u64,
    max_rows: usize,
    /// Most sources a read batch of the per-row accumulation holds.
    max_batch: usize,
}

impl ColumnRepairPlan {
    /// What the damage needs.
    pub fn need(&self) -> ColumnRepairNeed {
        self.need
    }

    /// Recovery exponents the repair reads, ascending.
    pub fn recovery_exponents(&self) -> &[u32] {
        &self.rows_used
    }

    /// The damaged slices, as (file, slice index within the file), in the
    /// set's slice order.
    pub fn damaged_slices(&self) -> Vec<(FileId, u32)> {
        self.damaged
            .iter()
            .map(|d| {
                let span = self.layout.spans[d.global];
                (self.file_id(span.file), span.local)
            })
            .collect()
    }

    /// Runs of columns with their own erased slices, each with its own
    /// matrix.
    pub fn column_groups(&self) -> usize {
        let mut groups = 0;
        let mut last: Option<(usize, u64)> = None;
        for unit in &self.units {
            if last != Some((unit.class, unit.from)) {
                groups += 1;
            }
            last = Some((unit.class, unit.to));
        }
        groups
    }

    /// Row choices that were singular and replaced by another choice of held
    /// recovery blocks.
    pub fn singular_retries(&self) -> u32 {
        self.singular_retries
    }

    /// Most source slices the per-row accumulation reads and multiplies as
    /// one batch. A batch is as wide as the memory limit allows up to this
    /// cap, which by default is the kernel's own batch. A wider cap reads
    /// several kernel batches at once and multiplies them one kernel batch at
    /// a time per window and row, so each row's syndromes are swept from
    /// memory fewer times; a value below the kernel's batch narrows the
    /// kernel calls too. Reads are the same either way. For measurement: the
    /// default is the planned choice.
    pub fn limit_batch_sources(&mut self, sources: usize) {
        self.max_batch = sources.max(1);
    }

    /// How a repair of this plan computes its syndromes under
    /// `memory_limit` (the crate default when `None`) on the current rayon
    /// pool, or `None` when it does not fit.
    ///
    /// The rule, decided here and never during the repair. Every strategy
    /// that fits the memory limit is priced in accumulation folds: a fold of
    /// the transform counts one and a half, and each read call beyond the
    /// accumulation's one per source and read window counts 65,536. No
    /// strategy may make more source read calls than the larger of the
    /// accumulation's and those ordinary repair of the same damage makes
    /// under the same limit; ordinary repair's are counted from its own
    /// transform's band plan, and only when that transform would take the
    /// repair. The cheapest wins. The strategies are the accumulation of
    /// every row, the transform of every row, a split by rows (rows covering
    /// more than half the columns the widest row covers are accumulated, the
    /// others transformed, their columns copied from the accumulation's reads
    /// as far as memory holds and read again in bands after it), and a split
    /// by columns (every row transformed up to a column and accumulated after
    /// it, the column as far on as the read-call ceiling allows).
    pub fn strategy(&self, memory_limit: Option<usize>) -> Option<ColumnRepairStrategy> {
        self.arm(
            memory_limit.unwrap_or_else(default_repair_memory_limit),
            rayon::current_num_threads().max(1),
        )
        .map(Arm::strategy)
    }

    /// The parts of [`ColumnRepairPlan::strategy`] under `memory_limit`,
    /// each with its method and estimated cost; empty when the repair does
    /// not fit.
    pub fn regions(&self, memory_limit: Option<usize>) -> Vec<ColumnRepairRegion> {
        let bytes = |slot: usize| -> u64 { self.runs[slot].iter().map(|r| r.hi - r.lo).sum() };
        let sources = self.inputs.len() as u64;
        let rows = self.rows_used.len();
        let all = (0..rows).map(bytes).sum::<u64>();
        let arm = self.arm(
            memory_limit.unwrap_or_else(default_repair_memory_limit),
            rayon::current_num_threads().max(1),
        );
        let region = |rows, syndrome_bytes, method, folds| ColumnRepairRegion {
            rows,
            syndrome_bytes,
            method,
            folds,
        };
        match arm {
            None => Vec::new(),
            Some(Arm::Dense(_)) => vec![region(
                rows,
                all,
                SyndromeMethod::Accumulate,
                self.dense_folds,
            )],
            Some(Arm::Transform(_)) => vec![region(
                rows,
                all,
                SyndromeMethod::Transform,
                self.transform_folds,
            )],
            Some(Arm::SplitRows(..)) => {
                let split = self.split.as_ref().expect("a split arm has a split");
                let wide: u64 = (0..rows).filter(|&s| split.wide[s]).map(bytes).sum();
                vec![
                    region(
                        split.wide_rows,
                        wide,
                        SyndromeMethod::Accumulate,
                        split.wide_folds,
                    ),
                    region(
                        rows - split.wide_rows,
                        all - wide,
                        SyndromeMethod::Transform,
                        split.narrow_transform_folds,
                    ),
                ]
            }
            Some(Arm::SplitColumns(_, shape)) => {
                let after = self.syndrome_bytes_from(shape.cut);
                vec![
                    region(
                        rows,
                        all - after,
                        SyndromeMethod::Transform,
                        self.transform_folds_before(shape.cut),
                    ),
                    region(rows, after, SyndromeMethod::Accumulate, after * sources),
                ]
            }
        }
    }

    /// Use `strategy` in place of the plan's choice, or the plan's choice
    /// again with `None`. A forced strategy ignores the pricing and the
    /// read-call ceiling but not the memory limit: a repair whose forced
    /// strategy cannot run under it fails with
    /// [`Par2Error::ResourceLimitExceeded`], as does a forced transform or
    /// split the plan has none for. A forced split by columns transforms as
    /// many columns as 256 passes reach. For measurement and tests: the
    /// default is the planned choice.
    pub fn force_strategy(&mut self, strategy: Option<ColumnRepairStrategy>) {
        self.forced = strategy;
    }

    /// Plan-time estimates of what this repair and ordinary repair of the
    /// same damage cost under `memory_limit` (the crate default when `None`)
    /// on the current rayon pool.
    ///
    /// Column repair is priced under the strategy
    /// [`ColumnRepairPlan::strategy`] chooses, by the same rule, plus the
    /// solve of every rebuilt column. Ordinary repair is priced rebuilding
    /// every damaged slice whole: by its transform, over the bands its own
    /// band plan gives under the same limit, when that transform would take
    /// the repair, and otherwise by its dense path reading each present slice
    /// once. Read calls are priced whole on both sides.
    ///
    /// This is an estimate from the plan's model, decided at plan time and
    /// never measured. Column repair never runs ordinary repair: when
    /// [`RepairCostEstimate::ordinary_cheaper`] is set, the caller chooses
    /// whether to run ordinary repair instead. Under tight limits with many
    /// damaged slices, ordinary repair can cost less CPU, because column
    /// repair holds every rebuilt byte and its syndromes until the check
    /// passes and so has less memory left for the transform's bands.
    pub fn cost_estimate(&self, memory_limit: Option<usize>) -> RepairCostEstimate {
        let limit = memory_limit.unwrap_or_else(default_repair_memory_limit);
        let threads = rayon::current_num_threads().max(1);
        let base = self.inputs.len() as u64 * self.reads.len() as u64;
        let column = self.priced_arm(limit, threads).map(|(price, reads, _)| {
            // The arm's price counts read calls beyond the accumulation's;
            // here every call counts.
            let calls = (reads - reads.saturating_sub(base)) * READ_CALL_FOLDS;
            (price + calls + self.solve_folds(), reads)
        });
        let ordinary = self
            .ordinary
            .map(|ordinary| ordinary.cost(self.layout.slice, limit, threads));
        RepairCostEstimate {
            column: column.map(|(cost, _)| cost),
            column_read_calls: column.map(|(_, reads)| reads),
            ordinary: ordinary.map(|(cost, _)| cost),
            ordinary_read_calls: ordinary.map(|(_, reads)| reads),
            ordinary_cheaper: matches!(
                (column, ordinary),
                (Some((column, _)), Some((ordinary, _))) if ordinary <= column
            ),
        }
    }

    /// Bytes of working memory a repair of this plan uses under
    /// `memory_limit` (the crate default when `None`) on the current rayon
    /// pool, or `None` when it does not fit.
    pub fn memory_bytes(&self, memory_limit: Option<usize>) -> Option<u64> {
        self.arm(
            memory_limit.unwrap_or_else(default_repair_memory_limit),
            rayon::current_num_threads().max(1),
        )
        .map(|arm| arm.bytes())
    }

    /// Syndrome bytes of every row at and after column `cut`.
    fn syndrome_bytes_from(&self, cut: u64) -> u64 {
        self.runs
            .iter()
            .flatten()
            .map(|r| r.hi.saturating_sub(r.lo.max(cut)))
            .sum()
    }

    /// Folds of the transform over the read columns before `cut`.
    fn transform_folds_before(&self, cut: u64) -> u64 {
        self.dft.as_deref().map_or(0, |dft| {
            transform_folds(dft, &clip_windows(&self.reads, cut))
        })
    }

    /// How the syndromes are computed under `limit`; see
    /// [`ColumnRepairPlan::strategy`] for the rule.
    fn arm(&self, limit: usize, threads: usize) -> Option<Arm> {
        self.priced_arm(limit, threads).map(|(_, _, arm)| arm)
    }

    /// [`ColumnRepairPlan::arm`] with its price and source read calls.
    fn priced_arm(&self, limit: usize, threads: usize) -> Option<(u64, u64, Arm)> {
        let sources = self.inputs.len() as u64;
        // The accumulation reads each source once per read window.
        let base = sources * self.reads.len() as u64;
        let dense = || self.sizes().shape(limit, threads).map(Arm::Dense);
        let transform = |passes: u64| {
            self.dft
                .as_deref()
                .and_then(|dft| self.transform_shape(dft, limit, threads, passes))
                .map(Arm::Transform)
        };
        let rows = |passes: u64| {
            self.split.as_ref().and_then(|split| {
                self.split_shape(
                    &split.dft,
                    split.wide_rows,
                    &split.windows,
                    false,
                    limit,
                    threads,
                    passes,
                )
                .map(|(shape, split)| Arm::SplitRows(shape, split))
            })
        };
        let columns = |passes: u64| {
            self.dft.as_deref().and_then(|dft| {
                self.split_shape(
                    dft,
                    self.rows_used.len(),
                    &self.reads,
                    true,
                    limit,
                    threads,
                    passes,
                )
                .map(|(shape, split)| Arm::SplitColumns(shape, split))
            })
        };
        let price = |dense: u64, transform: u64, reads: u64| {
            dense
                + transform * TRANSFORM_FOLD_HALVES / 2
                + reads.saturating_sub(base) * READ_CALL_FOLDS
        };
        // An arm's price and source read calls.
        let priced = |arm: Arm| -> (u64, u64, Arm) {
            let (dense, transform, reads) = match arm {
                Arm::Dense(_) => (self.dense_folds, 0, base),
                Arm::Transform(shape) => (0, self.transform_folds, sources * shape.passes),
                Arm::SplitRows(_, shape) => {
                    let split = self.split.as_ref().expect("a split arm has a split");
                    (
                        split.wide_folds,
                        split.narrow_transform_folds,
                        base + sources * shape.passes,
                    )
                }
                Arm::SplitColumns(_, shape) => (
                    self.syndrome_bytes_from(shape.cut) * sources,
                    self.transform_folds_before(shape.cut),
                    base + sources * shape.passes,
                ),
            };
            (price(dense, transform, reads), reads, arm)
        };
        let forced = match self.forced {
            Some(ColumnRepairStrategy::Accumulate) => Some(dense()),
            Some(ColumnRepairStrategy::Transform) => Some(transform(TRANSFORM_MAX_PASSES)),
            Some(ColumnRepairStrategy::SplitRows) => Some(rows(TRANSFORM_MAX_PASSES)),
            Some(ColumnRepairStrategy::SplitColumns) => Some(columns(TRANSFORM_MAX_PASSES)),
            None => None,
        };
        if let Some(arm) = forced {
            return arm.map(priced);
        }
        let ceiling = self
            .ordinary
            .and_then(|ordinary| ordinary.reads(self.layout.slice, limit, threads))
            .unwrap_or(0)
            .max(base);
        let mut best: Option<(u64, u64, Arm)> = dense().map(priced);
        let mut offer = |arm: Option<Arm>| {
            if let Some(candidate) = arm.map(priced)
                && best.as_ref().is_none_or(|(b, _, _)| candidate.0 < *b)
            {
                best = Some(candidate);
            }
        };
        if let Some(per_source) = ceiling.checked_div(sources) {
            offer(transform(per_source));
            let after = ceiling.saturating_sub(base) / sources;
            offer(rows(after));
            offer(columns(after));
        }
        best
    }

    /// Folds of solving every rebuilt column from its syndromes: per column,
    /// the square of the slices damaged there.
    fn solve_folds(&self) -> u64 {
        self.units
            .iter()
            .map(|unit| {
                let rows = self.classes[unit.class].rows.len() as u64;
                rows * rows * (unit.to - unit.from)
            })
            .sum()
    }

    /// A split's batches, band and transform stripe under `limit`. The
    /// batches come first, at the width they would have alone with
    /// `accumulated` rows; what memory is left holds a band of every source
    /// over the transformed columns, as wide as fits up to all of them.
    /// Columns beyond the band are read in passes of their own after the
    /// batches, at most `max_passes`. Split by rows, the transformed columns
    /// are `windows`; split by columns, they are `windows` before a cut, the
    /// furthest a whole unit of work at which `max_passes` suffice, and
    /// never all of them. The furthest cut wins, then the stripe that keeps
    /// the most workers busy, the longest between equals.
    #[allow(clippy::too_many_arguments)]
    fn split_shape(
        &self,
        dft: &DftPlan,
        accumulated: usize,
        windows: &[(u64, u64)],
        by_columns: bool,
        limit: usize,
        threads: usize,
        max_passes: u64,
    ) -> Option<(Shape, SplitShape)> {
        let sources = self.inputs.len() as u64;
        let columns: u64 = windows.iter().map(|&(lo, hi)| hi - lo).sum();
        let widest = windows.iter().map(|&(lo, hi)| hi - lo).max()?;
        let end = windows.last()?.1;
        let unit = self.kernel.unit();
        let range = dft.output_count() as u64;
        let mut sizes = self.sizes();
        sizes.rows_used = accumulated;
        let passes = |cut: u64, cap: u64| -> u64 {
            split_pieces(windows, cut, cap, by_columns).1.len() as u64
        };
        let mut best: Option<((u64, u64), Shape, SplitShape)> = None;
        for stripe in TRANSFORM_STRIPES {
            let s = stripe as u64;
            let worker = range * s
                + dft.scratch_bytes(stripe) as u64
                + sources * std::mem::size_of::<&[u8]>() as u64;
            // The transform's tables count with the plan, in `sizes`.
            let fixed = (threads as u64 + 1) * worker;
            let Some(room) = (limit as u64).checked_sub(fixed) else {
                continue;
            };
            let Some(shape) = sizes.shape(room as usize, threads) else {
                continue;
            };
            let cap = ((room - shape.bytes) / sources.max(1)).min(columns) & !63;
            if cap == 0 || cap < TRANSFORM_MIN_BAND.min(widest) {
                continue;
            }
            let cut = if by_columns {
                // The furthest whole unit before the end that `max_passes`
                // reach; passes only grow with the cut.
                let (mut lo, mut hi) = (0u64, (end - 1) / unit);
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    if passes(mid * unit, cap) <= max_passes {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                if lo == 0 {
                    continue;
                }
                lo * unit
            } else {
                u64::MAX
            };
            let extra = passes(cut, cap);
            if extra > max_passes {
                continue;
            }
            let (held, rest) = split_pieces(windows, cut, cap, by_columns);
            let stripes: u64 = held
                .iter()
                .chain(&rest)
                .map(|&(lo, hi)| (hi - lo).div_ceil(s))
                .sum();
            let busy = (threads as u64).min(stripes);
            let key = (cut.min(end), busy);
            if best.as_ref().is_none_or(|(b, ..)| key > *b) {
                best = Some((
                    key,
                    shape,
                    SplitShape {
                        stripe,
                        cap,
                        bytes: fixed + cap * sources,
                        passes: extra,
                        cut,
                    },
                ));
            }
        }
        best.map(|(_, shape, split)| (shape, split))
    }

    /// The stripe and band the transform runs in under `limit`, keeping the
    /// most workers busy and, between equals, the longest stripe.
    fn transform_shape(
        &self,
        dft: &DftPlan,
        limit: usize,
        threads: usize,
        max_passes: u64,
    ) -> Option<TransformShape> {
        let sizes = self.sizes();
        let limit = limit as u64;
        let sources = self.inputs.len() as u64;
        let widest = self.reads.iter().map(|&(lo, hi)| hi - lo).max()?;
        if sources == 0 {
            return None;
        }
        let range = dft.output_count() as u64;
        let solve =
            (threads * self.max_rows * std::mem::size_of::<gf_simd::PreparedInputFactor>()) as u64;
        // The plan (with the transform's tables), the rebuilt columns, the
        // syndromes, the check buffer, the solve's factors and the recovery
        // read buffer.
        let base = sizes.plan
            + sizes.rebuilt_alloc
            + sizes.syndrome_alloc
            + sizes.check
            + solve
            + sizes.slice_alloc;
        let mut best: Option<(u64, TransformShape)> = None;
        for stripe in TRANSFORM_STRIPES {
            let s = stripe as u64;
            // A worker's output rows, transform scratch and source list.
            let worker = range * s
                + dft.scratch_bytes(stripe) as u64
                + sources * std::mem::size_of::<&[u8]>() as u64;
            // One spare worker arena: the short last stripe of a band.
            let fixed = base + (threads as u64 + 1) * worker;
            let Some(room) = limit.checked_sub(fixed) else {
                continue;
            };
            let band = (room / sources / s * s).min(widest);
            if band == 0 || band < s.min(widest) || band < TRANSFORM_MIN_BAND.min(widest) {
                continue;
            }
            let passes: u64 = self
                .reads
                .iter()
                .map(|&(lo, hi)| (hi - lo).div_ceil(band))
                .sum();
            if passes > max_passes {
                continue;
            }
            let busy = (threads as u64).min(band.div_ceil(s));
            if best.as_ref().is_none_or(|(b, _)| busy > *b) {
                best = Some((
                    busy,
                    TransformShape {
                        stripe,
                        band,
                        bytes: fixed + sources * band,
                        passes,
                    },
                ));
            }
        }
        best.map(|(_, shape)| shape)
    }

    fn file_id(&self, file: usize) -> FileId {
        self.layout.ids[file]
    }

    fn sizes(&self) -> Sizes {
        let slice_alloc = self
            .layout
            .slice
            .next_multiple_of(gf_simd::SPLIT_BLOCK_BYTES as u64);
        let retained = self
            .damaged
            .iter()
            .filter(|d| !d.whole(&self.layout.spans[d.global]))
            .count() as u64
            * slice_alloc;
        Sizes {
            kernel: self.kernel,
            slice_alloc,
            rebuilt_alloc: self.rebuilt_alloc,
            syndrome_alloc: self.syndrome_alloc,
            max_rows: self.max_rows,
            rows_used: self.rows_used.len(),
            retained,
            // A damaged range lies within the damaged slices, so a buffer of
            // them all, up to a write piece, writes each range in as few
            // pieces as a write piece allows.
            check: (self.damaged.len().clamp(1, VERIFY_BATCH) as u64 * slice_alloc)
                .max(WRITE_PIECE.min(self.damaged.len() as u64 * slice_alloc)),
            plan: self.heap_bytes(),
            max_batch: self.max_batch.min(
                self.inputs
                    .len()
                    .next_multiple_of(self.kernel.batch())
                    .max(1),
            ),
        }
    }

    /// Bytes the plan itself holds on the heap: it stays alive through the
    /// repair, so it counts against the same limit.
    fn heap_bytes(&self) -> u64 {
        fn vec<T>(v: &[T]) -> u64 {
            std::mem::size_of_val(v) as u64
        }
        let layout = vec(&self.layout.spans)
            + vec(&self.layout.ids)
            + self.layout.first.len() as u64
                * (std::mem::size_of::<FileId>() + std::mem::size_of::<usize>()) as u64
                * 2;
        let damaged = vec(&self.damaged) + self.damaged.iter().map(|d| vec(&d.cols)).sum::<u64>();
        let classes = vec(&self.classes)
            + self
                .classes
                .iter()
                .map(|c| vec(&c.erased) + vec(&c.rows) + vec(&c.slots) + vec(&c.inverse.data))
                .sum::<u64>();
        let runs = vec(&self.runs) + self.runs.iter().map(|r| vec(r)).sum::<u64>();
        let windows = vec(&self.windows) + self.windows.iter().map(|w| vec(w)).sum::<u64>();
        layout
            + damaged
            + classes
            + runs
            + windows
            + vec(&self.units)
            + vec(&self.rows_used)
            + vec(&self.chunks)
            + vec(&self.reads)
            + vec(&self.inputs)
            + self.dft.as_deref().map_or(0, |dft| dft.plan_bytes() as u64)
            + self.split.as_ref().map_or(0, |split| {
                vec(&split.wide) + vec(&split.windows) + split.dft.plan_bytes() as u64
            })
    }
}

/// Held recovery blocks in the order they are spent, with their packet
/// hashes checked lazily.
struct RowPool<'a> {
    set: &'a Par2FileSet,
    held: Vec<u32>,
    verdicts: Vec<Option<bool>>,
}

impl<'a> RowPool<'a> {
    fn new(set: &'a Par2FileSet) -> Self {
        let held: Vec<u32> = set.recovery_slices.keys().copied().collect();
        let verdicts = vec![None; held.len()];
        Self {
            set,
            held,
            verdicts,
        }
    }

    fn valid(&mut self, index: usize) -> bool {
        *self.verdicts[index].get_or_insert_with(|| {
            let exponent = self.held[index];
            self.set.recovery_slices[&exponent]
                .data
                .validate_packet_hash(self.set.recovery_set_id.as_bytes(), exponent)
                .unwrap_or(false)
        })
    }

    /// The first `n` valid exponents, in held order.
    fn prefix(&mut self, n: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(n);
        for index in 0..self.held.len() {
            if out.len() == n {
                break;
            }
            if self.valid(index) {
                out.push(self.held[index]);
            }
        }
        out
    }
}

fn decode_matrix(columns: &[u16], rows: &[u32]) -> Matrix {
    let k = columns.len();
    let mut data = Vec::with_capacity(k * k);
    for &exponent in rows {
        data.extend(columns.iter().map(|&c| gf::pow(c, exponent)));
    }
    Matrix {
        rows: k,
        cols: k,
        data,
    }
}

/// Peak bytes of the square matrices planning holds for `erased_sets` on
/// `threads` workers: every class keeps its inverse, and each inversion in
/// flight also holds its decode matrix and a working copy of it. The largest
/// classes are taken as the ones inverted at once.
fn matrix_workspace_bytes(erased_sets: &[Vec<usize>], threads: usize) -> u64 {
    let mut each: Vec<u64> = erased_sets
        .iter()
        .map(|erased| {
            let k = erased.len() as u64;
            k.saturating_mul(k)
                .saturating_mul(std::mem::size_of::<u16>() as u64)
        })
        .collect();
    let retained = each.iter().fold(0u64, |sum, &m| sum.saturating_add(m));
    each.sort_unstable_by(|a, b| b.cmp(a));
    let in_flight = each
        .iter()
        .take(threads.max(1))
        .fold(0u64, |sum, &m| sum.saturating_add(m.saturating_mul(2)));
    retained.saturating_add(in_flight)
}

/// The inverse of the decode matrix of `rows` over the `erased` slices, or
/// `None` when it is singular. Tries ordinary repair's eliminator first: it
/// runs on the SIMD region kernels, in parallel for large matrices, but does
/// not pivot, so a zero pivot falls back to the pivoting elimination before
/// the choice counts as singular.
fn invert(erased: &[usize], rows: &[u32], constants: &[u16]) -> Option<Matrix> {
    crate::matrix::build_decode_matrix(erased, rows, constants)
        .ok()
        .or_else(|| {
            let columns: Vec<u16> = erased.iter().map(|&g| constants[g]).collect();
            decode_matrix(&columns, rows).invert().ok()
        })
}

/// Rows chosen greedily in `candidates` order, each kept when it is
/// independent of those kept before it: the earliest full-rank choice when
/// one exists. Returns fewer than `columns.len()` rows when none does.
fn independent_rows(columns: &[u16], candidates: impl IntoIterator<Item = u32>) -> Vec<u32> {
    let k = columns.len();
    let mut basis: Vec<(usize, Vec<u16>)> = Vec::with_capacity(k);
    let mut chosen = Vec::with_capacity(k);
    for exponent in candidates {
        if chosen.len() == k {
            break;
        }
        let mut row: Vec<u16> = columns.iter().map(|&c| gf::pow(c, exponent)).collect();
        for (pivot, vector) in &basis {
            let factor = row[*pivot];
            if factor != 0 {
                for (value, &b) in row.iter_mut().zip(vector) {
                    *value ^= gf::mul(factor, b);
                }
            }
        }
        let Some(pivot) = row.iter().position(|&v| v != 0) else {
            continue;
        };
        let scale = gf::inv(row[pivot]);
        for value in &mut row {
            *value = gf::mul(*value, scale);
        }
        basis.push((pivot, row));
        chosen.push(exponent);
    }
    chosen
}

/// Plan a column repair of `damage` from the recovery blocks `set` holds.
///
/// Blocks are spent in ascending exponent order, as ordinary repair spends
/// them, and only those whose packet hash checks. Each run of columns takes
/// as many blocks as it has erased slices; when that choice is singular, the
/// earliest other choice of held blocks that solves the run is taken.
///
/// Fails with [`Par2Error::InsufficientRecoveryData`] when some column has
/// more damaged slices than usable blocks are held, with
/// [`Par2Error::ReedSolomonError`] when a run of columns has no invertible
/// choice among them or nothing is damaged, and with
/// [`Par2Error::ResourceLimitExceeded`] when the rebuilt bytes and the
/// smallest working area do not fit `memory_limit` (the crate default when
/// `None`). The decode matrices are checked against the same limit before
/// any is built: every inverse the plan keeps, and the decode matrix and
/// working copy of each inversion that runs at once on the current pool.
pub fn plan_column_repair(
    set: &Par2FileSet,
    damage: &DamageMap,
    memory_limit: Option<usize>,
) -> Result<ColumnRepairPlan> {
    plan_with_kernel(set, damage, memory_limit, Kernel::host())
}

fn plan_with_kernel(
    set: &Par2FileSet,
    damage: &DamageMap,
    memory_limit: Option<usize>,
    kernel: Kernel,
) -> Result<ColumnRepairPlan> {
    let Analysis {
        layout,
        damaged,
        segments,
        need,
    } = analyse(set, damage)?;
    if damaged.is_empty() {
        return Err(Par2Error::ReedSolomonError {
            reason: "no repair needed".to_string(),
        });
    }
    let needed = need.recovery_blocks as usize;
    let mut pool = RowPool::new(set);
    let first = pool.prefix(needed);
    if first.len() < needed {
        return Err(Par2Error::InsufficientRecoveryData {
            needed: needed as u32,
            available: first.len() as u32,
            deficit: (needed - first.len()) as u32,
        });
    }

    // One class per distinct erased set.
    let mut class_of: HashMap<Vec<usize>, usize> = HashMap::new();
    let mut erased_sets: Vec<Vec<usize>> = Vec::new();
    let mut segment_class = Vec::with_capacity(segments.len());
    for segment in &segments {
        let next = erased_sets.len();
        let class = *class_of.entry(segment.erased.clone()).or_insert(next);
        if class == next {
            erased_sets.push(segment.erased.clone());
        }
        segment_class.push(class);
    }

    // The square matrices are sized by the erased sets alone; check them
    // before building any, as the rest of the plan is checked below.
    let limit = memory_limit.unwrap_or_else(default_repair_memory_limit);
    let matrices = matrix_workspace_bytes(&erased_sets, rayon::current_num_threads());
    if matrices > limit as u64 {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!(
                "column repair inverts decode matrices of up to {} erased slices, needing {matrices} bytes of matrix workspace; the memory limit is {limit} bytes",
                erased_sets.iter().map(Vec::len).max().unwrap_or(0)
            ),
        });
    }

    let constants = gf::input_slice_constants(layout.spans.len());
    let columns = |erased: &[usize]| -> Vec<u16> { erased.iter().map(|&g| constants[g]).collect() };
    let solved: Vec<Option<(Vec<u32>, Matrix)>> = erased_sets
        .par_iter()
        .map(|erased| {
            let rows = first[..erased.len()].to_vec();
            invert(erased, &rows, &constants).map(|inverse| (rows, inverse))
        })
        .collect();
    let mut singular_retries = 0u32;
    let mut chosen: Vec<(Vec<u32>, Matrix)> = Vec::with_capacity(solved.len());
    for (class, solution) in solved.into_iter().enumerate() {
        if let Some(solution) = solution {
            chosen.push(solution);
            continue;
        }
        singular_retries += 1;
        let erased = &erased_sets[class];
        let cols = columns(erased);
        let held = pool.held.len();
        let mut candidates: Vec<u32> = Vec::with_capacity(held);
        for i in 0..held {
            if pool.valid(i) {
                candidates.push(pool.held[i]);
            }
        }
        let rows = independent_rows(&cols, candidates.iter().copied());
        let segment = segments
            .iter()
            .zip(&segment_class)
            .find(|(_, c)| **c == class)
            .map(|(s, _)| s)
            .expect("every class comes from a segment");
        if rows.len() < erased.len() {
            return Err(Par2Error::ReedSolomonError {
                reason: format!(
                    "columns {}..{} erase {} slices and no choice of the {} usable recovery blocks solves them",
                    segment.from,
                    segment.to,
                    erased.len(),
                    candidates.len()
                ),
            });
        }
        let inverse = decode_matrix(&cols, &rows).invert()?;
        chosen.push((rows, inverse));
    }

    let rows_used: Vec<u32> = chosen
        .iter()
        .flat_map(|(rows, _)| rows.iter().copied())
        .collect::<BTreeSet<u32>>()
        .into_iter()
        .collect();
    let classes: Vec<Class> = erased_sets
        .into_iter()
        .zip(chosen)
        .map(|(erased, (rows, inverse))| Class {
            slots: rows
                .iter()
                .map(|r| rows_used.binary_search(r).expect("row is used"))
                .collect(),
            erased,
            rows,
            inverse,
        })
        .collect();

    let align = kernel.align();
    let unit_len = kernel.unit();
    let slice_alloc = layout
        .slice
        .next_multiple_of(gf_simd::SPLIT_BLOCK_BYTES as u64);
    let mut units = Vec::new();
    for (segment, &class) in segments.iter().zip(&segment_class) {
        let mut from = segment.from;
        while from < segment.to {
            let to = segment.to.min((from / unit_len + 1) * unit_len);
            units.push(Unit {
                class,
                from,
                to,
                lo: from - from % align,
                hi: to.next_multiple_of(align).min(slice_alloc),
            });
            from = to;
        }
    }
    let rebuilt_alloc = units
        .iter()
        .map(|u| u.window() as u64 * classes[u.class].rows.len() as u64)
        .sum();
    let max_rows = classes.iter().map(|c| c.rows.len()).max().unwrap_or(0);

    // Each row computes its syndromes over the columns of every unit whose
    // class uses it, and nowhere else.
    let mut windows: Vec<Vec<(u64, u64)>> = vec![Vec::new(); rows_used.len()];
    for unit in &units {
        for &slot in &classes[unit.class].slots {
            windows[slot].push((unit.lo, unit.hi));
        }
    }
    let mut syndrome_alloc = 0u64;
    let mut runs = Vec::with_capacity(rows_used.len());
    let mut chunks = Vec::new();
    for (slot, windows) in windows.into_iter().enumerate() {
        let mut offset = 0usize;
        let mut row_runs = Vec::new();
        for (lo, hi) in merge_windows(windows, 0) {
            row_runs.push(Run { lo, hi, offset });
            offset += (hi - lo) as usize;
            let mut from = lo;
            while from < hi {
                let to = hi.min((from / unit_len + 1) * unit_len);
                chunks.push(Chunk {
                    slot,
                    lo: from,
                    hi: to,
                });
                from = to;
            }
        }
        syndrome_alloc += offset as u64;
        runs.push(row_runs);
    }
    let reads = merge_windows(
        runs.iter().flatten().map(|r| (r.lo, r.hi)).collect(),
        READ_GAP,
    );
    let inputs: Vec<usize> = {
        let whole: BTreeSet<usize> = damaged
            .iter()
            .filter(|d| d.whole(&layout.spans[d.global]))
            .map(|d| d.global)
            .collect();
        (0..layout.spans.len())
            .filter(|g| !whole.contains(g))
            .collect()
    };
    let (dft, dense_folds, transform_folds) =
        match transform_plan(&rows_used, &runs, &inputs, layout.spans.len()) {
            Some((dft, dense)) => {
                let folds = transform_folds(&dft, &reads);
                (Some(Arc::new(dft)), dense, folds)
            }
            None => (
                None,
                runs.iter().flatten().map(|r| r.hi - r.lo).sum::<u64>() * inputs.len() as u64,
                0,
            ),
        };
    let split = split_plan(&rows_used, &runs, &inputs, layout.spans.len());
    let ordinary = Ordinary::build(set, &layout, &damaged);
    let windows: Vec<Vec<u32>> = {
        let mut order: Vec<u32> = (0..chunks.len() as u32).collect();
        order.sort_by_key(|&i| chunks[i as usize].lo / unit_len);
        order
            .chunk_by(|&a, &b| chunks[a as usize].lo / unit_len == chunks[b as usize].lo / unit_len)
            .map(<[u32]>::to_vec)
            .collect()
    };
    let plan = ColumnRepairPlan {
        recovery_set_id: set.recovery_set_id,
        layout,
        damaged,
        classes,
        units,
        rows_used,
        runs,
        chunks,
        uniform_windows: windows.windows(2).all(|w| w[0].len() == w[1].len()),
        windows,
        reads,
        inputs,
        dft,
        dense_folds,
        transform_folds,
        split,
        ordinary,
        forced: None,
        need,
        kernel,
        singular_retries,
        rebuilt_alloc,
        syndrome_alloc,
        max_rows,
        max_batch: kernel.batch(),
    };
    if plan.memory_bytes(Some(limit)).is_none() {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!(
                "column repair rebuilds {} bytes, held until checked alongside their syndromes, and needs a working area of at least two slices of {} bytes; the memory limit is {limit} bytes",
                plan.need.rebuilt_bytes, plan.layout.slice
            ),
        });
    }
    Ok(plan)
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// One batch of sources: its global indexes and its bytes, as raw slices
/// (prepared kernels) or split-layout group streams (folded kernels).
struct Batch {
    globals: Vec<usize>,
    raw: Vec<Vec<u8>>,
    staging: Vec<Vec<u8>>,
}

impl Batch {
    fn new(kernel: Kernel, batch: usize, slice_alloc: usize) -> Self {
        match kernel {
            Kernel::Folded { .. } => Self {
                globals: Vec::with_capacity(batch),
                raw: Vec::new(),
                staging: (0..batch.div_ceil(gf_simd::FOLDED_GROUP))
                    .map(|_| vec![0u8; slice_alloc * gf_simd::FOLDED_GROUP])
                    .collect(),
            },
            Kernel::Prepared => Self {
                globals: Vec::with_capacity(batch),
                raw: (0..batch).map(|_| vec![0u8; slice_alloc]).collect(),
                staging: Vec::new(),
            },
        }
    }
}

/// Reads source slices through a caller's [`FileAccess`], keeping one range
/// reader open per file in turn and reading on without seeking where the
/// previous read ended.
struct SourceReader {
    /// The file in use, its reader (`None` when the access offers none or
    /// the file is absent) and where the reader stands.
    open: Option<OpenSource>,
}

/// A file's index, its reader if any, and where the reader stands.
type OpenSource = (usize, Option<Box<dyn FileRangeReader>>, Option<u64>);

impl SourceReader {
    /// Fill `dst[..span.len]` from the file and zero the rest; returns the
    /// bytes read, short only at the file's end.
    fn read(
        &mut self,
        access: &dyn FileAccess,
        id: &FileId,
        span: &Span,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let got = self.read_columns(access, id, span, 0, span.len, dst)?;
        dst[got..].fill(0);
        Ok(got)
    }

    /// Fill columns `windows` of `dst` from the slice, zeroing what lies past
    /// the file's end; returns the first column the file did not hold, or
    /// `None` when it held every column asked for. Other columns of `dst`
    /// are left as they were.
    fn read_windows(
        &mut self,
        access: &dyn FileAccess,
        id: &FileId,
        span: &Span,
        windows: &[(u64, u64)],
        dst: &mut [u8],
    ) -> io::Result<Option<u64>> {
        let mut short = None;
        for &(lo, hi) in windows {
            let hi = hi.min(dst.len() as u64);
            let end = hi.min(span.len);
            let mut got = 0;
            if lo < end {
                got = self.read_columns(access, id, span, lo, end, dst)?;
            }
            let read_to = lo + got as u64;
            if read_to < end && short.is_none() {
                short = Some(read_to);
            }
            if read_to < hi {
                dst[read_to as usize..hi as usize].fill(0);
            }
        }
        Ok(short)
    }

    /// Read columns `from..to` of the slice into the same columns of `dst`;
    /// returns the bytes read, short only at the file's end.
    fn read_columns(
        &mut self,
        access: &dyn FileAccess,
        id: &FileId,
        span: &Span,
        from: u64,
        to: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        self.read_into(access, id, span, from, &mut dst[from as usize..to as usize])
    }

    /// Read the slice from column `from` into `dst`; returns the bytes read,
    /// short only at the file's end.
    fn read_into(
        &mut self,
        access: &dyn FileAccess,
        id: &FileId,
        span: &Span,
        from: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        let start = span.start + from;
        let want = dst.len();
        if self
            .open
            .as_ref()
            .is_none_or(|(file, _, _)| *file != span.file)
        {
            let reader = match access.open_range_reader(id) {
                Ok(reader) => reader,
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            self.open = Some((span.file, reader, None));
        }
        let mut got = 0;
        let (_, reader, position) = self.open.as_mut().expect("opened above");
        if let Some(reader) = reader {
            if *position != Some(start) {
                reader.seek(SeekFrom::Start(start))?;
            }
            while got < want {
                match reader.read(&mut dst[got..want]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            *position = Some(start + got as u64);
        } else {
            while got < want {
                let n = match access.read_file_range_into(
                    id,
                    start + got as u64,
                    &mut dst[got..want],
                ) {
                    Ok(n) => n,
                    Err(error) if error.kind() == io::ErrorKind::NotFound && got == 0 => 0,
                    Err(error) => return Err(error),
                };
                if n == 0 {
                    break;
                }
                got += n;
            }
        }
        Ok(got)
    }
}

/// Run `background` on the current rayon pool while `foreground` runs on
/// this thread.
#[cfg(not(target_family = "wasm"))]
fn overlap<R>(background: impl FnOnce() + Send, foreground: impl FnOnce() -> R) -> R {
    rayon::in_place_scope(|scope| {
        scope.spawn(|_| background());
        foreground()
    })
}

#[cfg(target_family = "wasm")]
fn overlap<R>(background: impl FnOnce() + Send, foreground: impl FnOnce() -> R) -> R {
    background();
    foreground()
}

/// Split each row's syndrome buffer into the plan's chunks, in chunk order.
fn chunk_views<'a>(plan: &ColumnRepairPlan, syndromes: &'a mut [Vec<u8>]) -> Vec<&'a mut [u8]> {
    let mut views = Vec::with_capacity(plan.chunks.len());
    let mut rest: Vec<&'a mut [u8]> = syndromes.iter_mut().map(|s| s.as_mut_slice()).collect();
    for chunk in &plan.chunks {
        let buf = std::mem::take(&mut rest[chunk.slot]);
        let (head, tail) = buf.split_at_mut((chunk.hi - chunk.lo) as usize);
        rest[chunk.slot] = tail;
        views.push(head);
    }
    views
}

/// The plan's chunks with their syndrome views, as tasks of rows over one
/// column window: the rows of a task share the window's sources while they
/// are in cache. Windows of equal size, at least one per thread, stay whole;
/// otherwise windows split by rows into enough tasks to keep every thread
/// busy.
fn window_tasks<'a>(
    plan: &'a ColumnRepairPlan,
    syndromes: &'a mut [Vec<u8>],
) -> Vec<Vec<(&'a Chunk, &'a mut [u8])>> {
    let mut views: Vec<Option<&'a mut [u8]>> =
        chunk_views(plan, syndromes).into_iter().map(Some).collect();
    let threads = rayon::current_num_threads();
    let per = if plan.uniform_windows && plan.windows.len() >= threads {
        usize::MAX
    } else {
        plan.chunks
            .len()
            .div_ceil(threads * TASKS_PER_THREAD)
            .max(1)
    };
    let mut tasks = Vec::new();
    for window in &plan.windows {
        for rows in window.chunks(per) {
            tasks.push(
                rows.iter()
                    .map(|&i| {
                        let i = i as usize;
                        (
                            &plan.chunks[i],
                            views[i].take().expect("chunk in one window"),
                        )
                    })
                    .collect(),
            );
        }
    }
    tasks
}

/// Multiply one batch of sources into the syndromes of every row `skip`
/// does not mark, at and after column `cut`. Damaged columns of a source are
/// zero in its buffer, so every source is multiplied into every column: at a
/// column where it is erased, it adds nothing.
fn accumulate(
    plan: &ColumnRepairPlan,
    constants: &[u16],
    batch: &Batch,
    width: usize,
    syndromes: &mut [Vec<u8>],
    skip: Option<&[bool]>,
    cut: u64,
) {
    let sources = batch.globals.len();
    if sources == 0 {
        return;
    }
    // The rows accumulated, and each row's place among them.
    let rows: Vec<usize> = (0..plan.rows_used.len())
        .filter(|&slot| skip.is_none_or(|skip| !skip[slot]))
        .collect();
    let mut place = vec![0usize; plan.rows_used.len()];
    for (i, &slot) in rows.iter().enumerate() {
        place[slot] = i;
    }
    let factor = |i: usize, b: usize| gf::pow(constants[batch.globals[b]], plan.rows_used[rows[i]]);
    let slots = rows.len();
    let group = gf_simd::FOLDED_GROUP;
    let groups = sources.div_ceil(group);
    // Each kernel call takes one kernel batch (in groups of lanes on the
    // folded kernels), however wide the read batch.
    let call = match plan.kernel {
        Kernel::Folded { .. } => plan.kernel.batch().min(width).div_ceil(group),
        Kernel::Prepared => plan.kernel.batch().min(width),
    }
    .max(1);
    let mut tasks = window_tasks(plan, syndromes);
    if skip.is_some() || cut > 0 {
        // Chunks lie within one unit of work, and a cut is a whole unit.
        for task in &mut tasks {
            task.retain(|(chunk, _)| chunk.lo >= cut && skip.is_none_or(|skip| !skip[chunk.slot]));
        }
        tasks.retain(|task| !task.is_empty());
    }
    match plan.kernel {
        Kernel::Folded { gfni: true } => {
            let tables: Vec<gf_simd::AffineMulMatrices> = (0..slots * width)
                .into_par_iter()
                .map(|i| {
                    let (slot, b) = (i / width, i % width);
                    if b < sources {
                        gf_simd::precompute_affine_matrices(factor(slot, b))
                    } else {
                        gf_simd::ZERO_AFFINE
                    }
                })
                .collect();
            tasks
                .par_iter_mut()
                .flat_map_iter(|task| task.iter_mut())
                .for_each(|(chunk, dst)| {
                    let (lo, hi) = (chunk.lo as usize, chunk.hi as usize);
                    let stagings: Vec<&[u8]> = (0..groups)
                        .map(|q| &batch.staging[q][lo * group..hi * group])
                        .collect();
                    let sets: Vec<[&gf_simd::AffineMulMatrices; 6]> = (0..groups)
                        .map(|q| {
                            std::array::from_fn(|lane| {
                                let b = q * group + lane;
                                if b < sources {
                                    &tables[place[chunk.slot] * width + b]
                                } else {
                                    &gf_simd::ZERO_AFFINE
                                }
                            })
                        })
                        .collect();
                    for (stagings, sets) in stagings.chunks(call).zip(sets.chunks(call)) {
                        gf_simd::mul_acc_folded_batch(dst, stagings, sets);
                    }
                });
        }
        Kernel::Folded { gfni: false } => {
            let tables: Vec<gf_simd::Shuffle2xTables> = (0..slots * width)
                .into_par_iter()
                .map(|i| {
                    let (slot, b) = (i / width, i % width);
                    if b < sources {
                        gf_simd::precompute_shuffle2x_tables(factor(slot, b))
                    } else {
                        gf_simd::ZERO_SHUFFLE2X
                    }
                })
                .collect();
            tasks
                .par_iter_mut()
                .flat_map_iter(|task| task.iter_mut())
                .for_each(|(chunk, dst)| {
                    let (lo, hi) = (chunk.lo as usize, chunk.hi as usize);
                    let stagings: Vec<&[u8]> = (0..groups)
                        .map(|q| &batch.staging[q][lo * group..hi * group])
                        .collect();
                    let sets: Vec<[&gf_simd::Shuffle2xTables; 6]> = (0..groups)
                        .map(|q| {
                            std::array::from_fn(|lane| {
                                let b = q * group + lane;
                                if b < sources {
                                    &tables[place[chunk.slot] * width + b]
                                } else {
                                    &gf_simd::ZERO_SHUFFLE2X
                                }
                            })
                        })
                        .collect();
                    for (stagings, sets) in stagings.chunks(call).zip(sets.chunks(call)) {
                        gf_simd::mul_acc_shuffle2x_batch(dst, stagings, sets);
                    }
                });
        }
        Kernel::Prepared => {
            let tables: Vec<gf_simd::PreparedInputFactor> = (0..slots * sources)
                .into_par_iter()
                .map(|i| gf_simd::prepare_input_factor(factor(i / sources, i % sources)))
                .collect();
            tasks
                .par_iter_mut()
                .flat_map_iter(|task| task.iter_mut())
                .for_each(|(chunk, dst)| {
                    let (lo, hi) = (chunk.lo as usize, chunk.hi as usize);
                    let srcs: Vec<gf_simd::PreparedFactorSrc<'_>> = (0..sources)
                        .map(|b| gf_simd::PreparedFactorSrc {
                            prepared: &tables[place[chunk.slot] * sources + b],
                            src: &batch.raw[b][lo..hi],
                        })
                        .collect();
                    for srcs in srcs.chunks(call) {
                        gf_simd::mul_acc_input_batch_prepared(dst, srcs);
                    }
                });
        }
    }
}

/// The syndromes of row `slot` over a unit's window.
fn syndrome_view<'a>(
    plan: &ColumnRepairPlan,
    syndromes: &'a [Vec<u8>],
    slot: usize,
    unit: &Unit,
) -> &'a [u8] {
    let runs = &plan.runs[slot];
    let run = &runs[runs.partition_point(|r| r.hi <= unit.lo)];
    debug_assert!(run.lo <= unit.lo && unit.hi <= run.hi);
    let at = run.offset + (unit.lo - run.lo) as usize;
    &syndromes[slot][at..at + unit.window()]
}

/// Turn the syndromes into each unit's erased columns: row `i` of a unit's
/// output is row `i` of its class's inverse applied to the syndromes of the
/// class's rows.
/// `rebuilt` holds one zeroed buffer per unit, from [`rebuilt_buffers`].
fn solve(plan: &ColumnRepairPlan, syndromes: &[Vec<u8>], rebuilt: &mut [Vec<u8>]) {
    rebuilt
        .par_iter_mut()
        .zip(plan.units.par_iter())
        .flat_map(|(out, unit)| {
            let w = unit.window();
            out.par_chunks_mut(w)
                .enumerate()
                .map(move |(i, dst)| (unit, i, dst))
        })
        .for_each(|(unit, i, dst)| {
            let class = &plan.classes[unit.class];
            let k = class.rows.len();
            let row = &class.inverse.data[i * k..(i + 1) * k];
            let terms: Vec<(gf_simd::PreparedInputFactor, &[u8])> = row
                .iter()
                .zip(&class.slots)
                .filter(|(f, _)| **f != 0)
                .map(|(&f, &slot)| {
                    (
                        gf_simd::prepare_input_factor(f),
                        syndrome_view(plan, syndromes, slot, unit),
                    )
                })
                .collect();
            let w = unit.window();
            let mut at = 0;
            while at < w {
                let end = w.min(at + SOLVE_TILE);
                let srcs: Vec<gf_simd::PreparedFactorSrc<'_>> = terms
                    .iter()
                    .map(|(prepared, src)| gf_simd::PreparedFactorSrc {
                        prepared,
                        src: &src[at..end],
                    })
                    .collect();
                for batch in srcs.chunks(PREPARED_BATCH) {
                    gf_simd::mul_acc_input_batch_prepared(&mut dst[at..end], batch);
                }
                at = end;
            }
        });
}

/// One zeroed buffer per unit for its rebuilt columns, a row per erased
/// slice.
fn rebuilt_buffers(plan: &ColumnRepairPlan) -> Vec<Vec<u8>> {
    plan.units
        .iter()
        .map(|u| resident(u.window() * plan.classes[u.class].rows.len()))
        .collect()
}

/// A zeroed buffer whose pages are written now. A zeroed allocation is
/// mapped lazily; a buffer first written after the syndrome work would take
/// fresh pages while the pages that work freed stay with the allocator.
fn resident(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    std::hint::black_box(&mut buf);
    buf.fill(0);
    buf
}

/// Compute syndromes by the transform, one band of columns per pass, in
/// column order. A pass reads the band from every source, zeroes their
/// damaged columns, turns it into the transform's exponent range a stripe at
/// a time, and adds the columns of each row `skip` does not mark to its
/// syndromes.
#[allow(clippy::too_many_arguments)]
fn transform_syndromes(
    plan: &ColumnRepairPlan,
    dft: &DftPlan,
    stripe: usize,
    bands: &[(u64, u64)],
    access: &dyn FileAccess,
    ids: &[FileId],
    reader: &mut SourceReader,
    cursor: &mut SyndromeCursor<'_>,
    skip: Option<&[bool]>,
    uncovered: &mut BTreeSet<usize>,
    options: &RepairOptions,
) -> Result<()> {
    let sources = plan.inputs.len();
    let partial: HashMap<usize, &Damaged> = plan
        .damaged
        .iter()
        .filter(|d| !d.whole(&plan.layout.spans[d.global]))
        .map(|d| (d.global, d))
        .collect();
    let widest = bands.iter().map(|&(lo, hi)| hi - lo).max().unwrap_or(0);
    let mut staging = vec![0u8; sources * widest as usize];
    let arenas = arenas();
    let mut done = 0u64;
    for (pass, &(from, to)) in bands.iter().enumerate() {
        cancelled(options)?;
        let len = (to - from) as usize;
        for (i, &g) in plan.inputs.iter().enumerate() {
            let span = plan.layout.spans[g];
            let dst = &mut staging[i * len..(i + 1) * len];
            let end = to.min(span.len);
            let got = if from < end {
                reader.read_into(
                    access,
                    &ids[span.file],
                    &span,
                    from,
                    &mut dst[..(end - from) as usize],
                )?
            } else {
                0
            };
            dst[got..].fill(0);
            let damaged = partial.get(&g);
            let read_to = from + got as u64;
            if read_to < end {
                // A source that ends early is fine only inside its reported
                // damage.
                let at = read_to & !1;
                let covered = damaged
                    .is_some_and(|d| d.cols.iter().any(|&(a, b)| a <= at && span.width() <= b));
                if !covered {
                    uncovered.insert(g);
                }
            }
            if let Some(d) = damaged {
                // Erased columns contribute nothing to the syndromes.
                for &(a, b) in &d.cols {
                    let (a, b) = (a.max(from), b.min(to));
                    if a < b {
                        dst[(a - from) as usize..(b - from) as usize].fill(0);
                    }
                }
            }
        }
        transform_band(
            plan,
            dft,
            stripe,
            (from, to),
            &staging[..sources * len],
            cursor,
            &arenas,
            skip,
        )?;
        done += len as u64 * sources as u64;
        progress(
            options,
            ProgressStage::Repairing,
            pass as u32 + 1,
            bands.len() as u32,
            done,
        );
    }
    Ok(())
}

/// Cut `windows` into pieces of at most `cap` columns, in order.
fn cut_windows(windows: &[(u64, u64)], cap: u64) -> Vec<(u64, u64)> {
    windows
        .iter()
        .flat_map(|&(lo, hi)| {
            (lo..hi)
                .step_by(cap.max(1) as usize)
                .map(move |from| (from, hi.min(from + cap)))
        })
        .collect()
}

/// The parts of `windows` before column `cut`.
fn clip_windows(windows: &[(u64, u64)], cut: u64) -> Vec<(u64, u64)> {
    windows
        .iter()
        .filter(|&&(lo, _)| lo < cut)
        .map(|&(lo, hi)| (lo, hi.min(cut)))
        .collect()
}

/// The parts of `windows` at and after column `from`.
fn clip_windows_from(windows: &[(u64, u64)], from: u64) -> Vec<(u64, u64)> {
    windows
        .iter()
        .filter(|&&(_, hi)| hi > from)
        .map(|&(lo, hi)| (lo.max(from), hi))
        .collect()
}

/// The pieces a split's band holds from the batches' reads, and the pieces
/// read after them.
type HeldAndRest = (Vec<(u64, u64)>, Vec<(u64, u64)>);

/// The transform half of a split: its plan, the rows it leaves alone (split
/// by rows), its shape and the columns it covers.
type SplitTransform<'a> = (
    &'a DftPlan,
    Option<&'a [bool]>,
    SplitShape,
    &'a [(u64, u64)],
);

/// A split's transformed columns of `windows` as the pieces a band of `cap`
/// columns holds from the batches' reads and the pieces read after them, a
/// band at a time, each in column order. Split by rows the band holds the
/// first pieces of `cap` columns that fit it whole. Split by columns
/// (`by_columns`) the columns are those before `cut`, and the band holds the
/// last `cap` of them, so the batches need not read the others.
fn split_pieces(windows: &[(u64, u64)], cut: u64, cap: u64, by_columns: bool) -> HeldAndRest {
    if !by_columns {
        let mut pieces = cut_windows(windows, cap);
        let mut total = 0;
        let held = pieces
            .iter()
            .take_while(|&&(lo, hi)| {
                total += hi - lo;
                total <= cap
            })
            .count();
        let rest = pieces.split_off(held);
        return (pieces, rest);
    }
    let mut early = clip_windows(windows, cut);
    let mut held = Vec::new();
    let mut room = cap;
    while room > 0
        && let Some(last) = early.last_mut()
    {
        let take = room.min(last.1 - last.0);
        held.push((last.1 - take, last.1));
        room -= take;
        last.1 -= take;
        if last.0 == last.1 {
            early.pop();
        }
    }
    held.reverse();
    (held, cut_windows(&early, cap))
}

/// Per worker: transform scratch and output rows for one stripe.
type Arena = Option<(DftScratch, Vec<u8>)>;

fn arenas() -> Vec<Mutex<Arena>> {
    (0..rayon::current_num_threads().max(1))
        .map(|_| Mutex::new(None))
        .collect()
}

/// Each row's syndromes, handed out in column order across bands: `taken`
/// is how far into the row's buffer `rest` starts, `next` the row's first
/// run not yet passed.
struct SyndromeCursor<'a> {
    rest: Vec<&'a mut [u8]>,
    taken: Vec<usize>,
    next: Vec<usize>,
}

impl<'a> SyndromeCursor<'a> {
    fn new(syndromes: &'a mut [Vec<u8>]) -> Self {
        let rest: Vec<&'a mut [u8]> = syndromes.iter_mut().map(|s| s.as_mut_slice()).collect();
        let rows = rest.len();
        Self {
            rest,
            taken: vec![0; rows],
            next: vec![0; rows],
        }
    }

    /// Cursors over each row's syndromes before column `at` and from it on.
    fn split(plan: &ColumnRepairPlan, syndromes: &'a mut [Vec<u8>], at: u64) -> (Self, Self) {
        let rows = syndromes.len();
        let mut early = Self {
            rest: Vec::with_capacity(rows),
            taken: vec![0; rows],
            next: vec![0; rows],
        };
        let mut late = Self {
            rest: Vec::with_capacity(rows),
            taken: Vec::with_capacity(rows),
            next: Vec::with_capacity(rows),
        };
        for (runs, buf) in plan.runs.iter().zip(syndromes.iter_mut()) {
            let next = runs.partition_point(|r| r.hi <= at);
            let offset = runs
                .get(next)
                .map_or(buf.len(), |r| r.offset + at.saturating_sub(r.lo) as usize);
            let (before, after) = buf.split_at_mut(offset);
            early.rest.push(before);
            late.rest.push(after);
            late.taken.push(offset);
            late.next.push(next);
        }
        (early, late)
    }
}

/// Transform columns `from..to` of every source, held in `staging` one
/// source after another, a stripe at a time, and add each row's columns to
/// its syndromes; rows `skip` marks are left alone. Bands must come in
/// column order.
#[allow(clippy::too_many_arguments)]
fn transform_band(
    plan: &ColumnRepairPlan,
    dft: &DftPlan,
    stripe: usize,
    (from, to): (u64, u64),
    staging: &[u8],
    cursor: &mut SyndromeCursor<'_>,
    arenas: &[Mutex<Arena>],
    skip: Option<&[bool]>,
) -> Result<()> {
    let sources = plan.inputs.len();
    let len = (to - from) as usize;
    let first = dft.outputs().start;
    let stripes: Vec<(u64, u64)> = (from..to)
        .step_by(stripe)
        .map(|c| (c, to.min(c + stripe as u64)))
        .collect();
    let SyndromeCursor { rest, taken, next } = cursor;
    // Per stripe: (row in the transform's range, column in the stripe,
    // the row's syndromes there).
    let mut pieces: Vec<Vec<(usize, usize, &mut [u8])>> = Vec::with_capacity(stripes.len());
    for &(c0, c1) in &stripes {
        let mut list = Vec::new();
        for (slot, runs) in plan.runs.iter().enumerate() {
            if skip.is_some_and(|skip| skip[slot]) {
                continue;
            }
            while next[slot] < runs.len() && runs[next[slot]].hi <= c0 {
                next[slot] += 1;
            }
            for run in runs[next[slot]..].iter().take_while(|r| r.lo < c1) {
                let (a, b) = (run.lo.max(c0), run.hi.min(c1));
                let at = run.offset + (a - run.lo) as usize;
                let buf = std::mem::take(&mut rest[slot]);
                let (piece, tail) = buf[at - taken[slot]..].split_at_mut((b - a) as usize);
                rest[slot] = tail;
                taken[slot] = at + (b - a) as usize;
                list.push((
                    (plan.rows_used[slot] - first) as usize,
                    (a - c0) as usize,
                    piece,
                ));
            }
        }
        pieces.push(list);
    }
    stripes
        .par_iter()
        .zip(pieces)
        .try_for_each(|(&(c0, c1), list)| -> Result<()> {
            let slen = (c1 - c0) as usize;
            let off = (c0 - from) as usize;
            let srcs: Vec<&[u8]> = (0..sources)
                .map(|i| &staging[i * len + off..i * len + off + slen])
                .collect();
            let worker = rayon::current_thread_index().unwrap_or(0) % arenas.len();
            let mut arena = arenas[worker]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (scratch, out) =
                arena.get_or_insert_with(|| (DftScratch::new(dft, slen), Vec::new()));
            if scratch.stripe_len() != slen {
                *scratch = DftScratch::new(dft, slen);
            }
            out.clear();
            out.resize(dft.output_count() * slen, 0);
            dft.transform_stripe(&srcs, out, scratch, &|| false)
                .map_err(|error| Par2Error::ReedSolomonError {
                    reason: format!("syndrome transform: {error}"),
                })?;
            for (row, at, dst) in list {
                let src = &out[row * slen + at..][..dst.len()];
                for (d, s) in dst.iter_mut().zip(src) {
                    *d ^= s;
                }
            }
            Ok(())
        })
}

fn progress(options: &RepairOptions, stage: ProgressStage, current: u32, total: u32, bytes: u64) {
    if let Some(callback) = &options.progress {
        callback(ProgressUpdate {
            stage,
            current,
            total,
            bytes_processed: bytes,
            total_bytes: None,
            phase: ProgressPhase::Whole,
        });
    }
}

fn cancelled(options: &RepairOptions) -> Result<()> {
    crate::repair::check_cancel(options)
}

/// Rebuild the damaged columns `plan` names and write them through
/// `file_access`.
///
/// Reads each recovery block the plan uses once, and of each source slice
/// only the columns it needs; wholly damaged slices and missing files are
/// not read. The syndromes are computed on the current rayon pool as
/// [`ColumnRepairPlan::strategy`] chose. Accumulation reads sources once, in
/// batches in the set's slice order, the next batch read while the last is
/// multiplied in. The transform reads a band of columns from every source
/// at once, in as many bands as the memory limit requires. A split by rows
/// does both: its wide rows by accumulation, and its narrow rows by the
/// transform over columns copied from the same batches, with any that do
/// not fit read in bands afterwards. A split by columns accumulates every
/// row after its cut, transforms the last columns before the cut from
/// copies of the same batches, which start at those columns, and reads the
/// earlier ones in bands afterwards. Every rebuilt slice is then checked
/// against the set's MD5 and CRC32; when any fails, the repair returns
/// [`Par2Error::DamageNotCovered`] and writes nothing. Otherwise each
/// damaged range is written with one [`FileAccess::write_file_range`] call
/// (ranges longer than 16 MiB in 16 MiB pieces).
///
/// `options.memory_limit` (the crate default when `None`) bounds the working
/// memory: the plan, the rebuilt bytes and their syndromes, a batch of
/// sources or a band of every source, the buffer rebuilt slices are checked
/// in and written from (32 slices or 16 MiB, whichever is larger, and no
/// more than the damaged slices), and, on the batched path
/// when they fit, the damaged slices from their first read so they need not
/// be read again to be checked. The process's own memory and the
/// allocator's overhead are outside it. `options.cancel` is honoured between batches and bands;
/// `options.progress` reports each phase. Like ordinary repair, recovery blocks given as
/// [`RecoverySliceData::Provided`](crate::packet::RecoverySliceData::Provided)
/// are read through [`FileAccess::read_recovery_range_into`].
pub fn execute_column_repair(
    plan: &ColumnRepairPlan,
    set: &Par2FileSet,
    file_access: &mut dyn FileAccess,
    options: &RepairOptions,
) -> Result<ColumnRepairOutcome> {
    if set.recovery_set_id != plan.recovery_set_id
        || set.slice_size != plan.layout.slice
        || set.recovery_file_ids != plan.layout.ids
    {
        return Err(Par2Error::ReedSolomonError {
            reason: "the column repair plan was made for another recovery set".to_string(),
        });
    }
    cancelled(options)?;
    let _cache_retention = crate::file_cache::CacheEvictionDeferral::acquire();
    let sizes = plan.sizes();
    let limit = options
        .memory_limit
        .unwrap_or_else(default_repair_memory_limit);
    let arm = plan
        .arm(limit, rayon::current_num_threads().max(1))
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: format!(
                "column repair rebuilds {} bytes, held until checked, and does not fit the {limit} byte memory limit",
                plan.need.rebuilt_bytes
            ),
        })?;
    let slice_alloc = sizes.slice_alloc as usize;
    let constants = gf::input_slice_constants(plan.layout.spans.len());
    let ids = &set.recovery_file_ids;
    let mut syndromes: Vec<Vec<u8>> = plan
        .runs
        .iter()
        .map(|runs| vec![0u8; runs.last().map_or(0, |r| r.offset + (r.hi - r.lo) as usize)])
        .collect();
    // Buffers that outlive the syndromes are taken, and their pages written,
    // before the syndrome work, so they do not add fresh pages beside the
    // ones that work frees.
    let mut rebuilt = rebuilt_buffers(plan);
    let mut check = resident(sizes.check as usize);

    // Recovery blocks: each starts the syndromes of the row it is, over that
    // row's columns only.
    let mut recovery_files: HashMap<PathBuf, File> = HashMap::new();
    let mut buffer = vec![0u8; slice_alloc];
    for (index, &exponent) in plan.rows_used.iter().enumerate() {
        cancelled(options)?;
        let recovery =
            set.recovery_slices
                .get(&exponent)
                .ok_or_else(|| Par2Error::ReedSolomonError {
                    reason: format!("recovery block {exponent} is not in the set"),
                })?;
        let runs = &plan.runs[index];
        for (lo, hi) in merge_windows(runs.iter().map(|r| (r.lo, r.hi)).collect(), READ_GAP) {
            let (lo, hi) = (lo as usize, (hi as usize).min(slice_alloc));
            fill_recovery_chunk(
                &recovery.data,
                exponent,
                lo,
                &mut buffer[lo..hi],
                &mut recovery_files,
                &*file_access,
            )?;
        }
        let syndrome = &mut syndromes[index];
        for run in runs {
            let len = (run.hi - run.lo) as usize;
            syndrome[run.offset..run.offset + len]
                .copy_from_slice(&buffer[run.lo as usize..run.hi as usize]);
        }
        progress(
            options,
            ProgressStage::ReadingRecovery,
            index as u32 + 1,
            plan.rows_used.len() as u32,
            (index as u64 + 1) * plan.layout.slice,
        );
    }
    drop(recovery_files);
    // The split-layout kernels accumulate in their own layout; the
    // transform works on plain bytes.
    let folded = !matches!(arm, Arm::Transform(_)) && matches!(plan.kernel, Kernel::Folded { .. });
    // What a split transforms, which accumulation leaves alone: the narrow
    // rows, or every row's columns before the cut.
    let narrow: Option<Vec<bool>> = match arm {
        Arm::SplitRows(..) => {
            let split = plan.split.as_ref().expect("a split arm has a split");
            Some(split.wide.iter().map(|&wide| !wide).collect())
        }
        _ => None,
    };
    let skip = narrow.as_deref();
    let cut = match arm {
        Arm::SplitColumns(_, shape) => shape.cut,
        _ => 0,
    };
    let accumulated = |slot: usize| skip.is_none_or(|skip| !skip[slot]);
    if folded {
        syndromes
            .par_iter_mut()
            .enumerate()
            .filter(|(slot, _)| accumulated(*slot))
            .for_each(|(_, s)| gf_simd::altmap_encode(s));
    }

    // Sources: every slice not wholly damaged, once, in slice order.
    let mut retained: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut uncovered: BTreeSet<usize> = BTreeSet::new();
    let mut reader = SourceReader { open: None };
    let whole: BTreeSet<usize> = plan
        .damaged
        .iter()
        .filter(|d| d.whole(&plan.layout.spans[d.global]))
        .map(|d| d.global)
        .collect();
    let partial: HashMap<usize, usize> = plan
        .damaged
        .iter()
        .enumerate()
        .filter(|(_, d)| !whole.contains(&d.global))
        .map(|(i, d)| (d.global, i))
        .collect();
    let (source_slices_read, width) = match arm {
        Arm::Transform(transform) => {
            drop(buffer);
            let dft = plan.dft.as_deref().expect("a transform arm has a plan");
            transform_syndromes(
                plan,
                dft,
                transform.stripe,
                &cut_windows(&plan.reads, transform.band),
                &*file_access,
                ids,
                &mut reader,
                &mut SyndromeCursor::new(&mut syndromes),
                None,
                &mut uncovered,
                options,
            )?;
            (plan.inputs.len() as u32, plan.inputs.len())
        }
        Arm::Dense(shape) | Arm::SplitRows(shape, _) | Arm::SplitColumns(shape, _) => {
            let width = shape.batch;
            // A split's transform takes its columns of every source from
            // these reads: per window, one source after another. Its plan,
            // the rows it leaves alone, its shape and its columns:
            let split: Option<SplitTransform<'_>> = match arm {
                Arm::SplitRows(_, shape) => {
                    let split = plan.split.as_ref().expect("a split arm has a split");
                    Some((
                        &*split.dft,
                        Some(&split.wide[..]),
                        shape,
                        &split.windows[..],
                    ))
                }
                Arm::SplitColumns(_, shape) => Some((
                    plan.dft
                        .as_deref()
                        .expect("a split by columns has a transform"),
                    None,
                    shape,
                    &plan.reads[..],
                )),
                _ => None,
            };
            // Pieces of the transformed columns: those the split's band
            // holds are copied from these reads, the rest read in passes of
            // their own after them.
            let (held, rest) = split.map_or_else(Default::default, |(_, _, shape, windows)| {
                split_pieces(windows, shape.cut, shape.cap, shape.cut != u64::MAX)
            });
            // Split by columns, the batches read from the first held column
            // on: the columns before it are read by the passes alone.
            let boundary = match arm {
                Arm::SplitColumns(..) => held.first().map_or(0, |&(lo, _)| lo),
                _ => 0,
            };
            let dense_reads = clip_windows_from(&plan.reads, boundary);
            let mut band: Vec<Vec<u8>> = held
                .iter()
                .map(|&(lo, hi)| vec![0u8; (hi - lo) as usize * plan.inputs.len()])
                .collect();
            let mut sets = [
                Batch::new(plan.kernel, width, slice_alloc),
                Batch::new(plan.kernel, width, slice_alloc),
            ];
            let batches: Vec<&[usize]> = plan.inputs.chunks(width).collect();
            let mut pool: Vec<Vec<u8>> = if shape.retain {
                (0..partial.len())
                    .map(|_| Vec::with_capacity(slice_alloc))
                    .collect()
            } else {
                Vec::new()
            };
            let mut read_batch = |into: &mut Batch,
                                  index: usize,
                                  retained: &mut HashMap<usize, Vec<u8>>,
                                  uncovered: &mut BTreeSet<usize>|
             -> Result<()> {
                into.globals.clear();
                let globals = batches[index];
                for (b, &g) in globals.iter().enumerate() {
                    let span = plan.layout.spans[g];
                    let dst: &mut [u8] = match plan.kernel {
                        Kernel::Folded { .. } => &mut buffer,
                        Kernel::Prepared => &mut into.raw[b],
                    };
                    let damaged = partial.get(&g).map(|&i| &plan.damaged[i]);
                    // A damaged slice kept for its check is read whole; every other
                    // source only at the columns some row computes.
                    let whole_read = shape.retain && damaged.is_some();
                    let short = if whole_read {
                        let got = reader.read(&*file_access, &ids[span.file], &span, dst)? as u64;
                        (got < span.len).then_some(got)
                    } else {
                        reader.read_windows(
                            &*file_access,
                            &ids[span.file],
                            &span,
                            &dense_reads,
                            dst,
                        )?
                    };
                    if let Some(got) = short {
                        // A source that ends early is fine only inside its reported
                        // damage.
                        let from = got & !1;
                        let covered = damaged.is_some_and(|d| {
                            d.cols.iter().any(|&(a, b)| a <= from && span.width() <= b)
                        });
                        if !covered {
                            uncovered.insert(g);
                        }
                    }
                    if let Some(d) = damaged {
                        // Erased columns contribute nothing to the syndromes.
                        for &(a, b) in &d.cols {
                            dst[a as usize..b as usize].fill(0);
                        }
                        if whole_read {
                            let mut kept = pool.pop().unwrap_or_default();
                            kept.extend_from_slice(dst);
                            retained.insert(g, kept);
                        }
                    }
                    if split.is_some() {
                        let source = index * width + b;
                        for (&(lo, hi), held) in held.iter().zip(band.iter_mut()) {
                            let len = (hi - lo) as usize;
                            held[source * len..(source + 1) * len]
                                .copy_from_slice(&dst[lo as usize..hi as usize]);
                        }
                    }
                    if let Kernel::Folded { .. } = plan.kernel {
                        let group = gf_simd::FOLDED_GROUP;
                        let staging = &mut into.staging[b / group];
                        if whole_read {
                            gf_simd::split_encode_scatter(dst, staging, b % group);
                        } else {
                            for &(lo, hi) in &dense_reads {
                                let (lo, hi) = (lo as usize, (hi as usize).min(slice_alloc));
                                gf_simd::split_encode_scatter(
                                    &dst[lo..hi],
                                    &mut staging[lo * group..hi * group],
                                    b % group,
                                );
                            }
                        }
                    }
                    into.globals.push(g);
                }
                Ok(())
            };
            let mut source_slices_read = 0u32;
            if let Some(first) = batches.first() {
                read_batch(&mut sets[0], 0, &mut retained, &mut uncovered)?;
                source_slices_read += first.len() as u32;
            }
            for index in 0..batches.len() {
                cancelled(options)?;
                let (left, right) = sets.split_at_mut(1);
                let (current, next) = if index % 2 == 0 {
                    (&left[0], &mut right[0])
                } else {
                    (&right[0], &mut left[0])
                };
                let following = batches.get(index + 1).copied();
                let syndromes_ref = &mut syndromes;
                let constants_ref = &constants;
                let result = overlap(
                    move || {
                        accumulate(
                            plan,
                            constants_ref,
                            current,
                            width,
                            syndromes_ref,
                            skip,
                            cut,
                        )
                    },
                    || match following {
                        Some(_) => read_batch(next, index + 1, &mut retained, &mut uncovered),
                        None => Ok(()),
                    },
                );
                result?;
                if let Some(globals) = following {
                    source_slices_read += globals.len() as u32;
                }
                progress(
                    options,
                    ProgressStage::Repairing,
                    index as u32 + 1,
                    batches.len() as u32,
                    u64::from(source_slices_read) * plan.layout.slice,
                );
            }
            drop(sets);
            drop(buffer);
            // The transform adds plain bytes.
            if folded {
                syndromes
                    .par_iter_mut()
                    .enumerate()
                    .filter(|(slot, _)| accumulated(*slot))
                    .for_each(|(_, s)| gf_simd::altmap_decode(s));
            }
            if let Some((dft, wide, shape, _)) = split {
                cancelled(options)?;
                let arenas = arenas();
                // The held pieces come first so their band is freed before
                // the passes take theirs. Split by rows they are the first
                // columns; split by columns, the last before the cut, so
                // the syndromes divide at the boundary.
                let (mut early, mut late) = SyndromeCursor::split(plan, &mut syndromes, boundary);
                for (&piece, held) in held.iter().zip(&band) {
                    transform_band(
                        plan,
                        dft,
                        shape.stripe,
                        piece,
                        held,
                        &mut late,
                        &arenas,
                        wide,
                    )?;
                }
                drop(band);
                drop(arenas);
                transform_syndromes(
                    plan,
                    dft,
                    shape.stripe,
                    &rest,
                    &*file_access,
                    ids,
                    &mut reader,
                    if boundary > 0 { &mut early } else { &mut late },
                    wide,
                    &mut uncovered,
                    options,
                )?;
            }
            (source_slices_read, width)
        }
    };
    solve(plan, &syndromes, &mut rebuilt);
    drop(syndromes);

    // Where each damaged slice's rebuilt columns are: (unit, row).
    let mut pieces: Vec<Vec<(usize, usize)>> = vec![Vec::new(); plan.damaged.len()];
    let position: HashMap<usize, usize> = plan
        .damaged
        .iter()
        .enumerate()
        .map(|(i, d)| (d.global, i))
        .collect();
    for (u, unit) in plan.units.iter().enumerate() {
        for (row, g) in plan.classes[unit.class].erased.iter().enumerate() {
            pieces[position[g]].push((u, row));
        }
    }
    for list in &mut pieces {
        list.sort_unstable_by_key(|&(u, _)| plan.units[u].from);
    }
    let overlay = |d: usize, dst: &mut [u8]| {
        for &(u, row) in &pieces[d] {
            let unit = &plan.units[u];
            let w = unit.window();
            let base = row * w;
            let (from, to) = (unit.from as usize, unit.to as usize);
            let lo = unit.lo as usize;
            dst[from..to].copy_from_slice(&rebuilt[u][base + from - lo..base + to - lo]);
        }
    };

    // Check every rebuilt slice before anything is written.
    let expected = |d: usize| -> Result<crate::types::SliceChecksum> {
        let span = plan.layout.spans[plan.damaged[d].global];
        let id = &ids[span.file];
        set.slice_checksums
            .get(id)
            .and_then(|sums| sums.get(span.local as usize))
            .copied()
            .ok_or_else(|| Par2Error::InsufficientCriticalData {
                reason: format!("no slice checksum for slice {} of {id:?}", span.local),
            })
    };
    let mut damaged_slices_reread = 0u32;
    let order: Vec<usize> = (0..plan.damaged.len()).collect();
    let per_check = check.len() / slice_alloc;
    for (step, chunk) in order.chunks(per_check).enumerate() {
        cancelled(options)?;
        let mut bufs: Vec<&mut [u8]> = check
            .chunks_exact_mut(slice_alloc)
            .take(chunk.len())
            .collect();
        for (&d, buf) in chunk.iter().zip(bufs.iter_mut()) {
            let g = plan.damaged[d].global;
            match retained.remove(&g) {
                Some(kept) => buf.copy_from_slice(&kept),
                None if whole.contains(&g) => buf.fill(0),
                None => {
                    let span = plan.layout.spans[g];
                    reader.read(&*file_access, &ids[span.file], &span, buf)?;
                    damaged_slices_reread += 1;
                }
            }
        }
        bufs.par_iter_mut()
            .zip(chunk.par_iter())
            .for_each(|(buf, &d)| overlay(d, buf));
        let slices: Vec<&[u8]> = bufs
            .iter()
            .zip(chunk)
            .map(|(buf, &d)| &buf[..plan.layout.spans[plan.damaged[d].global].len as usize])
            .collect();
        let sums = chunk
            .iter()
            .map(|&d| expected(d))
            .collect::<Result<Vec<_>>>()?;
        let verdicts = check_slices(&slices, &sums, plan.layout.slice);
        for (&d, ok) in chunk.iter().zip(verdicts) {
            if !ok {
                uncovered.insert(plan.damaged[d].global);
            }
        }
        progress(
            options,
            ProgressStage::Verifying,
            step as u32 + 1,
            plan.damaged.len().div_ceil(per_check) as u32,
            ((step * per_check + chunk.len()) as u64) * plan.layout.slice,
        );
    }
    drop(reader);
    if !uncovered.is_empty() {
        let slices = uncovered
            .into_iter()
            .map(|g| {
                let span = plan.layout.spans[g];
                (ids[span.file], span.local)
            })
            .collect();
        return Err(Par2Error::DamageNotCovered { slices });
    }

    // Write each damaged range once: runs of rebuilt bytes, merged across
    // slice boundaries.
    let mut runs: Vec<(usize, u64, u64)> = Vec::new();
    for d in &plan.damaged {
        let span = plan.layout.spans[d.global];
        for &(a, b) in &d.cols {
            let (start, end) = (span.start + a, span.start + b.min(span.len));
            if start >= end {
                continue;
            }
            match runs.last_mut() {
                Some(last) if last.0 == span.file && last.2 == start => last.2 = end,
                _ => runs.push((span.file, start, end)),
            }
        }
    }
    // One routine maps a file range onto the rebuilt columns. It is run over
    // every range without a destination first, so a range the checked columns
    // do not cover exactly once is refused before the first write.
    let fill = |file: usize, at: u64, stop: u64, mut piece: Option<&mut [u8]>| -> u64 {
        let mut filled = 0u64;
        let mut pos = at;
        while pos < stop {
            let local = pos / plan.layout.slice;
            let g = plan.layout.first[&ids[file]] + local as usize;
            let span = plan.layout.spans[g];
            let d = position[&g];
            // The pieces are in column order; one that starts before the last
            // one ended overlaps it.
            let mut covered_to = pos;
            for &(u, row) in &pieces[d] {
                let unit = &plan.units[u];
                let (a, b) = (span.start + unit.from, span.start + unit.to.min(span.len));
                let (x, y) = (a.max(pos), b.min(stop));
                if x >= y {
                    continue;
                }
                if x < covered_to {
                    return u64::MAX;
                }
                covered_to = y;
                filled += y - x;
                if let Some(piece) = piece.as_deref_mut() {
                    let w = unit.window();
                    let src = row * w + (x - span.start - unit.lo) as usize;
                    piece[(x - at) as usize..(y - at) as usize]
                        .copy_from_slice(&rebuilt[u][src..src + (y - x) as usize]);
                }
            }
            pos = (span.start + plan.layout.slice).min(stop);
        }
        filled
    };
    for &(file, start, end) in &runs {
        if fill(file, start, end, None) != end - start {
            return Err(Par2Error::ReedSolomonError {
                reason: "the rebuilt columns do not cover a damaged range exactly once".to_string(),
            });
        }
    }
    // Writes go out through the check buffer.
    let write_piece = WRITE_PIECE.min(check.len() as u64);
    let mut writes = 0u32;
    let mut bytes_written = 0u64;
    let total_writes: u64 = runs
        .iter()
        .map(|&(_, s, e)| (e - s).div_ceil(write_piece))
        .sum();
    for &(file, start, end) in &runs {
        let mut at = start;
        while at < end {
            cancelled(options)?;
            let stop = end.min(at + write_piece);
            let piece = &mut check[..(stop - at) as usize];
            fill(file, at, stop, Some(&mut *piece));
            let id = ids[file];
            file_access
                .write_file_range(&id, at, piece)
                .map_err(|source| Par2Error::RepairWriteFailed {
                    filename: set
                        .file_description(&id)
                        .map_or_else(|| id.to_string(), |desc| desc.filename.clone()),
                    offset: at,
                    source,
                })?;
            writes += 1;
            bytes_written += stop - at;
            progress(
                options,
                ProgressStage::WritingRepaired,
                writes,
                total_writes as u32,
                bytes_written,
            );
            at = stop;
        }
    }
    Ok(ColumnRepairOutcome {
        slices_rebuilt: plan.damaged.len() as u32,
        bytes_written,
        writes,
        source_slices_read,
        damaged_slices_reread,
        recovery_blocks_read: plan.rows_used.len() as u32,
        batch_sources: width as u32,
        planned_memory_bytes: arm.bytes(),
        strategy: arm.strategy(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn damaged(global: usize, cols: &[(u64, u64)]) -> Damaged {
        Damaged {
            global,
            cols: cols.to_vec(),
        }
    }

    struct Collect(Vec<u8>);

    impl crate::create::Par2PacketSink for Collect {
        fn packet(&mut self, _kind: crate::create::PacketKind, parts: &[&[u8]]) -> Result<()> {
            for part in parts {
                self.0.extend_from_slice(part);
            }
            Ok(())
        }
    }

    /// A set over one file of 40 slices of `slice` bytes and a short tail,
    /// with `recovery` recovery blocks.
    fn fixture(slice: u64, recovery: u32) -> (Par2FileSet, FileId, Vec<u8>) {
        fixture_of(40, slice, recovery)
    }

    /// [`fixture`] with `slices` slices.
    fn fixture_of(slices: u64, slice: u64, recovery: u32) -> (Par2FileSet, FileId, Vec<u8>) {
        use crate::create::{Par2StreamCreator, StreamCreatorOptions};

        let mut state = 0x1234_5678u32;
        let data: Vec<u8> = (0..slices * slice + 1234)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let file = crate::create::StreamFile {
            par2_name: "a.bin".to_string(),
            length: data.len() as u64,
            prefix_md5: None,
        };
        let mut creator =
            Par2StreamCreator::new(StreamCreatorOptions::new(slice, vec![file], recovery)).unwrap();
        creator.begin_file(0).unwrap();
        creator.update(&data).unwrap();
        creator.end_file().unwrap();
        let mut sink = Collect(Vec::new());
        creator.finish(&mut sink).unwrap();
        let set = Par2FileSet::from_files(&[&sink.0]).unwrap();
        let id = set.recovery_file_ids[0];
        (set, id, data)
    }

    /// The kernels this host can run: the prepared kernels are what hosts
    /// without the split layout use.
    fn kernels() -> Vec<Kernel> {
        let mut kernels = vec![Kernel::Prepared];
        if gf_simd::altmap_supported() {
            kernels.push(Kernel::Folded { gfni: false });
            if gf_simd::folded_uses_gfni() {
                kernels.push(Kernel::Folded { gfni: true });
            }
        }
        kernels
    }

    #[test]
    fn column_repair_refuses_a_slice_size_no_buffer_can_hold() {
        let (mut set, id, _) = fixture_of(2, 64, 1);
        // A set built field by field skips the loader's check.
        set.slice_size = !3u64;
        let mut damage = DamageMap::new();
        damage.add_slice(id, 0);
        assert!(matches!(
            column_repair_need(&set, &damage),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    /// Every kernel this host can run rebuilds the same bytes.
    #[test]
    fn every_kernel_repairs_the_same_damage() {
        use crate::verify::MemoryFileAccess;

        let slice = 4096u64;
        let (set, id, data) = fixture(slice, 4);

        let mut damaged_bytes = data.clone();
        let mut damage = DamageMap::new();
        for k in 0..30u64 {
            // Slices k, k + 10 and k + 20 share columns; the tail adds a
            // fourth at 1203..1234.
            let at = k * slice + (k % 10) * 400 + 3;
            for byte in &mut damaged_bytes[at as usize..at as usize + 300] {
                *byte ^= 0x5a;
            }
            damage.add_range(id, at..at + 300);
        }
        let tail = data.len() as u64 - 50;
        damaged_bytes[tail as usize..].fill(0);
        damage.add_range(id, tail..tail + 50);

        for kernel in kernels() {
            // One source per batch, one kernel batch, a read batch of several
            // kernel batches and one holding every source.
            for sources in [1, 5, kernel.batch(), 3 * kernel.batch(), usize::MAX] {
                let mut plan = plan_with_kernel(&set, &damage, None, kernel).unwrap();
                assert_eq!(plan.need().recovery_blocks, 4);
                plan.limit_batch_sources(sources);
                let mut access = MemoryFileAccess::new();
                access.add_file(id, damaged_bytes.clone());
                execute_column_repair(&plan, &set, &mut access, &RepairOptions::default())
                    .unwrap_or_else(|error| panic!("{kernel:?} at {sources}: {error}"));
                assert!(
                    access.read_file(&id).unwrap() == data,
                    "{kernel:?} at {sources}"
                );
            }
        }

        // The syndrome transform rebuilds the same bytes, in one band and in
        // several.
        let mut plan = plan_with_kernel(&set, &damage, None, Kernel::Prepared).unwrap();
        plan.force_strategy(Some(ColumnRepairStrategy::Transform));
        let threads = rayon::current_num_threads().max(1);
        let widest = plan.reads.iter().map(|&(lo, hi)| hi - lo).max().unwrap();
        let narrow = (1..4096)
            .map(|k| k * 4096)
            .find(|&limit| {
                matches!(plan.arm(limit, threads), Some(Arm::Transform(t)) if t.band < widest)
            })
            .expect("a limit that splits the columns into bands");
        for limit in [None, Some(narrow)] {
            assert!(matches!(
                plan.arm(limit.unwrap_or_else(default_repair_memory_limit), threads),
                Some(Arm::Transform(_))
            ));
            let mut access = MemoryFileAccess::new();
            access.add_file(id, damaged_bytes.clone());
            let options = RepairOptions {
                memory_limit: limit,
                ..Default::default()
            };
            let outcome = execute_column_repair(&plan, &set, &mut access, &options)
                .unwrap_or_else(|error| panic!("transform at {limit:?}: {error}"));
            assert_eq!(outcome.strategy, ColumnRepairStrategy::Transform);
            assert!(
                access.read_file(&id).unwrap() == data,
                "transform at {limit:?}"
            );
        }
    }

    /// Whole slices and narrow ranges together: every strategy, forced, on
    /// every kernel and batch width, rebuilds the same bytes, and the split
    /// reads no more than accumulation.
    #[test]
    fn every_strategy_repairs_whole_slices_and_ranges_alike() {
        use crate::verify::MemoryFileAccess;

        // Three units of work on either kernel, so a split by columns can
        // cut between them.
        let slice = 3 * PREPARED_UNIT;
        let (set, id, data) = fixture(slice, 8);
        let mut damaged_bytes = data.clone();
        let mut damage = DamageMap::new();
        // Two whole slices, damaged everywhere and reported as slices.
        for k in [4u64, 17] {
            let at = (k * slice) as usize;
            damaged_bytes[at..at + slice as usize].fill(0xee);
            damage.add_slice(id, k as u32);
        }
        // Narrow ranges: slices k, k + 10 and k + 20 share columns.
        for k in (0..30u64).filter(|k| ![4, 17].contains(k)) {
            let at = k * slice + (k % 10) * 300 + 3;
            for byte in &mut damaged_bytes[at as usize..at as usize + 200] {
                *byte ^= 0x5a;
            }
            damage.add_range(id, at..at + 200);
        }
        let mut reads = None;
        for kernel in kernels() {
            let mut plan = plan_with_kernel(&set, &damage, None, kernel).unwrap();
            let split = plan.split.clone().expect("whole slices and ranges split");
            assert_eq!(split.wide_rows, 2);
            for strategy in [
                ColumnRepairStrategy::Accumulate,
                ColumnRepairStrategy::Transform,
                ColumnRepairStrategy::SplitRows,
                ColumnRepairStrategy::SplitColumns,
            ] {
                plan.force_strategy(Some(strategy));
                assert_eq!(plan.strategy(None), Some(strategy));
                let regions = plan.regions(None);
                let bytes: u64 = regions.iter().map(|r| r.syndrome_bytes).sum();
                assert_eq!(bytes, plan.syndrome_bytes_from(0));
                assert!(regions.iter().all(|r| r.rows <= plan.rows_used.len()));
                for sources in [1, kernel.batch(), usize::MAX] {
                    plan.limit_batch_sources(sources);
                    let mut access = MemoryFileAccess::new();
                    access.add_file(id, damaged_bytes.clone());
                    let outcome =
                        execute_column_repair(&plan, &set, &mut access, &RepairOptions::default())
                            .unwrap_or_else(|error| {
                                panic!("{kernel:?} {strategy:?} at {sources}: {error}")
                            });
                    assert_eq!(outcome.strategy, strategy);
                    assert!(
                        access.read_file(&id).unwrap() == data,
                        "{kernel:?} {strategy:?} at {sources}"
                    );
                    match strategy {
                        ColumnRepairStrategy::Accumulate => {
                            reads.get_or_insert(outcome.source_slices_read);
                        }
                        ColumnRepairStrategy::SplitRows | ColumnRepairStrategy::SplitColumns => {
                            assert_eq!(Some(outcome.source_slices_read), reads);
                        }
                        ColumnRepairStrategy::Transform => {}
                    }
                }
            }

            // Limits that hold only part of the transformed columns at
            // once: the rest are read in passes of their own.
            plan.limit_batch_sources(usize::MAX);
            let threads = rayon::current_num_threads().max(1);
            for strategy in [
                ColumnRepairStrategy::SplitRows,
                ColumnRepairStrategy::SplitColumns,
            ] {
                plan.force_strategy(Some(strategy));
                let tight = (1..4096)
                    .map(|k| k * 16 * 1024)
                    .find(|&limit| match plan.arm(limit, threads) {
                        Some(Arm::SplitRows(_, shape) | Arm::SplitColumns(_, shape)) => {
                            shape.passes > 0
                        }
                        _ => false,
                    })
                    .expect("a limit that holds part of the columns");
                let mut access = MemoryFileAccess::new();
                access.add_file(id, damaged_bytes.clone());
                let options = RepairOptions {
                    memory_limit: Some(tight),
                    ..Default::default()
                };
                let outcome = execute_column_repair(&plan, &set, &mut access, &options)
                    .unwrap_or_else(|error| panic!("{kernel:?} {strategy:?} at {tight}: {error}"));
                assert_eq!(outcome.strategy, strategy);
                assert!(
                    access.read_file(&id).unwrap() == data,
                    "{kernel:?} {strategy:?} at {tight}"
                );
            }
        }
    }

    /// Matrix workspace is checked against the limit before any matrix is
    /// built: every class keeps its inverse, and each concurrent inversion
    /// also holds two more matrices of its size.
    #[test]
    fn matrix_workspace_is_checked_before_inversion() {
        let mib = |k: u64| k * k * 2;
        let sets = vec![vec![0; 512], vec![0; 256], vec![0; 128]];
        let retained = mib(512) + mib(256) + mib(128);
        assert_eq!(matrix_workspace_bytes(&sets, 1), retained + 2 * mib(512));
        assert_eq!(
            matrix_workspace_bytes(&sets, 2),
            retained + 2 * (mib(512) + mib(256))
        );
        assert_eq!(
            matrix_workspace_bytes(&sets, 64),
            retained + 2 * (mib(512) + mib(256) + mib(128))
        );

        let (set, id, _) = fixture_of(600, 4, 512);
        let mut damage = DamageMap::new();
        for k in 0..512u32 {
            damage.add_slice(id, k);
        }
        let error = plan_with_kernel(&set, &damage, Some(1 << 20), Kernel::Prepared)
            .expect_err("1.5 MiB of matrices exceed a 1 MiB limit");
        match error {
            Par2Error::ResourceLimitExceeded { reason } => {
                assert!(reason.contains("matrix workspace"), "{reason}");
            }
            other => panic!("expected a resource limit, got {other:?}"),
        }
    }

    /// The buffer rebuilt slices are checked in counts against the limit: 32
    /// partially damaged slices need 32 slice buffers beside the rest of the
    /// plan, and a limit below that is refused rather than exceeded.
    #[test]
    fn the_check_buffer_counts_against_the_limit() {
        let slice = 65536u64;
        let (set, id, _) = fixture(slice, 32);
        let mut damage = DamageMap::new();
        for k in 0..32u64 {
            let at = k * slice + 100;
            damage.add_range(id, at..at + 200);
        }
        let plan = plan_with_kernel(&set, &damage, None, Kernel::Prepared).unwrap();
        let checks = 32 * slice;
        assert!(plan.memory_bytes(None).unwrap() > checks);
        assert_eq!(plan.memory_bytes(Some(checks as usize)), None);
    }

    /// A transform that would make more read calls than the ceiling is not
    /// chosen, and a forced strategy that does not fit fails without writing.
    #[test]
    fn transform_stays_within_the_read_ceiling_unless_forced() {
        use crate::verify::MemoryFileAccess;

        let (set, id, data) = fixture(16384, 4);
        let mut damage = DamageMap::new();
        for k in 0..4u32 {
            damage.add_slice(id, k * 9);
        }
        let mut plan = plan_with_kernel(&set, &damage, None, Kernel::Prepared).unwrap();
        let threads = rayon::current_num_threads().max(1);
        let dft = plan.dft.clone().expect("four rows have a transform");
        // Too few slices for ordinary repair's transform: the ceiling is the
        // accumulation's one read per source. A limit whose transform bands
        // need more than one pass.
        assert!(plan.ordinary.is_none_or(|o| o.transform.is_none()));
        assert_eq!(plan.reads.len(), 1);
        let tight = (1..4096)
            .map(|k| k * 4096)
            .find(|&limit| {
                plan.transform_shape(&dft, limit, threads, TRANSFORM_MAX_PASSES)
                    .is_some_and(|t| t.passes > 1)
            })
            .expect("a limit with short bands");
        plan.dense_folds = u64::MAX / 8;
        assert_ne!(
            plan.strategy(Some(tight)),
            Some(ColumnRepairStrategy::Transform)
        );
        plan.force_strategy(Some(ColumnRepairStrategy::Transform));
        assert_eq!(
            plan.strategy(Some(tight)),
            Some(ColumnRepairStrategy::Transform)
        );
        plan.force_strategy(Some(ColumnRepairStrategy::SplitRows));
        assert_eq!(plan.strategy(None), None);
        let mut access = MemoryFileAccess::new();
        access.add_file(id, data.clone());
        let error = execute_column_repair(&plan, &set, &mut access, &RepairOptions::default())
            .expect_err("no split for whole slices only");
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
        assert!(access.read_file(&id).unwrap() == data);
    }

    /// A few narrow ranges: column repair is estimated cheaper than rebuilding
    /// their slices whole, at any limit it fits.
    #[test]
    fn estimate_prefers_column_repair_for_narrow_ranges() {
        let slice = 65536u64;
        let (set, id, _) = fixture(slice, 4);
        let mut damage = DamageMap::new();
        for k in [3u64, 11, 29] {
            let at = k * slice + k * 512;
            damage.add_range(id, at..at + 200);
        }
        let plan = plan_with_kernel(&set, &damage, None, Kernel::Prepared).unwrap();
        for limit in [None, Some(64 << 20)] {
            let estimate = plan.cost_estimate(limit);
            let (column, ordinary) = (estimate.column.unwrap(), estimate.ordinary.unwrap());
            assert!(column < ordinary, "{estimate:?}");
            assert!(!estimate.ordinary_cheaper);
            assert_eq!(estimate.column_read_calls, Some(plan.inputs.len() as u64));
            assert_eq!(
                estimate.ordinary_read_calls,
                Some(plan.layout.spans.len() as u64 - 3)
            );
        }
        // Below what column repair needs, it has no estimate and ordinary
        // repair is not called cheaper.
        let estimate = plan.cost_estimate(Some(4096));
        assert_eq!(estimate.column, None);
        assert!(!estimate.ordinary_cheaper);
    }

    /// Many whole slices: with room, column repair's transform is estimated
    /// cheaper; at a limit where the rebuilt bytes and syndromes it holds
    /// leave its transform too few columns per pass to stay within ordinary
    /// repair's read calls, ordinary repair's transform is.
    #[test]
    fn estimate_prefers_ordinary_repair_when_column_repair_lacks_band_memory() {
        if crate::repair_transform::GPU_ARM_POSSIBLE {
            return;
        }
        let slice = 1024u64;
        let rows = 256u32;
        // Enough sources for ordinary repair's transform to clear its fold
        // margin.
        let (set, id, _) = fixture_of(15_000, slice, rows);
        let mut damage = DamageMap::new();
        for k in 0..rows {
            damage.add_slice(id, k * 50);
        }
        let plan = plan_with_kernel(&set, &damage, None, Kernel::Prepared).unwrap();
        let roomy = plan.cost_estimate(Some(256 << 20));
        assert!(!roomy.ordinary_cheaper, "{roomy:?}");
        assert_eq!(
            plan.strategy(Some(256 << 20)),
            Some(ColumnRepairStrategy::Transform)
        );
        let tight = (0..400)
            .map(|k| (8usize << 20) + k * (64 << 10))
            .map(|limit| (limit, plan.cost_estimate(Some(limit))))
            .find(|(_, estimate)| estimate.ordinary_cheaper && estimate.column.is_some());
        let (limit, estimate) = tight.expect("a limit where ordinary repair is cheaper");
        assert_ne!(
            plan.strategy(Some(limit)),
            Some(ColumnRepairStrategy::Transform),
            "{estimate:?}"
        );
    }

    #[test]
    fn segments_split_where_the_erased_set_changes() {
        let got = segments(&[
            damaged(0, &[(0, 100)]),
            damaged(3, &[(50, 150)]),
            damaged(7, &[(120, 130), (200, 210)]),
        ]);
        let got: Vec<(u64, u64, Vec<usize>)> =
            got.into_iter().map(|s| (s.from, s.to, s.erased)).collect();
        assert_eq!(
            got,
            vec![
                (0, 50, vec![0]),
                (50, 100, vec![0, 3]),
                (100, 120, vec![3]),
                (120, 130, vec![3, 7]),
                (130, 150, vec![3]),
                (200, 210, vec![7]),
            ]
        );
    }

    #[test]
    fn independent_rows_skips_a_dependent_row() {
        let constants = gf::input_slice_constants(4);
        let columns = [constants[1], constants[3]];
        // Exponents 0 and 65535 give the same row: every nonzero element
        // raised to the group order is 1.
        assert!(decode_matrix(&columns, &[0, 65_535]).invert().is_err());
        assert_eq!(independent_rows(&columns, [0, 65_535, 7]), vec![0, 7]);
        assert_eq!(independent_rows(&columns, [0, 65_535]), vec![0]);
    }

    #[test]
    fn shape_shrinks_the_batch_and_drops_retention_to_fit() {
        let sizes = Sizes {
            kernel: Kernel::Prepared,
            slice_alloc: 1024,
            rebuilt_alloc: 10_000,
            max_rows: 4,
            rows_used: 4,
            syndrome_alloc: 4096,
            retained: 1 << 20,
            check: 1024,
            plan: 1024,
            max_batch: PREPARED_BATCH,
        };
        let roomy = sizes.shape(64 << 20, 1).unwrap();
        assert!(roomy.retain);
        assert_eq!(roomy.batch, PREPARED_BATCH);
        let tight = sizes.shape(40_000, 1).unwrap();
        assert!(!tight.retain);
        assert!(tight.batch >= 1 && tight.batch < PREPARED_BATCH);
        assert!(tight.bytes <= 40_000);
        assert!(sizes.shape(12_000, 1).is_none());
    }
}
