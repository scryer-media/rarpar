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
//! 4. [`execute_column_repair`] reads every source slice it needs once,
//!    rebuilds the damaged columns, checks every rebuilt slice against the
//!    set's MD5 and CRC32, and only then writes the rebuilt ranges, one write
//!    per damaged range.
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
//! rebuilt byte is held in memory until all of them are checked, so the
//! repair memory limit must cover the damaged bytes (see
//! [`ColumnRepairNeed::rebuilt_bytes`]) plus a working area of a few slices.
//! Column repair writes the damaged ranges in place; it does not truncate a
//! file longer than its description.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::PathBuf;

use rayon::prelude::*;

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
    /// Source slices read as inputs, each once.
    pub source_slices_read: u32,
    /// Damaged slices read a second time to be checked, because holding them
    /// from the first read did not fit the memory limit.
    pub damaged_slices_reread: u32,
    /// Recovery blocks read, each once.
    pub recovery_blocks_read: u32,
    /// Sources multiplied per pass.
    pub batch_sources: u32,
    /// Bytes of working memory the repair planned for under the limit.
    pub planned_memory_bytes: u64,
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
    /// being read).
    fn per_source(self, slice_alloc: u64) -> u64 {
        2 * slice_alloc
    }
}

/// The memory a repair works in, given a limit.
#[derive(Debug, Clone, Copy)]
struct Shape {
    batch: usize,
    retain: bool,
    bytes: u64,
}

struct Sizes {
    kernel: Kernel,
    slice_alloc: u64,
    rebuilt_alloc: u64,
    max_rows: usize,
    rows_used: usize,
    max_window: u64,
    retained: u64,
}

impl Sizes {
    fn shape(&self, limit: usize, threads: usize) -> Option<Shape> {
        let limit = limit as u64;
        let solve = threads as u64 * self.max_rows as u64 * self.max_window * 2;
        // The rebuilt columns, the solve's scratch, one read buffer and the
        // factor tables of the largest batch.
        let base = self.rebuilt_alloc
            + solve
            + self.slice_alloc
            + (self.rows_used * self.kernel.batch() * self.kernel.table_bytes()) as u64;
        let per = self.kernel.per_source(self.slice_alloc);
        let target = self.kernel.batch() as u64;
        if base + self.retained + per * target <= limit {
            return Some(Shape {
                batch: target as usize,
                retain: true,
                bytes: base + self.retained + per * target,
            });
        }
        let fit = limit.checked_sub(base)? / per;
        if fit == 0 {
            return None;
        }
        let mut batch = fit.min(target) as usize;
        if let Kernel::Folded { .. } = self.kernel
            && batch >= gf_simd::FOLDED_GROUP
        {
            batch -= batch % gf_simd::FOLDED_GROUP;
        }
        Some(Shape {
            batch,
            retain: false,
            bytes: base + per * batch as u64,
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

/// A column repair from [`plan_column_repair`], ready to execute.
#[derive(Debug, Clone)]
pub struct ColumnRepairPlan {
    recovery_set_id: RecoverySetId,
    layout: Layout,
    damaged: Vec<Damaged>,
    classes: Vec<Class>,
    units: Vec<Unit>,
    rows_used: Vec<u32>,
    need: ColumnRepairNeed,
    kernel: Kernel,
    singular_retries: u32,
    rebuilt_alloc: u64,
    max_rows: usize,
    max_window: u64,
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

    /// Bytes of working memory a repair of this plan uses under
    /// `memory_limit` (the crate default when `None`) on the current rayon
    /// pool, or `None` when it does not fit.
    pub fn memory_bytes(&self, memory_limit: Option<usize>) -> Option<u64> {
        self.sizes()
            .shape(
                memory_limit.unwrap_or_else(default_repair_memory_limit),
                rayon::current_num_threads().max(1),
            )
            .map(|s| s.bytes)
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
            max_rows: self.max_rows,
            rows_used: self.rows_used.len(),
            max_window: self.max_window,
            retained,
        }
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
/// `None`).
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

    let constants = gf::input_slice_constants(layout.spans.len());
    let columns = |erased: &[usize]| -> Vec<u16> { erased.iter().map(|&g| constants[g]).collect() };
    let solved: Vec<Option<(Vec<u32>, Matrix)>> = erased_sets
        .par_iter()
        .map(|erased| {
            let rows = first[..erased.len()].to_vec();
            decode_matrix(&columns(erased), &rows)
                .invert()
                .ok()
                .map(|inverse| (rows, inverse))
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
    let max_window = units.iter().map(|u| u.window() as u64).max().unwrap_or(0);
    let plan = ColumnRepairPlan {
        recovery_set_id: set.recovery_set_id,
        layout,
        damaged,
        classes,
        units,
        rows_used,
        need,
        kernel,
        singular_retries,
        rebuilt_alloc,
        max_rows,
        max_window,
    };
    let limit = memory_limit.unwrap_or_else(default_repair_memory_limit);
    if plan.memory_bytes(Some(limit)).is_none() {
        return Err(Par2Error::ResourceLimitExceeded {
            reason: format!(
                "column repair rebuilds {} bytes, held until checked, and needs a working area of at least two slices of {} bytes; the memory limit is {limit} bytes",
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
        let want = span.len as usize;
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
            if *position != Some(span.start) {
                reader.seek(SeekFrom::Start(span.start))?;
            }
            while got < want {
                match reader.read(&mut dst[got..want]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            *position = Some(span.start + got as u64);
        } else {
            while got < want {
                let n = match access.read_file_range_into(
                    id,
                    span.start + got as u64,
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
        dst[got..].fill(0);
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

enum Tables {
    Affine(Vec<gf_simd::AffineMulMatrices>),
    Shuffle(Vec<gf_simd::Shuffle2xTables>),
    Prepared(Vec<gf_simd::PreparedInputFactor>),
}

/// Multiply one batch of sources into every unit's syndromes.
fn accumulate(
    plan: &ColumnRepairPlan,
    constants: &[u16],
    batch: &Batch,
    width: usize,
    syndromes: &mut [Vec<u8>],
) {
    let sources = batch.globals.len();
    if sources == 0 {
        return;
    }
    let factor = |slot: usize, b: usize| gf::pow(constants[batch.globals[b]], plan.rows_used[slot]);
    let slots = plan.rows_used.len();
    let tables = match plan.kernel {
        Kernel::Folded { gfni: true } => Tables::Affine(
            (0..slots * width)
                .into_par_iter()
                .map(|i| {
                    let (slot, b) = (i / width, i % width);
                    if b < sources {
                        gf_simd::precompute_affine_matrices(factor(slot, b))
                    } else {
                        gf_simd::ZERO_AFFINE
                    }
                })
                .collect(),
        ),
        Kernel::Folded { gfni: false } => Tables::Shuffle(
            (0..slots * width)
                .into_par_iter()
                .map(|i| {
                    let (slot, b) = (i / width, i % width);
                    if b < sources {
                        gf_simd::precompute_shuffle2x_tables(factor(slot, b))
                    } else {
                        gf_simd::ZERO_SHUFFLE2X
                    }
                })
                .collect(),
        ),
        Kernel::Prepared => Tables::Prepared(
            (0..slots * width)
                .into_par_iter()
                .map(|i| {
                    let (slot, b) = (i / width, i % width);
                    gf_simd::prepare_input_factor(if b < sources { factor(slot, b) } else { 0 })
                })
                .collect(),
        ),
    };
    let group = gf_simd::FOLDED_GROUP;
    plan.units
        .par_iter()
        .zip(syndromes.par_iter_mut())
        .for_each(|(unit, syndrome)| {
            let class = &plan.classes[unit.class];
            let live: Vec<bool> = (0..width)
                .map(|b| b < sources && class.erased.binary_search(&batch.globals[b]).is_err())
                .collect();
            if !live.iter().any(|&l| l) {
                return;
            }
            let (lo, hi, w) = (unit.lo as usize, unit.hi as usize, unit.window());
            match &tables {
                Tables::Affine(_) | Tables::Shuffle(_) => {
                    let groups: Vec<usize> = (0..width.div_ceil(group))
                        .filter(|&q| {
                            live[q * group..((q + 1) * group).min(width)]
                                .iter()
                                .any(|&l| l)
                        })
                        .collect();
                    let stagings: Vec<&[u8]> = groups
                        .iter()
                        .map(|&q| &batch.staging[q][lo * group..hi * group])
                        .collect();
                    for (row, &slot) in class.slots.iter().enumerate() {
                        let dst = &mut syndrome[row * w..(row + 1) * w];
                        match &tables {
                            Tables::Affine(t) => {
                                let sets: Vec<[&gf_simd::AffineMulMatrices; 6]> = groups
                                    .iter()
                                    .map(|&q| {
                                        std::array::from_fn(|lane| {
                                            let b = q * group + lane;
                                            if b < width && live[b] {
                                                &t[slot * width + b]
                                            } else {
                                                &gf_simd::ZERO_AFFINE
                                            }
                                        })
                                    })
                                    .collect();
                                gf_simd::mul_acc_folded_batch(dst, &stagings, &sets);
                            }
                            Tables::Shuffle(t) => {
                                let sets: Vec<[&gf_simd::Shuffle2xTables; 6]> = groups
                                    .iter()
                                    .map(|&q| {
                                        std::array::from_fn(|lane| {
                                            let b = q * group + lane;
                                            if b < width && live[b] {
                                                &t[slot * width + b]
                                            } else {
                                                &gf_simd::ZERO_SHUFFLE2X
                                            }
                                        })
                                    })
                                    .collect();
                                gf_simd::mul_acc_shuffle2x_batch(dst, &stagings, &sets);
                            }
                            Tables::Prepared(_) => unreachable!(),
                        }
                    }
                }
                Tables::Prepared(t) => {
                    for (row, &slot) in class.slots.iter().enumerate() {
                        let srcs: Vec<gf_simd::PreparedFactorSrc<'_>> = (0..sources)
                            .filter(|&b| live[b])
                            .map(|b| gf_simd::PreparedFactorSrc {
                                prepared: &t[slot * width + b],
                                src: &batch.raw[b][lo..hi],
                            })
                            .collect();
                        gf_simd::mul_acc_input_batch_prepared(
                            &mut syndrome[row * w..(row + 1) * w],
                            &srcs,
                        );
                    }
                }
            }
        });
}

/// Turn each unit's syndromes into the erased slices' columns.
fn solve(plan: &ColumnRepairPlan, syndromes: &mut [Vec<u8>]) {
    plan.units
        .par_iter()
        .zip(syndromes.par_iter_mut())
        .for_each(|(unit, syndrome)| {
            let class = &plan.classes[unit.class];
            let k = class.rows.len();
            let w = unit.window();
            let prepared: Vec<gf_simd::PreparedInputFactor> = class
                .inverse
                .data
                .iter()
                .map(|&f| gf_simd::prepare_input_factor(f))
                .collect();
            let mut out = vec![0u8; k * w];
            for (i, dst) in out.chunks_exact_mut(w).enumerate() {
                let srcs: Vec<gf_simd::PreparedFactorSrc<'_>> = (0..k)
                    .filter(|&r| class.inverse.data[i * k + r] != 0)
                    .map(|r| gf_simd::PreparedFactorSrc {
                        prepared: &prepared[i * k + r],
                        src: &syndrome[r * w..(r + 1) * w],
                    })
                    .collect();
                for chunk in srcs.chunks(PREPARED_BATCH) {
                    gf_simd::mul_acc_input_batch_prepared(dst, chunk);
                }
            }
            *syndrome = out;
        });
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
/// Reads each recovery block the plan uses once, and each source slice it
/// needs once, in the set's slice order; wholly damaged slices and missing
/// files are not read. The arithmetic runs on the current rayon pool while
/// the next batch of sources is read. Every rebuilt slice is then checked
/// against the set's MD5 and CRC32; when any fails, the repair returns
/// [`Par2Error::DamageNotCovered`] and writes nothing. Otherwise each
/// damaged range is written with one [`FileAccess::write_file_range`] call
/// (ranges longer than 16 MiB in 16 MiB pieces).
///
/// `options.memory_limit` (the crate default when `None`) bounds the working
/// memory: the rebuilt bytes, a batch of sources, and, when they fit, the
/// damaged slices from their first read so they need not be read again to be
/// checked. `options.cancel` is honoured between batches; `options.progress`
/// reports each phase. Like ordinary repair, recovery blocks given as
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
    let shape = sizes
        .shape(limit, rayon::current_num_threads().max(1))
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: format!(
                "column repair rebuilds {} bytes, held until checked, and does not fit the {limit} byte memory limit",
                plan.need.rebuilt_bytes
            ),
        })?;
    let slice = plan.layout.slice as usize;
    let slice_alloc = sizes.slice_alloc as usize;
    let constants = gf::input_slice_constants(plan.layout.spans.len());
    let ids = &set.recovery_file_ids;
    let mut syndromes: Vec<Vec<u8>> = plan
        .units
        .iter()
        .map(|u| vec![0u8; u.window() * plan.classes[u.class].rows.len()])
        .collect();

    // Recovery blocks: each starts the syndromes of the rows it is.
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
        fill_recovery_chunk(
            &recovery.data,
            exponent,
            0,
            &mut buffer[..slice],
            &mut recovery_files,
            &*file_access,
        )?;
        plan.units
            .par_iter()
            .zip(syndromes.par_iter_mut())
            .for_each(|(unit, syndrome)| {
                let class = &plan.classes[unit.class];
                if let Some(row) = class.slots.iter().position(|&s| s == index) {
                    let w = unit.window();
                    syndrome[row * w..(row + 1) * w]
                        .copy_from_slice(&buffer[unit.lo as usize..unit.hi as usize]);
                }
            });
        progress(
            options,
            ProgressStage::ReadingRecovery,
            index as u32 + 1,
            plan.rows_used.len() as u32,
            (index as u64 + 1) * plan.layout.slice,
        );
    }
    drop(recovery_files);
    if let Kernel::Folded { .. } = plan.kernel {
        syndromes
            .par_iter_mut()
            .for_each(|s| gf_simd::altmap_encode(s));
    }

    // Sources: every slice not wholly damaged, once, in slice order.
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
    let inputs: Vec<usize> = (0..plan.layout.spans.len())
        .filter(|g| !whole.contains(g))
        .collect();
    let width = shape.batch;
    let mut sets = [
        Batch::new(plan.kernel, width, slice_alloc),
        Batch::new(plan.kernel, width, slice_alloc),
    ];
    let mut retained: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut uncovered: BTreeSet<usize> = BTreeSet::new();
    let mut reader = SourceReader { open: None };
    let batches: Vec<&[usize]> = inputs.chunks(width).collect();
    let mut read_batch = |into: &mut Batch,
                          globals: &[usize],
                          retained: &mut HashMap<usize, Vec<u8>>,
                          uncovered: &mut BTreeSet<usize>|
     -> Result<()> {
        into.globals.clear();
        for (b, &g) in globals.iter().enumerate() {
            let span = plan.layout.spans[g];
            let dst: &mut [u8] = match plan.kernel {
                Kernel::Folded { .. } => &mut buffer,
                Kernel::Prepared => &mut into.raw[b],
            };
            let got = reader.read(&*file_access, &ids[span.file], &span, dst)? as u64;
            if got < span.len {
                // A source that ends early is fine only inside its reported
                // damage.
                let from = got & !1;
                let covered = partial.get(&g).is_some_and(|&i| {
                    plan.damaged[i]
                        .cols
                        .iter()
                        .any(|&(a, b)| a <= from && span.width() <= b)
                });
                if !covered {
                    uncovered.insert(g);
                }
            }
            if shape.retain && partial.contains_key(&g) {
                retained.insert(g, dst.to_vec());
            }
            if let Kernel::Folded { .. } = plan.kernel {
                let group = gf_simd::FOLDED_GROUP;
                gf_simd::split_encode_scatter(dst, &mut into.staging[b / group], b % group);
            }
            into.globals.push(g);
        }
        Ok(())
    };
    let mut source_slices_read = 0u32;
    if let Some(first) = batches.first() {
        read_batch(&mut sets[0], first, &mut retained, &mut uncovered)?;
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
            move || accumulate(plan, constants_ref, current, width, syndromes_ref),
            || match following {
                Some(globals) => read_batch(next, globals, &mut retained, &mut uncovered),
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
    if let Kernel::Folded { .. } = plan.kernel {
        syndromes
            .par_iter_mut()
            .for_each(|s| gf_simd::altmap_decode(s));
    }
    solve(plan, &mut syndromes);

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
            dst[from..to].copy_from_slice(&syndromes[u][base + from - lo..base + to - lo]);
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
    for (step, chunk) in order.chunks(VERIFY_BATCH).enumerate() {
        cancelled(options)?;
        let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(chunk.len());
        for &d in chunk {
            let g = plan.damaged[d].global;
            let buf = match retained.remove(&g) {
                Some(buf) => buf,
                None if whole.contains(&g) => vec![0u8; slice_alloc],
                None => {
                    let span = plan.layout.spans[g];
                    let mut buf = vec![0u8; slice_alloc];
                    reader.read(&*file_access, &ids[span.file], &span, &mut buf)?;
                    damaged_slices_reread += 1;
                    buf
                }
            };
            bufs.push(buf);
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
            plan.damaged.len().div_ceil(VERIFY_BATCH) as u32,
            ((step * VERIFY_BATCH + chunk.len()) as u64) * plan.layout.slice,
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
                        .copy_from_slice(&syndromes[u][src..src + (y - x) as usize]);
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
    let mut piece = Vec::new();
    let mut writes = 0u32;
    let mut bytes_written = 0u64;
    let total_writes: u64 = runs
        .iter()
        .map(|&(_, s, e)| (e - s).div_ceil(WRITE_PIECE))
        .sum();
    for &(file, start, end) in &runs {
        let mut at = start;
        while at < end {
            cancelled(options)?;
            let stop = end.min(at + WRITE_PIECE);
            piece.clear();
            piece.resize((stop - at) as usize, 0);
            fill(file, at, stop, Some(&mut piece));
            let id = ids[file];
            file_access
                .write_file_range(&id, at, &piece)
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
        planned_memory_bytes: shape.bytes,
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

    /// Every kernel this host can run rebuilds the same bytes: the prepared
    /// kernels are what hosts without the split layout use.
    #[test]
    fn every_kernel_repairs_the_same_damage() {
        use crate::create::{Par2StreamCreator, StreamCreatorOptions};
        use crate::verify::MemoryFileAccess;

        let slice = 4096u64;
        let mut state = 0x1234_5678u32;
        let data: Vec<u8> = (0..40 * 4096 + 1234)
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
            Par2StreamCreator::new(StreamCreatorOptions::new(slice, vec![file], 4)).unwrap();
        creator.begin_file(0).unwrap();
        creator.update(&data).unwrap();
        creator.end_file().unwrap();
        let mut sink = Collect(Vec::new());
        creator.finish(&mut sink).unwrap();
        let set = Par2FileSet::from_files(&[&sink.0]).unwrap();
        let id = set.recovery_file_ids[0];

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

        let mut kernels = vec![Kernel::Prepared];
        if gf_simd::altmap_supported() {
            kernels.push(Kernel::Folded { gfni: false });
            if gf_simd::folded_uses_gfni() {
                kernels.push(Kernel::Folded { gfni: true });
            }
        }
        for kernel in kernels {
            let plan = plan_with_kernel(&set, &damage, None, kernel).unwrap();
            assert_eq!(plan.need().recovery_blocks, 4);
            let mut access = MemoryFileAccess::new();
            access.add_file(id, damaged_bytes.clone());
            execute_column_repair(&plan, &set, &mut access, &RepairOptions::default())
                .unwrap_or_else(|error| panic!("{kernel:?}: {error}"));
            assert!(access.read_file(&id).unwrap() == data, "{kernel:?}");
        }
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
            max_window: 1024,
            retained: 1 << 20,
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
