//! Column repair: rebuild only the damaged byte columns of a set.
//!
//! Both PAR3 codes work one field symbol at a time: byte `k` of every
//! recovery block depends only on byte `k` of every input block (two bytes in
//! GF(2^16)). When the damaged byte ranges are known, a repair therefore needs
//! at any column only as many recovery blocks as there are input blocks
//! damaged at that column, and it reads, decodes and writes only those
//! columns. The rebuilt bytes of every extent the damage names are checked
//! against the extent's fingerprint before anything is written; extents it
//! does not name are not examined.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;

use super::{Par3RepairSession, block_range, matrix_geometry};
use crate::Fingerprint;
use crate::fft::{FftCodec, FftGeometry, FftInput};
use crate::ingest::PayloadRef;
use crate::layout::{BlockLayout, ExtentKind};
use crate::packet::PacketBody;
use crate::runtime::{EngineError, EngineResult, MemoryCategory};
use crate::session_repair::PayloadChecks;
use crate::source::{SourceId, SourceSnapshot, read_exact_at};

/// Windows of one cohort with the same damaged blocks are decoded together
/// when no more than this many intact columns lie between them.
const MERGE_GAP: u64 = 64 << 10;

/// A plan names a Data packet the session no longer holds, as after its
/// carrier changed: the damage has to be planned again.
const STALE_DATA: EngineError =
    EngineError::InvalidState("column repair plan uses a Data packet the session no longer holds");

/// Rebuilt columns of each damaged block, by start column.
type Rebuilt = HashMap<u64, Vec<(Range<u64>, Vec<u8>)>>;

/// One damaged block and its damaged columns.
type BlockDamage<'a> = (u64, &'a [Range<u64>]);

/// The writer [`Par3RepairSession::execute_column_repair`] hands each
/// checked range to, as `(source, file offset, bytes)`.
type ColumnWriter<'a> = dyn FnMut(SourceId, u64, &[u8]) -> std::io::Result<()> + 'a;

/// Damaged byte ranges of protected files, by the source each file is bound
/// to with [`Par3RepairSession::bind_file`].
///
/// Ranges are in file coordinates. They may over-report: an intact byte
/// named as damaged is rebuilt to the value it already has. They must not
/// under-report, and the repair catches under-reporting only in part. The
/// extents the map names (the targets) are checked against their
/// fingerprints, or an inline extent against the bytes the metadata carries
/// for it, so a damaged byte left out inside a target, or in a column
/// of another block a target is rebuilt from, makes
/// [`Par3RepairSession::execute_column_repair`] return
/// [`EngineError::DamageNotCovered`] having written nothing. Damage in an
/// extent the map does not name, at columns no target is rebuilt from, is not
/// examined: it is neither repaired nor reported. A bound source with no
/// snapshot (a missing file) is treated as damaged whole, and one shorter
/// than its recorded length as damaged from its end on, whether or not the
/// map names those bytes. A source longer than recorded keeps its extra
/// bytes: column repair writes only damaged ranges and never truncates.
#[derive(Clone, Debug, Default)]
pub struct DamageMap {
    ranges: BTreeMap<SourceId, Vec<Range<u64>>>,
}

impl DamageMap {
    /// An empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark `range` of `source` damaged. An empty range is ignored.
    pub fn add_range(&mut self, source: SourceId, range: Range<u64>) -> &mut Self {
        if !range.is_empty() {
            self.ranges.entry(source).or_default().push(range);
        }
        self
    }

    /// Mark all of `source` damaged.
    pub fn add_source(&mut self, source: SourceId) -> &mut Self {
        self.add_range(source, 0..u64::MAX)
    }

    /// Whether no range is marked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// The ranges of `source`, sorted and merged.
    fn merged(&self, source: SourceId) -> Vec<Range<u64>> {
        self.ranges
            .get(&source)
            .map(|ranges| merge(ranges.clone()))
            .unwrap_or_default()
    }
}

/// Sort ranges and merge those that overlap or touch.
fn merge(mut ranges: Vec<Range<u64>>) -> Vec<Range<u64>> {
    ranges.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

/// What one cohort of the chosen matrix needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CohortNeed {
    /// Cohort index, zero for a matrix without interleaving.
    pub cohort: u64,
    /// Input blocks of this cohort damaged anywhere.
    pub damaged_blocks: u64,
    /// Recovery blocks the repair needs: the most blocks of this cohort
    /// damaged at any one column, not the damaged block count.
    pub need: u64,
    /// Distinct recovery blocks of this cohort the session holds.
    pub available: u64,
}

/// What a column repair of some damage needs, from the set's layout alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnNeed {
    /// The matrix that covers the damage with the smallest deficit, or `None`
    /// when no input block needs decoding.
    pub matrix: Option<Fingerprint>,
    /// Number of interleaved cohorts of that matrix; one for Cauchy.
    pub cohorts: u64,
    /// Each damaged cohort, in cohort order.
    pub cohort_needs: Vec<CohortNeed>,
}

impl ColumnNeed {
    /// Recovery blocks needed across every cohort.
    #[must_use]
    pub fn need(&self) -> u64 {
        self.cohort_needs.iter().map(|cohort| cohort.need).sum()
    }

    /// Recovery blocks still missing across every cohort. Surplus in one
    /// cohort does not cover another.
    #[must_use]
    pub fn additional(&self) -> u64 {
        self.cohort_needs
            .iter()
            .map(|cohort| cohort.need.saturating_sub(cohort.available))
            .sum()
    }

    /// Whether every cohort holds the recovery it needs.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.additional() == 0
    }
}

/// Plan-time estimates of a column repair and of ordinary repair
/// ([`Par3RepairSession::repair`]) of the same damage.
///
/// Both are priced alike: one unit per source or recovery byte read, 64 Ki
/// units per read call, and one unit per field multiplication, counting a
/// decode as every supplied block multiplied into every rebuilt one plus the
/// cube of the rebuilt count for the solve. Ordinary repair rebuilds every
/// damaged block whole and stages every damaged file in full; column repair
/// decodes each column window on its own, reading every input block's slice
/// of it in a separate call, and reads the intact rest of each damaged extent
/// for its fingerprint check. Many small scattered windows therefore tip the
/// choice to ordinary repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColumnRepairCost {
    /// Bytes column repair reads.
    pub column_reads: u64,
    /// Read calls column repair makes, at least.
    pub column_read_calls: u64,
    /// Field multiplications column repair makes.
    pub column_multiplications: u64,
    /// Bytes ordinary repair reads.
    pub ordinary_reads: u64,
    /// Read calls ordinary repair makes, at least.
    pub ordinary_read_calls: u64,
    /// Field multiplications ordinary repair makes.
    pub ordinary_multiplications: u64,
}

/// The price of one read call, in bytes read.
const READ_CALL_PRICE: u64 = 64 << 10;

impl ColumnRepairCost {
    /// Column repair's price.
    #[must_use]
    pub fn column(&self) -> u64 {
        self.column_reads
            .saturating_add(self.column_read_calls.saturating_mul(READ_CALL_PRICE))
            .saturating_add(self.column_multiplications)
    }

    /// Ordinary repair's price.
    #[must_use]
    pub fn ordinary(&self) -> u64 {
        self.ordinary_reads
            .saturating_add(self.ordinary_read_calls.saturating_mul(READ_CALL_PRICE))
            .saturating_add(self.ordinary_multiplications)
    }

    /// Whether ordinary repair is expected to cost no more. Ties go to
    /// ordinary repair.
    #[must_use]
    pub fn ordinary_is_cheaper(&self) -> bool {
        self.ordinary() <= self.column()
    }
}

/// One decode: a column range of one cohort and the blocks damaged there.
#[derive(Clone, Debug)]
struct Window {
    /// Block-coordinate columns, symbol aligned.
    range: Range<u64>,
    /// Damaged blocks, absolute indices, ascending.
    lost: Vec<u64>,
}

#[derive(Clone, Debug)]
struct CohortPlan {
    cohort: u64,
    /// Input blocks of the matrix in this cohort.
    inputs: u64,
    /// Chosen recovery rows, absolute index ascending. Each window uses the
    /// first as many as it has damaged blocks.
    rows: Vec<(u64, PayloadRef)>,
    windows: Vec<Window>,
}

#[derive(Clone, Copy, Debug)]
enum Place {
    /// A slice of an input block at this offset inside it.
    Block { block: u64, offset: u64 },
    /// Bytes stored in the set's metadata.
    Inline,
}

/// One damaged protected extent and the file ranges to write in it.
#[derive(Clone, Debug)]
struct Target {
    file: usize,
    extent: usize,
    source: SourceId,
    range: Range<u64>,
    place: Place,
    /// Damaged file ranges inside `range`, sorted and disjoint.
    damaged: Vec<Range<u64>>,
}

#[derive(Clone, Debug)]
enum Code {
    /// No input block needs decoding.
    None,
    Cauchy {
        coverage: Range<u64>,
        capacity: u64,
    },
    Fft {
        coverage: Range<u64>,
        cohorts: u64,
        capacity_log2: i8,
    },
}

/// A column repair chosen from a [`DamageMap`], ready to execute.
///
/// It is bound to the layout and source generations it was planned against;
/// execution refuses it when either changed.
#[derive(Clone, Debug)]
pub struct ColumnRepairPlan {
    identity: Fingerprint,
    need: ColumnNeed,
    code: Code,
    cohorts: Vec<CohortPlan>,
    /// Damaged blocks, with their symbol-aligned damaged columns.
    blocks: BTreeMap<u64, Vec<Range<u64>>>,
    /// Damaged blocks a verified Data packet carries; not decoded.
    data_blocks: BTreeSet<u64>,
    targets: Vec<Target>,
    snapshots: BTreeMap<SourceId, Option<SourceSnapshot>>,
    /// The file bindings the plan was made under, one per bound file.
    bindings: BTreeMap<String, SourceId>,
    rebuilt_bytes: u64,
    cost: ColumnRepairCost,
}

impl ColumnRepairPlan {
    /// What the plan needs, per cohort.
    #[must_use]
    pub fn need(&self) -> &ColumnNeed {
        &self.need
    }

    /// Number of decodes: column ranges with one set of damaged blocks.
    #[must_use]
    pub fn windows(&self) -> usize {
        self.cohorts.iter().map(|cohort| cohort.windows.len()).sum()
    }

    /// Input blocks damaged anywhere, Data-packet blocks included.
    #[must_use]
    pub fn damaged_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Bytes the decodes rebuild and execution holds until every damaged
    /// extent has been checked.
    #[must_use]
    pub fn rebuilt_bytes(&self) -> u64 {
        self.rebuilt_bytes
    }

    /// Bytes execution writes: the damaged protected ranges.
    #[must_use]
    pub fn write_bytes(&self) -> u64 {
        self.targets
            .iter()
            .flat_map(|target| &target.damaged)
            .map(|range| range.end - range.start)
            .sum()
    }

    /// Estimates of this repair and of ordinary repair of the same damage.
    #[must_use]
    pub fn cost_estimate(&self) -> ColumnRepairCost {
        self.cost
    }
}

/// What [`Par3RepairSession::execute_column_repair`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColumnRepairOutcome {
    /// Decodes run.
    pub windows: usize,
    /// Bytes the decodes rebuilt.
    pub rebuilt_bytes: u64,
    /// Damaged extents checked against their fingerprints, or inline ones
    /// against the bytes the metadata carries.
    pub checked_extents: usize,
    /// Calls made to the writer.
    pub writes: usize,
    /// Bytes handed to the writer.
    pub written_bytes: u64,
}

/// The damage resolved onto the layout.
struct Resolved {
    layout: Arc<BlockLayout>,
    unit: u64,
    blocks: BTreeMap<u64, Vec<Range<u64>>>,
    data_blocks: BTreeSet<u64>,
    targets: Vec<Target>,
    snapshots: BTreeMap<SourceId, Option<SourceSnapshot>>,
    /// Length of every damaged file, for the ordinary-repair estimate.
    damaged_file_bytes: u64,
    /// Number of damaged files.
    damaged_files: u64,
}

/// The chosen matrix, with each damaged cohort's windows and rows.
struct Choice {
    need: ColumnNeed,
    code: Code,
    cohorts: Vec<CohortPlan>,
}

/// Sweep one cohort's damaged columns: the most blocks damaged at once, and
/// the windows, each a column range with one set of damaged blocks.
fn sweep(damage: &[BlockDamage<'_>]) -> (u64, Vec<Window>) {
    let mut events: Vec<(u64, bool, u64)> = damage
        .iter()
        .flat_map(|(block, ranges)| {
            ranges
                .iter()
                .filter(|range| !range.is_empty())
                .flat_map(move |range| [(range.start, true, *block), (range.end, false, *block)])
        })
        .collect();
    // Ends sort before starts at the same column.
    events.sort_unstable();
    let mut active = BTreeSet::new();
    let mut need = 0u64;
    let mut windows: Vec<Window> = Vec::new();
    let mut at = 0;
    while at < events.len() {
        let column = events[at].0;
        while at < events.len() && events[at].0 == column {
            let (_, start, block) = events[at];
            if start {
                active.insert(block);
            } else {
                active.remove(&block);
            }
            at += 1;
        }
        need = need.max(active.len() as u64);
        let (Some(&(next, _, _)), false) = (events.get(at), active.is_empty()) else {
            continue;
        };
        match windows.last_mut() {
            Some(last)
                if column - last.range.end <= MERGE_GAP && last.lost.iter().eq(active.iter()) =>
            {
                last.range.end = next;
            }
            _ => windows.push(Window {
                range: column..next,
                lost: active.iter().copied().collect(),
            }),
        }
    }
    (need, windows)
}

impl Par3RepairSession {
    /// Resolve `damage` onto the layout's extents and blocks.
    fn resolve_damage(&mut self, damage: &DamageMap) -> EngineResult<Resolved> {
        self.refresh_layout()?;
        self.refresh_data()?;
        let layout = self.layout.clone().ok_or(EngineError::InvalidState(
            "column repair needs the set's metadata",
        ))?;
        let set = self.set.as_ref().expect("layout has a set");
        let unit = u64::from(set.galois_field().size.max(1));
        let mut snapshots = BTreeMap::new();
        for source in self.bindings.values() {
            if !snapshots.contains_key(source) {
                snapshots.insert(*source, self.access.snapshot(*source)?);
            }
        }
        if damage
            .ranges
            .keys()
            .any(|source| !snapshots.contains_key(source))
        {
            return Err(EngineError::InvalidState(
                "damage names a source no file is bound to",
            ));
        }
        let mut blocks: BTreeMap<u64, Vec<Range<u64>>> = BTreeMap::new();
        let mut targets: BTreeMap<(usize, usize), Target> = BTreeMap::new();
        let mut damaged_file_bytes = 0u64;
        let mut damaged_files = 0u64;
        for (index, file) in layout.files.iter().enumerate() {
            self.options.cancel.check()?;
            let Some(&source) = self.bindings.get(&file.path) else {
                continue;
            };
            // A missing source is damaged whole, and a short one from its
            // end on, named in the map or not.
            let ranges = match snapshots[&source] {
                None => std::iter::once(0..file.len).collect(),
                Some(snapshot) if snapshot.len < file.len => {
                    let mut ranges = damage.ranges.get(&source).cloned().unwrap_or_default();
                    ranges.push(snapshot.len..file.len);
                    merge(ranges)
                }
                Some(_) => damage.merged(source),
            };
            let mut touched = false;
            for range in ranges {
                let range = range.start..range.end.min(file.len);
                if range.is_empty() {
                    continue;
                }
                let mut extent = file.extents.first_after(range.start);
                while extent < file.extents.len() {
                    let span = file.extents.range(extent).expect("bounded extent");
                    if span.start >= range.end {
                        break;
                    }
                    let overlap = range.start.max(span.start)..range.end.min(span.end);
                    let place = if file.extents.is_unprotected(extent) || overlap.is_empty() {
                        None
                    } else if file.extents.inline_bytes(extent).is_some() {
                        Some(Place::Inline)
                    } else {
                        file.extents
                            .block_at(extent)
                            .map(|(block, offset)| Place::Block { block, offset })
                    };
                    if let Some(place) = place {
                        touched = true;
                        if let Place::Block { block, offset } = place {
                            blocks.entry(block).or_default().push(
                                offset + overlap.start - span.start
                                    ..offset + overlap.end - span.start,
                            );
                        }
                        targets
                            .entry((index, extent))
                            .or_insert_with(|| Target {
                                file: index,
                                extent,
                                source,
                                range: span.clone(),
                                place,
                                damaged: Vec::new(),
                            })
                            .damaged
                            .push(overlap);
                    }
                    extent += 1;
                }
            }
            if touched {
                damaged_file_bytes = damaged_file_bytes.saturating_add(file.len);
                damaged_files += 1;
            }
        }
        let block_size = layout.block_size;
        for ranges in blocks.values_mut() {
            let aligned = std::mem::take(ranges)
                .into_iter()
                .map(|range| {
                    range.start / unit * unit
                        ..range
                            .end
                            .div_ceil(unit)
                            .saturating_mul(unit)
                            .min(block_size)
                })
                .collect();
            *ranges = merge(aligned);
        }
        let data = self.data_payloads();
        let data_blocks: BTreeSet<u64> = blocks
            .keys()
            .filter(|block| data.contains_key(block))
            .copied()
            .collect();
        let targets: Vec<Target> = targets.into_values().collect();
        for target in &targets {
            if let Place::Block { .. } = target.place {
                let fingerprint = match layout.files[target.file].extents.get(target.extent) {
                    Some(crate::layout::FileExtent {
                        kind: ExtentKind::Block { fingerprint, .. },
                        ..
                    }) => fingerprint,
                    _ => None,
                };
                if fingerprint.is_none() {
                    return Err(EngineError::Unsupported(
                        "column repair needs a fingerprint for every damaged extent",
                    ));
                }
            }
        }
        Ok(Resolved {
            layout,
            unit,
            blocks,
            data_blocks,
            targets,
            snapshots,
            damaged_file_bytes,
            damaged_files,
        })
    }

    /// Pick the matrix that covers the decoded blocks with the smallest
    /// deficit, and lay out each damaged cohort's windows and rows.
    fn choose_matrix(&self, resolved: &Resolved) -> EngineResult<Choice> {
        let decoded: Vec<BlockDamage<'_>> = resolved
            .blocks
            .iter()
            .filter(|(block, _)| !resolved.data_blocks.contains(block))
            .map(|(block, ranges)| (*block, ranges.as_slice()))
            .collect();
        if decoded.is_empty() {
            return Ok(Choice {
                need: ColumnNeed {
                    matrix: None,
                    cohorts: 1,
                    cohort_needs: Vec::new(),
                },
                code: Code::None,
                cohorts: Vec::new(),
            });
        }
        let set = self.set.as_ref().expect("layout has a set");
        let layout = &resolved.layout;
        let mut best: Option<(u64, Choice)> = None;
        for packet in set.matrix_packets() {
            self.options.cancel.check()?;
            let Some(geometry) = matrix_geometry(set, layout, packet)? else {
                continue;
            };
            if decoded
                .iter()
                .any(|(block, _)| !geometry.covered.contains(block))
            {
                continue;
            }
            let code = match packet.body() {
                PacketBody::CauchyMatrix(matrix) => Code::Cauchy {
                    coverage: block_range(matrix.range, layout.block_count)?,
                    capacity: geometry.capacity,
                },
                PacketBody::FftMatrix(matrix) => Code::Fft {
                    coverage: geometry.covered.clone(),
                    cohorts: geometry.cohorts,
                    capacity_log2: matrix.max_recovery_blocks_log2,
                },
                _ => continue,
            };
            let (_charge, usable) = self.usable_recovery(set, packet.hash(), &geometry)?;
            let cohorts = geometry.cohorts;
            let mut by_cohort: BTreeMap<u64, Vec<BlockDamage<'_>>> = BTreeMap::new();
            for (block, ranges) in &decoded {
                by_cohort
                    .entry(block % cohorts)
                    .or_default()
                    .push((*block, ranges));
            }
            let covered = &geometry.covered;
            let mut deficit = 0u64;
            let mut needs = Vec::with_capacity(by_cohort.len());
            let mut plans = Vec::with_capacity(by_cohort.len());
            for (cohort, damage) in by_cohort {
                let (need, windows) = sweep(&damage);
                let mut available: Vec<(u64, PayloadRef)> = usable
                    .iter()
                    .filter_map(|(index, payload)| {
                        (index % cohorts == cohort)
                            .then(|| payload.clone().map(|payload| (*index, payload)))
                            .flatten()
                    })
                    .collect();
                let held = available.len() as u64;
                deficit = deficit.saturating_add(need.saturating_sub(held));
                available.truncate(need as usize);
                let first = covered.start + (cohort + cohorts - covered.start % cohorts) % cohorts;
                let inputs = covered.end.saturating_sub(first).div_ceil(cohorts);
                needs.push(CohortNeed {
                    cohort,
                    damaged_blocks: damage.len() as u64,
                    need,
                    available: held,
                });
                plans.push(CohortPlan {
                    cohort,
                    inputs,
                    rows: available,
                    windows,
                });
            }
            if best
                .as_ref()
                .is_none_or(|(previous, _)| deficit < *previous)
            {
                best = Some((
                    deficit,
                    Choice {
                        need: ColumnNeed {
                            matrix: Some(packet.hash()),
                            cohorts,
                            cohort_needs: needs,
                        },
                        code,
                        cohorts: plans,
                    },
                ));
            }
        }
        best.map(|(_, choice)| choice)
            .ok_or(EngineError::Unsupported(
                "no matrix covers the damaged blocks",
            ))
    }

    /// How many recovery blocks a column repair of `damage` needs in each
    /// cohort, from the set's layout alone: the most blocks of a cohort
    /// damaged at any one column. No source byte is read; the sources bound
    /// to files are only asked for their snapshots.
    pub fn column_repair_need(&mut self, damage: &DamageMap) -> EngineResult<ColumnNeed> {
        let resolved = self.resolve_damage(damage)?;
        Ok(self.choose_matrix(&resolved)?.need)
    }

    /// Plan a column repair of `damage`: choose the matrix, each cohort's
    /// recovery rows and the column windows to decode, and estimate the cost
    /// against ordinary repair ([`ColumnRepairPlan::cost_estimate`]).
    ///
    /// Fails with [`crate::Par3Error::InsufficientRecovery`] when a cohort
    /// holds fewer recovery blocks than it needs; [`Self::column_repair_need`]
    /// says how many.
    ///
    /// The plan's own bookkeeping (the damaged ranges per block and extent,
    /// the windows, the chosen rows and the file bindings), like the [`DamageMap`] it is built
    /// from, is not charged to the session's memory budget; it grows with
    /// the number of damaged ranges, not with their size. The rebuilt bytes,
    /// the extent buffer and each window's decode buffers of
    /// [`Self::execute_column_repair`] are charged, a Cauchy window's
    /// coefficient inverse and solve bookkeeping included, so a budget too
    /// tight for them refuses the repair.
    pub fn plan_column_repair(&mut self, damage: &DamageMap) -> EngineResult<ColumnRepairPlan> {
        let resolved = self.resolve_damage(damage)?;
        let Choice {
            need,
            code,
            cohorts,
        } = self.choose_matrix(&resolved)?;
        if !need.is_ready() {
            return Err(crate::Par3Error::InsufficientRecovery {
                lost: need.need(),
                available: need.need() - need.additional(),
            }
            .into());
        }
        let block_size = resolved.layout.block_size;
        let unit = resolved.unit;
        let cube = |n: u64| n.saturating_mul(n).saturating_mul(n);
        let mut rebuilt_bytes = 0u64;
        let mut column_reads = 0u64;
        let mut column_read_calls = 0u64;
        let mut column_multiplications = 0u64;
        let mut ordinary_reads = resolved.damaged_file_bytes;
        let mut ordinary_read_calls = resolved.damaged_files;
        let mut ordinary_multiplications = 0u64;
        for (cohort, cohort_need) in cohorts.iter().zip(&need.cohort_needs) {
            for window in &cohort.windows {
                let len = window.range.end - window.range.start;
                let lost = window.lost.len() as u64;
                // Every surviving input and one recovery row per lost block.
                let supplied = cohort.inputs;
                rebuilt_bytes = rebuilt_bytes.saturating_add(len.saturating_mul(lost));
                column_reads = column_reads.saturating_add(len.saturating_mul(supplied));
                column_read_calls = column_read_calls.saturating_add(supplied);
                column_multiplications = column_multiplications.saturating_add(
                    (len / unit)
                        .saturating_mul(supplied)
                        .saturating_mul(lost)
                        .saturating_add(cube(lost)),
                );
            }
            let damaged = cohort_need.damaged_blocks;
            ordinary_reads =
                ordinary_reads.saturating_add(block_size.saturating_mul(cohort.inputs));
            ordinary_read_calls = ordinary_read_calls.saturating_add(cohort.inputs);
            ordinary_multiplications = ordinary_multiplications.saturating_add(
                (block_size / unit)
                    .saturating_mul(cohort.inputs)
                    .saturating_mul(damaged)
                    .saturating_add(cube(damaged)),
            );
        }
        for target in &resolved.targets {
            let damaged: u64 = target
                .damaged
                .iter()
                .map(|range| range.end - range.start)
                .sum();
            let intact = (target.range.end - target.range.start).saturating_sub(damaged);
            if intact > 0 {
                column_reads = column_reads.saturating_add(intact);
                column_read_calls = column_read_calls.saturating_add(1);
            }
        }
        Ok(ColumnRepairPlan {
            identity: resolved.layout.identity,
            need,
            code,
            cohorts,
            blocks: resolved.blocks,
            data_blocks: resolved.data_blocks,
            targets: resolved.targets,
            snapshots: resolved.snapshots,
            bindings: self.bindings.clone(),
            rebuilt_bytes,
            cost: ColumnRepairCost {
                column_reads,
                column_read_calls,
                column_multiplications,
                ordinary_reads,
                ordinary_read_calls,
                ordinary_multiplications,
            },
        })
    }

    /// Execute a column repair, handing each rebuilt damaged range to `write`
    /// as `(source, file offset, bytes)`: one call per damaged range within
    /// each extent, and only after every extent the plan targets, as the
    /// writes will leave it, matches its fingerprint, or for an inline extent
    /// the bytes the metadata carries. A mismatch returns
    /// [`EngineError::DamageNotCovered`] with nothing written.
    ///
    /// `Ok` means every range the map named was rebuilt and every extent it
    /// touches verified. It does not mean the set is intact: extents the map
    /// does not name are not examined (see [`DamageMap`]), and a caller that
    /// needs that assurance verifies the files afterwards.
    ///
    /// Only the damaged columns of each cohort are read,
    /// from the sources through the session's [`crate::source::SourceAccess`]
    /// and from the chosen recovery packets, plus the intact remainder of each
    /// damaged extent for its check. Nothing is synchronized to storage;
    /// durability is the writer's.
    ///
    /// A missing file (a bound source with no snapshot) is rebuilt over its
    /// protected extents; its unprotected ranges are not written.
    ///
    /// A bound source that changed since planning returns
    /// [`EngineError::SourceChanged`], and a plan that rebuilds a block from
    /// a Data packet the session has since forgotten (its carrier changed),
    /// or one made before a file was bound or rebound with
    /// [`Self::bind_file`], returns [`EngineError::InvalidState`]; plan again
    /// in either case.
    ///
    /// Every check runs before the first write, but the writes themselves
    /// are not atomic: if `write` fails, its error is returned and the ranges
    /// handed to it before were already written. Each of those holds bytes
    /// whose extent was verified, so a later run over the same damage
    /// rewrites them with the same values.
    pub fn execute_column_repair(
        &mut self,
        plan: &ColumnRepairPlan,
        write: &mut ColumnWriter<'_>,
    ) -> EngineResult<ColumnRepairOutcome> {
        let _progress = self.options.stage(crate::runtime::Stage::Repair)?;
        self.refresh_layout()?;
        self.refresh_data()?;
        let layout = self.layout.clone().ok_or(EngineError::InvalidState(
            "column repair needs the set's metadata",
        ))?;
        if layout.identity != plan.identity {
            return Err(EngineError::InvalidState(
                "column repair plan is for another layout",
            ));
        }
        if self.bindings != plan.bindings {
            return Err(EngineError::InvalidState(
                "a file was bound to another source after the column repair was planned",
            ));
        }
        for (source, snapshot) in &plan.snapshots {
            if self.access.snapshot(*source)? != *snapshot {
                return Err(EngineError::SourceChanged(*source));
            }
        }
        if plan
            .data_blocks
            .iter()
            .any(|block| !self.data_payloads().contains_key(block))
        {
            return Err(STALE_DATA);
        }
        let _held = self.options.memory.reserve_as(
            MemoryCategory::OutputStaging,
            usize::try_from(plan.rebuilt_bytes)
                .map_err(|_| EngineError::resource_limit("column repair rebuilt bytes"))?,
        )?;
        let session: &Self = self;
        let checks = PayloadChecks::new(session);
        let mut outcome = ColumnRepairOutcome::default();
        let mut rebuilt: Rebuilt = HashMap::new();
        for cohort in &plan.cohorts {
            for window in &cohort.windows {
                session.options.cancel.check()?;
                let rows = &cohort.rows[..window.lost.len()];
                let decoded = match &plan.code {
                    Code::None => unreachable!("a window needs a matrix"),
                    Code::Cauchy { coverage, capacity } => session
                        .cauchy_window(&checks, &layout, plan, coverage, *capacity, window, rows)?,
                    Code::Fft {
                        coverage,
                        cohorts,
                        capacity_log2,
                    } => session.fft_window(
                        &checks,
                        &layout,
                        plan,
                        coverage,
                        *cohorts,
                        *capacity_log2,
                        cohort.cohort,
                        window,
                        rows,
                    )?,
                };
                outcome.windows += 1;
                for (block, bytes) in window.lost.iter().zip(decoded) {
                    outcome.rebuilt_bytes += bytes.len() as u64;
                    rebuilt
                        .entry(*block)
                        .or_default()
                        .push((window.range.clone(), bytes));
                }
            }
        }
        for pieces in rebuilt.values_mut() {
            pieces.sort_unstable_by_key(|(range, _)| range.start);
        }
        // Check every damaged extent before anything is written.
        let widest = plan
            .targets
            .iter()
            .map(|target| target.range.end - target.range.start)
            .max()
            .unwrap_or(0);
        let _scratch = session.options.memory.reserve_as(
            MemoryCategory::SourceScratch,
            usize::try_from(widest).map_err(|_| EngineError::resource_limit("extent buffer"))?,
        )?;
        let mut buffer = vec![0u8; widest as usize];
        for target in &plan.targets {
            session.options.cancel.check()?;
            let len = (target.range.end - target.range.start) as usize;
            let bytes = &mut buffer[..len];
            let (block, offset) = match target.place {
                Place::Block { block, offset } => (block, offset),
                Place::Inline => {
                    // The metadata carries the extent's bytes, so the image
                    // the writes leave must be those bytes.
                    let inline = layout.files[target.file]
                        .extents
                        .inline_bytes(target.extent)
                        .ok_or(EngineError::InvalidState("inline extent lost its bytes"))?;
                    session.extent_bytes(target, bytes, &mut |at, out| {
                        out.copy_from_slice(&inline[at as usize..at as usize + out.len()]);
                        Ok(())
                    })?;
                    if *bytes != *inline {
                        return Err(EngineError::DamageNotCovered {
                            source_id: target.source,
                            range: target.range.clone(),
                        });
                    }
                    outcome.checked_extents += 1;
                    continue;
                }
            };
            session.extent_bytes(target, bytes, &mut |at, out| {
                session.rebuilt_bytes(&checks, plan, &rebuilt, block, offset + at, out)
            })?;
            let expected = match layout.files[target.file].extents.get(target.extent) {
                Some(crate::layout::FileExtent {
                    kind:
                        ExtentKind::Block {
                            fingerprint: Some(fingerprint),
                            ..
                        },
                    ..
                }) => fingerprint,
                _ => {
                    return Err(EngineError::InvalidState(
                        "damaged extent lost its fingerprint",
                    ));
                }
            };
            if crate::fingerprint(bytes) != expected {
                return Err(EngineError::DamageNotCovered {
                    source_id: target.source,
                    range: target.range.clone(),
                });
            }
            outcome.checked_extents += 1;
        }
        for (source, snapshot) in &plan.snapshots {
            if session.access.snapshot(*source)? != *snapshot {
                return Err(EngineError::SourceChanged(*source));
            }
        }
        // One write per damaged range within each extent.
        for target in &plan.targets {
            for damaged in &target.damaged {
                session.options.cancel.check()?;
                let len = (damaged.end - damaged.start) as usize;
                let at = damaged.start - target.range.start;
                let bytes: &[u8] = match target.place {
                    Place::Inline => {
                        let inline = layout.files[target.file]
                            .extents
                            .inline_bytes(target.extent)
                            .ok_or(EngineError::InvalidState("inline extent lost its bytes"))?;
                        &inline[at as usize..at as usize + len]
                    }
                    Place::Block { block, offset } => {
                        let out = &mut buffer[..len];
                        session.rebuilt_bytes(&checks, plan, &rebuilt, block, offset + at, out)?;
                        out
                    }
                };
                write(target.source, damaged.start, bytes).map_err(EngineError::Io)?;
                outcome.writes += 1;
                outcome.written_bytes += len as u64;
            }
        }
        Ok(outcome)
    }

    /// Bytes `offset..offset + out.len()` of a damaged block, which the
    /// windows rebuilt whole or a Data packet carries.
    fn rebuilt_bytes(
        &self,
        checks: &PayloadChecks<'_>,
        plan: &ColumnRepairPlan,
        rebuilt: &Rebuilt,
        block: u64,
        offset: u64,
        out: &mut [u8],
    ) -> EngineResult<()> {
        if plan.data_blocks.contains(&block) {
            let payload = self.data_payloads().get(&block).ok_or(STALE_DATA)?;
            return checks.read(payload, offset, out);
        }
        let end = offset + out.len() as u64;
        let mut done = offset;
        for (range, bytes) in rebuilt.get(&block).into_iter().flatten() {
            if range.end <= done || range.start >= end {
                continue;
            }
            if range.start > done {
                break;
            }
            let stop = range.end.min(end);
            out[(done - offset) as usize..(stop - offset) as usize].copy_from_slice(
                &bytes[(done - range.start) as usize..(stop - range.start) as usize],
            );
            done = stop;
        }
        if done < end {
            return Err(EngineError::InvalidState(
                "damaged columns were not rebuilt",
            ));
        }
        Ok(())
    }

    /// A damaged extent as the repair leaves it: the bytes the writer is
    /// handed over the damaged ranges, which `repaired` gives at their offset
    /// in the extent, and the source's bytes everywhere else. The windows,
    /// symbol-aligned and merged across small gaps, and a Data packet rebuild
    /// more than those ranges; the extra is not written, so it is not in the
    /// image either, and damage the map left out of it fails the check, as it
    /// does in an inline extent.
    fn extent_bytes(
        &self,
        target: &Target,
        out: &mut [u8],
        repaired: &mut dyn FnMut(u64, &mut [u8]) -> EngineResult<()>,
    ) -> EngineResult<()> {
        let mut done = target.range.start;
        let fill = |from: u64, to: u64, out: &mut [u8]| -> EngineResult<()> {
            if from < to {
                read_exact_at(
                    &self.options.diagnostics,
                    self.access.as_ref(),
                    target.source,
                    from,
                    &mut out
                        [(from - target.range.start) as usize..(to - target.range.start) as usize],
                )?;
            }
            Ok(())
        };
        // The damaged ranges are sorted, disjoint and inside the extent.
        for damaged in &target.damaged {
            fill(done, damaged.start, out)?;
            let at = damaged.start - target.range.start;
            repaired(
                at,
                &mut out[at as usize..(damaged.end - target.range.start) as usize],
            )?;
            done = damaged.end;
        }
        fill(done, target.range.end, out)
    }

    /// Columns `offset..offset + out.len()` of an intact block: from its Data
    /// packet, or assembled from the extents that name it, zero where none
    /// does.
    fn survivor_columns(
        &self,
        checks: &PayloadChecks<'_>,
        layout: &BlockLayout,
        plan: &ColumnRepairPlan,
        block: u64,
        offset: u64,
        out: &mut [u8],
    ) -> EngineResult<()> {
        if let Some(payload) = self.data_payloads().get(&block) {
            return checks.read(payload, offset, out);
        }
        out.fill(0);
        let Some(locations) = layout.locations(block) else {
            return Ok(());
        };
        let end = offset + out.len() as u64;
        let mut read: Vec<Range<u64>> = Vec::new();
        for location in locations.iter() {
            let file = &layout.files[location.file];
            let (Some(span), Some((_, at))) = (
                file.extents.range(location.extent),
                file.extents.block_at(location.extent),
            ) else {
                continue;
            };
            let start = offset.max(at);
            let stop = end.min(at + span.end - span.start);
            if start >= stop
                || read
                    .iter()
                    .any(|done| done.start <= start && stop <= done.end)
            {
                continue;
            }
            let source = *self
                .bindings
                .get(&file.path)
                .ok_or(EngineError::InvalidState(
                    "column repair reads a file that is not bound to a source",
                ))?;
            // A missing file is damaged whole; an alias elsewhere supplies
            // any intact column.
            if plan.snapshots.get(&source).copied().flatten().is_none() {
                continue;
            }
            read_exact_at(
                &self.options.diagnostics,
                self.access.as_ref(),
                source,
                span.start + start - at,
                &mut out[(start - offset) as usize..(stop - offset) as usize],
            )?;
            read.push(start..stop);
        }
        Ok(())
    }

    /// Decode one window of a Cauchy matrix.
    #[allow(clippy::too_many_arguments)]
    fn cauchy_window(
        &self,
        checks: &PayloadChecks<'_>,
        layout: &BlockLayout,
        plan: &ColumnRepairPlan,
        coverage: &Range<u64>,
        capacity: u64,
        window: &Window,
        rows: &[(u64, PayloadRef)],
    ) -> EngineResult<Vec<Vec<u8>>> {
        let set = self.set.as_ref().expect("layout has a set");
        match crate::gf::for_set(&set.galois_field())? {
            crate::AnyField::Gf8(field) => self.cauchy_decode(
                field, checks, layout, plan, coverage, capacity, window, rows,
            ),
            crate::AnyField::Gf16(field) => self.cauchy_decode(
                field, checks, layout, plan, coverage, capacity, window, rows,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn cauchy_decode<F: crate::Field>(
        &self,
        field: F,
        checks: &PayloadChecks<'_>,
        layout: &BlockLayout,
        plan: &ColumnRepairPlan,
        coverage: &Range<u64>,
        capacity: u64,
        window: &Window,
        rows: &[(u64, PayloadRef)],
    ) -> EngineResult<Vec<Vec<u8>>> {
        let len = window.range.end - window.range.start;
        let lost = window.lost.len() as u64;
        let _scratch = self.options.memory.reserve_as(
            MemoryCategory::CodecScratch,
            usize::try_from(len.saturating_mul(lost.saturating_add(1)))
                .map_err(|_| EngineError::resource_limit("Cauchy window"))?,
        )?;
        // The solve's inverse and its bookkeeping, as ordinary repair charges
        // them, plus the decoder's flag per input block and the row indices.
        let _coefficients = self.options.memory.reserve_as(
            MemoryCategory::CodecTables,
            crate::session_repair::cauchy_coefficient_bytes::<F>(window.lost.len())
                .and_then(|bytes| bytes.checked_add(usize::try_from(coverage.end).ok()?))
                .and_then(|bytes| bytes.checked_add(rows.len().checked_mul(size_of::<u64>())?))
                .ok_or(EngineError::resource_limit("Cauchy coefficients"))?,
        )?;
        let geometry = crate::Geometry {
            block_size: len,
            input_blocks: coverage.end,
            recovery_blocks: capacity,
            first_recovery: 0,
        };
        let limits = crate::CodecLimits::new(u64::MAX)
            .with_max_lost_blocks(self.options.max_cauchy_lost_blocks);
        let indices: Vec<u64> = rows.iter().map(|(index, _)| *index).collect();
        let mut decoder =
            crate::Decoder::with_limits(field, geometry, &window.lost, &indices, &limits)?;
        let mut bytes = vec![0u8; len as usize];
        for block in 0..coverage.end {
            if window.lost.binary_search(&block).is_ok() {
                continue;
            }
            if block < coverage.start {
                decoder.add_input_block(block, &[])?;
                continue;
            }
            self.options.cancel.check()?;
            self.survivor_columns(checks, layout, plan, block, window.range.start, &mut bytes)?;
            decoder.add_input_block(block, &bytes)?;
        }
        for (index, payload) in rows {
            checks.read(payload, window.range.start, &mut bytes)?;
            decoder.add_recovery_block(*index, &bytes)?;
        }
        Ok(decoder
            .solve()?
            .into_iter()
            .map(crate::RecoveredBlock::into_data)
            .collect())
    }

    /// Decode one window of one FFT cohort.
    #[allow(clippy::too_many_arguments)]
    fn fft_window(
        &self,
        checks: &PayloadChecks<'_>,
        layout: &BlockLayout,
        plan: &ColumnRepairPlan,
        coverage: &Range<u64>,
        cohorts: u64,
        capacity_log2: i8,
        cohort: u64,
        window: &Window,
        rows: &[(u64, PayloadRef)],
    ) -> EngineResult<Vec<Vec<u8>>> {
        let geometry = FftGeometry::new(
            (coverage.end - coverage.start).div_ceil(cohorts),
            capacity_log2,
        )?;
        let codec = FftCodec::new(geometry, self.options.clone())?;
        let first = coverage.start + (cohort + cohorts - coverage.start % cohorts) % cohorts;
        let len = window.range.end - window.range.start;
        let _out = self.options.memory.reserve_as(
            MemoryCategory::CodecScratch,
            usize::try_from(len.saturating_mul(window.lost.len() as u64))
                .map_err(|_| EngineError::resource_limit("FFT window"))?,
        )?;
        let mut outputs = vec![vec![0u8; len as usize]; window.lost.len()];
        let lost: Vec<usize> = window
            .lost
            .iter()
            .map(|block| ((block - first) / cohorts) as usize)
            .collect();
        let recovery: BTreeMap<usize, &PayloadRef> = rows
            .iter()
            .map(|(index, payload)| ((index / cohorts) as usize, payload))
            .collect();
        let indices: Vec<usize> = recovery.keys().copied().collect();
        let start = window.range.start;
        codec.decode(
            len,
            &lost,
            &indices,
            |row, offset, out| match row {
                FftInput::Original(local) => {
                    let block = first + local as u64 * cohorts;
                    if block >= coverage.end {
                        out.fill(0);
                        Ok(())
                    } else {
                        self.survivor_columns(checks, layout, plan, block, start + offset, out)
                    }
                }
                FftInput::Recovery(index) => checks.read(recovery[&index], start + offset, out),
            },
            |local, offset, bytes| {
                let at = lost.binary_search(&local).map_err(|_| {
                    EngineError::InvalidState("FFT wrote a row it was not asked for")
                })?;
                outputs[at][offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                Ok(())
            },
        )?;
        Ok(outputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sweep_needs_the_most_blocks_damaged_at_one_column() {
        let a = [0..10, 100..110];
        let b = [5..20, 20..20];
        let c = [200..210, 210..210];
        let (need, windows) = sweep(&[(1, &a), (2, &b), (3, &c)]);
        assert_eq!(need, 2);
        let shape: Vec<_> = windows
            .iter()
            .map(|window| (window.range.clone(), window.lost.clone()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (0..5, vec![1]),
                (5..10, vec![1, 2]),
                (10..20, vec![2]),
                (100..110, vec![1]),
                (200..210, vec![3]),
            ]
        );
    }

    #[test]
    fn windows_with_the_same_damage_close_by_are_decoded_together() {
        let a = [0..10, 30..40, 40 + MERGE_GAP + 1..40 + MERGE_GAP + 2];
        let (need, windows) = sweep(&[(7, &a)]);
        assert_eq!(need, 1);
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].range, 0..40);
    }

    #[test]
    fn damage_ranges_are_merged_per_source() {
        let mut damage = DamageMap::new();
        damage
            .add_range(SourceId(1), 10..20)
            .add_range(SourceId(1), 0..5)
            .add_range(SourceId(1), 15..30)
            .add_range(SourceId(1), 40..40);
        assert_eq!(damage.merged(SourceId(1)), vec![0..5, 10..30]);
        assert!(damage.merged(SourceId(2)).is_empty());
    }
}
