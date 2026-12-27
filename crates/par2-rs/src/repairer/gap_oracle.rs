//! Parallel pre-pass over the ordered walk's unsettled gaps.
//!
//! A file whose intact slices seeded evidence has settled takes the serial
//! ordered walk, which seeks over every settled run and byte-steps through
//! everything else: one rolling CRC and one table lookup per byte, on one
//! thread. In a damaged file "everything else" is mostly damage, where the
//! walk does nothing at a byte but step past it.
//!
//! The pre-pass finds those do-nothing bytes up front, on the pool. It splits
//! every byte range the walk could step through into bounded segments, rolls
//! the CRC over each segment on a worker, and records the window offsets
//! whose CRC belongs to a full-size block that could still be selected when
//! the scan starts, together with the MD5 matches the walk would compute
//! there. The walk stays the single authority on selection: it fast-forwards
//! over the offsets the pre-pass did not record, counting them as the steps
//! they would have been, and runs its ordinary body at the ones it did.
//!
//! # Why skipping the unrecorded offsets is exact
//!
//! At an offset the walk acts only if `ordered_window_selectable` holds: some
//! full-size block `b` with the window's CRC passes
//! `can_select_ordered_match(b, expected, path, state)`. That test passes
//! only when `b` has no location, or when `b` is the expected block and its
//! location is not on `path`. Either way `b` is in
//! `S = { b : location(b) is None or not on path }`. The only state change a
//! file's walk makes is `record_location(b, Path(path))`, which either keeps
//! `b`'s location or sets it to one on `path`; neither adds a block to `S`.
//! So `S` only shrinks during the walk, and every block the walk could ever
//! select at an offset — under any expected block — is in `S` as it was when
//! the scan started. The pre-pass records every offset whose CRC has a
//! full-size block in that starting `S`, a superset of the offsets the walk
//! acts on. At any other offset the walk's body is a step and nothing else,
//! which is what the fast-forward counts.

use super::*;

/// What a walk needs to run the gap pre-pass beside it.
#[derive(Debug, Clone, Copy)]
pub(super) struct GapOracleConfig {
    /// Working-memory ceiling for the pre-pass: worker read buffers plus the
    /// recorded offsets.
    pub(super) memory_limit: usize,
    /// Window offsets per segment. Bounded, so one enormous damaged region
    /// still spreads over the pool and each worker's buffer stays small.
    pub(super) segment_bytes: usize,
}

impl GapOracleConfig {
    pub(super) fn new(memory_limit: usize) -> Self {
        Self {
            memory_limit,
            segment_bytes: SCANNER_PARALLEL_SEGMENT_TARGET_BYTES,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Pre-passes this thread built, so tests can tell an assisted walk from
    /// one that fell back to the plain walk.
    pub(super) static ORACLES_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Smallest segment the admission will shrink to before it gives up on the
/// pre-pass and leaves the file to the plain serial walk.
const GAP_ORACLE_MIN_SEGMENT_BYTES: usize = 64 * 1024;

/// One recorded offset: a window whose CRC some block in the starting
/// selectable set carries. `matches` is the expected-independent CRC-and-MD5
/// match set the walk's own hash would produce there, ascending.
pub(super) struct GapHit {
    pub(super) offset: u64,
    pub(super) crc: u32,
    pub(super) matches: Vec<u32>,
}

/// The pre-pass result for one file.
pub(super) struct GapOracle {
    /// Window-offset ranges `[start, end)` the pre-pass vouches for,
    /// ascending and disjoint. Every offset in them is either in `hits` or a
    /// plain step.
    covered: Vec<(u64, u64)>,
    /// Recorded offsets inside `covered`, ascending.
    hits: Vec<GapHit>,
    /// Byte ranges the pre-pass read, ascending and disjoint.
    read_ranges: Vec<(u64, u64)>,
    segments: usize,
    dense_segments: usize,
}

/// Where the walk stands relative to the pre-pass.
pub(super) enum GapStop<'a> {
    /// Not vouched for: the walk reads and checks this window itself.
    Uncovered,
    /// Every offset from the current one up to (not including) this one is a
    /// plain step. May be one past the last full window.
    Skip(u64),
    /// A recorded offset: the walk runs its body with these facts.
    Hit(&'a GapHit),
}

/// Forward-only position over a [`GapOracle`]. The ordered walk never moves
/// backwards, so each lookup resumes where the last one stopped.
pub(super) struct GapOracleWalk<'a> {
    oracle: &'a GapOracle,
    region: usize,
    hit: usize,
}

impl GapOracle {
    pub(super) fn walk(&self) -> GapOracleWalk<'_> {
        GapOracleWalk {
            oracle: self,
            region: 0,
            hit: 0,
        }
    }

    pub(super) fn read_ranges(&self) -> &[(u64, u64)] {
        &self.read_ranges
    }

    /// First and one-past-last byte the pre-pass read, if it read any.
    pub(super) fn read_extent(&self) -> Option<(u64, u64)> {
        let first = self.read_ranges.first()?;
        let last = self.read_ranges.last()?;
        Some((first.0, last.1))
    }

    pub(super) fn bytes_read(&self) -> u64 {
        self.read_ranges
            .iter()
            .map(|(start, end)| end - start)
            .sum()
    }
}

impl<'a> GapOracleWalk<'a> {
    pub(super) fn locate(&mut self, offset: u64) -> GapStop<'a> {
        let covered = &self.oracle.covered;
        while covered
            .get(self.region)
            .is_some_and(|(_, end)| *end <= offset)
        {
            self.region += 1;
        }
        let Some(&(start, end)) = covered.get(self.region) else {
            return GapStop::Uncovered;
        };
        if offset < start {
            return GapStop::Uncovered;
        }
        let hits = &self.oracle.hits;
        while hits.get(self.hit).is_some_and(|hit| hit.offset < offset) {
            self.hit += 1;
        }
        match hits.get(self.hit) {
            Some(hit) if hit.offset == offset => GapStop::Hit(hit),
            Some(hit) if hit.offset < end => GapStop::Skip(hit.offset),
            _ => GapStop::Skip(end),
        }
    }
}

/// Total bytes in the union of two ascending lists of byte ranges.
pub(super) fn union_len(a: &[(u64, u64)], b: &[(u64, u64)]) -> u64 {
    let mut ranges: Vec<(u64, u64)> = a.iter().chain(b).copied().collect();
    ranges.sort_unstable();
    let mut total = 0u64;
    let mut current: Option<(u64, u64)> = None;
    for (start, end) in ranges {
        match current.as_mut() {
            Some(open) if start <= open.1 => open.1 = open.1.max(end),
            _ => {
                if let Some((open_start, open_end)) = current {
                    total += open_end - open_start;
                }
                current = Some((start, end));
            }
        }
    }
    if let Some((open_start, open_end)) = current {
        total += open_end - open_start;
    }
    total
}

/// Window-offset ranges the walk could step through: every offset with a
/// full window, less the settled runs it seeks over.
fn gap_regions(settled_runs: &[(u64, u64)], last_full_offset: u64) -> Vec<(u64, u64)> {
    let limit = last_full_offset + 1;
    let mut regions = Vec::new();
    let mut cursor = 0u64;
    for &(start, end) in settled_runs {
        let start = start.min(limit);
        if cursor < start {
            regions.push((cursor, start));
        }
        cursor = cursor.max(end);
    }
    if cursor < limit {
        regions.push((cursor, limit));
    }
    regions
}

/// One segment's outcome.
enum SegmentFacts {
    /// Every offset is accounted for: these are the recorded ones.
    Covered(Vec<GapHit>),
    /// Too many recorded offsets to be worth carrying; the walk reads this
    /// segment itself, exactly as it would without the pre-pass.
    Dense,
}

/// Why the pre-pass produced nothing. Only cancellation reaches the caller;
/// everything else leaves the file to the plain serial walk, which owns the
/// error story for I/O.
enum GapOracleError {
    Refused,
    Cancelled,
}

struct GapOracleAdmission {
    workers: usize,
    segment_bytes: usize,
    hit_budget: usize,
}

/// Fit the pre-pass into `memory_limit`: `workers` read buffers of one
/// segment plus a window each, and whatever is left for recorded offsets,
/// of which at least [`ORDERED_SCAN_MATCH_RESERVE_BYTES`] must remain.
/// Workers shrink first, then the segment; `None` when even one worker with
/// the smallest segment does not fit.
fn gap_oracle_admission(
    memory_limit: usize,
    fixed_bytes: usize,
    slice_size: usize,
    segment_bytes: usize,
    workers: usize,
) -> Option<GapOracleAdmission> {
    let spendable = memory_limit
        .checked_sub(fixed_bytes)?
        .checked_sub(ORDERED_SCAN_MATCH_RESERVE_BYTES)?;
    let window_tail = slice_size.checked_sub(1)?;
    let mut segment_bytes = segment_bytes.max(1);
    let per_worker = segment_bytes.checked_add(window_tail)?;
    let mut workers = workers.max(1).min(spendable / per_worker);
    if workers == 0 {
        segment_bytes = spendable.checked_sub(window_tail)?;
        if segment_bytes < GAP_ORACLE_MIN_SEGMENT_BYTES {
            return None;
        }
        workers = 1;
    }
    let buffers = workers.checked_mul(segment_bytes.checked_add(window_tail)?)?;
    Some(GapOracleAdmission {
        workers,
        segment_bytes,
        hit_budget: memory_limit
            .checked_sub(fixed_bytes)?
            .checked_sub(buffers)?,
    })
}

impl RollingBlockScanner<'_> {
    /// Run the pre-pass for one file. `Ok(None)` means the walk should run
    /// without it: the pre-pass did not fit the memory limit, or a read
    /// failed and the plain walk will report it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_gap_oracle(
        &self,
        file: &File,
        path: &Path,
        len: u64,
        settled_runs: &[(u64, u64)],
        blocks: &ScanBlockState<'_>,
        config: GapOracleConfig,
        cancel: Option<&CancellationToken>,
    ) -> Result<Option<GapOracle>> {
        let slice_size = self.table.slice_size as usize;
        if slice_size == 0 || len < self.table.slice_size {
            return Ok(None);
        }
        let last_full_offset = len - self.table.slice_size;

        // The CRCs some block could still be selected for, judged once, as
        // the scan starts. Selectability only shrinks during the walk (see
        // the module docs), so this set is a superset of what the walk will
        // ask about at any later offset.
        let mut selectable: HashSet<u32, CrcBuildHasher> = HashSet::default();
        for (crc, candidates) in &self.table.by_crc {
            if candidates.iter().any(|block_index| {
                blocks.block(*block_index).expected_len == self.table.slice_size
                    && blocks
                        .location(*block_index)
                        .is_none_or(|location| !location.source.is_path(path))
            }) {
                selectable.insert(*crc);
            }
        }
        let mut filter = CrcBitFilter::with_entries(selectable.len());
        for crc in &selectable {
            filter.insert(*crc);
        }

        let regions = gap_regions(settled_runs, last_full_offset);
        let fixed_bytes = filter
            .retained_bytes()
            .saturating_add(selectable.capacity().saturating_mul(8))
            .saturating_add(
                regions
                    .len()
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            );
        let segment_count = regions
            .iter()
            .map(|(start, end)| (end - start).div_ceil(config.segment_bytes.max(1) as u64))
            .sum::<u64>();
        // The segments are the gaps between settled runs, so advice could not
        // run ahead of them in one stream: Prefetch reads them as Positioned
        // does, with its reader count.
        let readers = self.reads.strategy.readers().unwrap_or(1).max(1);
        let Some(admission) = gap_oracle_admission(
            config.memory_limit,
            fixed_bytes,
            slice_size,
            config.segment_bytes,
            segment_count.min(rayon::current_num_threads().min(readers) as u64) as usize,
        ) else {
            return Ok(None);
        };
        let mut segments: Vec<(u64, u64)> = Vec::new();
        for &(start, end) in &regions {
            let mut segment_start = start;
            while segment_start < end {
                let segment_end = segment_start
                    .saturating_add(admission.segment_bytes as u64)
                    .min(end);
                segments.push((segment_start, segment_end));
                segment_start = segment_end;
            }
        }
        if segments.is_empty() {
            return Ok(None);
        }

        let budget = OrderedScanMatchBudget::new(admission.hit_budget);
        let next = AtomicUsize::new(0);
        let failed = std::sync::atomic::AtomicBool::new(false);
        let baseline = blocks.baseline();
        let workers = admission.workers.min(segments.len());
        let per_worker: Vec<std::result::Result<Vec<(usize, SegmentFacts)>, GapOracleError>> = (0
            ..workers)
            .into_par_iter()
            .map(|_| {
                let mut buffer = Vec::new();
                let mut scratch = Vec::new();
                let mut done = Vec::new();
                loop {
                    if failed.load(Ordering::Relaxed) {
                        return Ok(done);
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(start, end)) = segments.get(index) else {
                        return Ok(done);
                    };
                    match self.scan_gap_segment(
                        file,
                        filter_and_set(&filter, &selectable),
                        baseline,
                        start,
                        end,
                        &mut buffer,
                        &mut scratch,
                        &budget,
                        &failed,
                        cancel,
                    ) {
                        Ok(facts) => done.push((index, facts)),
                        Err(error) => {
                            failed.store(true, Ordering::Relaxed);
                            return Err(error);
                        }
                    }
                }
            })
            .collect();

        let mut outcomes: Vec<(usize, SegmentFacts)> = Vec::with_capacity(segments.len());
        let mut refused = false;
        for result in per_worker {
            match result {
                Ok(done) => outcomes.extend(done),
                Err(GapOracleError::Cancelled) => return Err(Par2Error::Cancelled),
                Err(GapOracleError::Refused) => refused = true,
            }
        }
        if refused {
            return Ok(None);
        }
        check_cancel_token(cancel)?;
        outcomes.sort_unstable_by_key(|(index, _)| *index);
        debug_assert_eq!(outcomes.len(), segments.len());

        let mut oracle = GapOracle {
            covered: Vec::new(),
            hits: Vec::new(),
            read_ranges: Vec::new(),
            segments: segments.len(),
            dense_segments: 0,
        };
        for (index, facts) in outcomes {
            let (start, end) = segments[index];
            let read = (start, end - 1 + self.table.slice_size);
            match oracle.read_ranges.last_mut() {
                Some(last) if read.0 <= last.1 => last.1 = last.1.max(read.1),
                _ => oracle.read_ranges.push(read),
            }
            match facts {
                SegmentFacts::Covered(hits) => {
                    match oracle.covered.last_mut() {
                        Some(last) if last.1 == start => last.1 = end,
                        _ => oracle.covered.push((start, end)),
                    }
                    oracle.hits.extend(hits);
                }
                SegmentFacts::Dense => oracle.dense_segments += 1,
            }
        }
        debug!(
            path = %path.display(),
            segments = oracle.segments,
            dense_segments = oracle.dense_segments,
            recorded_offsets = oracle.hits.len(),
            bytes_read = oracle.bytes_read(),
            workers,
            "par2 gap pre-pass"
        );
        #[cfg(test)]
        ORACLES_BUILT.with(|built| built.set(built.get() + 1));
        Ok(Some(oracle))
    }

    /// One worker's share: read `[start, end + window - 1)` in one positioned
    /// read, roll the CRC over every window offset in `[start, end)`, and
    /// record the offsets whose CRC is in the starting selectable set, with
    /// their MD5 matches.
    #[allow(clippy::too_many_arguments)]
    fn scan_gap_segment(
        &self,
        file: &File,
        selectable: SelectableCrcs<'_>,
        baseline: &[SourceBlock],
        start: u64,
        end: u64,
        buffer: &mut Vec<u8>,
        scratch: &mut Vec<u32>,
        budget: &OrderedScanMatchBudget,
        failed: &std::sync::atomic::AtomicBool,
        cancel: Option<&CancellationToken>,
    ) -> std::result::Result<SegmentFacts, GapOracleError> {
        let slice_size = self.table.slice_size as usize;
        // A segment is at most the admitted segment size, which is a buffer
        // length.
        let offsets = usize::try_from(end - start).map_err(|_| GapOracleError::Refused)?;
        let read_len = offsets + slice_size - 1;
        if buffer.len() < read_len {
            buffer
                .try_reserve(read_len - buffer.len())
                .map_err(|_| GapOracleError::Refused)?;
            buffer.resize(read_len, 0);
        }
        let data = &mut buffer[..read_len];
        read_exact_file_at(file, data, start).map_err(|_| GapOracleError::Refused)?;
        let data = &buffer[..read_len];

        // Real displaced slices sit a slice apart; random CRC collisions are
        // a handful per segment. A segment past this many is a run of
        // repeated content, which the walk handles better itself: it stops
        // hashing a block once it has placed it.
        let cap = 16 + 2 * offsets.div_ceil(slice_size);
        let mut offsets_hit: Vec<(usize, u32)> = Vec::new();
        let mut crc = checksum::crc32(&data[..slice_size]);
        let mut since_poll = 0usize;
        for index in 0..offsets {
            if index > 0 {
                crc = crc_slide_char(
                    crc,
                    data[index - 1 + slice_size],
                    data[index - 1],
                    &self.window_table,
                );
            }
            if selectable.contains(crc) {
                if offsets_hit.len() == cap {
                    return Ok(SegmentFacts::Dense);
                }
                offsets_hit.push((index, crc));
            }
            since_poll += 1;
            if since_poll >= SCANNER_CANCEL_CHECK_BYTES {
                since_poll = 0;
                if cancel.is_some_and(CancellationToken::is_cancelled) {
                    return Err(GapOracleError::Cancelled);
                }
                if failed.load(Ordering::Relaxed) {
                    return Err(GapOracleError::Refused);
                }
            }
        }

        let mut hits = Vec::with_capacity(offsets_hit.len());
        if !budget.charge(offsets_hit.len() * std::mem::size_of::<GapHit>()) {
            return Err(GapOracleError::Refused);
        }
        for (index, crc) in offsets_hit {
            let window = &data[index..index + slice_size];
            self.collect_ordered_window_md5_matches(baseline, window, crc, None, scratch);
            let matches = scratch.clone();
            if !budget.charge(matches.len() * std::mem::size_of::<u32>()) {
                return Err(GapOracleError::Refused);
            }
            hits.push(GapHit {
                offset: start + index as u64,
                crc,
                matches,
            });
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(GapOracleError::Cancelled);
            }
        }
        Ok(SegmentFacts::Covered(hits))
    }
}

/// The starting selectable CRC set behind its one-load filter.
#[derive(Clone, Copy)]
struct SelectableCrcs<'a> {
    filter: &'a CrcBitFilter,
    set: &'a HashSet<u32, CrcBuildHasher>,
}

impl SelectableCrcs<'_> {
    #[inline]
    fn contains(self, crc: u32) -> bool {
        self.filter.may_contain(crc) && self.set.contains(&crc)
    }
}

fn filter_and_set<'a>(
    filter: &'a CrcBitFilter,
    set: &'a HashSet<u32, CrcBuildHasher>,
) -> SelectableCrcs<'a> {
    SelectableCrcs { filter, set }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_regions_are_the_complement_of_settled_runs() {
        assert_eq!(gap_regions(&[], 10), vec![(0, 11)]);
        assert_eq!(gap_regions(&[(0, 4), (8, 12)], 16), vec![(4, 8), (12, 17)]);
        assert_eq!(gap_regions(&[(0, 4), (4, 17)], 16), Vec::new());
        assert_eq!(gap_regions(&[(4, 8)], 6), vec![(0, 4)]);
    }

    #[test]
    fn gap_regions_keep_positions_past_four_gib() {
        let four_gib = 1u64 << 32;
        assert_eq!(
            gap_regions(&[(0, four_gib)], four_gib + 99),
            vec![(four_gib, four_gib + 100)]
        );
        assert_eq!(
            gap_regions(&[(0, 64), (four_gib, 2 * four_gib)], 3 * four_gib),
            vec![(64, four_gib), (2 * four_gib, 3 * four_gib + 1)]
        );
    }

    #[test]
    fn union_len_merges_overlaps_and_adjacency() {
        assert_eq!(union_len(&[], &[]), 0);
        assert_eq!(union_len(&[(0, 10)], &[(5, 15)]), 15);
        assert_eq!(union_len(&[(0, 10), (20, 30)], &[(10, 20)]), 30);
        assert_eq!(union_len(&[(0, 10)], &[(2, 3), (40, 41)]), 11);
    }

    #[test]
    fn admission_shrinks_workers_then_segment_then_refuses() {
        let mib = 1024 * 1024;
        let full = gap_oracle_admission(64 * mib, 0, 1024, 8 * mib, 4).unwrap();
        assert_eq!((full.workers, full.segment_bytes), (4, 8 * mib));
        let fewer = gap_oracle_admission(20 * mib, 0, 1024, 8 * mib, 4).unwrap();
        assert_eq!((fewer.workers, fewer.segment_bytes), (2, 8 * mib));
        let smaller = gap_oracle_admission(4 * mib, 0, 1024, 8 * mib, 4).unwrap();
        assert_eq!(smaller.workers, 1);
        assert!(smaller.segment_bytes < 8 * mib);
        assert!(smaller.segment_bytes + 1023 + ORDERED_SCAN_MATCH_RESERVE_BYTES <= 4 * mib);
        assert!(gap_oracle_admission(mib, 0, 1024, 8 * mib, 4).is_none());
        assert!(gap_oracle_admission(64 * mib, 0, 0, 8 * mib, 4).is_none());
    }
}
