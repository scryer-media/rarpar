//! Verification of one source by several workers reading it at once, under
//! [`ReadStrategy::Positioned`] and [`ReadStrategy::Prefetch`].
//!
//! The source is cut into windows of the sequential read size. Readers take
//! windows from a shared queue in file order, read each with positioned reads,
//! and hash it on the spot: a [`Piece`] of the whole-file hash, the
//! fingerprints of the extents that lie inside it, and pieces of the extents
//! that cross its edges. The pieces are joined in file order afterwards, so
//! the evidence is the evidence a single reader gives. The reads are the
//! sequential walk's reads: the same offsets and sizes, one per window.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use blake3_scryer_media::{Assembler, Piece};

use super::{ExtentVerdict, FileEvidence, StreamingVerifier};
use crate::layout::ExtentKind;
use crate::runtime::{
    EngineError, EngineResult, ExecutionOptions, MemoryCategory, ReadStrategy, Reservation,
};
use crate::source::{SourceAccess, SourceId, SourceSnapshot, ensure_snapshot};

/// Windows the queue holds per reader before their results are joined, which
/// bounds the pieces held at once.
const WINDOWS_PER_READER: usize = 8;

/// Most bytes a [`Piece`] holds: under a chunk of bytes on each side, and a
/// chaining value with its length for each complete subtree between them,
/// generously above what a window has.
const PIECE_BYTES: usize = std::mem::size_of::<Piece>() + 2 * 1024 + 64 * (8 + 32);

/// Most bytes one window's hashes hold until they are joined: a result for
/// each extent it can meet, and pieces of the whole-file hash and of the two
/// extents that can cross its edges.
fn window_result_bytes(window: usize, block_size: u64) -> usize {
    let extents = usize::try_from(block_size)
        .map_or(0, |block| window / block.max(1))
        .saturating_add(2);
    extents
        .saturating_mul(std::mem::size_of::<ExtentResult>())
        .saturating_add(3 * PIECE_BYTES)
}

/// How one source is read by several workers.
pub(super) struct Plan {
    readers: usize,
    window: usize,
    /// Readahead advice, under [`ReadStrategy::Prefetch`].
    advice: Option<Advice>,
    _buffers: Reservation,
}

/// Readahead advice in file order for [`ReadStrategy::Prefetch`], shared by
/// verification and creation's hash pass: one window at a time, up to
/// `ahead` bytes in front of the window about to be read. Advice is a hint: a
/// failure to give it stops further advice and never fails the read.
pub(crate) struct Advice {
    ahead: u64,
    window: u64,
    len: u64,
    /// Where the advice given so far ends.
    advised: Mutex<u64>,
}

impl Advice {
    /// Advise the first window of a source of `len` bytes read in windows of
    /// `window`. `None` when the access gives no advice or its first advice
    /// fails, so the caller reads sequentially instead, as a later failed
    /// advice stops the advice.
    pub(crate) fn start(
        options: &ExecutionOptions,
        access: &dyn SourceAccess,
        source: SourceId,
        len: u64,
        window: usize,
        ahead: u64,
    ) -> EngineResult<Option<Self>> {
        let window = (window as u64).max(1);
        let first = window.min(len);
        if first == 0
            || !matches!(
                options.diagnostics.advise(access, source, 0, first),
                Ok(true)
            )
        {
            return Ok(None);
        }
        Ok(Some(Self {
            ahead,
            window,
            len,
            advised: Mutex::new(first),
        }))
    }

    /// Advise through `through` plus the distance ahead, one window at a
    /// time and in file order.
    pub(crate) fn through(
        &self,
        options: &ExecutionOptions,
        access: &dyn SourceAccess,
        source: SourceId,
        through: u64,
    ) {
        let target = through.saturating_add(self.ahead).min(self.len);
        let mut advised = self
            .advised
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *advised < target {
            let take = self.window.min(target - *advised);
            match options.diagnostics.advise(access, source, *advised, take) {
                Ok(true) => *advised += take,
                Ok(false) | Err(_) => *advised = self.len,
            }
        }
    }

    /// Start the advice over, for a pass that reads the source from its
    /// start again.
    fn restart(&self) {
        *self
            .advised
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
    }
}

/// The plan for reading `source` with several workers, or `None` when it is
/// read sequentially: under [`ReadStrategy::Sequential`], outside a worker
/// pool, for a source under the parallel size or whose length differs from
/// the layout's, for a file with unprotected extents, for an access without
/// [`SourceAccess::positioned_reads`], when the budget admits fewer than two
/// readers' window buffers and the hashes of the windows queued for them,
/// and under [`ReadStrategy::Prefetch`] when the access gives
/// no advice or its first advice fails.
pub(super) fn plan(
    verifier: &StreamingVerifier,
    access: &dyn SourceAccess,
    source: SourceId,
    snapshot: SourceSnapshot,
    options: &ExecutionOptions,
    parallel: bool,
) -> EngineResult<Option<Plan>> {
    let Some(readers) = options.read_strategy.readers() else {
        return Ok(None);
    };
    let file = &verifier.layout.files[verifier.file];
    if !parallel
        || snapshot.len < crate::hash::PARALLEL_SOURCE_BYTES
        || snapshot.len != file.len
        || (0..file.extents.len()).any(|index| file.extents.is_unprotected(index))
        || !access.positioned_reads(source)
    {
        return Ok(None);
    }
    let window = crate::source::sequential_read_bytes(options, snapshot.len);
    let mut readers = readers
        .min(options.workers)
        .min(rayon::current_num_threads());
    // Each reader's buffer, and the hashes of the windows queued for it,
    // which are held until a batch is joined.
    let per_reader = window.saturating_add(
        WINDOWS_PER_READER.saturating_mul(window_result_bytes(window, verifier.layout.block_size)),
    );
    let buffers = loop {
        if readers < 2 {
            return Ok(None);
        }
        match options
            .memory
            .reserve_as(MemoryCategory::SourceScratch, readers * per_reader)
        {
            Ok(reservation) if options.memory.available() >= 128 << 10 => break reservation,
            Ok(_) | Err(EngineError::ResourceLimit(_)) => readers /= 2,
            Err(error) => return Err(error),
        }
    };
    let advice = match options.read_strategy.ahead() {
        Some(ahead) => match Advice::start(options, access, source, snapshot.len, window, ahead)? {
            Some(advice) => Some(advice),
            None => return Ok(None),
        },
        None => None,
    };
    Ok(Some(Plan {
        readers,
        window,
        advice,
        _buffers: buffers,
    }))
}

/// Verify the source along `plan`: the whole-file hash first and the extents
/// only when it fails, or both in one pass, as `whole_first` says. A read that
/// comes up short of a source whose snapshot still holds is an anomaly no
/// window can explain; the source is then verified again by a single reader.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify(
    mut verifier: StreamingVerifier,
    plan: Plan,
    access: &dyn SourceAccess,
    source: SourceId,
    snapshot: SourceSnapshot,
    options: &ExecutionOptions,
    whole_first: bool,
) -> EngineResult<FileEvidence> {
    let layout = std::sync::Arc::clone(&verifier.layout);
    let file = verifier.file;
    let fingerprint = layout.files[file].fingerprint;
    let has_whole = fingerprint != [0; 16];
    let matches = |assembler: &Assembler| assembler.finalize().as_bytes()[..16] == fingerprint;
    let mut walk = Walk {
        plan: &plan,
        access,
        source,
        len: snapshot.len,
        options,
        parts: BTreeMap::new(),
        passes: 0,
    };
    let whole = if has_whole && whole_first {
        let mut assembler = Assembler::new();
        if walk.run(&mut verifier, Some(&mut assembler), false)? {
            if matches(&assembler) {
                Some(Some(true))
            } else if walk.run(&mut verifier, None, true)? {
                Some(Some(false))
            } else {
                None
            }
        } else {
            None
        }
    } else if has_whole {
        let mut assembler = Assembler::new();
        walk.run(&mut verifier, Some(&mut assembler), true)?
            .then(|| Some(matches(&assembler)))
    } else {
        walk.run(&mut verifier, None, true)?.then_some(None)
    };
    ensure_snapshot(access, source, snapshot)?;
    let Some(whole) = whole else {
        drop((verifier, plan));
        let serial = ExecutionOptions {
            read_strategy: ReadStrategy::Sequential,
            ..options.clone()
        };
        return super::verify_source_in_pool(layout, file, access, source, &serial, true);
    };
    if whole == Some(true) {
        for index in 0..verifier.verdicts.len() {
            if verifier.verdicts.get(index) == Some(ExtentVerdict::Unknown) {
                verifier.verdicts.set(index, ExtentVerdict::Intact);
            }
        }
    }
    // The whole-file verdict was reached here; `finish` must not seal its own.
    verifier.whole_ordered = false;
    let mut evidence = verifier.finish();
    evidence.whole_matches = whole;
    Ok(evidence)
}

/// One window's hashes, made by the reader that read it.
struct Window {
    offset: u64,
    len: usize,
    whole: Option<Piece>,
    extents: Vec<ExtentResult>,
}

enum ExtentResult {
    /// An extent wholly inside the window, and whether it matched.
    Done(usize, bool),
    /// The part of an extent inside the window, at its offset in the extent.
    Part(usize, Piece),
}

/// What a reader left in a window's slot: nothing when it never took the
/// window, `Ok(None)` for a short read.
type Slot = Mutex<Option<EngineResult<Option<Window>>>>;

struct Walk<'a> {
    plan: &'a Plan,
    access: &'a dyn SourceAccess,
    source: SourceId,
    len: u64,
    options: &'a ExecutionOptions,
    /// Extents crossing window edges, joined so far.
    parts: BTreeMap<usize, Assembler>,
    /// Passes over the file begun.
    passes: usize,
}

impl Walk<'_> {
    /// Read the whole source once, feeding the whole-file hash into
    /// `whole` and hashing unknown extents when `extents` is set. Returns
    /// `false` after a short read, with nothing more taken from the windows.
    fn run(
        &mut self,
        verifier: &mut StreamingVerifier,
        mut whole: Option<&mut Assembler>,
        extents: bool,
    ) -> EngineResult<bool> {
        self.parts.clear();
        if self.passes != 0
            && let Some(advice) = &self.plan.advice
        {
            // A second pass reads the file from the start again; the advice
            // starts over with it.
            advice.restart();
        }
        self.passes += 1;
        let window = self.plan.window as u64;
        let count = usize::try_from(self.len.div_ceil(window))
            .map_err(|_| EngineError::resource_limit("verification windows"))?;
        let batch = self.plan.readers * WINDOWS_PER_READER;
        let mut buffers = vec![vec![0u8; self.plan.window]; self.plan.readers];
        let hash_whole = whole.is_some();
        let mut first = 0;
        while first < count {
            let last = count.min(first + batch);
            let slots: Vec<Slot> = (first..last).map(|_| Mutex::new(None)).collect();
            let next = AtomicUsize::new(first);
            let stop = AtomicBool::new(false);
            {
                let shared = &*verifier;
                let this = &*self;
                rayon::scope(|scope| {
                    for buffer in &mut buffers {
                        let (slots, next, stop) = (&slots, &next, &stop);
                        scope.spawn(move |_| {
                            while !stop.load(Ordering::Relaxed) {
                                let index = next.fetch_add(1, Ordering::Relaxed);
                                if index >= last {
                                    break;
                                }
                                let result =
                                    this.window(shared, index, buffer, hash_whole, extents);
                                if !matches!(result, Ok(Some(_))) {
                                    stop.store(true, Ordering::Relaxed);
                                }
                                *slots[index - first]
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(result);
                            }
                        });
                    }
                });
            }
            // Joined in file order, so the lowest failing window's error is
            // the one returned, as a single reader would have met it first.
            for slot in slots {
                let taken = slot
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match taken {
                    Some(Ok(Some(window))) => self.apply(verifier, whole.as_deref_mut(), window)?,
                    Some(Ok(None)) => return Ok(false),
                    Some(Err(error)) => return Err(error),
                    None => {
                        return Err(EngineError::InvalidState("verification window not read"));
                    }
                }
            }
            first = last;
        }
        Ok(true)
    }

    /// Read and hash window `index`.
    fn window(
        &self,
        verifier: &StreamingVerifier,
        index: usize,
        buffer: &mut [u8],
        whole: bool,
        extents: bool,
    ) -> EngineResult<Option<Window>> {
        self.options.cancel.check()?;
        let offset = index as u64 * self.plan.window as u64;
        let len = (self.len - offset).min(self.plan.window as u64) as usize;
        if let Some(advice) = &self.plan.advice {
            advice.through(self.options, self.access, self.source, offset + len as u64);
        }
        let bytes = &mut buffer[..len];
        let mut done = 0;
        while done < len {
            let read = self.options.diagnostics.read_at(
                self.access,
                self.source,
                offset + done as u64,
                &mut bytes[done..],
            )?;
            if read == 0 {
                return Ok(None);
            }
            if read > len - done {
                return Err(EngineError::InvalidState("invalid source read length"));
            }
            done += read;
        }
        let bytes = &*bytes;
        let end = offset + len as u64;
        let whole = whole.then(|| Piece::new(offset, bytes, end == self.len));
        let mut results = Vec::new();
        if extents {
            let list = &verifier.layout.files[verifier.file].extents;
            let mut at = list.first_after(offset);
            while at < list.len() {
                let range = list.range(at).expect("bounded extent");
                if range.start >= end {
                    break;
                }
                if verifier.verdicts.get(at) == Some(ExtentVerdict::Unknown)
                    && let Some(expected) = expected(list.get(at).expect("bounded extent").kind)
                {
                    let start = range.start.max(offset);
                    let stop = range.end.min(end);
                    let data = &bytes[(start - offset) as usize..(stop - offset) as usize];
                    results.push(if start == range.start && stop == range.end {
                        ExtentResult::Done(at, crate::fingerprint(data) == expected)
                    } else {
                        ExtentResult::Part(
                            at,
                            Piece::new(start - range.start, data, stop == range.end),
                        )
                    });
                }
                at += 1;
            }
        }
        Ok(Some(Window {
            offset,
            len,
            whole,
            extents: results,
        }))
    }

    /// Join one window's hashes into the verifier, in file order.
    fn apply(
        &mut self,
        verifier: &mut StreamingVerifier,
        whole: Option<&mut Assembler>,
        window: Window,
    ) -> EngineResult<()> {
        let mut progress = self.options.stage(crate::runtime::Stage::Verify)?;
        if let (Some(assembler), Some(piece)) = (whole, &window.whole) {
            assembler.push(piece);
        }
        let list = &verifier.layout.files[verifier.file].extents;
        for result in window.extents {
            let (index, intact) = match result {
                ExtentResult::Done(index, intact) => (index, intact),
                ExtentResult::Part(index, piece) => {
                    let assembler = self.parts.entry(index).or_default();
                    assembler.push(&piece);
                    let range = list.range(index).expect("bounded extent");
                    if piece.end() != range.end - range.start {
                        continue;
                    }
                    let assembler = self.parts.remove(&index).expect("joined extent");
                    let expected = expected(list.get(index).expect("bounded extent").kind)
                        .expect("hashed extent has a fingerprint");
                    (index, assembler.finalize().as_bytes()[..16] == expected)
                }
            };
            verifier.verdicts.set(
                index,
                if intact {
                    ExtentVerdict::Intact
                } else {
                    ExtentVerdict::Damaged
                },
            );
        }
        let end = window.offset + window.len as u64;
        progress.advance(end.saturating_sub(window.offset.max(verifier.reported)));
        verifier.reported = verifier.reported.max(end);
        self.options.cancel.check()
    }
}

/// The fingerprint an extent must match, as [`StreamingVerifier::feed`]
/// checks it.
fn expected(kind: ExtentKind) -> Option<crate::Fingerprint> {
    match kind {
        ExtentKind::Block { fingerprint, .. } => fingerprint,
        ExtentKind::Inline(bytes) => Some(crate::fingerprint(&bytes)),
        ExtentKind::Unprotected => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::verify_source_in_pool;
    use super::*;
    use crate::layout::BlockLayout;
    use crate::runtime::{IoSnapshot, MemoryBudget};
    use crate::source::MemorySourceAccess;
    use crate::test_reference::{TempTree, cauchy_files_set};
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    /// A disk-like provider: positioned reads from any thread, optional
    /// readahead advice, and reads that come up short or fail at chosen
    /// offsets.
    struct Disk {
        inner: MemorySourceAccess,
        advice: bool,
        /// Advice fails with an I/O error while reads still work.
        advice_fails: bool,
        advised: AtomicU64,
        short_at: Option<u64>,
        fail_at: Vec<u64>,
    }

    impl Disk {
        fn new(bytes: &[u8]) -> Self {
            let mut inner = MemorySourceAccess::default();
            inner.insert(SourceId(1), 1, bytes.to_vec().into());
            Self {
                inner,
                advice: true,
                advice_fails: false,
                advised: AtomicU64::new(0),
                short_at: None,
                fail_at: Vec::new(),
            }
        }
    }

    impl SourceAccess for Disk {
        fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
            self.inner.snapshot(source)
        }
        fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_at.contains(&offset) {
                return Err(std::io::Error::other(format!("failed at {offset}")));
            }
            if self.short_at == Some(offset) {
                return Ok(0);
            }
            self.inner.read_at(source, offset, out)
        }
        fn next_available(
            &self,
            source: SourceId,
            offset: u64,
        ) -> std::io::Result<Option<std::ops::Range<u64>>> {
            self.inner.next_available(source, offset)
        }
        fn positioned_reads(&self, _source: SourceId) -> bool {
            true
        }
        fn advise(&self, _source: SourceId, _offset: u64, _len: u64) -> std::io::Result<bool> {
            if self.advice_fails {
                return Err(std::io::Error::other("advice unavailable"));
            }
            if self.advice {
                self.advised.fetch_add(1, Ordering::Relaxed);
            }
            Ok(self.advice)
        }
    }

    struct Run {
        evidence: EngineResult<FileEvidence>,
        io: IoSnapshot,
        advice: u64,
        completed: u64,
    }

    fn run(
        layout: &Arc<BlockLayout>,
        access: &Disk,
        strategy: ReadStrategy,
        whole_first: Option<bool>,
        memory: Option<usize>,
    ) -> Run {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let mut options = ExecutionOptions {
            read_strategy: strategy,
            disk_verify_whole_first: whole_first,
            ..ExecutionOptions::default()
        };
        if let Some(limit) = memory {
            options.memory = MemoryBudget::new(limit);
        }
        let evidence = pool.install(|| {
            verify_source_in_pool(Arc::clone(layout), 0, access, SourceId(1), &options, true)
        });
        assert_eq!(
            options.diagnostics.source_advice(),
            access.advised.swap(0, Ordering::Relaxed)
        );
        Run {
            evidence,
            io: options.diagnostics.source_io(),
            advice: options.diagnostics.source_advice(),
            completed: options
                .diagnostics
                .stage(crate::runtime::Stage::Verify)
                .completed,
        }
    }

    fn layout_of(blocks: u64, bytes: usize, tree: &TempTree) -> (Arc<BlockLayout>, Vec<u8>) {
        let built = cauchy_files_set(1, bytes, blocks, 2, b"PAR3 read strategy", tree);
        let mut packets = Vec::new();
        for path in &built.paths {
            packets.extend(
                crate::scan::scan_packets_from_path(path)
                    .unwrap()
                    .into_iter()
                    .map(|(_, packet)| packet),
            );
        }
        let set = crate::set::Par3Set::from_packets_for(packets, built.id).unwrap();
        let layout = Arc::new(BlockLayout::new(&set, &ExecutionOptions::default()).unwrap());
        (layout, built.contents[0].1.clone())
    }

    const STRATEGIES: [ReadStrategy; 4] = [
        ReadStrategy::Positioned { readers: 4 },
        ReadStrategy::Positioned { readers: 2 },
        ReadStrategy::Prefetch {
            readers: 4,
            ahead: 3 << 20,
        },
        ReadStrategy::Prefetch {
            readers: 3,
            ahead: 0,
        },
    ];

    /// Every shape reaches the sequential reader's evidence with the same
    /// reads, intact or damaged, in either verification order, for blocks
    /// smaller than a window and crossing window edges, and for blocks
    /// spanning several windows. Prefetch adds one advice per window read.
    #[test]
    fn every_shape_gives_the_sequential_evidence_with_the_same_reads() {
        let len = (9 << 20) + 12_345;
        for block in [4000u64, 3_000_000] {
            let tree = TempTree::new(&format!("read-strategy-shapes-{block}"));
            let (layout, intact) = layout_of(block, len, &tree);
            let mut damaged = intact.clone();
            for at in [0, (1 << 20) - 1, 1 << 20, (5 << 20) + 17, len - 1] {
                damaged[at] ^= 0x20;
            }
            for (case, bytes) in [("intact", &intact), ("damaged", &damaged)] {
                for whole_first in [Some(true), Some(false)] {
                    let access = Disk::new(bytes);
                    let serial = run(
                        &layout,
                        &access,
                        ReadStrategy::Sequential,
                        whole_first,
                        None,
                    );
                    let expected = serial.evidence.unwrap();
                    assert_eq!(serial.advice, 0);
                    let windows = (len as u64).div_ceil(1 << 20);
                    assert_eq!(serial.io.read_bytes % len as u64, 0);
                    let passes = serial.io.read_bytes / len as u64;
                    assert_eq!(serial.io.read_calls, passes * windows, "{case}");
                    for strategy in STRATEGIES {
                        let label = format!("{block} {case} {whole_first:?} {strategy:?}");
                        let found = run(&layout, &access, strategy, whole_first, None);
                        assert_eq!(found.io, serial.io, "{label}");
                        assert_eq!(found.completed, serial.completed, "{label}");
                        let evidence = found.evidence.unwrap();
                        assert_eq!(evidence.verdicts(), expected.verdicts(), "{label}");
                        assert_eq!(
                            evidence.whole_matches(),
                            expected.whole_matches(),
                            "{label}"
                        );
                        let advice = match strategy {
                            ReadStrategy::Prefetch { .. } => passes * windows,
                            _ => 0,
                        };
                        assert_eq!(found.advice, advice, "{label}");
                    }
                }
            }
            let damaged_extents = run(
                &layout,
                &Disk::new(&damaged),
                ReadStrategy::positioned(),
                None,
                None,
            )
            .evidence
            .unwrap()
            .verdicts()
            .iter()
            .filter(|verdict| *verdict == ExtentVerdict::Damaged)
            .count();
            assert!(damaged_extents >= 3, "{block}: {damaged_extents}");
        }
    }

    /// Prefetch on an access that gives no advice or fails to take it, and
    /// any shape whose budget admits fewer than two window buffers, read
    /// sequentially.
    #[test]
    fn shapes_that_cannot_run_fall_back_to_one_reader() {
        let tree = TempTree::new("read-strategy-fallback");
        let (layout, bytes) = layout_of(4000, (8 << 20) + 1, &tree);
        let mut access = Disk::new(&bytes);
        let serial = run(&layout, &access, ReadStrategy::Sequential, None, None);
        for fails in [false, true] {
            access.advice = false;
            access.advice_fails = fails;
            let found = run(&layout, &access, ReadStrategy::prefetch(), None, None);
            assert_eq!(found.advice, 0, "{fails}");
            assert_eq!(found.io, serial.io, "{fails}");
            assert_eq!(
                found.evidence.unwrap().verdicts(),
                serial.evidence.as_ref().unwrap().verdicts(),
                "{fails}"
            );
        }
        access.advice_fails = false;
        let tight = 3 << 20;
        let narrow = run(
            &layout,
            &access,
            ReadStrategy::Sequential,
            None,
            Some(tight),
        );
        let found = run(
            &layout,
            &access,
            ReadStrategy::positioned(),
            None,
            Some(tight),
        );
        assert_eq!(found.io, narrow.io);
        assert_eq!(
            found.evidence.unwrap().verdicts(),
            serial.evidence.unwrap().verdicts()
        );
    }

    /// A short read mid-file while the snapshot still holds is an anomaly:
    /// the windows' work is discarded and one reader verifies the file
    /// again, reaching the sequential reader's verdict.
    #[test]
    fn a_short_read_under_an_unchanged_snapshot_reruns_serially() {
        let tree = TempTree::new("read-strategy-short");
        let len = (9 << 20) + 5;
        let (layout, bytes) = layout_of(4000, len, &tree);
        let mut access = Disk::new(&bytes);
        access.short_at = Some(4 << 20);
        let serial = run(&layout, &access, ReadStrategy::Sequential, None, None);
        let expected = serial.evidence.unwrap();
        assert_eq!(expected.whole_matches(), None);
        for strategy in STRATEGIES {
            let found = run(&layout, &access, strategy, None, None);
            let evidence = found.evidence.unwrap();
            assert_eq!(evidence.verdicts(), expected.verdicts(), "{strategy:?}");
            assert_eq!(evidence.whole_matches(), None, "{strategy:?}");
            // The rerun reads what the sequential reader reads, after the
            // windows read up to the short one.
            assert!(found.io.read_bytes > serial.io.read_bytes, "{strategy:?}");
        }
    }

    /// Of several failing reads, the one at the lowest offset is the error
    /// returned, as the sequential reader would meet it first.
    #[test]
    fn the_lowest_failing_window_is_the_error_returned() {
        let tree = TempTree::new("read-strategy-error");
        let (layout, bytes) = layout_of(4000, (9 << 20) + 5, &tree);
        let mut access = Disk::new(&bytes);
        access.fail_at = vec![7 << 20, 3 << 20, 6 << 20];
        for strategy in STRATEGIES.into_iter().chain([ReadStrategy::Sequential]) {
            let error = run(&layout, &access, strategy, None, None)
                .evidence
                .err()
                .unwrap();
            assert!(
                error
                    .to_string()
                    .contains(&format!("failed at {}", 3 << 20)),
                "{strategy:?}: {error}"
            );
        }
    }

    /// Counts the snapshots (stats) a disk provider takes, forwarding all
    /// else.
    struct Counted {
        disk: crate::source::DiskSourceAccess,
        stats: AtomicU64,
    }

    impl SourceAccess for Counted {
        fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
            self.stats.fetch_add(1, Ordering::Relaxed);
            self.disk.snapshot(source)
        }
        fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            self.disk.read_at(source, offset, out)
        }
        fn next_available(
            &self,
            source: SourceId,
            offset: u64,
        ) -> std::io::Result<Option<std::ops::Range<u64>>> {
            self.stats.fetch_add(1, Ordering::Relaxed);
            self.disk.next_available(source, offset)
        }
        fn open_sequential(
            &self,
            source: SourceId,
        ) -> std::io::Result<Option<Box<dyn std::io::Read + Send>>> {
            self.disk.open_sequential(source)
        }
        fn positioned_reads(&self, source: SourceId) -> bool {
            self.disk.positioned_reads(source)
        }
        fn advise(&self, source: SourceId, offset: u64, len: u64) -> std::io::Result<bool> {
            self.disk.advise(source, offset, len)
        }
        fn mount_kind(&self, source: SourceId) -> crate::mount::MountKind {
            self.disk.mount_kind(source)
        }
    }

    /// On a real file: no shape opens, stats or reads more than the
    /// sequential reader, Prefetch advises once per window where the
    /// platform can and is the sequential reader where it cannot, and with
    /// cached read handles off every shape is the sequential reader, op for
    /// op.
    #[test]
    fn disk_shapes_take_no_more_opens_stats_or_reads() {
        let tree = TempTree::new("read-strategy-disk");
        let len = (9 << 20) + 77;
        let (layout, intact) = layout_of(4000, len, &tree);
        let mut damaged = intact.clone();
        damaged[(3 << 20) + 9] ^= 1;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let windows = (len as u64).div_ceil(1 << 20);
        for (case, bytes) in [("intact", &intact), ("damaged", &damaged)] {
            let path = tree.path().join(format!("{case}.bin"));
            std::fs::write(&path, bytes).unwrap();
            for handles in [32, 3] {
                let measure = |strategy: ReadStrategy| {
                    let options = ExecutionOptions {
                        read_strategy: strategy,
                        open_handles: handles,
                        ..ExecutionOptions::default()
                    };
                    let mut disk = crate::source::DiskSourceAccess::with_options(options.clone());
                    disk.insert(SourceId(1), path.clone());
                    let access = Counted {
                        disk,
                        stats: AtomicU64::new(0),
                    };
                    let evidence = pool
                        .install(|| {
                            verify_source_in_pool(
                                Arc::clone(&layout),
                                0,
                                &access,
                                SourceId(1),
                                &options,
                                true,
                            )
                        })
                        .unwrap();
                    let ops = (
                        options.diagnostics.file_opens(),
                        access.stats.load(Ordering::Relaxed),
                        options.diagnostics.source_io(),
                    );
                    (evidence, ops, options.diagnostics.source_advice())
                };
                let (expected, serial, _) = measure(ReadStrategy::Sequential);
                let passes = serial.2.read_bytes / len as u64;
                for strategy in [ReadStrategy::positioned(), ReadStrategy::prefetch()] {
                    let label = format!("{case} handles {handles} {strategy:?}");
                    let (evidence, ops, advice) = measure(strategy);
                    assert_eq!(evidence.verdicts(), expected.verdicts(), "{label}");
                    assert_eq!(
                        evidence.whole_matches(),
                        expected.whole_matches(),
                        "{label}"
                    );
                    assert_eq!(ops.2, serial.2, "{label}");
                    assert!(ops.1 <= serial.1, "{label}: stats {ops:?} {serial:?}");
                    assert!(ops.0 <= serial.0, "{label}: opens {ops:?} {serial:?}");
                    let cached = handles == 32;
                    let prefetch = matches!(strategy, ReadStrategy::Prefetch { .. });
                    // Prefetch where the platform gives no advice is the
                    // sequential reader, op for op.
                    if cached && (!prefetch || crate::runtime::EngineFile::ADVISES) {
                        assert_eq!(ops.0, 1, "{label}");
                    } else {
                        assert_eq!(ops, serial, "{label}");
                    }
                    let advises = crate::runtime::EngineFile::ADVISES && cached && prefetch;
                    let expected_advice = if advises { passes * windows } else { 0 };
                    assert_eq!(advice, expected_advice, "{label}");
                    eprintln!(
                        "{label}: opens/stats/io {ops:?} advice {advice}; sequential {serial:?}"
                    );
                }
            }
        }
    }
}
