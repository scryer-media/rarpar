//! Strong, generation-bound verification evidence for decoded bytes.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use crate::layout::{BlockLayout, ExtentKind};
use crate::runtime::{EngineError, EngineResult, ExecutionOptions, MemoryCategory, Reservation};
use crate::source::{SourceAccess, SourceId, SourceSnapshot, ensure_snapshot};
use crate::{Fingerprint, FingerprintHasher};

mod windows;
pub(crate) use windows::Advice;

mod hashed;
pub use hashed::{ExtentHashing, HashedExtents};

#[path = "evidence_checkpoint.rs"]
mod checkpoint;
pub use checkpoint::EvidenceCheckpoint;

/// Verification state of a file-coordinate extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentVerdict {
    /// No complete strong hash is available yet.
    Unknown,
    /// Authenticated metadata agrees with the bytes.
    Intact,
    /// A complete extent disagreed with its fingerprint or inline bytes.
    Damaged,
    /// The format deliberately excludes these bytes from protection.
    Unprotected,
}

/// Every extent verdict of one file, two bits each.
///
/// The four states are exactly the ones [`ExtentVerdict`] names, so nothing the
/// evidence exposes is lost; only the byte per extent the verdicts used to
/// occupy is. Verdicts are read and written by extent index, in layout order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtentVerdicts {
    bits: Vec<u8>,
    len: usize,
}

impl ExtentVerdicts {
    /// `len` verdicts, all [`ExtentVerdict::Unknown`].
    #[must_use]
    pub fn new(len: usize) -> Self {
        Self {
            bits: vec![0; len.div_ceil(4)],
            len,
        }
    }

    /// Number of extents these verdicts describe.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the file has no extents.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// One extent's verdict, or `None` past the last extent.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<ExtentVerdict> {
        if index >= self.len {
            return None;
        }
        Some(match (self.bits[index / 4] >> ((index % 4) * 2)) & 0b11 {
            0 => ExtentVerdict::Unknown,
            1 => ExtentVerdict::Intact,
            2 => ExtentVerdict::Damaged,
            _ => ExtentVerdict::Unprotected,
        })
    }

    /// Record one extent's verdict.
    pub fn set(&mut self, index: usize, verdict: ExtentVerdict) {
        assert!(index < self.len, "extent verdict out of range");
        let code = match verdict {
            ExtentVerdict::Unknown => 0u8,
            ExtentVerdict::Intact => 1,
            ExtentVerdict::Damaged => 2,
            ExtentVerdict::Unprotected => 3,
        };
        let shift = (index % 4) * 2;
        let slot = &mut self.bits[index / 4];
        *slot = (*slot & !(0b11 << shift)) | (code << shift);
    }

    /// Every verdict in layout order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = ExtentVerdict> + '_ {
        (0..self.len).map(|index| self.get(index).expect("bounded verdict"))
    }

    /// Bytes this storage holds, from its real capacity.
    #[must_use]
    pub fn capacity_bytes(&self) -> usize {
        self.bits.capacity()
    }
}

impl<'a> IntoIterator for &'a ExtentVerdicts {
    type Item = ExtentVerdict;
    type IntoIter = Box<dyn ExactSizeIterator<Item = ExtentVerdict> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

/// Bytes one file's sealed evidence holds: its packed verdicts, its own value,
/// and a fixed allowance for the hashing frontier's bookkeeping.
pub(crate) fn evidence_bytes(extents: usize) -> Option<usize> {
    extents
        .div_ceil(4)
        .checked_add(size_of::<FileEvidence>())?
        .checked_add(EVIDENCE_BASE_BYTES)
}

/// Fixed allowance for one file's evidence beyond its verdicts.
const EVIDENCE_BASE_BYTES: usize = 4096;

/// Sealed evidence produced by hashing bytes against an authenticated layout,
/// or replaying such verdicts using a checkpoint digest trusted by the host.
#[derive(Clone, Debug)]
pub struct FileEvidence {
    pub(crate) layout: Fingerprint,
    pub(crate) file: usize,
    pub(crate) source: SourceId,
    pub(crate) snapshot: SourceSnapshot,
    pub(crate) verdicts: Arc<ExtentVerdicts>,
    pub(crate) whole_matches: Option<bool>,
    pub(crate) expected_len: u64,
    _reservation: Arc<Reservation>,
}

impl FileEvidence {
    /// Source whose published bytes were checked.
    #[must_use]
    pub fn source(&self) -> SourceId {
        self.source
    }

    /// Source generation and logical length at verification.
    #[must_use]
    pub fn snapshot(&self) -> SourceSnapshot {
        self.snapshot
    }

    /// Retained allocation charged for this evidence.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self._reservation.bytes()
    }

    pub(crate) fn rehome(&mut self, options: &ExecutionOptions) -> EngineResult<()> {
        if !self._reservation.belongs_to(&options.memory) {
            self._reservation = Arc::new(
                options
                    .memory
                    .reserve_as(self._reservation.category(), self.retained_bytes())?,
            );
        }
        Ok(())
    }

    /// Extent verdicts in layout order.
    #[must_use]
    pub fn verdicts(&self) -> &ExtentVerdicts {
        &self.verdicts
    }

    /// Whole protected-data fingerprint result, or `None` when ordered bytes
    /// were incomplete or the File packet does not supply this fingerprint.
    /// Unprotected ranges are omitted, including unavailable carrier gaps.
    pub fn whole_matches(&self) -> Option<bool> {
        self.whole_matches
    }

    /// Whether all protected extents are proven, with the expected file length.
    /// Unprotected ranges are not certified by this answer.
    #[must_use]
    pub fn protected_complete(&self) -> bool {
        self.snapshot.len == self.expected_len
            && self.whole_matches != Some(false)
            && self
                .verdicts
                .iter()
                .all(|state| matches!(state, ExtentVerdict::Intact | ExtentVerdict::Unprotected))
    }

    /// Every protected extent matches its own fingerprint at the right length,
    /// yet the whole-file fingerprint does not: metadata that contradicts itself.
    pub(crate) fn contradicts_itself(&self) -> bool {
        self.whole_matches == Some(false)
            && self.snapshot.len == self.expected_len
            && self
                .verdicts
                .iter()
                .all(|state| matches!(state, ExtentVerdict::Intact | ExtentVerdict::Unprotected))
    }

    /// Largest verified prefix, stopping at unknown, damaged or unprotected data.
    pub fn verified_prefix(&self, layout: &BlockLayout) -> EngineResult<u64> {
        self.check_layout(layout)?;
        let extents = &layout.files[self.file].extents;
        let mut end = 0;
        for (index, verdict) in self.verdicts.iter().enumerate() {
            if verdict != ExtentVerdict::Intact {
                break;
            }
            end = extents.range(index).expect("checked extent").end;
        }
        Ok(end)
    }

    /// File-coordinate ranges that need verification or reconstruction.
    pub fn unresolved_ranges(&self, layout: &BlockLayout) -> EngineResult<Vec<Range<u64>>> {
        self.check_layout(layout)?;
        let extents = &layout.files[self.file].extents;
        let mut ranges: Vec<Range<u64>> = Vec::new();
        for (index, verdict) in self.verdicts.iter().enumerate() {
            if !matches!(verdict, ExtentVerdict::Unknown | ExtentVerdict::Damaged) {
                continue;
            }
            let range = extents.range(index).expect("checked extent");
            if let Some(previous) = ranges.last_mut()
                && previous.end == range.start
            {
                previous.end = range.end;
            } else {
                ranges.push(range);
            }
        }
        Ok(ranges)
    }

    pub(crate) fn check_layout(&self, layout: &BlockLayout) -> EngineResult<()> {
        if self.layout != layout.identity
            || self.file >= layout.files.len()
            || self.verdicts.len() != layout.files[self.file].extents.len()
        {
            return Err(EngineError::InvalidState(
                "evidence belongs to another layout",
            ));
        }
        Ok(())
    }
}

struct Fragment {
    bytes: Vec<u8>,
    _reservation: Reservation,
}

struct PartialExtent {
    next: u64,
    hasher: FingerprintHasher,
    pending: BTreeMap<u64, Fragment>,
    _reservation: Reservation,
}

/// Bounded out-of-order verifier for one logical file.
///
/// It hashes each extent independently and separately maintains a whole-file
/// hash when arrivals are ordered. Out-of-order bytes may be retained under the
/// shared budget. If they do not fit, only that extent's incomplete work is
/// discarded; its verdict stays `Unknown` for a later source read.
pub struct StreamingVerifier {
    layout: Arc<BlockLayout>,
    file: usize,
    source: SourceId,
    snapshot: SourceSnapshot,
    options: ExecutionOptions,
    verdicts: ExtentVerdicts,
    partial: BTreeMap<usize, Box<PartialExtent>>,
    /// Extents whose parts arrive through [`Self::accept`].
    open: BTreeMap<usize, Box<hashed::OpenExtent>>,
    whole: FingerprintHasher,
    /// Whether hashing may fork onto the Rayon pool the calling thread is in:
    /// [`Self::set_pool_hashing`], or the crate's own pooled verification.
    parallel_hash: bool,
    /// Whether [`Self::set_pool_hashing`] turned pool hashing on, which
    /// holds forks to the [`crate::POOL_HASH_BYTES`] floors. The crate's own
    /// pooled verification sizes its reads itself and forks below them.
    caller_pool: bool,
    /// The budget charge for the list of whole blocks one feed hashes side by
    /// side, and the feed length it covers.
    block_list: Option<(usize, Reservation)>,
    whole_next: u64,
    whole_ordered: bool,
    /// The end of the bytes [`Self::feed_whole`] has already reported as
    /// Verify progress, so that rereading them does not report them again.
    reported: u64,
    dropped: u64,
    reservation: Reservation,
}

impl StreamingVerifier {
    /// Start hashing one file against a source generation.
    pub fn new(
        layout: Arc<BlockLayout>,
        file: usize,
        source: SourceId,
        snapshot: SourceSnapshot,
        options: ExecutionOptions,
    ) -> EngineResult<Self> {
        options.validate()?;
        let description = layout
            .files
            .get(file)
            .ok_or(EngineError::InvalidState("unknown file index"))?;
        let cost = evidence_bytes(description.extents.len())
            .ok_or(EngineError::resource_limit("verification evidence"))?;
        if cost > options.retained_bytes {
            return Err(EngineError::budget_limit(
                "retained verification evidence",
                cost,
                options.retained_bytes,
                options.retained_bytes,
            ));
        }
        let reservation = options
            .memory
            .reserve_as(MemoryCategory::LayoutEvidence, cost)?;
        let mut verdicts = ExtentVerdicts::new(description.extents.len());
        for index in 0..verdicts.len() {
            if description.extents.is_unprotected(index) {
                verdicts.set(index, ExtentVerdict::Unprotected);
            }
        }
        Ok(Self {
            layout,
            file,
            source,
            snapshot,
            options,
            verdicts,
            partial: BTreeMap::new(),
            open: BTreeMap::new(),
            whole: FingerprintHasher::new(),
            parallel_hash: false,
            caller_pool: false,
            block_list: None,
            whole_next: 0,
            whole_ordered: true,
            reported: 0,
            dropped: 0,
            reservation,
        })
    }

    /// Let [`Self::feed`] hash on the Rayon pool the calling thread is in.
    /// Off by default.
    ///
    /// Hashing forks onto whatever pool `feed` is called from, or Rayon's
    /// global pool when it is called from no pool, so turn this on only
    /// when every `feed` call is made from inside the pool that should do
    /// the work (inside its `install`, or from one of its tasks).
    ///
    /// A piece of at least [`POOL_HASH_BYTES`](crate::POOL_HASH_BYTES) that
    /// holds whole blocks hashes the whole-file hash and those blocks side
    /// by side, two tasks. A piece of at least `POOL_HASH_BYTES` per pool
    /// thread is also split across the whole pool. Anything smaller stays
    /// on the calling thread. Every fork wakes the pool's idle workers, so
    /// the CPU a split costs grows with the pool's width: size the pool, and
    /// the pieces, for the work. The list of whole blocks a piece holds is
    /// charged to the budget as [`MemoryCategory::SourceScratch`], and a
    /// piece whose list the budget refuses is hashed on the calling thread.
    /// Verdicts, hashes and evidence are the same either way.
    pub fn set_pool_hashing(&mut self, enabled: bool) {
        self.parallel_hash = enabled;
        self.caller_pool = enabled;
        if !enabled {
            self.block_list = None;
        }
    }

    /// Whether [`Self::set_pool_hashing`] is on.
    #[must_use]
    pub fn pool_hashing(&self) -> bool {
        self.parallel_hash
    }

    /// Whether a piece or update of `len` bytes may be split across the
    /// pool.
    fn split_across_pool(parallel: bool, caller_pool: bool, len: usize) -> bool {
        parallel
            && (!caller_pool
                || len >= crate::POOL_HASH_BYTES.saturating_mul(rayon::current_num_threads()))
    }

    /// Charge the list of whole blocks a feed of `len` bytes can hash side
    /// by side, unless a charge already covers it. Returns whether the
    /// budget holds it.
    fn admit_block_list(&mut self, len: usize) -> EngineResult<bool> {
        if self
            .block_list
            .as_ref()
            .is_some_and(|(covered, _)| *covered >= len)
        {
            return Ok(true);
        }
        match self.options.memory.reserve_as(
            MemoryCategory::SourceScratch,
            whole_block_bytes(len, self.layout.block_size),
        ) {
            Ok(reservation) => {
                self.block_list = Some((len, reservation));
                Ok(true)
            }
            Err(EngineError::ResourceLimit(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Supply bytes at their decoded file offset. The source generation must
    /// satisfy `SourceSnapshot`'s immutable-publication contract.
    ///
    /// Bytes are hashed on the calling thread unless
    /// [`Self::set_pool_hashing`] is on.
    pub fn feed(&mut self, offset: u64, bytes: &[u8]) -> EngineResult<()> {
        let refused = self.parallel_hash && !self.admit_block_list(bytes.len())?;
        if !refused {
            return self.feed_bytes(offset, bytes);
        }
        self.parallel_hash = false;
        let result = self.feed_bytes(offset, bytes);
        self.parallel_hash = true;
        result
    }

    fn feed_bytes(&mut self, offset: u64, bytes: &[u8]) -> EngineResult<()> {
        let mut progress = self.options.stage(crate::runtime::Stage::Verify)?;
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(EngineError::InvalidState("verification offset overflow"))?;
        if end > self.snapshot.len {
            return Err(EngineError::InvalidState("bytes exceed source length"));
        }
        let file = &self.layout.files[self.file];
        if !bytes.is_empty() && !unprotected_between(file, self.whole_next, offset) {
            self.whole_ordered = false;
        }
        let mut index = file.extents.first_after(offset);
        // Adjacent protected extents are hashed as one update. A PAR3 block is
        // often far smaller than a read, and splitting the read at every block
        // boundary would keep every update under the parallel gate.
        let mut run: Option<Range<u64>> = None;
        // Inside a pool, blocks that start and end in this read are hashed
        // side by side once the walk is done, beside the whole-file runs.
        let mut runs = Vec::new();
        let mut whole_blocks = Vec::new();
        while index < self.layout.files[self.file].extents.len() {
            self.options.cancel.check()?;
            let extents = &self.layout.files[self.file].extents;
            let range = extents.range(index).expect("bounded extent");
            if range.start >= end {
                break;
            }
            let unprotected = extents.is_unprotected(index);
            let start = range.start.max(offset);
            let stop = range.end.min(end);
            let data = &bytes[(start - offset) as usize..(stop - offset) as usize];
            if self.whole_ordered {
                match (&mut run, unprotected) {
                    (Some(open), false) if open.end == start => open.end = stop,
                    (open, false) => {
                        if let Some(closed) = open.take() {
                            runs.push(closed);
                        }
                        *open = Some(start..stop);
                    }
                    (open, true) => {
                        if let Some(closed) = open.take() {
                            runs.push(closed);
                        }
                    }
                }
            }
            if self.verdicts.get(index) == Some(ExtentVerdict::Unknown) {
                if self.open.remove(&index).is_some() {
                    // Parts accepted apart cannot be joined to fed bytes.
                    self.dropped += 1;
                }
                let relative = start - range.start;
                let whole_block = match extents.get(index).expect("bounded extent").kind {
                    ExtentKind::Block {
                        fingerprint: Some(fingerprint),
                        ..
                    } if self.parallel_hash
                        && start == range.start
                        && stop == range.end
                        && !self.partial.contains_key(&index) =>
                    {
                        Some(fingerprint)
                    }
                    _ => None,
                };
                if let Some(fingerprint) = whole_block {
                    whole_blocks.push((index, data, fingerprint));
                } else {
                    match self.feed_extent(index, relative, data) {
                        Err(EngineError::ResourceLimit(_)) => {
                            self.partial.remove(&index);
                            self.dropped += 1;
                        }
                        result => result?,
                    }
                }
            }
            index += 1;
        }
        runs.extend(run);
        let split = Self::split_across_pool(self.parallel_hash, self.caller_pool, bytes.len());
        let join = !whole_blocks.is_empty()
            && (!self.caller_pool || bytes.len() >= crate::POOL_HASH_BYTES);
        if !join {
            for closed in &runs {
                let data = &bytes[(closed.start - offset) as usize..(closed.end - offset) as usize];
                self.whole.update_admitted(data, split);
            }
            for (index, data, expected) in whole_blocks {
                self.verdicts.set(
                    index,
                    if crate::fingerprint(data) == expected {
                        ExtentVerdict::Intact
                    } else {
                        ExtentVerdict::Damaged
                    },
                );
            }
        } else {
            use rayon::prelude::*;
            let whole = &mut self.whole;
            let check = |&(index, data, expected): &(usize, &[u8], Fingerprint)| {
                (index, crate::fingerprint(data) == expected)
            };
            let ((), matched) = rayon::join(
                || {
                    for closed in &runs {
                        let data = &bytes
                            [(closed.start - offset) as usize..(closed.end - offset) as usize];
                        whole.update_admitted(data, split);
                    }
                },
                || {
                    if split {
                        whole_blocks.par_iter().map(check).collect::<Vec<_>>()
                    } else {
                        whole_blocks.iter().map(check).collect::<Vec<_>>()
                    }
                },
            );
            for (index, intact) in matched {
                self.verdicts.set(
                    index,
                    if intact {
                        ExtentVerdict::Intact
                    } else {
                        ExtentVerdict::Damaged
                    },
                );
            }
        }
        if self.whole_ordered {
            self.whole_next = end;
        }
        progress.advance(end.saturating_sub(offset.max(self.reported)));
        self.options.cancel.check()
    }

    /// Feed one coalesced protected run of the current read into the
    /// whole-file hash.
    fn hash_run(&mut self, run: &Range<u64>, offset: u64, bytes: &[u8]) {
        let data = &bytes[(run.start - offset) as usize..(run.end - offset) as usize];
        let split = Self::split_across_pool(self.parallel_hash, self.caller_pool, data.len());
        self.whole.update_admitted(data, split);
    }

    /// [`Self::feed`] for the whole-file hash alone: no extent is hashed and
    /// no verdict changes. Returns whether the hash can still decide the file;
    /// once protected bytes arrive out of order it cannot, the bytes are not
    /// taken, and the caller should feed them and the rest to [`Self::feed`].
    fn feed_whole(&mut self, offset: u64, bytes: &[u8]) -> EngineResult<bool> {
        let mut progress = self.options.stage(crate::runtime::Stage::Verify)?;
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(EngineError::InvalidState("verification offset overflow"))?;
        if end > self.snapshot.len {
            return Err(EngineError::InvalidState("bytes exceed source length"));
        }
        let file = &self.layout.files[self.file];
        if !bytes.is_empty() && !unprotected_between(file, self.whole_next, offset) {
            self.whole_ordered = false;
        }
        if !self.whole_ordered {
            return Ok(false);
        }
        let mut index = file.extents.first_after(offset);
        let mut run: Option<Range<u64>> = None;
        while index < self.layout.files[self.file].extents.len() {
            let extents = &self.layout.files[self.file].extents;
            let range = extents.range(index).expect("bounded extent");
            if range.start >= end {
                break;
            }
            let start = range.start.max(offset);
            let stop = range.end.min(end);
            if extents.is_unprotected(index) {
                if let Some(closed) = run.take() {
                    self.hash_run(&closed, offset, bytes);
                }
            } else {
                match &mut run {
                    Some(open) if open.end == start => open.end = stop,
                    open => {
                        if let Some(closed) = open.take() {
                            self.hash_run(&closed, offset, bytes);
                        }
                        *open = Some(start..stop);
                    }
                }
            }
            index += 1;
        }
        if let Some(closed) = run {
            self.hash_run(&closed, offset, bytes);
        }
        self.whole_next = end;
        self.reported = end;
        progress.advance(bytes.len() as u64);
        self.options.cancel.check()?;
        Ok(true)
    }

    /// The whole-file verdict [`Self::finish`] would seal from the bytes fed
    /// so far.
    fn whole_result(&self) -> Option<bool> {
        let file = &self.layout.files[self.file];
        (self.whole_ordered
            && unprotected_between(file, self.whole_next, file.len)
            && file.fingerprint != [0; 16])
            .then(|| self.whole.finalize() == file.fingerprint)
    }

    fn feed_extent(&mut self, index: usize, offset: u64, bytes: &[u8]) -> EngineResult<()> {
        if !self.partial.contains_key(&index) {
            let reservation = self
                .options
                .memory
                .reserve_as(MemoryCategory::QueuedPayloads, 4096)?;
            self.partial.insert(
                index,
                Box::new(PartialExtent {
                    next: 0,
                    hasher: FingerprintHasher::new(),
                    pending: BTreeMap::new(),
                    _reservation: reservation,
                }),
            );
        }
        let partial = self
            .partial
            .get_mut(&index)
            .expect("inserted partial extent");
        if offset > partial.next {
            // Overlap of separately received fragments is harmless to source
            // identity, but discarding this frontier avoids unbounded interval
            // splitting. The caller can reread that extent later.
            if partial.pending.iter().any(|(at, fragment)| {
                offset < *at + fragment.bytes.len() as u64 && *at < offset + bytes.len() as u64
            }) {
                return Err(EngineError::resource_limit("overlapping pending fragments"));
            }
            let reservation = self.options.memory.reserve_as(
                MemoryCategory::QueuedPayloads,
                bytes
                    .len()
                    .checked_add(128)
                    .ok_or(EngineError::resource_limit("pending fragment"))?,
            )?;
            partial.pending.insert(
                offset,
                Fragment {
                    bytes: bytes.to_vec(),
                    _reservation: reservation,
                },
            );
            return Ok(());
        }
        let skip = (partial.next - offset).min(bytes.len() as u64) as usize;
        partial.hasher.update_admitted(
            &bytes[skip..],
            Self::split_across_pool(self.parallel_hash, self.caller_pool, bytes.len() - skip),
        );
        partial.next += (bytes.len() - skip) as u64;
        while let Some((&at, _)) = partial.pending.first_key_value() {
            if at > partial.next {
                break;
            }
            let fragment = partial.pending.pop_first().expect("pending fragment").1;
            let skip = (partial.next - at).min(fragment.bytes.len() as u64) as usize;
            partial.hasher.update_admitted(
                &fragment.bytes[skip..],
                Self::split_across_pool(
                    self.parallel_hash,
                    self.caller_pool,
                    fragment.bytes.len() - skip,
                ),
            );
            partial.next += (fragment.bytes.len() - skip) as u64;
        }
        let extents = &self.layout.files[self.file].extents;
        let range = extents.range(index).expect("bounded extent");
        if partial.next == range.end - range.start {
            let expected = match extents.get(index).expect("bounded extent").kind {
                ExtentKind::Block { fingerprint, .. } => fingerprint,
                ExtentKind::Inline(bytes) => Some(crate::fingerprint(&bytes)),
                ExtentKind::Unprotected => None,
            };
            if let Some(expected) = expected {
                let verdict = if partial.hasher.finalize() == expected {
                    ExtentVerdict::Intact
                } else {
                    ExtentVerdict::Damaged
                };
                self.verdicts.set(index, verdict);
            }
            self.partial.remove(&index);
        }
        Ok(())
    }

    /// Incomplete hash frontiers discarded to honor the budget, and ruled
    /// extents voided by a part accepted over them.
    #[must_use]
    pub fn dropped_frontiers(&self) -> u64 {
        self.dropped
    }

    /// Resume from strong evidence for the same source generation. Previously
    /// verified extents are never hashed again. This cannot resume a discarded
    /// whole-file hash; missing per-extent checksums can require a full read.
    pub fn resume(
        layout: Arc<BlockLayout>,
        previous: &FileEvidence,
        options: ExecutionOptions,
    ) -> EngineResult<Self> {
        previous.check_layout(&layout)?;
        let mut verifier = Self::new(
            layout,
            previous.file,
            previous.source,
            previous.snapshot,
            options,
        )?;
        verifier.verdicts = previous.verdicts.as_ref().clone();
        verifier.whole_ordered = false;
        Ok(verifier)
    }

    /// Return sealed evidence; incomplete extents remain explicitly unknown.
    pub fn finish(mut self) -> FileEvidence {
        let whole_matches = self.whole_result();
        let file = &self.layout.files[self.file];
        if whole_matches == Some(true) {
            for index in 0..self.verdicts.len() {
                if self.verdicts.get(index) == Some(ExtentVerdict::Unknown) {
                    self.verdicts.set(index, ExtentVerdict::Intact);
                }
            }
        }
        FileEvidence {
            layout: self.layout.identity,
            file: self.file,
            source: self.source,
            snapshot: self.snapshot,
            verdicts: Arc::new(self.verdicts),
            whole_matches,
            expected_len: file.len,
            _reservation: Arc::new(self.reservation),
        }
    }
}

fn unprotected_between(file: &crate::layout::FileLayout, start: u64, end: u64) -> bool {
    start <= end && end <= file.len && file.extents.all_unprotected(start, end)
}

/// Recheck only unknown extents after new bytes arrive within an immutable source
/// generation. Already admitted strong evidence incurs no verification rereads.
pub fn verify_arrivals(
    layout: Arc<BlockLayout>,
    previous: &FileEvidence,
    access: &dyn SourceAccess,
    options: &ExecutionOptions,
) -> EngineResult<FileEvidence> {
    ensure_snapshot(access, previous.source, previous.snapshot)?;
    let mut verifier = StreamingVerifier::resume(Arc::clone(&layout), previous, options.clone())?;
    let size = options.stripe_bytes.min(64 << 10);
    let _buffer = options
        .memory
        .reserve_as(MemoryCategory::SourceScratch, size)?;
    let mut bytes = vec![0; size];
    for (index, verdict) in previous.verdicts.iter().enumerate() {
        if verdict != ExtentVerdict::Unknown {
            continue;
        }
        let extent = layout.files[previous.file]
            .extents
            .range(index)
            .expect("bounded extent");
        let mut at = extent.start;
        while at < extent.end {
            options.cancel.check()?;
            let Some(range) = access.next_available(previous.source, at)? else {
                break;
            };
            if range.start < at || range.end <= range.start || range.end > previous.snapshot.len {
                return Err(EngineError::InvalidState(
                    "invalid source availability range",
                ));
            }
            at = range.start;
            let end = range.end.min(extent.end);
            while at < end {
                options.cancel.check()?;
                let take = (end - at).min(size as u64) as usize;
                let read =
                    options
                        .diagnostics
                        .read_at(access, previous.source, at, &mut bytes[..take])?;
                if read > take {
                    return Err(EngineError::InvalidState("invalid source read length"));
                }
                if read == 0 {
                    break;
                }
                verifier.feed(at, &bytes[..read])?;
                at += read as u64;
            }
            at = range.end;
        }
    }
    ensure_snapshot(access, previous.source, previous.snapshot)?;
    let mut result = verifier.finish();
    result.whole_matches = previous.whole_matches;
    Ok(result)
}

/// The verification read buffer: the sequential read size for the source,
/// whatever the block size and whether or not the hash runs in parallel, as
/// long as the shared budget still leaves working room afterwards. Creation's
/// hash pass reads through one too.
///
/// A refused growth is not a refused verification: the small buffer is the
/// documented fallback, and it never reacquires workers.
pub(crate) fn verification_buffer(
    options: &ExecutionOptions,
    len: u64,
) -> EngineResult<Reservation> {
    let small = options.stripe_bytes.min(64 << 10);
    let large = crate::source::sequential_read_bytes(options, len);
    if large > small {
        match options
            .memory
            .reserve_as(MemoryCategory::SourceScratch, large)
        {
            Ok(reservation) if options.memory.available() >= 128 << 10 => return Ok(reservation),
            Ok(_) | Err(EngineError::ResourceLimit(_)) => {}
            Err(error) => return Err(error),
        }
    }
    options
        .memory
        .reserve_as(MemoryCategory::SourceScratch, small)
}

/// Widest verification buffer a parallel hash takes: enough for every pool
/// thread to take a share of the whole-file hash, or a block, per buffer.
pub(crate) const WIDE_VERIFY_BYTES: usize = 8 << 20;

/// Most bytes a read of `read` bytes takes to list the blocks it holds whole
/// and their verdicts, one entry for each block it can hold whole.
fn whole_block_bytes(read: usize, block_size: u64) -> usize {
    let blocks = usize::try_from(block_size).map_or(0, |block| read / block.max(1));
    blocks.saturating_mul(
        std::mem::size_of::<(usize, &[u8], Fingerprint)>() + std::mem::size_of::<(usize, bool)>(),
    )
}

/// The verification buffers: [`verification_buffer`]'s alone, or, for a
/// parallel hash with room left in the budget, two, so that one is read while
/// the other is hashed. Each of the two is widened up to
/// [`WIDE_VERIFY_BYTES`] when that fits too; reads into them stay the
/// sequential read size. Every growth is taken only from what is spare, so
/// none of it ever refuses a verification.
fn verification_buffers(
    options: &ExecutionOptions,
    len: u64,
    parallel: bool,
) -> EngineResult<(Vec<Vec<u8>>, Vec<Reservation>)> {
    let first = verification_buffer(options, len)?;
    let size = first.bytes();
    let mut reservations = vec![first];
    if !parallel || size < crate::hash::PARALLEL_HASH_BYTES {
        return Ok((vec![vec![0; size]], reservations));
    }
    let wide = WIDE_VERIFY_BYTES
        .min(usize::try_from(len).unwrap_or(usize::MAX))
        .div_ceil(size)
        .max(1)
        * size;
    for width in [wide, size] {
        let extra = width * 2 - size;
        match options
            .memory
            .reserve_as(MemoryCategory::SourceScratch, extra)
        {
            Ok(reservation) if options.memory.available() >= 128 << 10 => {
                reservations.push(reservation);
                return Ok((vec![vec![0; width]; 2], reservations));
            }
            Ok(_) | Err(EngineError::ResourceLimit(_)) => {}
            Err(error) => return Err(error),
        }
        if width == size {
            break;
        }
    }
    Ok((vec![vec![0; size]], reservations))
}

/// Verify through a source provider, using a forward reader when it is offered.
/// Real I/O errors propagate; holes leave extents unknown.
///
/// The whole-file hash is computed first, and a file it proves intact is read
/// once, with every protected extent intact. A file it does not prove is read a second
/// time to hash its extents. A source with protected bytes missing cannot be
/// proved by the whole-file hash: when its first available range already
/// shows the gap, its extents are hashed in a single pass; when the gap shows
/// only later, hashing switches to extents there and only the prefix before
/// the gap is read again.
///
/// A source of at least `PARALLEL_SOURCE_BYTES` may start a
/// private worker pool solely to hash it; a smaller one never does, because the
/// pool's own startup would cost more than the hash. A caller that already
/// holds an admitted pool must call `verify_source_in_pool` instead, so that
/// pools are never nested.
pub fn verify_source(
    layout: Arc<BlockLayout>,
    file: usize,
    access: &dyn SourceAccess,
    source: SourceId,
    options: &ExecutionOptions,
) -> EngineResult<FileEvidence> {
    options.validate()?;
    let large = layout
        .files
        .get(file)
        .is_some_and(|file| file.len >= crate::hash::PARALLEL_SOURCE_BYTES);
    let pool = if large {
        match crate::runtime::WorkerPool::for_work(
            options,
            usize::MAX,
            crate::hash::PARALLEL_HASH_BYTES + (128 << 10),
        ) {
            Ok(pool) => pool,
            Err(EngineError::ResourceLimit(_)) => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    match &pool {
        Some(pool) => pool
            .pool()
            .install(|| verify_source_in_pool(layout, file, access, source, options, true)),
        None => verify_source_in_pool(layout, file, access, source, options, false),
    }
}

/// [`verify_source`] for a caller that is already inside an admitted worker
/// pool. `parallel` must be true only from inside such a pool.
pub(crate) fn verify_source_in_pool(
    layout: Arc<BlockLayout>,
    file: usize,
    access: &dyn SourceAccess,
    source: SourceId,
    options: &ExecutionOptions,
    parallel: bool,
) -> EngineResult<FileEvidence> {
    options.validate()?;
    let snapshot = access.snapshot(source)?.ok_or(EngineError::Unavailable {
        source_id: source,
        offset: 0,
    })?;
    let mut verifier = StreamingVerifier::new(layout, file, source, snapshot, options.clone())?;
    if let Some(plan) = windows::plan(&verifier, access, source, snapshot, options, parallel)? {
        let description = &verifier.layout.files[verifier.file];
        let whole_first = description.fingerprint != [0; 16] && {
            let kind = access.mount_kind(source);
            let whole_first = options
                .disk_verify_whole_first
                .unwrap_or_else(|| crate::mount::whole_file_first(kind));
            options.diagnostics.note_verify_order(kind, whole_first);
            whole_first
        };
        return windows::verify(
            verifier,
            plan,
            access,
            source,
            snapshot,
            options,
            whole_first,
        );
    }
    let (mut buffers, _reservations) = verification_buffers(options, snapshot.len, parallel)?;
    // Blocks a read holds whole are hashed side by side from a list of them
    // and their verdicts, as long as one read; that list is charged here,
    // and the read is hashed serially when it cannot be.
    verifier.caller_pool = false;
    verifier.parallel_hash = parallel
        && buffers[0].len() >= crate::hash::PARALLEL_HASH_BYTES
        && verifier.admit_block_list(buffers[0].len())?;
    let overlap = verifier.parallel_hash;
    let description = &verifier.layout.files[verifier.file];
    // The first pass begins from here, so that what it asks the provider is
    // asked once.
    let mut start = match access.open_sequential(source)? {
        Some(reader) => Start::Reader(reader),
        None if snapshot.len == 0 => Start::Range(None),
        None => Start::Range(access.next_available(source, 0)?),
    };
    let mut end = snapshot.len;
    let mut whole = None;
    let whole_first = description.fingerprint != [0; 16] && {
        let kind = access.mount_kind(source);
        let whole_first = options
            .disk_verify_whole_first
            .unwrap_or_else(|| crate::mount::whole_file_first(kind));
        options.diagnostics.note_verify_order(kind, whole_first);
        whole_first
    };
    if description.fingerprint == [0; 16] {
        // Nothing can promote extents without a whole-file hash, so skip
        // computing one; `finish` would seal `None` either way.
        verifier.whole_ordered = false;
    } else if whole_first
        && unprotected_between(description, snapshot.len, description.len)
        && match &start {
            // A first available range that leaves protected bytes out means
            // the whole-file hash can never settle the file. The extent pass
            // below hashes it beside the extents, as it always did.
            Start::Range(Some(range)) => {
                unprotected_between(description, 0, range.start)
                    && unprotected_between(description, range.end, description.len)
            }
            Start::Range(None) => false,
            Start::Reader(_) | Start::Probe => true,
        }
    {
        // The whole-file hash alone settles an intact file, and hashing every
        // extent beside it would double the work of the common case. Only a
        // file it does not settle pays a second read, for its extents.
        let mut gap = None;
        read_source(
            access,
            source,
            snapshot,
            end,
            options,
            &mut buffers,
            overlap,
            std::mem::replace(&mut start, Start::Probe),
            &mut |offset, bytes| {
                if gap.is_none() {
                    if verifier.feed_whole(offset, bytes)? {
                        return Ok(());
                    }
                    // Protected bytes before `offset` are missing, so the
                    // whole-file hash cannot decide. Hash extents from here
                    // on; only the prefix needs reading again.
                    gap = Some(offset);
                }
                verifier.feed(offset, bytes)
            },
        )?;
        match gap {
            Some(gap) => end = gap,
            None => {
                whole = verifier.whole_result();
                if whole == Some(true) {
                    ensure_snapshot(access, source, snapshot)?;
                    return Ok(verifier.finish());
                }
                // The verdict is known; the extent pass need not hash the
                // file again.
                verifier.whole_ordered = false;
            }
        }
    }
    read_source(
        access,
        source,
        snapshot,
        end,
        options,
        &mut buffers,
        overlap,
        start,
        &mut |offset, bytes| verifier.feed(offset, bytes),
    )?;
    ensure_snapshot(access, source, snapshot)?;
    let mut evidence = verifier.finish();
    if whole.is_some() {
        evidence.whole_matches = whole;
    }
    Ok(evidence)
}

/// Where [`read_source`] begins: what a first pass already asked the provider
/// for, or nothing, so that it asks itself.
enum Start {
    Probe,
    Reader(Box<dyn std::io::Read + Send>),
    /// The answer to `next_available(source, 0)`.
    Range(Option<Range<u64>>),
}

/// Read a source generation in order up to `end`, through its forward reader
/// when it offers one and through `next_available` past that prefix, handing
/// each filled buffer to `feed`.
///
/// With two buffers and `parallel` (set only from inside an admitted pool),
/// the next buffer is read while `feed` hashes the current one, so the read
/// waits no longer behind the hash, nor the hash behind the read. The reads
/// are the same reads, in the same order and sizes, either way.
#[allow(clippy::too_many_arguments)]
fn read_source(
    access: &dyn SourceAccess,
    source: SourceId,
    snapshot: SourceSnapshot,
    end: u64,
    options: &ExecutionOptions,
    buffers: &mut [Vec<u8>],
    parallel: bool,
    start: Start,
    feed: &mut (dyn FnMut(u64, &[u8]) -> EngineResult<()> + Send),
) -> EngineResult<()> {
    let (reader, first) = match start {
        Start::Probe => (access.open_sequential(source)?, None),
        Start::Reader(reader) => (Some(reader), None),
        Start::Range(range) => (None, Some(range)),
    };
    let mut cursor = ReadCursor {
        access,
        source,
        snapshot,
        end,
        options,
        reader,
        first,
        offset: 0,
        stop: None,
    };
    match buffers {
        [current, spare, ..] if parallel => {
            let (mut current, mut spare) = (current.as_mut_slice(), spare.as_mut_slice());
            let mut filled = cursor.fill(current)?;
            while let Some((offset, read)) = filled {
                let (fed, next) =
                    rayon::join(|| feed(offset, &current[..read]), || cursor.fill(spare));
                // A failing hash outranks a failing read ahead of it.
                fed?;
                filled = next?;
                std::mem::swap(&mut current, &mut spare);
            }
        }
        [buffer, ..] => {
            while let Some((offset, read)) = cursor.fill(buffer)? {
                feed(offset, &buffer[..read])?;
            }
        }
        [] => return Err(EngineError::InvalidState("no verification buffer")),
    }
    Ok(())
}

/// The read position of [`read_source`]: the forward reader while it lasts,
/// then the available ranges `next_available` reports.
struct ReadCursor<'a> {
    access: &'a dyn SourceAccess,
    source: SourceId,
    snapshot: SourceSnapshot,
    end: u64,
    options: &'a ExecutionOptions,
    reader: Option<Box<dyn std::io::Read + Send>>,
    /// An answer to `next_available` already asked for, not yet used.
    first: Option<Option<Range<u64>>>,
    offset: u64,
    /// While inside an available range: where reading stops, and the
    /// range's own end, where the next range is looked for.
    stop: Option<(u64, u64)>,
}

impl ReadCursor<'_> {
    /// Fill as much of `buffer` as one read pass gives, returning the file
    /// offset and length filled, or `None` once nothing is left before `end`.
    ///
    /// The buffer is filled before it is handed on: a provider is free to
    /// return short reads, and a megabyte buffer fed 17 bytes at a time would
    /// never reach the parallel gate. A single read never asks for more than
    /// the sequential read size, so a larger buffer costs no larger request.
    fn fill(&mut self, buffer: &mut [u8]) -> EngineResult<Option<(u64, usize)>> {
        let request = crate::source::sequential_read_bytes(self.options, u64::MAX).max(1);
        if let Some(reader) = self.reader.as_mut() {
            if self.offset < self.end {
                let take = (self.end - self.offset).min(buffer.len() as u64) as usize;
                let mut read = 0;
                while read < take {
                    self.options.cancel.check()?;
                    let want = (take - read).min(request);
                    let count = self
                        .options
                        .diagnostics
                        .read(reader.as_mut(), &mut buffer[read..read + want])?;
                    if count == 0 {
                        break;
                    }
                    if count > want {
                        return Err(EngineError::InvalidState("invalid source read length"));
                    }
                    read += count;
                }
                if read != 0 {
                    let at = self.offset;
                    self.offset += read as u64;
                    return Ok(Some((at, read)));
                }
            }
            self.reader = None;
        }
        while self.offset < self.end {
            let Some((stop, range_end)) = self.stop else {
                let range = match self.first.take() {
                    Some(range) => range,
                    None => self.access.next_available(self.source, self.offset)?,
                };
                let Some(range) = range else {
                    return Ok(None);
                };
                if range.start < self.offset
                    || range.end <= range.start
                    || range.end > self.snapshot.len
                {
                    return Err(EngineError::InvalidState(
                        "invalid source availability range",
                    ));
                }
                self.offset = range.start;
                self.stop = Some((range.end.min(self.end), range.end));
                continue;
            };
            if self.offset < stop {
                self.options.cancel.check()?;
                let take = (stop - self.offset).min(buffer.len() as u64) as usize;
                let mut read = 0;
                while read < take {
                    self.options.cancel.check()?;
                    let want = (take - read).min(request);
                    let count = self.options.diagnostics.read_at(
                        self.access,
                        self.source,
                        self.offset + read as u64,
                        &mut buffer[read..read + want],
                    )?;
                    if count == 0 {
                        break;
                    }
                    if count > want {
                        return Err(EngineError::InvalidState("invalid source read length"));
                    }
                    read += count;
                }
                if read != 0 {
                    let at = self.offset;
                    self.offset += read as u64;
                    return Ok(Some((at, read)));
                }
            }
            self.offset = range_end;
            self.stop = None;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod parallel_tests {
    use super::*;
    use crate::hash::PARALLEL_HASH_BYTES;
    use crate::runtime::MemoryBudget;

    #[test]
    fn a_refused_large_buffer_falls_back_without_leaking_its_reservation() {
        for limit in [64 << 10, 1 << 20, (1 << 20) + (128 << 10), 8 << 20] {
            let options = ExecutionOptions {
                memory: MemoryBudget::new(limit),
                stripe_bytes: 1 << 20,
                ..ExecutionOptions::default()
            };
            for len in [
                0,
                64 << 10,
                (64 << 10) + 1,
                (PARALLEL_HASH_BYTES - 1) as u64,
                PARALLEL_HASH_BYTES as u64,
                8 * PARALLEL_HASH_BYTES as u64,
            ] {
                let buffer = verification_buffer(&options, len).unwrap();
                // A source's read size never depends on its block size or on
                // whether its hash runs in parallel: only on its length and
                // on room left in the budget.
                let wanted = len.min(PARALLEL_HASH_BYTES as u64) as usize;
                let expected = if wanted > 64 << 10 && limit >= wanted + (128 << 10) {
                    wanted
                } else {
                    64 << 10
                };
                assert_eq!(buffer.bytes(), expected, "limit {limit} len {len}");
                assert_eq!(buffer.category(), MemoryCategory::SourceScratch);
                drop(buffer);
                assert_eq!(options.memory.used(), 0);
            }
        }
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;
    use crate::runtime::Stage;
    use crate::source::MemorySourceAccess;
    use crate::test_reference::{TempTree, cauchy_block_set, gf8_contents, gf8_set};

    /// A provider with no forward reader, so both passes take positioned reads.
    struct Positioned(MemorySourceAccess);

    impl SourceAccess for Positioned {
        fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
            self.0.snapshot(source)
        }
        fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            self.0.read_at(source, offset, out)
        }
        fn next_available(
            &self,
            source: SourceId,
            offset: u64,
        ) -> std::io::Result<Option<Range<u64>>> {
            self.0.next_available(source, offset)
        }
    }

    /// What one streaming pass over `bytes` seals: the extent and whole-file
    /// hashes side by side, which is what disk verification used to compute.
    fn single_pass(layout: &Arc<BlockLayout>, file: usize, bytes: &[u8]) -> FileEvidence {
        let snapshot = SourceSnapshot {
            len: bytes.len() as u64,
            generation: 1,
        };
        let options = ExecutionOptions::default();
        let mut verifier =
            StreamingVerifier::new(Arc::clone(layout), file, SourceId(1), snapshot, options)
                .unwrap();
        for (index, chunk) in bytes.chunks(4096).enumerate() {
            verifier.feed(index as u64 * 4096, chunk).unwrap();
        }
        verifier.finish()
    }

    /// Verify `bytes` from disk-style access, returning the evidence and the
    /// source bytes it read and hashed.
    fn verified(
        layout: &Arc<BlockLayout>,
        file: usize,
        bytes: &[u8],
        positioned: bool,
    ) -> (FileEvidence, u64, u64) {
        let options = ExecutionOptions {
            stripe_bytes: 1000,
            ..ExecutionOptions::default()
        };
        let mut memory = MemorySourceAccess::default();
        memory.insert(SourceId(1), 1, bytes.to_vec().into());
        let positioned_access = Positioned(memory);
        let access: &dyn SourceAccess = if positioned {
            &positioned_access
        } else {
            &positioned_access.0
        };
        let evidence =
            verify_source(Arc::clone(layout), file, access, SourceId(1), &options).unwrap();
        (
            evidence,
            options.diagnostics.source_io().read_bytes,
            options.diagnostics.stage(Stage::Verify).completed,
        )
    }

    fn assert_same(found: &FileEvidence, expected: &FileEvidence, case: &str) {
        assert_eq!(found.verdicts(), expected.verdicts(), "{case}");
        assert_eq!(found.whole_matches(), expected.whole_matches(), "{case}");
        assert_eq!(
            found.protected_complete(),
            expected.protected_complete(),
            "{case}"
        );
    }

    #[test]
    fn a_matching_whole_hash_settles_the_file_without_an_extent_pass() {
        let options = ExecutionOptions::default();
        let layout = Arc::new(BlockLayout::new(&gf8_set(), &options).unwrap());
        for (index, (name, bytes)) in gf8_contents().into_iter().enumerate() {
            assert_eq!(layout.files[index].path, name);
            for positioned in [false, true] {
                let (evidence, read, hashed) = verified(&layout, index, &bytes, positioned);
                assert_same(&evidence, &single_pass(&layout, index, &bytes), name);
                assert_eq!(evidence.whole_matches(), Some(true), "{name}");
                assert!(evidence.protected_complete(), "{name}");
                assert_eq!(read, bytes.len() as u64, "{name}: read more than once");
                assert_eq!(hashed, bytes.len() as u64, "{name}: hashed more than once");
            }
        }
    }

    #[test]
    fn a_mismatch_rereads_once_and_finds_the_same_damaged_extents() {
        let tree = TempTree::new("verify-order-mismatch");
        let built = cauchy_block_set(64, 1024, 4, b"PAR3 verify order", &tree);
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
        let options = ExecutionOptions::default();
        let many = Arc::new(BlockLayout::new(&set, &options).unwrap());
        let gf8 = Arc::new(BlockLayout::new(&gf8_set(), &options).unwrap());
        let mut cases: Vec<(String, Arc<BlockLayout>, usize, Vec<u8>)> = Vec::new();
        let mut blocks = built.contents[0].1.clone();
        for block in [0usize, 3, 17, 40, 63] {
            blocks[block * 1024 + 11] ^= 0x80;
        }
        cases.push(("blocks".into(), Arc::clone(&many), 0, blocks));
        for (index, (name, bytes)) in gf8_contents().into_iter().enumerate() {
            // The last byte sits in the tail, packed or inline.
            let mut tail = bytes.clone();
            *tail.last_mut().unwrap() ^= 0x01;
            cases.push((format!("{name} tail"), Arc::clone(&gf8), index, tail));
            let mut head = bytes.clone();
            head[0] ^= 0x01;
            cases.push((format!("{name} head"), Arc::clone(&gf8), index, head));
        }
        for (case, layout, file, bytes) in &cases {
            let expected = single_pass(layout, *file, bytes);
            assert_eq!(expected.whole_matches(), Some(false), "{case}");
            for positioned in [false, true] {
                let (evidence, read, hashed) = verified(layout, *file, bytes, positioned);
                assert_same(&evidence, &expected, case);
                assert_eq!(
                    read,
                    2 * bytes.len() as u64,
                    "{case}: not exactly one reread"
                );
                // The reread reports no progress the first pass reported.
                assert_eq!(hashed, bytes.len() as u64, "{case}");
            }
        }
        let (evidence, _, _) = verified(&many, 0, &cases[0].3, false);
        let damaged: Vec<usize> = evidence
            .verdicts()
            .iter()
            .enumerate()
            .filter(|(_, verdict)| *verdict == ExtentVerdict::Damaged)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(damaged, [0, 3, 17, 40, 63]);
    }

    /// Inside a pool, with room for two buffers, the next read overlaps the
    /// hash and whole blocks are hashed side by side; the evidence, the bytes
    /// read and the read calls are the serial walk's.
    #[test]
    fn a_pooled_verification_reads_ahead_and_hashes_blocks_side_by_side() {
        let tree = TempTree::new("verify-pooled");
        // 1000-byte blocks put a block across every mebibyte buffer boundary.
        let built = cauchy_block_set(2200, 1000, 4, b"PAR3 pooled verify", &tree);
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
        let intact = built.contents[0].1.clone();
        let mut damaged = intact.clone();
        // The first block, one across the first buffer boundary, one inside
        // the second buffer and the last block.
        for block in [0usize, 1048, 1500, 2199] {
            damaged[block * 1000 + 7] ^= 0x40;
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        for (case, bytes) in [("intact", &intact), ("damaged", &damaged)] {
            let expected = single_pass(&layout, 0, bytes);
            for positioned in [false, true] {
                let mut memory = MemorySourceAccess::default();
                memory.insert(SourceId(1), 1, bytes.to_vec().into());
                let access = Positioned(memory);
                let access: &dyn SourceAccess = if positioned { &access } else { &access.0 };
                let run = |parallel: bool| {
                    let options = ExecutionOptions::default();
                    let evidence = pool
                        .install(|| {
                            verify_source_in_pool(
                                Arc::clone(&layout),
                                0,
                                access,
                                SourceId(1),
                                &options,
                                parallel,
                            )
                        })
                        .unwrap();
                    (evidence, options.diagnostics.source_io())
                };
                let (pooled, pooled_io) = run(true);
                let (serial, serial_io) = run(false);
                assert_same(&pooled, &expected, case);
                assert_same(&serial, &expected, case);
                assert_eq!(pooled_io.read_bytes, serial_io.read_bytes, "{case}");
                assert_eq!(pooled_io.read_calls, serial_io.read_calls, "{case}");
            }
        }
        let evidence = pool
            .install(|| {
                let mut memory = MemorySourceAccess::default();
                memory.insert(SourceId(1), 1, damaged.clone().into());
                verify_source_in_pool(
                    Arc::clone(&layout),
                    0,
                    &memory,
                    SourceId(1),
                    &ExecutionOptions::default(),
                    true,
                )
            })
            .unwrap();
        let found: Vec<usize> = evidence
            .verdicts()
            .iter()
            .enumerate()
            .filter(|(_, verdict)| *verdict == ExtentVerdict::Damaged)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(found, [0, 1048, 1500, 2199]);
    }

    #[test]
    fn a_wide_pair_is_taken_only_from_spare_budget() {
        use crate::runtime::MemoryBudget;
        let mib = 1usize << 20;
        for (limit, expected) in [
            (mib + (128 << 10), vec![mib]),
            (2 * mib + (128 << 10), vec![mib, mib]),
            (16 * mib, vec![mib, mib]),
            (20 * mib, vec![8 * mib, 8 * mib]),
        ] {
            let options = ExecutionOptions {
                memory: MemoryBudget::new(limit),
                ..ExecutionOptions::default()
            };
            let (buffers, reservations) =
                verification_buffers(&options, 64 * mib as u64, true).unwrap();
            let widths: Vec<usize> = buffers.iter().map(Vec::len).collect();
            assert_eq!(widths, expected, "limit {limit}");
            drop(reservations);
            assert_eq!(options.memory.used(), 0);
            let (serial, _) = verification_buffers(&options, 64 * mib as u64, false).unwrap();
            assert_eq!(serial.len(), 1, "a serial walk keeps one buffer");
        }
    }

    #[test]
    fn sizes_that_cannot_match_skip_the_whole_hash_pass() {
        let options = ExecutionOptions::default();
        let layout = Arc::new(BlockLayout::new(&gf8_set(), &options).unwrap());
        let (_, bytes) = gf8_contents().remove(0);
        let mut longer = bytes.clone();
        longer.extend_from_slice(b"trailing");
        for (case, bytes) in [
            ("short", bytes[..bytes.len() - 100].to_vec()),
            ("long", longer),
        ] {
            let expected = single_pass(&layout, 0, &bytes);
            for positioned in [false, true] {
                let (evidence, read, _) = verified(&layout, 0, &bytes, positioned);
                assert_same(&evidence, &expected, case);
                assert_eq!(evidence.whole_matches(), None, "{case}");
                assert_eq!(read, bytes.len() as u64, "{case}: one pass, not two");
            }
        }
    }

    #[test]
    fn a_file_without_a_whole_hash_takes_one_extent_pass() {
        let options = ExecutionOptions::default();
        // Model a File packet that carries no fingerprint. The layout is the
        // engine's in-memory view; no packet bytes are touched.
        let mut layout = BlockLayout::new(&gf8_set(), &options).unwrap();
        layout.files[0].fingerprint = [0; 16];
        let layout = Arc::new(layout);
        let (_, bytes) = gf8_contents().remove(0);
        let mut damaged = bytes.clone();
        damaged[0] ^= 0x01;
        for (case, bytes) in [("intact", bytes), ("damaged", damaged)] {
            let expected = single_pass(&layout, 0, &bytes);
            assert_eq!(expected.whole_matches(), None, "{case}");
            for positioned in [false, true] {
                let (evidence, read, hashed) = verified(&layout, 0, &bytes, positioned);
                assert_same(&evidence, &expected, case);
                assert_eq!(read, bytes.len() as u64, "{case}: one pass, not two");
                assert_eq!(hashed, bytes.len() as u64, "{case}");
            }
        }
    }
}

#[cfg(test)]
mod whole_file_first_tests {
    //! Whole-file-first disk verification against the single streaming pass.
    use super::*;
    use crate::runtime::Stage;
    use crate::source::MemorySourceAccess;
    use crate::test_reference::{TempTree, cauchy_block_set};

    /// Provider that reports `hole` as unavailable. With `forward`, it also
    /// offers a forward reader that stops at the hole, as a partially
    /// downloaded source does.
    struct Holey {
        inner: MemorySourceAccess,
        hole: Option<Range<u64>>,
        forward: bool,
        kind: crate::mount::MountKind,
    }

    impl SourceAccess for Holey {
        fn mount_kind(&self, _source: SourceId) -> crate::mount::MountKind {
            self.kind
        }
        fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
            self.inner.snapshot(source)
        }
        fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read_at(source, offset, out)
        }
        fn next_available(
            &self,
            source: SourceId,
            offset: u64,
        ) -> std::io::Result<Option<Range<u64>>> {
            let Some(range) = self.inner.next_available(source, offset)? else {
                return Ok(None);
            };
            Ok(match &self.hole {
                Some(hole) if range.start < hole.start => {
                    Some(range.start..hole.start.min(range.end))
                }
                Some(hole) if range.start < hole.end => {
                    (hole.end < range.end).then_some(hole.end..range.end)
                }
                _ => Some(range),
            })
        }
        fn open_sequential(
            &self,
            source: SourceId,
        ) -> std::io::Result<Option<Box<dyn std::io::Read + Send>>> {
            if !self.forward {
                return Ok(None);
            }
            let Some(reader) = self.inner.open_sequential(source)? else {
                return Ok(None);
            };
            let prefix = self.hole.as_ref().map_or(u64::MAX, |hole| hole.start);
            Ok(Some(Box::new(std::io::Read::take(reader, prefix))))
        }
    }

    /// The pre-W2.1 verifier: one streaming pass hashing extents and the whole
    /// file side by side.
    fn single_pass(
        layout: &Arc<BlockLayout>,
        file: usize,
        bytes: &[u8],
        hole: Option<Range<u64>>,
    ) -> FileEvidence {
        let snapshot = SourceSnapshot {
            len: bytes.len() as u64,
            generation: 1,
        };
        let mut verifier = StreamingVerifier::new(
            Arc::clone(layout),
            file,
            SourceId(1),
            snapshot,
            ExecutionOptions::default(),
        )
        .unwrap();
        let mut at = 0usize;
        while at < bytes.len() {
            let mut end = (at + 4096).min(bytes.len());
            if let Some(hole) = &hole {
                if (at as u64) >= hole.start && (at as u64) < hole.end {
                    at = hole.end as usize;
                    continue;
                }
                if (at as u64) < hole.start && (end as u64) > hole.start {
                    end = hole.start as usize;
                }
            }
            verifier.feed(at as u64, &bytes[at..end]).unwrap();
            at = end;
        }
        verifier.finish()
    }

    fn run(
        layout: &Arc<BlockLayout>,
        file: usize,
        bytes: &[u8],
        hole: Option<Range<u64>>,
        forward: bool,
    ) -> (FileEvidence, u64, u64, u64) {
        run_ordered(layout, file, bytes, hole, forward, None)
    }

    fn run_ordered(
        layout: &Arc<BlockLayout>,
        file: usize,
        bytes: &[u8],
        hole: Option<Range<u64>>,
        forward: bool,
        whole_first: Option<bool>,
    ) -> (FileEvidence, u64, u64, u64) {
        let (evidence, read, calls, hashed, _) = run_on(
            layout,
            file,
            bytes,
            hole,
            forward,
            whole_first,
            crate::mount::MountKind::Unknown,
        );
        (evidence, read, calls, hashed)
    }

    #[allow(clippy::type_complexity)]
    fn run_on(
        layout: &Arc<BlockLayout>,
        file: usize,
        bytes: &[u8],
        hole: Option<Range<u64>>,
        forward: bool,
        whole_first: Option<bool>,
        kind: crate::mount::MountKind,
    ) -> (
        FileEvidence,
        u64,
        u64,
        u64,
        crate::runtime::VerifyOrderSnapshot,
    ) {
        let options = ExecutionOptions {
            stripe_bytes: 1000,
            disk_verify_whole_first: whole_first,
            ..ExecutionOptions::default()
        };
        let mut memory = MemorySourceAccess::default();
        memory.insert(SourceId(1), 1, bytes.to_vec().into());
        let access = Holey {
            inner: memory,
            hole,
            forward,
            kind,
        };
        let evidence =
            verify_source(Arc::clone(layout), file, &access, SourceId(1), &options).unwrap();
        (
            evidence,
            options.diagnostics.source_io().read_bytes,
            options.diagnostics.source_io().read_calls,
            options.diagnostics.stage(Stage::Verify).completed,
            options.diagnostics.verify_order(),
        )
    }

    fn many_layout(tree: &TempTree) -> (Arc<BlockLayout>, Vec<u8>) {
        let built = cauchy_block_set(64, 1024, 4, b"PAR3 w2 review", tree);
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

    /// Truncated / appended files, with and without damage, on a 64-block
    /// file. Classification must match the single pass, and a length that
    /// cannot match must cost exactly one pass.
    #[test]
    fn truncated_and_appended_files_match_the_single_pass() {
        let tree = TempTree::new("whole-first-lengths");
        let (layout, bytes) = many_layout(&tree);
        let mut damaged = bytes.clone();
        damaged[5 * 1024 + 3] ^= 0x40;
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("short half block", bytes[..bytes.len() - 512].to_vec()),
            ("short one block", bytes[..bytes.len() - 1024].to_vec()),
            ("short to one byte", bytes[..1].to_vec()),
            ("empty", Vec::new()),
            ("short + damaged", damaged[..damaged.len() - 512].to_vec()),
        ];
        let mut long = bytes.clone();
        long.extend_from_slice(&[0xAA; 3000]);
        cases.push(("appended", long));
        let mut long_damaged = damaged.clone();
        long_damaged.extend_from_slice(b"x");
        cases.push(("appended + damaged", long_damaged));
        for (case, data) in &cases {
            let expected = single_pass(&layout, 0, data, None);
            for forward in [false, true] {
                let (found, read, _, hashed) = run(&layout, 0, data, None, forward);
                assert_eq!(found.verdicts(), expected.verdicts(), "{case}");
                assert_eq!(found.whole_matches(), expected.whole_matches(), "{case}");
                assert_eq!(found.whole_matches(), None, "{case}");
                assert_eq!(read, data.len() as u64, "{case}: more than one pass");
                assert_eq!(hashed, data.len() as u64, "{case}");
            }
        }
    }

    /// A positioned source with a hole over protected bytes can never be
    /// settled by the whole-file hash. Its first available range already
    /// shows the hole, so it is read once, extents and whole hash side by
    /// side, as the single pass read it.
    #[test]
    fn a_hole_in_a_positioned_source_costs_one_pass() {
        let tree = TempTree::new("whole-first-hole");
        let (layout, bytes) = many_layout(&tree);
        let len = bytes.len() as u64;
        let hole = (len - 3 * 1024)..(len - 2 * 1024);
        let expected = single_pass(&layout, 0, &bytes, Some(hole.clone()));
        let (found, read, calls, hashed) = run(&layout, 0, &bytes, Some(hole.clone()), false);
        assert_eq!(found.verdicts(), expected.verdicts());
        assert_eq!(found.whole_matches(), expected.whole_matches());
        let available = len - (hole.end - hole.start);
        eprintln!(
            "hole: file {len} available {available} read {read} calls {calls} hashed {hashed}"
        );
        assert_eq!(
            read, available,
            "hole case read {read} bytes for {available} available"
        );
        assert_eq!(hashed, available);
    }

    /// The same hole behind a forward reader that stops at it: nothing shows
    /// the hole before the reader runs out, so the prefix is hashed whole
    /// first. Past the hole the extents are hashed as they arrive, and only
    /// the prefix is read again.
    #[test]
    fn a_hole_behind_a_forward_reader_rereads_only_the_prefix() {
        let tree = TempTree::new("whole-first-hole-forward");
        let (layout, bytes) = many_layout(&tree);
        let len = bytes.len() as u64;
        for hole in [
            (len - 3 * 1024)..(len - 2 * 1024),
            (5 * 1024 + 100)..(9 * 1024),
        ] {
            let expected = single_pass(&layout, 0, &bytes, Some(hole.clone()));
            let (found, read, calls, hashed) = run(&layout, 0, &bytes, Some(hole.clone()), true);
            assert_eq!(found.verdicts(), expected.verdicts(), "{hole:?}");
            assert_eq!(found.whole_matches(), expected.whole_matches(), "{hole:?}");
            let available = len - (hole.end - hole.start);
            eprintln!(
                "forward hole {hole:?}: available {available} read {read} calls {calls} hashed {hashed}"
            );
            assert_eq!(read, available + hole.start, "{hole:?}");
            assert_eq!(hashed, available, "{hole:?}");
        }
    }

    /// Progress: a damaged file reports its length once as completed Verify
    /// work, though it is read twice.
    #[test]
    fn a_damaged_file_reports_its_length_once() {
        let tree = TempTree::new("whole-first-progress");
        let (layout, mut bytes) = many_layout(&tree);
        bytes[100] ^= 1;
        for forward in [false, true] {
            let (_, read, _, hashed) = run(&layout, 0, &bytes, None, forward);
            eprintln!(
                "progress: len {} read {read} verify-completed {hashed}",
                bytes.len()
            );
            assert_eq!(read, 2 * bytes.len() as u64, "operator decision D2");
            assert_eq!(hashed, bytes.len() as u64, "progress overshoot");
        }
    }

    /// The forced single-pass order reads intact and damaged files once and
    /// reaches the same evidence as the default whole-file-first order.
    #[test]
    fn the_single_pass_order_reads_once_with_the_same_evidence() {
        let tree = TempTree::new("whole-first-off");
        let (layout, bytes) = many_layout(&tree);
        let mut damaged = bytes.clone();
        damaged[5 * 1024 + 3] ^= 0x40;
        for (case, data) in [("intact", &bytes), ("damaged", &damaged)] {
            for forward in [false, true] {
                let (expected, ..) = run(&layout, 0, data, None, forward);
                let (found, read, _, hashed) =
                    run_ordered(&layout, 0, data, None, forward, Some(false));
                assert_eq!(found.verdicts(), expected.verdicts(), "{case}");
                assert_eq!(found.whole_matches(), expected.whole_matches(), "{case}");
                assert_eq!(read, data.len() as u64, "{case}: more than one pass");
                assert_eq!(hashed, data.len() as u64, "{case}");
            }
        }
    }

    /// The mount kind picks the order only when none is forced: a forced
    /// order wins over every kind, and the evidence is the same either way.
    #[test]
    fn a_forced_order_wins_over_the_mount_kind() {
        use crate::mount::MountKind::{Local, Remote, Unknown};
        let tree = TempTree::new("order-by-mount");
        let (layout, bytes) = many_layout(&tree);
        let mut damaged = bytes.clone();
        damaged[5 * 1024 + 3] ^= 0x40;
        let expected = single_pass(&layout, 0, &damaged, None);
        for (kind, forced, whole_first) in [
            (Local, None, true),
            (Unknown, None, true),
            (Remote, None, false),
            (Remote, Some(true), true),
            (Local, Some(false), false),
            (Unknown, Some(false), false),
            (Remote, Some(false), false),
            (Local, Some(true), true),
        ] {
            let case = format!("{kind:?} forced {forced:?}");
            let (found, read, _, _, order) =
                run_on(&layout, 0, &damaged, None, false, forced, kind);
            assert_eq!(found.verdicts(), expected.verdicts(), "{case}");
            assert_eq!(found.whole_matches(), expected.whole_matches(), "{case}");
            let detected = [
                (Local, order.local),
                (Remote, order.remote),
                (Unknown, order.unknown),
            ];
            for (counted, count) in detected {
                assert_eq!(count, u64::from(counted == kind), "{case}: {counted:?}");
            }
            assert_eq!(order.whole_first, u64::from(whole_first), "{case}");
            assert_eq!(order.single_pass, u64::from(!whole_first), "{case}");
            // A damaged file read whole first is read a second time for its
            // extents; side by side it is read once.
            if whole_first {
                assert!(read > damaged.len() as u64, "{case}: one pass");
            } else {
                assert_eq!(read, damaged.len() as u64, "{case}: two passes");
            }
        }
    }
}

#[cfg(test)]
mod pool_hashing_tests {
    use super::*;
    use crate::hash::POOL_HASH_BYTES;
    use crate::runtime::MemoryBudget;
    use crate::test_reference::{TempTree, cauchy_files_set};

    /// A one-file Cauchy set made by this crate's creation engine from
    /// regenerated input, and its file's bytes.
    fn layout(bytes: usize, block: u64, label: &str) -> (Arc<BlockLayout>, Vec<u8>) {
        let tree = TempTree::new(label);
        let built = cauchy_files_set(1, bytes, block, 2, label.as_bytes(), &tree);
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

    /// Feed `bytes` in `piece`-byte pieces, in order or last piece first,
    /// from inside `pool`.
    fn fed(
        layout: &Arc<BlockLayout>,
        bytes: &[u8],
        piece: usize,
        reversed: bool,
        pool_hashing: bool,
        pool: &rayon::ThreadPool,
        options: ExecutionOptions,
    ) -> FileEvidence {
        let snapshot = SourceSnapshot {
            len: bytes.len() as u64,
            generation: 1,
        };
        pool.install(|| {
            let mut verifier =
                StreamingVerifier::new(Arc::clone(layout), 0, SourceId(1), snapshot, options)
                    .unwrap();
            verifier.set_pool_hashing(pool_hashing);
            assert_eq!(verifier.pool_hashing(), pool_hashing);
            let mut pieces: Vec<_> = bytes.chunks(piece).enumerate().collect();
            if reversed {
                pieces.reverse();
            }
            for (index, chunk) in pieces {
                verifier.feed((index * piece) as u64, chunk).unwrap();
            }
            assert_eq!(verifier.dropped_frontiers(), 0);
            verifier.finish()
        })
    }

    fn pools() -> Vec<rayon::ThreadPool> {
        [1, 2, 4]
            .into_iter()
            .map(|threads| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap()
            })
            .collect()
    }

    fn options() -> ExecutionOptions {
        ExecutionOptions {
            memory: MemoryBudget::new(256 << 20),
            retained_bytes: 64 << 20,
            ..ExecutionOptions::default()
        }
    }

    /// Pool hashing gives the one-thread evidence for pieces just under, at
    /// and over the side-by-side floor and the split floors of pools of one,
    /// two and four threads, for blocks smaller and larger than a piece,
    /// fed in order and out of order, intact and damaged.
    #[test]
    fn pool_hashing_gives_the_one_thread_evidence_around_the_floors() {
        let floor = POOL_HASH_BYTES;
        let pools = pools();
        // 64 KiB blocks: pieces hold many whole blocks. Blocks a little over
        // two floors: pieces fall inside a block and split it.
        for (block, label) in [
            (64 << 10, "pool-hash-small"),
            (2 * floor as u64 + 1000, "pool-hash-large"),
        ] {
            let (layout, intact) = layout(4 * floor + 4321, block, label);
            let mut damaged = intact.clone();
            for at in [0, 3 * floor + 17, intact.len() - 1] {
                damaged[at] ^= 0x20;
            }
            for (case, bytes) in [("intact", &intact), ("damaged", &damaged)] {
                for piece in [
                    floor - 1,
                    floor,
                    floor + 1,
                    2 * floor - 1,
                    2 * floor,
                    2 * floor + 1,
                    4 * floor,
                ] {
                    for reversed in [false, true] {
                        let expected =
                            fed(&layout, bytes, piece, reversed, false, &pools[0], options());
                        if !reversed {
                            assert_eq!(
                                expected.whole_matches(),
                                Some(*case == *"intact"),
                                "{label} {case} {piece}"
                            );
                        }
                        for pool in &pools {
                            let found = fed(&layout, bytes, piece, reversed, true, pool, options());
                            let what = format!(
                                "{label} {case} piece {piece} reversed {reversed} on {}",
                                pool.current_num_threads()
                            );
                            assert_eq!(found.verdicts(), expected.verdicts(), "{what}");
                            assert_eq!(found.whole_matches(), expected.whole_matches(), "{what}");
                        }
                    }
                }
            }
        }
    }

    /// The list of whole blocks a piece hashes side by side is charged to the
    /// budget; a piece whose list the budget refuses is hashed on the calling
    /// thread with the same evidence, and every charge is returned.
    #[test]
    fn a_refused_block_list_hashes_the_piece_on_one_thread() {
        let (layout, mut bytes) = layout(3 << 20, 1024, "pool-hash-budget");
        bytes[(1 << 20) + 5] ^= 1;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let expected = fed(&layout, &bytes, 3 << 19, false, false, &pool, options());
        let cost = evidence_bytes(layout.files[0].extents.len()).unwrap();
        // Room for the evidence and one extent frontier, not for the list of
        // 1536 blocks a piece holds.
        let tight = ExecutionOptions {
            memory: MemoryBudget::new(cost + (16 << 10)),
            retained_bytes: cost,
            ..ExecutionOptions::default()
        };
        assert!(whole_block_bytes(3 << 19, 1024) > 16 << 10);
        let memory = tight.memory.clone();
        let found = fed(&layout, &bytes, 3 << 19, false, true, &pool, tight);
        assert_eq!(found.verdicts(), expected.verdicts());
        assert_eq!(found.whole_matches(), expected.whole_matches());
        assert_eq!(found.whole_matches(), Some(false));
        drop(found);
        assert_eq!(memory.used(), 0);
        // With room, the list is charged once, for the widest piece, and
        // returned when the verifier is dropped.
        let roomy = options();
        let memory = roomy.memory.clone();
        let snapshot = SourceSnapshot {
            len: bytes.len() as u64,
            generation: 1,
        };
        pool.install(|| {
            let mut verifier =
                StreamingVerifier::new(Arc::clone(&layout), 0, SourceId(1), snapshot, roomy)
                    .unwrap();
            verifier.set_pool_hashing(true);
            verifier.feed(0, &bytes[..3 << 19]).unwrap();
            assert_eq!(memory.used(), cost + whole_block_bytes(3 << 19, 1024));
            verifier.set_pool_hashing(false);
            assert_eq!(memory.used(), cost);
        });
        assert_eq!(memory.used(), 0);
    }
}
