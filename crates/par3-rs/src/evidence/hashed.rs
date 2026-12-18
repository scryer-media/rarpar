//! A file's extents hashed away from its [`StreamingVerifier`], on any
//! thread, and accepted on the thread that owns the verifier.

use std::collections::BTreeMap;
use std::sync::Arc;

use blake3_scryer_media::{Assembler, Piece};

use super::{ExtentVerdict, ExtentVerdicts, StreamingVerifier};
use crate::layout::{BlockLayout, ExtentKind, FileExtents};
use crate::runtime::{EngineError, EngineResult, MemoryCategory, Reservation};
use crate::{FINGERPRINT_LEN, Fingerprint};

/// How one file's bytes are hashed apart from its verifier. Cheap to clone,
/// [`Send`] and [`Sync`].
#[derive(Clone)]
pub struct ExtentHashing {
    layout: Arc<BlockLayout>,
    file: usize,
}

/// Bytes of one file hashed away from the verifier by
/// [`ExtentHashing::hash`], for [`StreamingVerifier::accept`]. [`Send`] and
/// small: it holds no copy of the fed bytes, only a verdict per extent the
/// bytes covered whole, two bits each, and the hashed part of the at most two
/// extents they cover in part.
pub struct HashedExtents {
    identity: Fingerprint,
    file: usize,
    offset: u64,
    /// `None` when `offset` plus the length overflows.
    end: Option<u64>,
    /// The first extent `whole` describes.
    first_whole: usize,
    /// Per extent the bytes covered whole: Intact or Damaged against its
    /// fingerprint or inline bytes, Unknown when there is nothing to compare.
    whole: ExtentVerdicts,
    parts: Vec<(usize, Part)>,
}

/// The part of one extent a call covered.
enum Part {
    /// Bytes of a protected block extent, hashed at their offset in it.
    Piece(Piece),
    /// Bytes of an inline extent, at their offset in it.
    Inline(u64, Vec<u8>),
}

impl Part {
    fn start(&self) -> u64 {
        match self {
            Self::Piece(piece) => piece.start(),
            Self::Inline(at, _) => *at,
        }
    }

    fn end(&self) -> u64 {
        match self {
            Self::Piece(piece) => piece.end(),
            Self::Inline(at, bytes) => at + bytes.len() as u64,
        }
    }

    fn held_bytes(&self) -> usize {
        match self {
            Self::Piece(piece) => piece.held_bytes(),
            Self::Inline(_, bytes) => size_of::<Self>() + bytes.capacity(),
        }
    }
}

impl HashedExtents {
    /// Bytes this value holds in memory.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        size_of::<Self>()
            + self.whole.capacity_bytes()
            + self
                .parts
                .iter()
                .map(|(_, part)| part.held_bytes())
                .sum::<usize>()
    }
}

/// What one extent's bytes are checked against.
enum Expected<'a> {
    Fingerprint(Fingerprint),
    Inline(&'a [u8]),
    Nothing,
}

fn expected(extents: &FileExtents, index: usize) -> Expected<'_> {
    if let Some(bytes) = extents.inline_bytes(index) {
        return Expected::Inline(bytes);
    }
    if extents.is_unprotected(index) {
        return Expected::Nothing;
    }
    match extents.get(index).map(|extent| extent.kind) {
        Some(ExtentKind::Block {
            fingerprint: Some(fingerprint),
            ..
        }) => Expected::Fingerprint(fingerprint),
        _ => Expected::Nothing,
    }
}

fn truncated(hash: &[u8; 32]) -> Fingerprint {
    let mut out = [0; FINGERPRINT_LEN];
    out.copy_from_slice(&hash[..FINGERPRINT_LEN]);
    out
}

impl ExtentHashing {
    /// Hashing for file `file` of `layout`, or `None` when it has no such
    /// file.
    #[must_use]
    pub fn new(layout: Arc<BlockLayout>, file: usize) -> Option<Self> {
        (file < layout.files.len()).then_some(Self { layout, file })
    }

    /// Hash `bytes`, which lie at `offset` of the file. Takes `&self`, runs
    /// on any thread, in any order, with no lock. An extent the bytes cover
    /// whole is compared here against its fingerprint or inline bytes; the
    /// part of an extent they cover in part is hashed for
    /// [`StreamingVerifier::accept`] to join. Unprotected extents, and
    /// extents with no fingerprint, are skipped.
    #[must_use]
    pub fn hash(&self, offset: u64, bytes: &[u8]) -> HashedExtents {
        let extents = &self.layout.files[self.file].extents;
        let end = offset.checked_add(bytes.len() as u64);
        let mut hashed = HashedExtents {
            identity: self.layout.identity,
            file: self.file,
            offset,
            end,
            first_whole: 0,
            whole: ExtentVerdicts::new(0),
            parts: Vec::new(),
        };
        let Some(end) = end.filter(|_| !bytes.is_empty()) else {
            return hashed;
        };
        let first = extents.first_after(offset);
        let mut last = first;
        while last < extents.len() && extents.range(last).expect("bounded extent").start < end {
            last += 1;
        }
        hashed.first_whole = first;
        hashed.whole = ExtentVerdicts::new(last - first);
        for index in first..last {
            let range = extents.range(index).expect("bounded extent");
            let start = range.start.max(offset);
            let stop = range.end.min(end);
            let data = &bytes[(start - offset) as usize..(stop - offset) as usize];
            let covered = start == range.start && stop == range.end;
            let verdict = |intact: bool| {
                if intact {
                    ExtentVerdict::Intact
                } else {
                    ExtentVerdict::Damaged
                }
            };
            match expected(extents, index) {
                Expected::Nothing => {}
                Expected::Fingerprint(fingerprint) if covered => {
                    hashed.whole.set(
                        index - first,
                        verdict(crate::fingerprint(data) == fingerprint),
                    );
                }
                Expected::Inline(inline) if covered => {
                    hashed.whole.set(index - first, verdict(data == inline));
                }
                Expected::Fingerprint(_) => {
                    let relative = start - range.start;
                    let reaches_end = stop == range.end;
                    hashed
                        .parts
                        .push((index, Part::Piece(Piece::new(relative, data, reaches_end))));
                }
                Expected::Inline(_) => {
                    hashed
                        .parts
                        .push((index, Part::Inline(start - range.start, data.to_vec())));
                }
            }
        }
        hashed
    }
}

/// The parts of one extent accepted so far: those joined in order, and those
/// that arrived ahead of them, each charged to the budget.
pub(super) struct OpenExtent {
    assembler: Assembler,
    inline: Vec<u8>,
    pending: BTreeMap<u64, (Part, Reservation)>,
    _reservation: Reservation,
}

impl OpenExtent {
    fn next(&self) -> u64 {
        self.assembler.offset().max(self.inline.len() as u64)
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        start < self.next()
            || self
                .pending
                .range(..=start)
                .next_back()
                .is_some_and(|(_, (before, _))| before.end() > start)
            || self
                .pending
                .range(start..)
                .next()
                .is_some_and(|(&after, _)| after < end)
    }

    fn join(&mut self, part: Part) {
        match part {
            Part::Piece(piece) => self.assembler.push(&piece),
            Part::Inline(_, bytes) => self.inline.extend_from_slice(&bytes),
        }
    }
}

impl StreamingVerifier {
    /// Hashing for this verifier's file, to run on any thread and hand to
    /// [`Self::accept`].
    #[must_use]
    pub fn hashing(&self) -> ExtentHashing {
        ExtentHashing {
            layout: Arc::clone(&self.layout),
            file: self.file,
        }
    }

    /// Take bytes hashed by [`ExtentHashing::hash`].
    ///
    /// An extent the bytes covered whole is ruled at once. The parts of an
    /// extent covered in pieces are held, charged to the budget as a pending
    /// fragment is, and joined in order; the extent is ruled when it is
    /// whole. When the budget refuses a part, or parts of an open extent
    /// overlap, that extent's work is dropped and it stays
    /// [`ExtentVerdict::Unknown`], as with [`Self::feed`]. An extent with no
    /// fingerprint is never ruled, and an unprotected one stays
    /// [`ExtentVerdict::Unprotected`].
    ///
    /// Accepted bytes are what the file now holds at their range. Bytes that
    /// cover an extent whole replace its verdict, whether [`Self::feed`] or
    /// an earlier call gave it, and end any work held for it. A part of an
    /// extent already ruled Intact or Damaged sets it back to
    /// [`ExtentVerdict::Unknown`], counts one dropped extent, and starts the
    /// extent afresh from that part.
    ///
    /// This does not keep the whole-file hash: after any call, the evidence
    /// [`Self::finish`] seals has no whole-file result. Bytes past the
    /// source length, or hashed for another file or layout, are an
    /// [`EngineError::InvalidState`] error.
    pub fn accept(&mut self, hashed: HashedExtents) -> EngineResult<()> {
        let mut progress = self.options.stage(crate::runtime::Stage::Verify)?;
        if hashed.identity != self.layout.identity || hashed.file != self.file {
            return Err(EngineError::InvalidState(
                "hashed bytes belong to another file or layout",
            ));
        }
        let end = hashed
            .end
            .ok_or(EngineError::InvalidState("verification offset overflow"))?;
        if end > self.snapshot.len {
            return Err(EngineError::InvalidState("bytes exceed source length"));
        }
        // Bytes taken out of order: no whole-file result can be sealed.
        self.whole_ordered = false;
        self.options.cancel.check()?;
        for step in 0..hashed.whole.len() {
            let verdict = hashed.whole.get(step).expect("bounded verdict");
            let index = hashed.first_whole + step;
            if verdict == ExtentVerdict::Unknown
                || matches!(
                    self.verdicts.get(index),
                    None | Some(ExtentVerdict::Unprotected)
                )
            {
                continue;
            }
            self.verdicts.set(index, verdict);
            self.partial.remove(&index);
            self.open.remove(&index);
        }
        for (index, part) in hashed.parts {
            self.options.cancel.check()?;
            match self.verdicts.get(index) {
                Some(ExtentVerdict::Unknown) => {}
                Some(ExtentVerdict::Intact | ExtentVerdict::Damaged) => {
                    // New bytes over a ruled extent void its verdict.
                    self.verdicts.set(index, ExtentVerdict::Unknown);
                    self.partial.remove(&index);
                    self.open.remove(&index);
                    self.dropped += 1;
                }
                Some(ExtentVerdict::Unprotected) | None => continue,
            }
            match self.accept_part(index, part) {
                Err(EngineError::ResourceLimit(_)) => {
                    self.open.remove(&index);
                    self.dropped += 1;
                }
                result => result?,
            }
        }
        progress.advance(end.saturating_sub(hashed.offset.max(self.reported)));
        self.options.cancel.check()
    }

    /// Bytes the caller placed at `offset..offset + len` were not hashed, so
    /// nothing ruled of them stands.
    ///
    /// Every extent the range overlaps, other than an unprotected one, goes
    /// back to [`ExtentVerdict::Unknown`] and loses the parts held for it.
    /// Each such extent that had a verdict or held parts counts one in
    /// [`Self::dropped_frontiers`]. The range is clamped to the file's
    /// length, and an empty range does nothing. Like [`Self::accept`], this
    /// ends the whole-file hash. The cost is the extents the range overlaps.
    pub fn forget(&mut self, offset: u64, len: u64) {
        let layout = Arc::clone(&self.layout);
        let file = &layout.files[self.file];
        let end = offset.saturating_add(len).min(file.len);
        if offset >= end {
            return;
        }
        self.whole_ordered = false;
        let extents = &file.extents;
        for index in extents.first_after(offset)..extents.len() {
            let range = extents.range(index).expect("bounded extent");
            if range.start >= end {
                break;
            }
            if extents.is_unprotected(index) {
                continue;
            }
            let ruled = matches!(
                self.verdicts.get(index),
                Some(ExtentVerdict::Intact | ExtentVerdict::Damaged)
            );
            if ruled {
                self.verdicts.set(index, ExtentVerdict::Unknown);
            }
            let fed = self.partial.remove(&index).is_some();
            let held = self.open.remove(&index).is_some();
            if ruled || fed || held {
                self.dropped += 1;
            }
        }
    }

    /// The extent verdicts so far. [`Self::finish`] reports these, except
    /// that a matching whole-file hash, kept only while every byte was fed
    /// in order, rules the extents still unknown intact.
    #[must_use]
    pub fn verdicts(&self) -> &ExtentVerdicts {
        &self.verdicts
    }

    fn accept_part(&mut self, index: usize, part: Part) -> EngineResult<()> {
        if self.partial.remove(&index).is_some() {
            // Bytes fed in order and bytes hashed apart cannot be joined.
            return Err(EngineError::resource_limit("extent fed both ways"));
        }
        if !self.open.contains_key(&index) {
            let reservation = self
                .options
                .memory
                .reserve_as(MemoryCategory::QueuedPayloads, 4096)?;
            self.open.insert(
                index,
                Box::new(OpenExtent {
                    assembler: Assembler::new(),
                    inline: Vec::new(),
                    pending: BTreeMap::new(),
                    _reservation: reservation,
                }),
            );
        }
        let open = self.open.get_mut(&index).expect("inserted open extent");
        let (start, end) = (part.start(), part.end());
        if open.overlaps(start, end) {
            return Err(EngineError::resource_limit("overlapping pending fragments"));
        }
        if start == open.next() {
            open.join(part);
        } else {
            let reservation = self.options.memory.reserve_as(
                MemoryCategory::QueuedPayloads,
                part.held_bytes()
                    .checked_add(128)
                    .ok_or(EngineError::resource_limit("pending fragment"))?,
            )?;
            open.pending.insert(start, (part, reservation));
        }
        loop {
            let next = open.next();
            let Some(entry) = open.pending.first_entry() else {
                break;
            };
            if *entry.key() != next {
                break;
            }
            let (part, _) = entry.remove();
            open.join(part);
        }
        let extents = &self.layout.files[self.file].extents;
        let range = extents.range(index).expect("bounded extent");
        if open.next() == range.end - range.start {
            let open = self.open.remove(&index).expect("open extent");
            let intact = match expected(extents, index) {
                Expected::Fingerprint(fingerprint) => {
                    truncated(open.assembler.finalize().as_bytes()) == fingerprint
                }
                Expected::Inline(inline) => open.inline == inline,
                Expected::Nothing => return Ok(()),
            };
            self.verdicts.set(
                index,
                if intact {
                    ExtentVerdict::Intact
                } else {
                    ExtentVerdict::Damaged
                },
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "hashed_tests.rs"]
mod tests;
