//! A file's slices checked against the index from bytes that arrive in any
//! order, at any boundaries, hashed on any thread.

use std::collections::{BTreeMap, BTreeSet};

use blake3_scryer_media::{Assembler, Piece};

use crate::FileId;

use super::{Blake3Index, Digest, full_digest, tree_layout};

/// What a file's slices are, for hashing its bytes apart from the check:
/// the file's described length, the slice size and whether each slice is a
/// node of the file's BLAKE3 tree. Small, [`Copy`], [`Send`] and [`Sync`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake3FileLayout {
    length: u64,
    slice_size: u64,
    /// Each slice is a node of the file's tree, not the root of its own
    /// message: the tree layout, for a file of more than one slice.
    node: bool,
}

/// Bytes of one file hashed away from the check by
/// [`Blake3FileLayout::hash`], for [`Blake3PositionalCheck::accept`]. It
/// holds, per slice the bytes touched, the hashed piece: chaining values of
/// the complete chunks and at most two chunks of bytes that share a chunk
/// with a neighbour. Cheap to move between threads.
#[derive(Debug, Clone)]
pub struct Blake3Fed {
    layout: Blake3FileLayout,
    pieces: Vec<(usize, Piece)>,
    overran: bool,
}

impl Blake3Fed {
    /// Bytes this value holds in memory.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.pieces
            .iter()
            .map(|(_, piece)| piece.held_bytes())
            .sum()
    }
}

impl Blake3FileLayout {
    fn new(length: u64, slice_size: u64) -> Self {
        Self {
            length,
            slice_size,
            node: tree_layout(slice_size) && length > slice_size,
        }
    }

    /// The file's described length.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    /// The set's slice size.
    #[must_use]
    pub fn slice_size(&self) -> u64 {
        self.slice_size
    }

    /// The number of slices the file is described in.
    #[must_use]
    pub fn slice_count(&self) -> usize {
        usize::try_from(self.length.div_ceil(self.slice_size)).unwrap_or(usize::MAX)
    }

    /// Bytes of slice `slice`, and where it begins in the coordinates its
    /// pieces are made in: the file offset for a tree node, zero for a slice
    /// that is its own message.
    fn slice_span(&self, slice: usize) -> (u64, u64) {
        let start = slice as u64 * self.slice_size;
        let len = (self.length - start).min(self.slice_size);
        (if self.node { start } else { 0 }, len)
    }

    /// Hash `bytes`, which lie at byte `offset` of the file. Any thread, any
    /// order, any boundaries: a piece that straddles slices is split at the
    /// slice boundary, and each byte is hashed here once. Bytes past the
    /// file's described length are not hashed and are recorded as an
    /// overrun.
    pub fn hash(&self, offset: u64, bytes: &[u8]) -> Blake3Fed {
        let mut fed = Blake3Fed {
            layout: *self,
            pieces: Vec::new(),
            overran: false,
        };
        let inside = self.length.saturating_sub(offset);
        let take = inside.min(bytes.len() as u64) as usize;
        fed.overran = take < bytes.len();
        let mut bytes = &bytes[..take];
        let mut at = offset;
        while !bytes.is_empty() {
            let slice = (at / self.slice_size) as usize;
            let slice_start = slice as u64 * self.slice_size;
            let (base, len) = self.slice_span(slice);
            let within = at - slice_start;
            let part = ((len - within) as usize).min(bytes.len());
            let end = within + part as u64;
            // A slice that is its own message keeps its last chunk back until
            // its end is known to be the root; a tree node never is the root.
            let last = !self.node && end == len;
            fed.pieces
                .push((slice, Piece::new(base + within, &bytes[..part], last)));
            bytes = &bytes[part..];
            at += part as u64;
        }
        fed
    }
}

/// An open slice: its bytes joined in order so far, and the pieces that
/// arrived ahead of them.
struct OpenSlice {
    assembler: Assembler,
    pending: BTreeMap<u64, Piece>,
    pending_bytes: usize,
    /// The slice's end, in its pieces' coordinates.
    end: u64,
    held: usize,
}

impl OpenSlice {
    fn held_now(&self) -> usize {
        std::mem::size_of::<Self>() + self.assembler.held_bytes() + self.pending_bytes
    }

    /// Whether `piece` covers any byte already accepted for this slice.
    fn overlaps(&self, piece: &Piece) -> bool {
        let (start, end) = (piece.start(), piece.end());
        start < self.assembler.offset()
            || self
                .pending
                .range(..=start)
                .next_back()
                .is_some_and(|(_, before)| before.end() > start)
            || self
                .pending
                .range(start..)
                .next()
                .is_some_and(|(&after, _)| after < end)
    }
}

enum SliceState {
    Unseen,
    Open(Box<OpenSlice>),
    Done(Digest),
    /// Given up: overlapping bytes, the memory limit, or bytes hashed for
    /// another layout. Never ruled.
    GivenUp,
}

/// A check of one file against its slice digests from bytes in any order,
/// from [`Blake3Index::positional_check`].
///
/// Hash bytes with [`Blake3FileLayout::hash`] on any thread and hand the
/// result to [`accept`](Self::accept), or do both with
/// [`feed`](Self::feed). A slice is ruled the moment its last missing byte
/// is accepted, with the verdict [`Blake3FileCheck`](super::Blake3FileCheck)
/// gives the same bytes. The full-file verdict is derived from the slice
/// digests, with no second pass over the bytes. The 16 KiB prefix digest is
/// not checked.
///
/// Memory is bounded: when what the check holds for slices not yet ruled
/// passes its limit, it gives up the open slice that holds the most, which
/// then stays unruled. A byte accepted twice gives up every slice it lies
/// in, a ruled one included. The check owns everything it needs and has no
/// lifetime parameter. It never fails and never panics on any input.
pub struct Blake3PositionalCheck {
    layout: Blake3FileLayout,
    digests: Vec<Digest>,
    full: Digest,
    memory_limit: usize,
    slices: Vec<SliceState>,
    /// Open slices by what they hold, for giving up the largest.
    open: BTreeSet<(usize, usize)>,
    held: usize,
    ruled: Vec<(usize, bool)>,
    overran: bool,
}

/// Outcome of [`Blake3PositionalCheck::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blake3PositionalVerdict {
    /// One verdict per described slice: `None` for a slice never completed
    /// or given up.
    pub slices: Vec<Option<bool>>,
    /// Whether the file matches the index's full-file digest, derived from
    /// the slice digests. `Some` only when every slice was ruled; `false`
    /// when bytes past the described length were fed.
    pub full_matches: Option<bool>,
    /// Bytes past the file's described length were fed.
    pub overran: bool,
}

impl Blake3Index {
    /// What file `id`'s slices are, for [`Blake3FileLayout::hash`]. `None`
    /// for a file outside the index.
    pub fn file_layout(&self, id: &FileId) -> Option<Blake3FileLayout> {
        let length = self.metadata.files.get(id)?.length;
        self.file_digests(id)?;
        Some(Blake3FileLayout::new(length, self.metadata.slice_size))
    }

    /// A check of file `id` against its slice and full-file digests from
    /// bytes fed in any order, or `None` for a file outside the index.
    /// `memory_limit` bounds what the check holds for slices not yet ruled.
    pub fn positional_check(
        &self,
        id: &FileId,
        memory_limit: usize,
    ) -> Option<Blake3PositionalCheck> {
        let layout = self.file_layout(id)?;
        let digests = self.file_digests(id)?.to_vec();
        let (full, _) = self.file_hashes(id)?;
        Some(Blake3PositionalCheck::new(
            layout,
            digests,
            full,
            memory_limit,
        ))
    }
}

impl Blake3PositionalCheck {
    fn new(
        layout: Blake3FileLayout,
        digests: Vec<Digest>,
        full: Digest,
        memory_limit: usize,
    ) -> Self {
        let mut slices = Vec::with_capacity(digests.len());
        slices.resize_with(digests.len(), || SliceState::Unseen);
        Self {
            layout,
            digests,
            full,
            memory_limit,
            slices,
            open: BTreeSet::new(),
            held: 0,
            ruled: Vec::new(),
            overran: false,
        }
    }

    /// A check of a file of `length` bytes against `digests` and `full`.
    #[cfg(test)]
    pub(super) fn for_digests(
        length: u64,
        slice_size: u64,
        digests: Vec<Digest>,
        full: Digest,
        memory_limit: usize,
    ) -> Self {
        Self::new(
            Blake3FileLayout::new(length, slice_size),
            digests,
            full,
            memory_limit,
        )
    }

    /// The layout to hash this file's bytes with.
    pub fn layout(&self) -> Blake3FileLayout {
        self.layout
    }

    /// Take bytes hashed by [`Blake3FileLayout::hash`]. Bytes hashed for
    /// another layout cannot be judged: every slice they touch is given up.
    pub fn accept(&mut self, fed: Blake3Fed) {
        self.overran |= fed.overran && fed.layout == self.layout;
        for (slice, piece) in fed.pieces {
            if slice >= self.slices.len() {
                continue;
            }
            if fed.layout != self.layout {
                self.give_up(slice);
                continue;
            }
            self.accept_piece(slice, piece);
        }
        while self.held > self.memory_limit {
            let Some(&(_, slice)) = self.open.last() else {
                break;
            };
            self.give_up(slice);
        }
    }

    /// Hash `bytes`, which lie at byte `offset` of the file, and take them:
    /// [`Blake3FileLayout::hash`] followed by [`Self::accept`].
    pub fn feed(&mut self, offset: u64, bytes: &[u8]) {
        let fed = self.layout.hash(offset, bytes);
        self.accept(fed);
    }

    fn accept_piece(&mut self, slice: usize, piece: Piece) {
        let state = &mut self.slices[slice];
        match state {
            SliceState::GivenUp => return,
            SliceState::Done(_) => {
                // Every byte of a ruled slice was accepted already.
                self.give_up(slice);
                return;
            }
            SliceState::Unseen => {
                let (base, len) = self.layout.slice_span(slice);
                let mut assembler = if self.layout.node {
                    Assembler::at(base)
                } else {
                    Assembler::new()
                };
                if piece.start() == base && piece.end() == base + len {
                    // The whole slice in one piece: rule it with nothing held.
                    assembler.push(&piece);
                    let digest = if self.layout.node {
                        assembler.finalize_non_root()
                    } else {
                        *assembler.finalize().as_bytes()
                    };
                    self.slices[slice] = SliceState::Done(digest);
                    self.ruled.push((slice, self.digests[slice] == digest));
                    return;
                }
                let open = OpenSlice {
                    assembler,
                    pending: BTreeMap::new(),
                    pending_bytes: 0,
                    end: base + len,
                    held: 0,
                };
                *state = SliceState::Open(Box::new(open));
            }
            SliceState::Open(_) => {}
        }
        let SliceState::Open(open) = &mut self.slices[slice] else {
            return;
        };
        if piece.end() > open.end || open.overlaps(&piece) {
            self.give_up(slice);
            return;
        }
        if piece.start() == open.assembler.offset() {
            open.assembler.push(&piece);
        } else {
            open.pending_bytes += piece.held_bytes();
            open.pending.insert(piece.start(), piece);
        }
        // Join every held piece that now follows on.
        while let Some(entry) = open.pending.first_entry() {
            if *entry.key() != open.assembler.offset() {
                break;
            }
            let next = entry.remove();
            open.pending_bytes -= next.held_bytes();
            open.assembler.push(&next);
        }
        let previous = open.held;
        if open.assembler.offset() == open.end {
            let digest = if self.layout.node {
                open.assembler.finalize_non_root()
            } else {
                *open.assembler.finalize().as_bytes()
            };
            self.open.remove(&(previous, slice));
            self.held -= previous;
            self.slices[slice] = SliceState::Done(digest);
            self.ruled.push((slice, self.digests[slice] == digest));
            return;
        }
        let now = open.held_now();
        open.held = now;
        self.open.remove(&(previous, slice));
        self.open.insert((now, slice));
        self.held = self.held - previous + now;
    }

    /// Give up slice `slice` for good and free what it holds.
    fn give_up(&mut self, slice: usize) {
        if let SliceState::Open(open) = &self.slices[slice] {
            self.open.remove(&(open.held, slice));
            self.held -= open.held;
        }
        self.slices[slice] = SliceState::GivenUp;
    }

    /// The verdict of slice `slice`: `None` while it is not ruled, and for
    /// good once it is given up.
    pub fn verdict(&self, slice: usize) -> Option<bool> {
        match self.slices.get(slice)? {
            SliceState::Done(digest) => Some(self.digests[slice] == *digest),
            _ => None,
        }
    }

    /// Append the slices ruled since the last call, with their verdicts, in
    /// the order they were ruled. A slice given up after it was ruled stays
    /// in what an earlier call returned; [`Self::verdict`] reports it
    /// unruled from then on.
    pub fn take_ruled(&mut self, out: &mut Vec<(usize, bool)>) {
        out.extend(
            self.ruled
                .drain(..)
                .filter(|&(slice, _)| matches!(self.slices[slice], SliceState::Done(_))),
        );
    }

    /// Bytes the check holds for slices not yet ruled.
    pub fn held_bytes(&self) -> usize {
        self.held
    }

    /// The verdicts once every byte has been fed.
    pub fn finish(self) -> Blake3PositionalVerdict {
        let mut computed = Vec::with_capacity(self.slices.len());
        let mut slices = Vec::with_capacity(self.slices.len());
        for (state, expected) in self.slices.iter().zip(&self.digests) {
            match state {
                SliceState::Done(digest) => {
                    computed.push(*digest);
                    slices.push(Some(digest == expected));
                }
                _ => slices.push(None),
            }
        }
        let full_matches = (computed.len() == self.digests.len()).then(|| {
            !self.overran
                && full_digest(self.layout.length, self.layout.slice_size, &computed) == self.full
        });
        Blake3PositionalVerdict {
            slices,
            full_matches,
            overran: self.overran,
        }
    }
}
