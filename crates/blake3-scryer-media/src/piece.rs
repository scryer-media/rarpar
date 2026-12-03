//! A message hashed in separate parts, each part on its own thread and in any
//! order, and assembled in order afterwards.

use blake3::hazmat::{
    ChainingValue, HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root,
};

const CHUNK: usize = 1024;

/// The contiguous bytes at a byte offset of a message, hashed apart from the
/// rest of it: the complete, aligned subtrees inside them hashed with
/// [`crate::subtree`], and the bytes of the chunks they share with their
/// neighbours kept for [`Assembler::push`] to join.
///
/// A part may start and end at any byte. The part that ends the message is
/// made with `last` set, so that its final chunk stays unhashed until
/// [`Assembler::finalize`] knows whether it is the root.
#[derive(Clone, Debug)]
pub struct Piece {
    start: u64,
    /// The bytes before the first chunk boundary at or after `start`.
    head: Vec<u8>,
    /// Complete subtrees after `head`, in order, with their length in chunks.
    values: Vec<(u64, ChainingValue)>,
    /// The bytes after the last subtree.
    tail: Vec<u8>,
}

impl Piece {
    /// Hash `bytes`, which sit at byte offset `start` of the message. Set
    /// `last` when they end the message.
    #[must_use]
    pub fn new(start: u64, bytes: &[u8], last: bool) -> Self {
        let into_chunk = (start % CHUNK as u64) as usize;
        let head_len = if into_chunk == 0 {
            0
        } else {
            (CHUNK - into_chunk).min(bytes.len())
        };
        let (head, mut rest) = bytes.split_at(head_len);
        let mut values = Vec::new();
        let mut chunk = (start + head_len as u64) / CHUNK as u64;
        // A part that ends the message keeps at least one byte back.
        let keep = usize::from(last);
        while rest.len() >= CHUNK + keep {
            let fits = ((rest.len() - keep) / CHUNK) as u64;
            let mut count = 1u64 << fits.ilog2();
            if chunk != 0 {
                count = count.min(1 << chunk.trailing_zeros());
            }
            let len = count as usize * CHUNK;
            values.push((count, crate::subtree(chunk * CHUNK as u64, &rest[..len])));
            chunk += count;
            rest = &rest[len..];
        }
        Self {
            start,
            head: head.to_vec(),
            values,
            tail: rest.to_vec(),
        }
    }

    /// The byte offset of the message the part starts at.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// The byte offset of the message just past the part.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.start
            + (self.head.len() + self.tail.len()) as u64
            + self.values.iter().map(|&(count, _)| count).sum::<u64>() * CHUNK as u64
    }
}

/// Joins the [`Piece`]s of a message, pushed in order from offset zero, into
/// its BLAKE3 hash: the same hash as the message hashed in one piece.
#[derive(Clone, Debug, Default)]
pub struct Assembler {
    /// Chunks consumed into `stack`.
    chunks: u64,
    /// One chaining value per set bit of `chunks`, largest first.
    stack: Vec<ChainingValue>,
    /// Bytes of the chunk after `chunks`, not yet hashed.
    carry: Vec<u8>,
}

impl Assembler {
    /// An empty message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The byte offset of the message the next piece must start at.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.chunks * CHUNK as u64 + self.carry.len() as u64
    }

    fn push_value(&mut self, value: ChainingValue, count: u64) {
        self.stack.push(value);
        self.chunks += count;
        while self.stack.len() > self.chunks.count_ones() as usize {
            let right = self.stack.pop().expect("right sibling");
            let left = self.stack.pop().expect("left sibling");
            self.stack
                .push(merge_subtrees_non_root(&left, &right, Mode::Hash));
        }
    }

    /// Add the next piece of the message.
    ///
    /// # Panics
    ///
    /// If the piece does not start where the bytes pushed so far end.
    pub fn push(&mut self, piece: &Piece) {
        assert_eq!(piece.start, self.offset(), "pieces pushed out of order");
        self.carry.extend_from_slice(&piece.head);
        let more = !piece.values.is_empty() || !piece.tail.is_empty();
        if self.carry.len() == CHUNK && more {
            let value = crate::subtree(self.chunks * CHUNK as u64, &self.carry);
            self.carry.clear();
            self.push_value(value, 1);
        }
        for &(count, value) in &piece.values {
            self.push_value(value, count);
        }
        if more {
            if !piece.values.is_empty() {
                debug_assert!(self.carry.is_empty());
            }
            self.carry.extend_from_slice(&piece.tail);
        }
    }

    /// The BLAKE3 hash of the message pushed.
    #[must_use]
    pub fn finalize(&self) -> blake3::Hash {
        let mut last = blake3::Hasher::new();
        if self.carry.is_empty() {
            let Some((&right, rest)) = self.stack.split_last() else {
                return blake3::hash(&[]);
            };
            let Some((first, middle)) = rest.split_first() else {
                // The whole message was one complete subtree, hashed as if a
                // longer message followed: a part that ends the message must
                // be made with `last`.
                panic!("the last piece was not made with `last`");
            };
            let mut value = right;
            for left in middle.iter().rev() {
                value = merge_subtrees_non_root(left, &value, Mode::Hash);
            }
            return merge_subtrees_root(first, &value, Mode::Hash);
        }
        last.set_input_offset(self.chunks * CHUNK as u64)
            .update(&self.carry);
        let Some((first, rest)) = self.stack.split_first() else {
            return last.finalize();
        };
        let mut value = last.finalize_non_root();
        for left in rest.iter().rev() {
            value = merge_subtrees_non_root(left, &value, Mode::Hash);
        }
        merge_subtrees_root(first, &value, Mode::Hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    fn assemble(bytes: &[u8], cuts: &[usize]) -> blake3::Hash {
        let mut assembler = Assembler::new();
        let mut at = 0;
        for &cut in cuts.iter().chain(std::iter::once(&bytes.len())) {
            let cut = cut.clamp(at, bytes.len());
            let piece = Piece::new(at as u64, &bytes[at..cut], cut == bytes.len());
            assert_eq!(piece.end(), cut as u64);
            assembler.push(&piece);
            at = cut;
        }
        assembler.finalize()
    }

    #[test]
    fn assembled_pieces_match_blake3_at_any_cuts() {
        let bytes = pattern(3 * 1024 * 1024 + 517);
        for len in [
            0usize,
            1,
            1023,
            1024,
            1025,
            2048,
            16 * 1024,
            65 * 1024 + 3,
            1 << 20,
            (1 << 20) + 1,
            3 << 20,
            bytes.len(),
        ] {
            let message = &bytes[..len];
            let expected = blake3::hash(message);
            let mut cut_sets: Vec<Vec<usize>> = vec![
                Vec::new(),
                vec![1],
                vec![1024],
                vec![1023, 1025],
                vec![100_000, 200_000, 716_800],
                (1..=3).map(|i| i << 20).collect(),
                (1..=4).map(|i| i * 716_800).collect(),
                (1..40).map(|i| i * 77_777).collect(),
            ];
            cut_sets.push(vec![len.saturating_sub(1)]);
            cut_sets.push(vec![len.saturating_sub(1024)]);
            for cuts in cut_sets {
                let cuts: Vec<usize> = cuts.into_iter().filter(|&cut| cut < len).collect();
                assert_eq!(
                    assemble(message, &cuts),
                    expected,
                    "len {len} cuts {cuts:?}"
                );
            }
        }
    }

    #[test]
    fn pieces_can_be_made_on_separate_threads() {
        let bytes = pattern(5 * (1 << 20) + 300);
        let pieces: Vec<Piece> = std::thread::scope(|scope| {
            let handles: Vec<_> = bytes
                .chunks(1 << 20)
                .enumerate()
                .map(|(index, part)| {
                    let start = index * (1 << 20);
                    let last = start + part.len() == bytes.len();
                    scope.spawn(move || Piece::new(start as u64, part, last))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut assembler = Assembler::new();
        for piece in &pieces {
            assembler.push(piece);
        }
        assert_eq!(assembler.finalize(), blake3::hash(&bytes));
    }
}
