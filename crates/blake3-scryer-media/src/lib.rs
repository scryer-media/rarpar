//! **Internal crate.** It is part of the scryer-media archive crates
//! (`par2-rs`, `par3-rs`) and is published only so they can depend on it. Its
//! API carries no stability promise and outside use is not supported; use the
//! [`blake3`] crate.
//!
//! BLAKE3 over a whole buffer ([`hash`]), as a subtree of a longer message
//! ([`subtree`]), over a stream of pieces ([`Hasher`]), and in parts hashed
//! apart, on any thread, and joined in order afterwards ([`Piece`],
//! [`Assembler`]), built on the [`blake3`] crate's public API.
//!
//! On little-endian AArch64 this runs its own NEON kernel, which compresses
//! several interleaved four-lane states at a time: four (sixteen chunks) on
//! Apple targets and two (eight chunks) elsewhere, each family's fastest
//! shape. One four-lane state is a chain of dependent vector operations, so
//! a core with several vector units spends most of them idle on it;
//! independent states side by side fill those units. The `blake3` crate's
//! NEON kernel hashes four chunks at a time. On non-Apple targets a CPU with
//! SVE2 runs the same kernel built for SVE2, where each xor and rotate by
//! 12, 8 or 7 is one `XAR` instruction. Parent nodes go through the
//! same kernel, and the few left at the top of the tree and any chunk that is
//! not whole go to the `blake3` crate. Inputs shorter than sixteen chunks
//! (16 KiB) go to the `blake3` crate whole. On little-endian ARMv7 (ARM or
//! Thumb-2) whose CPU reports NEON, a four-lane NEON kernel in assembly takes
//! the same place, one state at a time, with the same split; without NEON it
//! calls the `blake3` crate. Every other target calls the `blake3` crate for
//! everything.
//!
//! The output is BLAKE3. The tests compare every entry point with the
//! `blake3` crate at every length to two chunks and around each batch, tree
//! and `update_rayon` boundary, on each kernel build the CPU has, and with
//! the official BLAKE3 test vectors; the `slow-tests` feature widens the
//! sweep to every length to 24 chunks and boundaries to 4 MiB. A
//! differential fuzz target lives in `fuzz/`.
//!
//! ```
//! let data = vec![7u8; 1 << 20];
//! assert_eq!(blake3_scryer_media::hash(&data), blake3::hash(&data));
//!
//! let mut hasher = blake3_scryer_media::Hasher::new();
//! for piece in data.chunks(100_000) {
//!     hasher.update(piece);
//! }
//! assert_eq!(hasher.finalize(), blake3::hash(&data));
//! ```

use blake3::hazmat::{ChainingValue, HasherExt};

mod piece;
pub use piece::{Assembler, Piece};

/// BLAKE3 of `bytes` as one message.
#[must_use]
pub fn hash(bytes: &[u8]) -> blake3::Hash {
    #[cfg(blake3_sm_kernel)]
    if bytes.len() >= neon::MIN_BYTES && neon::available() {
        return blake3::Hash::from_bytes(neon::tree(bytes, 0, true));
    }
    blake3::hash(bytes)
}

/// The chaining value of `bytes` as the subtree at byte offset `start` of a
/// longer message. The same conditions as
/// [`HasherExt::set_input_offset`] apply.
#[must_use]
pub fn subtree(start: u64, bytes: &[u8]) -> ChainingValue {
    #[cfg(blake3_sm_kernel)]
    if bytes.len() >= neon::MIN_BYTES && neon::available() {
        return neon::tree(bytes, start, false);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.set_input_offset(start).update(bytes);
    hasher.finalize_non_root()
}

/// BLAKE3 fed a piece at a time, as one message or as the subtree at a byte
/// offset of a longer one.
///
/// On little-endian AArch64 and ARMv7 it cuts the input into the complete
/// subtrees of the BLAKE3 tree, hashes each with [`subtree`], and merges their
/// chaining values, so input that arrives in large pieces runs on the wide
/// kernel.
/// Every other target wraps the `blake3` crate's hasher.
#[derive(Clone)]
pub struct Hasher {
    #[cfg(blake3_sm_kernel)]
    tree: stream::Tree,
    #[cfg(not(blake3_sm_kernel))]
    hasher: blake3::Hasher,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    /// A hasher for a whole message.
    #[must_use]
    pub fn new() -> Self {
        Self::with_input_offset(0)
    }

    /// A hasher for the subtree at byte offset `start` of a longer message.
    /// The same conditions as [`HasherExt::set_input_offset`] apply.
    #[must_use]
    pub fn with_input_offset(start: u64) -> Self {
        #[cfg(blake3_sm_kernel)]
        {
            Self {
                tree: stream::Tree::new(start),
            }
        }
        #[cfg(not(blake3_sm_kernel))]
        {
            let mut hasher = blake3::Hasher::new();
            hasher.set_input_offset(start);
            Self { hasher }
        }
    }

    /// Feed more bytes.
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        #[cfg(blake3_sm_kernel)]
        self.tree.update(bytes);
        #[cfg(not(blake3_sm_kernel))]
        self.hasher.update(bytes);
        self
    }

    /// Feed more bytes, hashing them on the current Rayon pool.
    ///
    /// On little-endian AArch64 and ARMv7 the bytes are cut into complete subtrees no
    /// larger than an even share of them per pool thread
    /// ([`rayon::current_num_threads`], and at least 64 KiB each). The
    /// subtrees are hashed side by side with [`subtree`], and their chaining
    /// values are merged in order. Every other target calls the `blake3`
    /// crate's `update_rayon`. The result is the one [`Self::update`] gives.
    ///
    /// Called outside a pool, this runs on Rayon's global pool.
    pub fn update_rayon(&mut self, bytes: &[u8]) -> &mut Self {
        #[cfg(blake3_sm_kernel)]
        self.tree.update_rayon(bytes);
        #[cfg(not(blake3_sm_kernel))]
        self.hasher.update_rayon(bytes);
        self
    }

    /// The BLAKE3 hash of the bytes fed, as a whole message.
    #[must_use]
    pub fn finalize(&self) -> blake3::Hash {
        #[cfg(blake3_sm_kernel)]
        {
            blake3::Hash::from_bytes(self.tree.finalize(true))
        }
        #[cfg(not(blake3_sm_kernel))]
        {
            self.hasher.finalize()
        }
    }

    /// The chaining value of the bytes fed, as a subtree of a longer message.
    #[must_use]
    pub fn finalize_non_root(&self) -> ChainingValue {
        #[cfg(blake3_sm_kernel)]
        {
            self.tree.finalize(false)
        }
        #[cfg(not(blake3_sm_kernel))]
        {
            self.hasher.finalize_non_root()
        }
    }
}

impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hasher").finish_non_exhaustive()
    }
}

#[cfg(blake3_sm_kernel)]
mod stream {
    use blake3::hazmat::{HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root};

    use super::ChainingValue as Digest;

    const CHUNK: usize = 1024;

    /// The incremental BLAKE3 tree. `stack` holds the chaining values of the
    /// complete subtrees consumed so far, one per set bit of `chunks`, largest
    /// first. `tail` holds the last bytes fed, one to [`CHUNK`] of them once
    /// anything has been fed: the final chunk is only known at `finalize`.
    #[derive(Clone)]
    pub(super) struct Tree {
        start: u64,
        chunks: u64,
        stack: Vec<Digest>,
        tail: Vec<u8>,
    }

    impl Tree {
        pub(super) fn new(start: u64) -> Self {
            Self {
                start,
                chunks: 0,
                stack: Vec::new(),
                tail: Vec::with_capacity(CHUNK),
            }
        }

        fn offset(&self) -> u64 {
            self.start + self.chunks * CHUNK as u64
        }

        /// Add the chaining value of the next `count` chunks, a complete
        /// subtree, and merge every pair of finished siblings.
        fn push(&mut self, value: Digest, count: u64) {
            self.stack.push(value);
            self.chunks += count;
            while self.stack.len() > self.chunks.count_ones() as usize {
                let right = self.stack.pop().unwrap();
                let left = self.stack.pop().unwrap();
                self.stack
                    .push(merge_subtrees_non_root(&left, &right, Mode::Hash));
            }
        }

        /// Complete a held partial chunk from the front of `bytes`. Returns
        /// what is left, or `None` when `bytes` fit in the held chunk.
        fn top_up<'a>(&mut self, bytes: &'a [u8]) -> Option<&'a [u8]> {
            if self.tail.is_empty() {
                return Some(bytes);
            }
            if self.tail.len() + bytes.len() <= CHUNK {
                self.tail.extend_from_slice(bytes);
                return None;
            }
            let take = CHUNK - self.tail.len();
            self.tail.extend_from_slice(&bytes[..take]);
            let value = super::subtree(self.offset(), &self.tail);
            self.tail.clear();
            self.push(value, 1);
            Some(&bytes[take..])
        }

        /// The next complete subtree, in chunks, that `len` bytes following
        /// `chunks` chunks can start with, at most `cap` chunks. It keeps at
        /// least one byte back, and the largest subtree that may follow
        /// `chunks` chunks is as long as their lowest set bit.
        fn next_subtree(chunks: u64, len: usize, cap: u64) -> Option<u64> {
            if len <= CHUNK {
                return None;
            }
            let fits = ((len - 1) / CHUNK) as u64;
            let mut count = (1u64 << fits.ilog2()).min(cap);
            if chunks != 0 {
                count = count.min(1 << chunks.trailing_zeros());
            }
            Some(count)
        }

        pub(super) fn update(&mut self, bytes: &[u8]) {
            let Some(mut bytes) = self.top_up(bytes) else {
                return;
            };
            while let Some(count) = Self::next_subtree(self.chunks, bytes.len(), u64::MAX) {
                let len = count as usize * CHUNK;
                let value = super::subtree(self.offset(), &bytes[..len]);
                self.push(value, count);
                bytes = &bytes[len..];
            }
            self.tail.extend_from_slice(bytes);
        }

        /// [`Self::update`] with the subtrees capped at an even share per
        /// pool thread and hashed side by side on the current Rayon pool.
        pub(super) fn update_rayon(&mut self, bytes: &[u8]) {
            use rayon::prelude::*;
            /// Smallest subtree worth handing to a worker.
            const MIN_CHUNKS: u64 = 64;
            let Some(bytes) = self.top_up(bytes) else {
                return;
            };
            let share = (bytes.len() / CHUNK) as u64 / rayon::current_num_threads().max(1) as u64;
            let cap = 1u64 << share.max(MIN_CHUNKS).ilog2();
            let mut tiles = Vec::new();
            let (mut chunks, mut at) = (self.chunks, 0usize);
            while let Some(count) = Self::next_subtree(chunks, bytes.len() - at, cap) {
                tiles.push((at, count));
                at += count as usize * CHUNK;
                chunks += count;
            }
            let base = self.offset();
            let values: Vec<Digest> = tiles
                .par_iter()
                .map(|&(start, count)| {
                    super::subtree(
                        base + start as u64,
                        &bytes[start..start + count as usize * CHUNK],
                    )
                })
                .collect();
            for (value, &(_, count)) in values.into_iter().zip(&tiles) {
                self.push(value, count);
            }
            self.tail.extend_from_slice(&bytes[at..]);
        }

        pub(super) fn finalize(&self, root: bool) -> Digest {
            let mut last = blake3::Hasher::new();
            last.set_input_offset(self.offset()).update(&self.tail);
            let Some((first, rest)) = self.stack.split_first() else {
                return if root {
                    *last.finalize().as_bytes()
                } else {
                    last.finalize_non_root()
                };
            };
            let mut value = last.finalize_non_root();
            for left in rest.iter().rev() {
                value = merge_subtrees_non_root(left, &value, Mode::Hash);
            }
            if root {
                *merge_subtrees_root(first, &value, Mode::Hash).as_bytes()
            } else {
                merge_subtrees_non_root(first, &value, Mode::Hash)
            }
        }
    }
}

#[cfg(blake3_sm_kernel)]
mod neon {
    #[cfg(target_arch = "aarch64")]
    use core::arch::aarch64::*;
    use std::cell::RefCell;

    use blake3::hazmat::{HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root};

    use super::ChainingValue as Digest;

    const CHUNK: usize = 1024;
    const CV: usize = 32;
    /// Shorter inputs go to the `blake3` crate: at least one batch of
    /// sixteen chunks must exist for the kernel to pay.
    pub(super) const MIN_BYTES: usize = 16 * CHUNK;

    const CHUNK_START: u32 = 1;
    const CHUNK_END: u32 = 2;
    const PARENT: u32 = 4;

    #[cfg(target_arch = "aarch64")]
    const IV: [u32; 8] = [
        0x6A09_E667,
        0xBB67_AE85,
        0x3C6E_F372,
        0xA54F_F53A,
        0x510E_527F,
        0x9B05_688C,
        0x1F83_D9AB,
        0x5BE0_CD19,
    ];

    #[cfg(target_arch = "aarch64")]
    const SCHEDULE: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];

    #[cfg(target_arch = "aarch64")]
    static ROT8: [u8; 16] = [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12];

    thread_local! {
        /// Chaining values of the tree level being reduced.
        static LEVEL: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// One state word of `W` interleaved four-lane states.
    #[cfg(target_arch = "aarch64")]
    #[derive(Clone, Copy)]
    struct Word<const W: usize>([uint32x4_t; W]);

    #[cfg(target_arch = "aarch64")]
    impl<const W: usize> Word<W> {
        #[inline(always)]
        fn splat(value: u32) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline.
            Self([unsafe { vdupq_n_u32(value) }; W])
        }

        #[inline(always)]
        fn map(self, f: impl Fn(uint32x4_t) -> uint32x4_t) -> Self {
            let mut out = self;
            for lane in &mut out.0 {
                *lane = f(*lane);
            }
            out
        }

        #[inline(always)]
        fn zip(self, other: Self, f: impl Fn(uint32x4_t, uint32x4_t) -> uint32x4_t) -> Self {
            let mut out = self;
            for (lane, other) in out.0.iter_mut().zip(other.0) {
                *lane = f(*lane, other);
            }
            out
        }

        #[inline(always)]
        fn add(self, other: Self) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.zip(other, |a, b| unsafe { vaddq_u32(a, b) })
        }

        #[inline(always)]
        fn xor(self, other: Self) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.zip(other, |a, b| unsafe { veorq_u32(a, b) })
        }

        #[inline(always)]
        fn rot16(self) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.map(|x| unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x))) })
        }

        #[inline(always)]
        fn rot12(self) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.map(|x| unsafe { vsriq_n_u32::<12>(vshlq_n_u32::<20>(x), x) })
        }

        #[inline(always)]
        fn rot8(self, table: uint8x16_t) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.map(|x| unsafe {
                vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), table))
            })
        }

        #[inline(always)]
        fn rot7(self) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.map(|x| unsafe { vsriq_n_u32::<7>(vshlq_n_u32::<25>(x), x) })
        }

        /// `self ^ other` rotated right by `R`, with `L` = `32 - R`. Written
        /// as two shifts, which code built with SVE2 compiles to one `XAR`
        /// (and the rotation by 16 to `EOR` and `REV32`).
        #[inline(always)]
        fn xar<const L: i32, const R: i32>(self, other: Self) -> Self {
            // SAFETY: NEON is part of the AArch64 baseline, and the intrinsic
            // only computes on vector values.
            self.xor(other)
                .map(|x| unsafe { vorrq_u32(vshlq_n_u32::<L>(x), vshrq_n_u32::<R>(x)) })
        }
    }

    /// The quarter-round, with the rotations in the shift form for `XAR`
    /// when `XAR` is set.
    ///
    /// Inlined only when debug assertions are off. An unoptimised build
    /// still inlines `inline(always)` and gives every temporary of every
    /// inlined call its own stack slot, which put all 56 quarter-rounds of a
    /// compression in one frame of hundreds of KiB and overflowed pool
    /// threads' stacks; out of line, each call's temporaries live only in
    /// its own small frame. Builds without debug assertions, release among
    /// them, inline it and produce the same code as before.
    #[cfg(target_arch = "aarch64")]
    #[cfg_attr(debug_assertions, inline(never))]
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[allow(clippy::too_many_arguments, clippy::many_single_char_names)]
    fn g<const W: usize, const XAR: bool>(
        v: &mut [Word<W>; 16],
        a: usize,
        b: usize,
        c: usize,
        d: usize,
        x: Word<W>,
        y: Word<W>,
        rot8: uint8x16_t,
    ) {
        v[a] = v[a].add(x).add(v[b]);
        v[d] = if XAR {
            v[d].xar::<16, 16>(v[a])
        } else {
            v[d].xor(v[a]).rot16()
        };
        v[c] = v[c].add(v[d]);
        v[b] = if XAR {
            v[b].xar::<20, 12>(v[c])
        } else {
            v[b].xor(v[c]).rot12()
        };
        v[a] = v[a].add(y).add(v[b]);
        v[d] = if XAR {
            v[d].xar::<24, 8>(v[a])
        } else {
            v[d].xor(v[a]).rot8(rot8)
        };
        v[c] = v[c].add(v[d]);
        v[b] = if XAR {
            v[b].xar::<25, 7>(v[c])
        } else {
            v[b].xor(v[c]).rot7()
        };
    }

    /// Rows `r` of four lanes turned into four vectors of one word each, or
    /// back.
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    fn transpose(r: [uint32x4_t; 4]) -> [uint32x4_t; 4] {
        // SAFETY: NEON is part of the AArch64 baseline.
        unsafe {
            let ab0 = vreinterpretq_u64_u32(vtrn1q_u32(r[0], r[1]));
            let ab1 = vreinterpretq_u64_u32(vtrn2q_u32(r[0], r[1]));
            let cd0 = vreinterpretq_u64_u32(vtrn1q_u32(r[2], r[3]));
            let cd1 = vreinterpretq_u64_u32(vtrn2q_u32(r[2], r[3]));
            [
                vreinterpretq_u32_u64(vtrn1q_u64(ab0, cd0)),
                vreinterpretq_u32_u64(vtrn1q_u64(ab1, cd1)),
                vreinterpretq_u32_u64(vtrn2q_u64(ab0, cd0)),
                vreinterpretq_u32_u64(vtrn2q_u64(ab1, cd1)),
            ]
        }
    }

    /// Hash `4 * W` inputs of `blocks` 64-byte blocks each, laid end to end
    /// at `input`, from the BLAKE3 initial value, and write their chaining
    /// values end to end at `out`.
    ///
    /// Input `i` is compressed with counter `counter + i` when `count` is
    /// set, and with `counter` otherwise. Every block carries `flags`, the
    /// first also `first` and the last also `last`.
    ///
    /// # Safety
    ///
    /// `input` is readable for `4 * W * blocks * 64` bytes and `out` is
    /// writable for `4 * W * 32` bytes. The ranges may overlap: every input
    /// byte of a single-block call is read before any output byte is written.
    /// A call with more than one block must not overlap them.
    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn hash_many<const W: usize>(
        input: *const u8,
        blocks: usize,
        counter: u64,
        count: bool,
        flags: u32,
        first: u32,
        last: u32,
        out: *mut u8,
    ) {
        // SAFETY: the caller's contract.
        unsafe { compress::<W, false>(input, blocks, counter, count, flags, first, last, out) }
    }

    /// [`hash_many`] built for SVE2.
    ///
    /// # Safety
    ///
    /// As [`hash_many`], on a CPU with SVE2.
    #[cfg(all(target_arch = "aarch64", not(target_vendor = "apple")))]
    #[inline(never)]
    #[target_feature(enable = "sve2")]
    #[allow(clippy::too_many_arguments)]
    unsafe fn hash_many_sve2<const W: usize>(
        input: *const u8,
        blocks: usize,
        counter: u64,
        count: bool,
        flags: u32,
        first: u32,
        last: u32,
        out: *mut u8,
    ) {
        // SAFETY: the caller's contract.
        unsafe { compress::<W, true>(input, blocks, counter, count, flags, first, last, out) }
    }

    /// The body of [`hash_many`] and [`hash_many_sve2`], with the rotations
    /// in the shift form for `XAR` when `XAR` is set.
    ///
    /// # Safety
    ///
    /// As [`hash_many`]. `XAR` changes only the instruction selection, so it
    /// needs no CPU feature of its own: the SVE2 encoding comes from the
    /// caller's `target_feature`.
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn compress<const W: usize, const XAR: bool>(
        input: *const u8,
        blocks: usize,
        counter: u64,
        count: bool,
        flags: u32,
        first: u32,
        last: u32,
        out: *mut u8,
    ) {
        // SAFETY: NEON is part of the AArch64 baseline; the pointer ranges
        // are the caller's contract.
        unsafe {
            let rot8 = vld1q_u8(ROT8.as_ptr());
            let iv: [Word<W>; 4] = core::array::from_fn(|i| Word::splat(IV[i]));
            let mut cv: [Word<W>; 8] = core::array::from_fn(|i| Word::splat(IV[i]));
            let mut low = Word::<W>::splat(counter as u32);
            let mut high = Word::<W>::splat((counter >> 32) as u32);
            if count {
                for state in 0..W {
                    let each: [u64; 4] =
                        core::array::from_fn(|lane| counter + (state * 4 + lane) as u64);
                    let lows = each.map(|value| value as u32);
                    let highs = each.map(|value| (value >> 32) as u32);
                    low.0[state] = vld1q_u32(lows.as_ptr());
                    high.0[state] = vld1q_u32(highs.as_ptr());
                }
            }
            let block_len = Word::<W>::splat(64);
            let stride = blocks * 64;
            for block in 0..blocks {
                let mut m = [Word::<W>::splat(0); 16];
                // `state` also places the load, so an iterator does not fit.
                #[allow(clippy::needless_range_loop)]
                for state in 0..W {
                    for quad in 0..4 {
                        let rows: [uint32x4_t; 4] = core::array::from_fn(|lane| {
                            let at = (state * 4 + lane) * stride + block * 64 + quad * 16;
                            vld1q_u32(input.add(at).cast())
                        });
                        let words = transpose(rows);
                        for (word, vector) in words.into_iter().enumerate() {
                            m[quad * 4 + word].0[state] = vector;
                        }
                    }
                }
                let mut block_flags = flags;
                if block == 0 {
                    block_flags |= first;
                }
                if block + 1 == blocks {
                    block_flags |= last;
                }
                let mut v = [
                    cv[0],
                    cv[1],
                    cv[2],
                    cv[3],
                    cv[4],
                    cv[5],
                    cv[6],
                    cv[7],
                    iv[0],
                    iv[1],
                    iv[2],
                    iv[3],
                    low,
                    high,
                    block_len,
                    Word::splat(block_flags),
                ];
                macro_rules! round {
                    ($s:expr) => {
                        g::<W, XAR>(&mut v, 0, 4, 8, 12, m[$s[0]], m[$s[1]], rot8);
                        g::<W, XAR>(&mut v, 1, 5, 9, 13, m[$s[2]], m[$s[3]], rot8);
                        g::<W, XAR>(&mut v, 2, 6, 10, 14, m[$s[4]], m[$s[5]], rot8);
                        g::<W, XAR>(&mut v, 3, 7, 11, 15, m[$s[6]], m[$s[7]], rot8);
                        g::<W, XAR>(&mut v, 0, 5, 10, 15, m[$s[8]], m[$s[9]], rot8);
                        g::<W, XAR>(&mut v, 1, 6, 11, 12, m[$s[10]], m[$s[11]], rot8);
                        g::<W, XAR>(&mut v, 2, 7, 8, 13, m[$s[12]], m[$s[13]], rot8);
                        g::<W, XAR>(&mut v, 3, 4, 9, 14, m[$s[14]], m[$s[15]], rot8);
                    };
                }
                // The two shapes are tuned apart. Apple cores are fastest
                // with one round body looped over the schedule; Neoverse
                // cores, with NEON or SVE2, are fastest with seven bodies
                // whose message words are constants.
                #[cfg(target_vendor = "apple")]
                for s in &SCHEDULE {
                    round!(s);
                }
                #[cfg(not(target_vendor = "apple"))]
                {
                    macro_rules! rounds {
                        ($($number:literal)*) => {$({
                            const S: [usize; 16] = SCHEDULE[$number];
                            round!(S);
                        })*};
                    }
                    rounds!(0 1 2 3 4 5 6);
                }
                for i in 0..8 {
                    cv[i] = v[i].xor(v[i + 8]);
                }
            }
            for state in 0..W {
                let head = transpose(core::array::from_fn(|i| cv[i].0[state]));
                let tail = transpose(core::array::from_fn(|i| cv[4 + i].0[state]));
                for lane in 0..4 {
                    let at = out.add((state * 4 + lane) * CV);
                    vst1q_u32(at.cast(), head[lane]);
                    vst1q_u32(at.add(16).cast(), tail[lane]);
                }
            }
        }
    }

    /// Whether the kernel runs its SVE2 build: on non-Apple targets, when the
    /// CPU has SVE2.
    #[cfg(target_arch = "aarch64")]
    fn sve2() -> bool {
        #[cfg(test)]
        if NEON_ONLY.get() {
            return false;
        }
        #[cfg(not(target_vendor = "apple"))]
        return std::arch::is_aarch64_feature_detected!("sve2");
        #[cfg(target_vendor = "apple")]
        false
    }

    #[cfg(all(test, target_arch = "aarch64"))]
    thread_local! {
        /// Keeps this thread on the NEON build, so the tests reach both.
        pub(super) static NEON_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Calls of the SVE2 build on this thread.
        pub(super) static SVE2_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Run `hash_many`, or its SVE2 build with `sve2`, over `count` inputs
    /// in batches of sixteen (Apple targets only), eight and four, and
    /// return how many were hashed; fewer than four are left.
    ///
    /// # Safety
    ///
    /// As [`hash_many`], for `count` inputs and outputs; `sve2` only where
    /// [`sve2`] says so.
    #[cfg(target_arch = "aarch64")]
    #[allow(clippy::too_many_arguments)]
    unsafe fn batches(
        sve2: bool,
        input: *const u8,
        blocks: usize,
        count: usize,
        counter: Option<u64>,
        flags: u32,
        first: u32,
        last: u32,
        out: *mut u8,
    ) -> usize {
        let stride = blocks * 64;
        let mut done = 0;
        #[cfg(target_vendor = "apple")]
        let _ = sve2;
        // SAFETY: each call stays inside the caller's `count` inputs and
        // outputs, and the SVE2 build runs only where the CPU has SVE2.
        unsafe {
            macro_rules! run {
                ($width:literal) => {
                    while count - done >= 4 * $width {
                        let args = (
                            input.add(done * stride),
                            blocks,
                            counter.map_or(0, |base| base + done as u64),
                            counter.is_some(),
                            flags,
                            first,
                            last,
                            out.add(done * CV),
                        );
                        #[cfg(not(target_vendor = "apple"))]
                        if sve2 {
                            #[cfg(test)]
                            SVE2_CALLS.set(SVE2_CALLS.get() + 1);
                            hash_many_sve2::<$width>(
                                args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7,
                            );
                            done += 4 * $width;
                            continue;
                        }
                        hash_many::<$width>(
                            args.0, args.1, args.2, args.3, args.4, args.5, args.6, args.7,
                        );
                        done += 4 * $width;
                    }
                };
            }
            // Apple cores have the vector units to keep four states
            // moving and shrug off the spills; Neoverse cores lose to them.
            #[cfg(target_vendor = "apple")]
            run!(4);
            run!(2);
            run!(1);
        }
        done
    }

    /// Whether the kernel can run: always on AArch64.
    #[cfg(target_arch = "aarch64")]
    pub(super) fn available() -> bool {
        true
    }

    /// Whether the kernel can run: when the CPU reports NEON (`AT_HWCAP`
    /// bit 12, read once). `RARPAR_ARM_NEON=0` pins the `blake3` crate on a
    /// NEON core, as do other operating systems.
    #[cfg(target_arch = "arm")]
    pub(super) fn available() -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            static NEON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            *NEON.get_or_init(|| {
                if std::env::var_os("RARPAR_ARM_NEON").is_some_and(|v| v == "0") {
                    return false;
                }
                unsafe extern "C" {
                    fn getauxval(kind: core::ffi::c_ulong) -> core::ffi::c_ulong;
                }
                const AT_HWCAP: core::ffi::c_ulong = 16;
                const HWCAP_NEON: core::ffi::c_ulong = 1 << 12;
                // SAFETY: `getauxval` only reads the auxiliary vector.
                unsafe { getauxval(AT_HWCAP) & HWCAP_NEON != 0 }
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        false
    }

    /// There is no SVE2 on 32-bit ARM.
    #[cfg(target_arch = "arm")]
    fn sve2() -> bool {
        false
    }

    /// Calls of [`hash_many_arm`], so the tests can tell the assembly ran.
    #[cfg(all(test, target_arch = "arm"))]
    pub(super) static ARM_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// `hash_many` with one four-lane state, for ARMv7 NEON: four inputs of
    /// `blocks` 64-byte blocks, as [`batches`] describes them, in one
    /// assembly loop. The message is read into the frame before the rounds
    /// of each block, and the chaining values are written after the last.
    ///
    /// # Safety
    ///
    /// `blocks` is nonzero; `input` is readable for `4 * blocks * 64` bytes
    /// and `out` writable for 128 bytes. They may overlap only when `blocks`
    /// is one. The CPU has NEON.
    #[cfg(target_arch = "arm")]
    #[unsafe(naked)]
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe extern "C" fn hash_many_arm(
        _input: *const u8,
        _blocks: usize,
        _counter: u64,
        _count: bool,
        _flags: u32,
        _first: u32,
        _last: u32,
        _out: *mut u8,
    ) {
        core::arch::naked_asm!(include_str!("blake3_arm.inc"), fpu_restore!())
    }

    /// The target's own `.fpu`, restored after the kernel selects NEON.
    #[cfg(all(target_arch = "arm", blake3_sm_neon_target))]
    macro_rules! fpu_restore {
        () => {
            ".fpu neon"
        };
    }
    #[cfg(all(target_arch = "arm", not(blake3_sm_neon_target)))]
    macro_rules! fpu_restore {
        () => {
            ".fpu vfpv3-d16"
        };
    }
    #[cfg(target_arch = "arm")]
    use fpu_restore;

    /// [`hash_many_arm`] over `count` inputs, four at a time, returning how
    /// many were hashed; fewer than four are left. `sve2` is always false
    /// here.
    ///
    /// # Safety
    ///
    /// As [`hash_many_arm`], for `count` inputs and outputs, on a CPU with
    /// NEON.
    #[cfg(target_arch = "arm")]
    #[allow(clippy::too_many_arguments)]
    unsafe fn batches(
        sve2: bool,
        input: *const u8,
        blocks: usize,
        count: usize,
        counter: Option<u64>,
        flags: u32,
        first: u32,
        last: u32,
        out: *mut u8,
    ) -> usize {
        let _ = sve2;
        let stride = blocks * 64;
        let mut done = 0;
        while count - done >= 4 {
            #[cfg(test)]
            ARM_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // SAFETY: the call stays inside the caller's `count` inputs and
            // outputs; `blocks` is nonzero in every caller.
            unsafe {
                hash_many_arm(
                    input.add(done * stride),
                    blocks,
                    counter.map_or(0, |base| base + done as u64),
                    counter.is_some(),
                    flags,
                    first,
                    last,
                    out.add(done * CV),
                );
            }
            done += 4;
        }
        done
    }

    /// Calls of [`tree`], so the tests can tell the kernel ran.
    #[cfg(test)]
    pub(super) static CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    fn digest(level: &[u8], index: usize) -> Digest {
        level[index * CV..(index + 1) * CV].try_into().unwrap()
    }

    /// BLAKE3 of `bytes` at byte offset `start` of its message: the root hash
    /// with `root`, the subtree's chaining value without. `bytes` holds at
    /// least two chunks.
    pub(super) fn tree(bytes: &[u8], start: u64, root: bool) -> Digest {
        #[cfg(test)]
        CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        debug_assert!(bytes.len() >= MIN_BYTES);
        debug_assert!(start.is_multiple_of(CHUNK as u64));
        let whole = bytes.len() / CHUNK;
        let mut nodes = bytes.len().div_ceil(CHUNK);
        let first_chunk = start / CHUNK as u64;
        let sve2 = sve2();
        LEVEL.with_borrow_mut(|level| {
            level.clear();
            level.resize(nodes * CV, 0);
            // SAFETY: `bytes` holds `whole` chunks and `level` a chaining
            // value for each; chunk input and `level` do not overlap.
            let hashed = unsafe {
                batches(
                    sve2,
                    bytes.as_ptr(),
                    CHUNK / 64,
                    whole,
                    Some(first_chunk),
                    0,
                    CHUNK_START,
                    CHUNK_END,
                    level.as_mut_ptr(),
                )
            };
            for (index, chunk) in bytes.chunks(CHUNK).enumerate().skip(hashed) {
                let mut hasher = blake3::Hasher::new();
                hasher
                    .set_input_offset(start + (index * CHUNK) as u64)
                    .update(chunk);
                level[index * CV..(index + 1) * CV].copy_from_slice(&hasher.finalize_non_root());
            }
            // Pair neighbours level by level; an odd node out moves up as it
            // is. That is BLAKE3's left-full tree.
            while nodes > 2 {
                let pairs = nodes / 2;
                // SAFETY: `level` holds `2 * pairs` chaining values, read as
                // `pairs` 64-byte blocks, and the `pairs` results are written
                // from its start. A batch writes behind what later batches
                // read and reads all of its own input first.
                let merged = unsafe {
                    batches(
                        sve2,
                        level.as_ptr(),
                        1,
                        pairs,
                        None,
                        PARENT,
                        0,
                        0,
                        level.as_mut_ptr(),
                    )
                };
                for pair in merged..pairs {
                    let parent = merge_subtrees_non_root(
                        &digest(level, 2 * pair),
                        &digest(level, 2 * pair + 1),
                        Mode::Hash,
                    );
                    level[pair * CV..(pair + 1) * CV].copy_from_slice(&parent);
                }
                if nodes % 2 == 1 {
                    level.copy_within((nodes - 1) * CV..nodes * CV, pairs * CV);
                }
                nodes = pairs + nodes % 2;
            }
            let (left, right) = (digest(level, 0), digest(level, 1));
            if root {
                *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
            } else {
                merge_subtrees_non_root(&left, &right, Mode::Hash)
            }
        })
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

    #[test]
    fn hash_matches_blake3_at_every_tree_shape() {
        let bytes = pattern(300 * 1024 + 7);
        let mut lengths: Vec<usize> = (0..=70).map(|chunks| chunks * 1024).collect();
        for chunks in [
            15usize, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 300,
        ] {
            for delta in [-1isize, 0, 1, 63, 64, 65, 513] {
                lengths.push((chunks * 1024).saturating_add_signed(delta));
            }
        }
        lengths.extend([0, 1, 1023, 1025, 16383, 16385, 716_800 / 4, bytes.len()]);
        for len in lengths {
            let len = len.min(bytes.len());
            assert_eq!(
                hash(&bytes[..len]),
                blake3::hash(&bytes[..len]),
                "length {len}"
            );
        }
    }

    #[test]
    fn hash_matches_blake3_at_the_headline_slice_size() {
        let bytes = pattern(716_800);
        assert_eq!(hash(&bytes), blake3::hash(&bytes));
    }

    #[test]
    fn stream_matches_blake3_for_any_piece_sizes() {
        let bytes = pattern(300 * 1024 + 7);
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = |limit: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % limit as u64) as usize
        };
        for len in [
            0usize,
            1,
            1023,
            1024,
            1025,
            2048,
            16 * 1024,
            16 * 1024 + 36,
            65 * 1024,
            256 * 1024,
            bytes.len(),
        ] {
            let expected = blake3::hash(&bytes[..len]);
            for limit in [1usize, 37, 1024, 5000, 70_000, 400_000] {
                let mut stream = Hasher::new();
                let mut fed = 0;
                while fed < len {
                    let take = (next(limit) + 1).min(len - fed);
                    stream.update(&bytes[fed..fed + take]);
                    fed += take;
                }
                assert_eq!(stream.finalize(), expected, "length {len} limit {limit}");
                assert_eq!(stream.clone().finalize(), expected);
            }
            let mut whole = Hasher::new();
            whole.update(&bytes[..len]);
            assert_eq!(whole.finalize(), expected, "length {len} whole");
        }
    }

    #[test]
    fn stream_matches_blake3_as_a_subtree() {
        let bytes = pattern(1024 * 1024);
        for (size, len) in [
            (1024usize, 700usize),
            (64 * 1024, 64 * 1024),
            (64 * 1024, 40 * 1024 + 5),
            (1024 * 1024, 1024 * 1024),
            (1024 * 1024, 700 * 1024 + 1),
        ] {
            for position in [0u64, 3, (1 << 32) + 5] {
                let start = position * size as u64;
                let mut hasher = blake3::Hasher::new();
                hasher.set_input_offset(start).update(&bytes[..len]);
                let expected = hasher.finalize_non_root();
                for piece in [len.max(1), 100_000, 4097, 333] {
                    let mut stream = Hasher::with_input_offset(start);
                    for part in bytes[..len].chunks(piece) {
                        stream.update(part);
                    }
                    assert_eq!(
                        stream.finalize_non_root(),
                        expected,
                        "size {size} length {len} at {start} in pieces of {piece}"
                    );
                }
            }
        }
    }

    #[test]
    fn update_rayon_matches_blake3_at_any_pool_width() {
        let bytes = pattern(3 * 1024 * 1024 + 517);
        for threads in [1usize, 2, 3, 7] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            pool.install(|| {
                for start in [0u64, 1 << 22, (1 << 32) + (1 << 22)] {
                    for len in [1usize, 1024, 1025, 65 * 1024 + 3, 1 << 20, bytes.len()] {
                        let mut reference = blake3::Hasher::new();
                        reference.set_input_offset(start).update(&bytes[..len]);
                        let root = (start == 0).then(|| blake3::hash(&bytes[..len]));
                        for piece in [len.max(1), 1 << 20, 300_001, 4097, 333] {
                            let mut stream = Hasher::with_input_offset(start);
                            for (index, part) in bytes[..len].chunks(piece).enumerate() {
                                // Alternate the two paths so each continues
                                // from the other's state.
                                if index % 2 == 0 {
                                    stream.update_rayon(part);
                                } else {
                                    stream.update(part);
                                }
                            }
                            let shape = format!("{threads} threads, {len} at {start} by {piece}");
                            assert_eq!(
                                stream.finalize_non_root(),
                                reference.finalize_non_root(),
                                "{shape}"
                            );
                            if let Some(root) = root {
                                assert_eq!(stream.finalize(), root, "{shape}");
                            }
                        }
                    }
                }
            });
        }
    }

    /// Lengths around the kernel's batch sizes: whole batches of eight and
    /// four chunks, chunks left over, and a partial last chunk.
    const BOUNDS_LENGTHS: [usize; 9] = [
        16 * 1024,
        16 * 1024 + 1,
        17 * 1024 + 63,
        20 * 1024,
        24 * 1024,
        31 * 1024 + 1023,
        32 * 1024,
        33 * 1024 + 1,
        48 * 1024 + 513,
    ];

    /// Every entry point over `data`, against the `blake3` crate.
    fn assert_all_match(data: &[u8]) {
        let len = data.len();
        assert_eq!(hash(data), blake3::hash(data), "hash {len}");
        let start = 1u64 << 26;
        let mut expected = blake3::Hasher::new();
        expected.set_input_offset(start).update(data);
        let expected = expected.finalize_non_root();
        assert_eq!(subtree(start, data), expected, "subtree {len}");
        let mut stream = Hasher::with_input_offset(start);
        let (head, tail) = data.split_at(len / 3);
        stream.update(head).update(tail);
        assert_eq!(stream.finalize_non_root(), expected, "stream {len}");
    }

    /// On the targets with the kernel, `run` must go through it; on ARMv7,
    /// through the assembly, when the CPU has NEON.
    fn assert_kernel_ran(run: impl FnOnce()) {
        #[cfg(blake3_sm_kernel)]
        let before = neon::CALLS.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(all(blake3_sm_kernel, target_arch = "arm"))]
        let arm_before = neon::ARM_CALLS.load(std::sync::atomic::Ordering::Relaxed);
        run();
        #[cfg(blake3_sm_kernel)]
        if neon::available() {
            assert!(neon::CALLS.load(std::sync::atomic::Ordering::Relaxed) > before);
            #[cfg(target_arch = "arm")]
            assert!(neon::ARM_CALLS.load(std::sync::atomic::Ordering::Relaxed) > arm_before);
        }
    }

    /// Heap redzones give Memcheck and AddressSanitizer byte-exact bounds on
    /// both sides of the input at every alignment.
    #[test]
    fn kernel_respects_exact_allocations() {
        let bytes = pattern(64 * 1024);
        assert_kernel_ran(|| {
            for offset in [0usize, 1, 3, 7, 13, 31] {
                for len in BOUNDS_LENGTHS {
                    let mut exact = vec![0u8; offset + len].into_boxed_slice();
                    exact[offset..].copy_from_slice(&bytes[..len]);
                    assert_all_match(&exact[offset..]);
                }
            }
        });
    }

    /// Small enough to interpret: Miri checks every load, store and
    /// intrinsic of the kernel at one, two and (on Apple targets) four
    /// states, with chunks left over and a partial last chunk.
    #[test]
    fn kernel_is_sound_at_each_batch_width() {
        let bytes = pattern(1 + 33 * 1024 + 1);
        assert_kernel_ran(|| {
            for len in [16 * 1024, 20 * 1024 + 63, 33 * 1024 + 1] {
                let exact = bytes[1..1 + len].to_vec().into_boxed_slice();
                assert_all_match(&exact);
            }
        });
    }

    /// Every entry point over input that starts at the first byte after an
    /// inaccessible page, and over input that ends at the last byte before
    /// one.
    #[cfg(unix)]
    #[test]
    fn kernel_stops_at_guard_page() {
        // SAFETY: query-only sysconf.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        let page = page as usize;
        let room = (64 * 1024usize).next_multiple_of(page);
        // SAFETY: a fresh anonymous mapping; it replaces no mapping.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                room + 2 * page,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(address, libc::MAP_FAILED);
        let bytes = pattern(room);
        // SAFETY: only the pages between the first and the last are made
        // accessible and initialised, and every slice lies inside them. The
        // mapping is unmapped after its last use.
        unsafe {
            let middle = address.cast::<u8>().add(page);
            assert_eq!(
                libc::mprotect(middle.cast(), room, libc::PROT_READ | libc::PROT_WRITE),
                0
            );
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), middle, room);
            assert_kernel_ran(|| {
                for len in BOUNDS_LENGTHS {
                    assert_all_match(std::slice::from_raw_parts(middle, len));
                    assert_all_match(std::slice::from_raw_parts(middle.add(room - len), len));
                }
            });
            assert_eq!(libc::munmap(address, room + 2 * page), 0);
        }
    }

    /// The NEON build and, on a CPU with SVE2, the SVE2 build, each against
    /// the `blake3` crate at the batch boundaries, a partial last chunk,
    /// unaligned starts and subtree offsets.
    #[test]
    fn kernel_matches_blake3_on_each_path() {
        let bytes = pattern(1 + 300 * 1024 + 7);
        let mut lengths = BOUNDS_LENGTHS.to_vec();
        lengths.extend([
            64 * 1024,
            65 * 1024 + 1,
            100 * 1024 + 517,
            256 * 1024,
            300 * 1024 + 7,
        ]);
        let check = || {
            for skew in [0usize, 1] {
                for &len in &lengths {
                    assert_all_match(&bytes[skew..skew + len]);
                }
            }
        };
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            neon::NEON_ONLY.set(true);
            let before = neon::SVE2_CALLS.get();
            assert_kernel_ran(check);
            neon::NEON_ONLY.set(false);
            assert_eq!(neon::SVE2_CALLS.get(), before, "the NEON pass ran SVE2");
            #[cfg(not(target_vendor = "apple"))]
            if std::arch::is_aarch64_feature_detected!("sve2") {
                assert_kernel_ran(check);
                assert!(neon::SVE2_CALLS.get() > before, "SVE2 did not run");
            } else {
                eprintln!("SKIP the SVE2 pass: the host has no SVE2");
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
        check();
    }

    /// The BLAKE3 compression function, written plainly from the
    /// specification, for the ARMv7 kernel tests.
    #[cfg(all(blake3_sm_kernel, target_arch = "arm"))]
    fn compress_reference(cv: &mut [u32; 8], block: &[u8], counter: u64, flags: u32) {
        const IV: [u32; 8] = [
            0x6A09_E667,
            0xBB67_AE85,
            0x3C6E_F372,
            0xA54F_F53A,
            0x510E_527F,
            0x9B05_688C,
            0x1F83_D9AB,
            0x5BE0_CD19,
        ];
        const PERMUTE: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
        fn g(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        let mut m: [u32; 16] = core::array::from_fn(|i| {
            u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap())
        });
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(cv);
        v[8..12].copy_from_slice(&IV[..4]);
        v[12] = counter as u32;
        v[13] = (counter >> 32) as u32;
        v[14] = 64;
        v[15] = flags;
        for round in 0..7 {
            g(&mut v, [0, 4, 8, 12], m[0], m[1]);
            g(&mut v, [1, 5, 9, 13], m[2], m[3]);
            g(&mut v, [2, 6, 10, 14], m[4], m[5]);
            g(&mut v, [3, 7, 11, 15], m[6], m[7]);
            g(&mut v, [0, 5, 10, 15], m[8], m[9]);
            g(&mut v, [1, 6, 11, 12], m[10], m[11]);
            g(&mut v, [2, 7, 8, 13], m[12], m[13]);
            g(&mut v, [3, 4, 9, 14], m[14], m[15]);
            if round < 6 {
                m = core::array::from_fn(|i| m[PERMUTE[i]]);
            }
        }
        for i in 0..8 {
            cv[i] = v[i] ^ v[i + 8];
        }
    }

    /// Four inputs of `blocks` blocks at `input` through
    /// [`compress_reference`], as `neon::hash_many_arm` hashes them.
    #[cfg(all(blake3_sm_kernel, target_arch = "arm"))]
    #[allow(clippy::too_many_arguments)]
    fn hash_many_reference(
        input: &[u8],
        blocks: usize,
        counter: u64,
        count: bool,
        flags: u32,
        first: u32,
        last: u32,
    ) -> [u8; 128] {
        let mut out = [0u8; 128];
        for lane in 0..4 {
            let mut cv = [
                0x6A09_E667,
                0xBB67_AE85,
                0x3C6E_F372,
                0xA54F_F53A,
                0x510E_527F,
                0x9B05_688C,
                0x1F83_D9AB,
                0x5BE0_CD19,
            ];
            let counter = if count {
                counter + lane as u64
            } else {
                counter
            };
            for block in 0..blocks {
                let mut block_flags = flags;
                if block == 0 {
                    block_flags |= first;
                }
                if block + 1 == blocks {
                    block_flags |= last;
                }
                let at = (lane * blocks + block) * 64;
                compress_reference(&mut cv, &input[at..at + 64], counter, block_flags);
            }
            for (word, value) in cv.iter().enumerate() {
                out[lane * 32 + word * 4..][..4].copy_from_slice(&value.to_le_bytes());
            }
        }
        out
    }

    /// The ARMv7 assembly against [`hash_many_reference`]: every block count
    /// to seventeen, counters that carry into the high word between lanes,
    /// counted and fixed counters, chunk, parent and other flags, every
    /// input and output alignment 0 to 15, and a parent level hashed in
    /// place. The reference is first checked against the `blake3` crate.
    /// `BLAKE3_EXPECT_NEON` makes a host without NEON a failure.
    #[cfg(all(blake3_sm_kernel, target_arch = "arm"))]
    #[test]
    fn arm_kernel_matches_the_reference() {
        if !neon::available() {
            assert!(
                std::env::var_os("BLAKE3_EXPECT_NEON").is_none(),
                "NEON expected but not reported"
            );
            eprintln!("SKIP: NEON not selected (not reported, or RARPAR_ARM_NEON=0)");
            return;
        }
        let bytes = pattern(16 + 4 * 17 * 64 + 16);
        // The reference agrees with the `blake3` crate on chunks and parents.
        let chunks = &bytes[..4 * 1024];
        let start = (1u64 << 32) - 2;
        let reference = hash_many_reference(chunks, 16, start, true, 0, 1, 2);
        for lane in 0..4 {
            let mut hasher = blake3::Hasher::new();
            hasher
                .set_input_offset((start + lane as u64) * 1024)
                .update(&chunks[lane * 1024..][..1024]);
            assert_eq!(reference[lane * 32..][..32], hasher.finalize_non_root());
        }
        let parents = hash_many_reference(&bytes[..256], 1, 0, false, 4, 0, 0);
        for lane in 0..4 {
            let left: [u8; 32] = bytes[lane * 64..][..32].try_into().unwrap();
            let right: [u8; 32] = bytes[lane * 64 + 32..][..32].try_into().unwrap();
            let merged =
                blake3::hazmat::merge_subtrees_non_root(&left, &right, blake3::hazmat::Mode::Hash);
            assert_eq!(parents[lane * 32..][..32], merged);
        }
        let before = neon::ARM_CALLS.load(std::sync::atomic::Ordering::Relaxed);
        let run = |input: &[u8], blocks, counter, count, flags: (u32, u32, u32), out: &mut [u8]| {
            neon::ARM_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // SAFETY: NEON checked above; `input` holds four inputs of
            // `blocks` blocks and `out` 128 bytes.
            unsafe {
                neon::hash_many_arm(
                    input.as_ptr(),
                    blocks,
                    counter,
                    count,
                    flags.0,
                    flags.1,
                    flags.2,
                    out.as_mut_ptr(),
                );
            }
        };
        let counters = [0u64, 7, (1 << 32) - 3, (1 << 32) - 1, u64::MAX - 3];
        let flag_sets = [
            (0, 1, 2),
            (4, 0, 0),
            (0x10, 0x5a, 0x80),
            (0xffff_ffff, 0, 0),
        ];
        for blocks in 1..=17 {
            let input = &bytes[16..16 + 4 * blocks * 64];
            for counter in counters {
                for count in [true, false] {
                    for flags in flag_sets {
                        let expected = hash_many_reference(
                            input, blocks, counter, count, flags.0, flags.1, flags.2,
                        );
                        let mut out = [0u8; 128];
                        run(input, blocks, counter, count, flags, &mut out);
                        assert_eq!(
                            out, expected,
                            "{blocks} blocks at {counter} {count} {flags:?}"
                        );
                    }
                }
            }
        }
        for blocks in [1usize, 2, 16] {
            let expected = hash_many_reference(&bytes[..4 * blocks * 64], blocks, 3, true, 0, 1, 2);
            for in_at in 0..16 {
                let input = &bytes[in_at..in_at + 4 * blocks * 64];
                let expected = if in_at == 0 {
                    expected
                } else {
                    hash_many_reference(input, blocks, 3, true, 0, 1, 2)
                };
                for out_at in 0..16 {
                    let mut out = vec![0xA5u8; out_at + 128 + 16];
                    run(input, blocks, 3, true, (0, 1, 2), &mut out[out_at..]);
                    assert_eq!(
                        out[out_at..out_at + 128],
                        expected,
                        "{blocks} at {in_at}/{out_at}"
                    );
                    assert!(out[..out_at].iter().all(|&b| b == 0xA5), "wrote before");
                    assert!(
                        out[out_at + 128..].iter().all(|&b| b == 0xA5),
                        "wrote after"
                    );
                }
            }
        }
        // A parent level in place: the output overwrites the input's start.
        let mut level = bytes[..256].to_vec();
        let expected = hash_many_reference(&level, 1, 0, false, 4, 0, 0);
        // SAFETY: NEON checked above; one block, so the ranges may overlap.
        unsafe {
            neon::hash_many_arm(level.as_ptr(), 1, 0, false, 4, 0, 0, level.as_mut_ptr());
        }
        assert_eq!(level[..128], expected);
        assert_eq!(level[128..], bytes[128..256]);
        assert!(neon::ARM_CALLS.load(std::sync::atomic::Ordering::Relaxed) > before);
    }

    /// On ARMv7, [`hash`] runs the assembly exactly when NEON is selected,
    /// and says which path ran.
    #[cfg(all(blake3_sm_kernel, target_arch = "arm"))]
    #[test]
    fn arm_hash_takes_the_selected_path() {
        let bytes = pattern(64 * 1024);
        let before = neon::ARM_CALLS.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(hash(&bytes), blake3::hash(&bytes));
        let ran = neon::ARM_CALLS.load(std::sync::atomic::Ordering::Relaxed) > before;
        assert_eq!(ran, neon::available());
        eprintln!(
            "blake3 arm path: {}",
            if ran { "NEON assembly" } else { "blake3 crate" }
        );
    }

    /// The ARMv7 kernel's whole-buffer throughput against the `blake3`
    /// crate's portable code, over 4 MiB, by thread CPU time, the two
    /// alternating within each of six rounds. Run with `--ignored
    /// --nocapture` on a release build.
    #[cfg(all(
        blake3_sm_kernel,
        target_arch = "arm",
        any(target_os = "linux", target_os = "android")
    ))]
    #[test]
    #[ignore = "benchmark"]
    fn arm_kernel_throughput() {
        const ROUNDS: usize = 6;
        assert!(neon::available(), "the kernel must be selected");
        let bytes = pattern(4 << 20);
        assert_eq!(hash(&bytes), blake3::hash(&bytes));
        let thread_cpu = || {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid out-pointer.
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
            ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
        };
        let routes: [(&str, &dyn Fn() -> blake3::Hash); 2] = [
            ("kernel (hash)", &|| hash(&bytes)),
            ("blake3 crate", &|| blake3::hash(&bytes)),
        ];
        let mut times = vec![Vec::with_capacity(ROUNDS); routes.len()];
        for _ in 0..ROUNDS {
            for ((_, run), samples) in routes.iter().zip(times.iter_mut()) {
                let start = thread_cpu();
                std::hint::black_box(run());
                samples.push(thread_cpu() - start);
            }
        }
        for ((name, _), samples) in routes.iter().zip(times.iter_mut()) {
            samples.sort_by(f64::total_cmp);
            let rate = |secs: f64| bytes.len() as f64 / secs / 1e6;
            eprintln!(
                "blake3 arm {name}: best {:.0} median {:.0} MB/s (cpu)",
                rate(samples[0]),
                rate(samples[ROUNDS / 2])
            );
        }
    }

    /// The stack of each thread in [`kernel_runs_on_a_small_stack`]: an
    /// eighth of a spawned thread's default, and what `par3-rs` gives its
    /// pool workers.
    const SMALL_STACK: usize = 256 * 1024;

    /// Keep the current thread on the NEON build, or let it take SVE2.
    fn set_neon_only(neon_only: bool) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        neon::NEON_ONLY.set(neon_only);
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
        let _ = neon_only;
    }

    /// Every path of the kernel on a thread with a small stack, and the
    /// parallel update on a pool whose threads have one, so that frames
    /// which grow in an unoptimised build fail here rather than on a
    /// caller's pool thread.
    #[test]
    fn kernel_runs_on_a_small_stack() {
        #[allow(unused_mut)]
        let mut paths = vec![true];
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            not(target_vendor = "apple")
        ))]
        if std::arch::is_aarch64_feature_detected!("sve2") {
            paths.push(false);
        }
        let bytes = pattern(1024 * 1024 + 1);
        for neon_only in paths {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(SMALL_STACK)
                    .spawn_scoped(scope, || {
                        set_neon_only(neon_only);
                        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                        let before = neon::SVE2_CALLS.get();
                        // Each batch width, the chunks left over and a
                        // partial last chunk.
                        assert_kernel_ran(|| {
                            for len in [16 * 1024, 20 * 1024, 33 * 1024 + 1, 300 * 1024 + 7] {
                                assert_all_match(&bytes[..len]);
                            }
                        });
                        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                        assert_eq!(neon::SVE2_CALLS.get() > before, !neon_only);
                    })
                    .unwrap()
                    .join()
                    .unwrap();
            });
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(4)
                .stack_size(SMALL_STACK)
                .start_handler(move |_| set_neon_only(neon_only))
                .build()
                .unwrap();
            pool.install(|| {
                let mut hasher = Hasher::new();
                hasher.update_rayon(&bytes);
                assert_eq!(hasher.finalize(), blake3::hash(&bytes));
            });
        }
    }

    /// A subtree offset any sweep length may start at: chunk `5 << 32`, whose
    /// subtrees may be up to `1 << 32` chunks long.
    const SWEEP_OFFSET: u64 = (5 << 32) * 1024;

    /// The pools the sweep runs `Hasher::update_rayon` on: one thread, two,
    /// and three on [`SMALL_STACK`] stacks, each keeping its threads on the
    /// NEON build when `neon_only` is set.
    fn sweep_pools(neon_only: bool) -> Vec<rayon::ThreadPool> {
        [(1usize, true), (2, false), (3, true)]
            .into_iter()
            .map(|(threads, small)| {
                let mut builder = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .start_handler(move |_| set_neon_only(neon_only));
                if small {
                    builder = builder.stack_size(SMALL_STACK);
                }
                builder.build().unwrap()
            })
            .collect()
    }

    /// Every entry point over `data` against the `blake3` crate: `hash`;
    /// `subtree` at [`SWEEP_OFFSET`]; `Hasher` fed whole, in three uneven
    /// parts and through `update_rayon` on `pools`, as a message and as the
    /// subtree at [`SWEEP_OFFSET`]; and `Piece`s cut at a third and two
    /// thirds, made last to first and joined by an `Assembler`.
    fn assert_every_entry_point(data: &[u8], pools: &[rayon::ThreadPool]) {
        let len = data.len();
        let root = blake3::hash(data);
        assert_eq!(hash(data), root, "hash {len}");
        let non_root = (len > 0).then(|| {
            let mut reference = blake3::Hasher::new();
            reference.set_input_offset(SWEEP_OFFSET).update(data);
            reference.finalize_non_root()
        });
        if let Some(non_root) = non_root {
            assert_eq!(subtree(SWEEP_OFFSET, data), non_root, "subtree {len}");
        }
        let (a, b) = (len / 3, len - len / 3);
        let parts = [&data[..a], &data[a..b], &data[b..]];
        let mut whole = Hasher::new();
        whole.update(data);
        assert_eq!(whole.finalize(), root, "update whole {len}");
        let mut split = Hasher::new();
        let mut offset = Hasher::with_input_offset(SWEEP_OFFSET);
        for part in parts {
            split.update(part);
            offset.update(part);
        }
        assert_eq!(split.finalize(), root, "update in parts {len}");
        if let Some(non_root) = non_root {
            assert_eq!(offset.finalize_non_root(), non_root, "offset parts {len}");
        }
        for pool in pools {
            let threads = pool.current_num_threads();
            pool.install(|| {
                let mut rayon = Hasher::new();
                rayon.update_rayon(data);
                assert_eq!(rayon.finalize(), root, "update_rayon {len} on {threads}");
                let mut mixed = Hasher::with_input_offset(SWEEP_OFFSET);
                mixed
                    .update(parts[0])
                    .update_rayon(parts[1])
                    .update_rayon(parts[2]);
                if let Some(non_root) = non_root {
                    assert_eq!(
                        mixed.finalize_non_root(),
                        non_root,
                        "mixed {len} on {threads}"
                    );
                }
            });
        }
        let mut pieces: Vec<Piece> = [(0, a), (a, b), (b, len)]
            .into_iter()
            .rev()
            .filter(|&(from, to)| to > from || len == 0)
            .map(|(from, to)| Piece::new(from as u64, &data[from..to], to == len))
            .collect();
        pieces.reverse();
        let mut assembler = Assembler::new();
        for piece in &pieces {
            assembler.push(piece);
        }
        assert_eq!(assembler.finalize(), root, "pieces {len}");
    }

    /// Lengths around every boundary the code switches at, each `delta`
    /// bytes away: chunk counts through `chunks_to`, past the sixteen-chunk
    /// minimum and every batch width (four, eight and sixteen chunks) and the
    /// first parent levels the kernel batches; the power-of-two subtree sizes
    /// through `2^pow_to` chunks; and `update_rayon`'s 64-chunk minimum share
    /// per thread of each sweep pool.
    fn boundary_lengths(chunks_to: usize, pow_to: u32, deltas: &[isize]) -> Vec<usize> {
        let mut chunks: Vec<usize> = (1..=chunks_to).collect();
        chunks.extend((5..=pow_to).map(|power| 1 << power));
        for threads in [1usize, 2, 3] {
            chunks.extend([64 * threads, 64 * threads + 1]);
        }
        let mut lengths: Vec<usize> = chunks
            .into_iter()
            .flat_map(|count| {
                deltas
                    .iter()
                    .map(move |&delta| (count * 1024).saturating_add_signed(delta))
            })
            .collect();
        lengths.sort_unstable();
        lengths.dedup();
        lengths
    }

    /// Run `sweep` on the NEON build and, on a CPU with SVE2, on the SVE2
    /// build, requiring on AArch64 that the kernel ran and that each pass
    /// used the build it asked for.
    fn on_each_kernel_path(sweep: impl Fn(&[rayon::ThreadPool])) {
        #[allow(unused_mut)]
        let mut paths = vec![true];
        #[cfg(all(
            target_arch = "aarch64",
            target_endian = "little",
            not(target_vendor = "apple")
        ))]
        if std::arch::is_aarch64_feature_detected!("sve2") {
            paths.push(false);
        } else {
            eprintln!("SKIP the SVE2 pass: the host has no SVE2");
        }
        for neon_only in paths {
            let pools = sweep_pools(neon_only);
            set_neon_only(neon_only);
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            let before = neon::SVE2_CALLS.get();
            assert_kernel_ran(|| sweep(&pools));
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            assert_eq!(
                neon::SVE2_CALLS.get() > before,
                !neon_only,
                "the pass did not run the build it asked for"
            );
            set_neon_only(false);
        }
    }

    /// Every length to just past two chunks, then each boundary of
    /// [`boundary_lengths`] through 80 chunks and 1 MiB subtrees, a byte and
    /// a half chunk either side, through every entry point on each kernel
    /// path. The exhaustive sweep is [`every_length_matches_blake3_exhaustively`].
    #[test]
    fn every_entry_point_matches_blake3_at_each_boundary() {
        let bytes = pattern(1 + (1 << 20) + 1024);
        let mut lengths: Vec<usize> = (0..=2049).collect();
        lengths.extend(boundary_lengths(80, 10, &[-513, -1, 0, 1, 513]));
        on_each_kernel_path(|pools| {
            for (index, &len) in lengths.iter().enumerate() {
                // Every other length starts one byte in, off any alignment.
                let skew = index % 2;
                // One pool per length, in turn, keeps the default run short.
                let pool = &pools[index % pools.len()..][..1];
                assert_every_entry_point(&bytes[skew..skew + len], pool);
            }
        });
    }

    /// Every length from zero to eight chunks past the widest batch, then
    /// every [`boundary_lengths`] boundary through 300 chunks and 4 MiB
    /// subtrees, a byte, a block and a half chunk either side, through every
    /// entry point on every sweep pool and each kernel path. Minutes
    /// unoptimised: behind `slow-tests`.
    #[cfg(feature = "slow-tests")]
    #[test]
    fn every_length_matches_blake3_exhaustively() {
        let bytes = pattern(1 + (4 << 20) + 1024);
        let mut lengths: Vec<usize> = (0..=24 * 1024).collect();
        lengths.extend(boundary_lengths(300, 12, &[-513, -64, -1, 0, 1, 64, 513]));
        lengths.sort_unstable();
        lengths.dedup();
        on_each_kernel_path(|pools| {
            for (index, &len) in lengths.iter().enumerate() {
                let skew = index % 2;
                assert_every_entry_point(&bytes[skew..skew + len], pools);
            }
        });
    }

    /// The official BLAKE3 test vectors, vendored byte for byte; see
    /// `tests/test_vectors.json.license` for origin and licence.
    const TEST_VECTORS: &str = include_str!("../tests/test_vectors.json");

    /// `(input_len, hash)` of each case of [`TEST_VECTORS`]: the first 32
    /// bytes of the extended `hash` output, which is the hash. Read by
    /// position rather than by a JSON parser: the file is fixed.
    fn test_vector_cases() -> Vec<(usize, [u8; 32])> {
        let mut cases = Vec::new();
        let mut rest = TEST_VECTORS;
        while let Some(at) = rest.find("\"input_len\": ") {
            rest = &rest[at + "\"input_len\": ".len()..];
            let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap();
            let len = rest[..digits].parse().unwrap();
            let at = rest.find("\"hash\": \"").unwrap() + "\"hash\": \"".len();
            rest = &rest[at..];
            let hex = &rest[..64];
            let bytes =
                core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
            cases.push((len, bytes));
        }
        cases
    }

    /// Every entry point, on each kernel path, gives the official BLAKE3
    /// test vectors' hash for each of their 35 input lengths (up to 100
    /// chunks), over their repeating 251-byte input.
    #[test]
    fn every_entry_point_matches_the_official_test_vectors() {
        let cases = test_vector_cases();
        assert_eq!(cases.len(), 35, "the vendored vector file changed");
        let longest = cases.iter().map(|&(len, _)| len).max().unwrap();
        let input: Vec<u8> = (0..longest).map(|i| (i % 251) as u8).collect();
        on_each_kernel_path(|pools| {
            for &(len, expected) in &cases {
                let data = &input[..len];
                assert_eq!(*blake3::hash(data).as_bytes(), expected, "blake3 {len}");
                assert_eq!(*hash(data).as_bytes(), expected, "hash {len}");
                assert_every_entry_point(data, pools);
            }
        });
    }

    #[test]
    fn subtree_matches_blake3_at_aligned_offsets() {
        let bytes = pattern(1024 * 1024);
        // A subtree of `len` bytes may start at any multiple of the power of
        // two at or above `len`; a shorter one is the tree's right edge.
        for (size, len) in [
            (16 * 1024usize, 16 * 1024usize),
            (32 * 1024, 32 * 1024),
            (64 * 1024, 64 * 1024),
            (64 * 1024, 40 * 1024 + 5),
            (1024 * 1024, 1024 * 1024),
            (1024 * 1024, 700 * 1024 + 1),
            (1024 * 1024, 17 * 1024),
        ] {
            for position in [0u64, 1, 3, 1 << 20, (1 << 32) + 5] {
                let start = position * size as u64;
                let mut hasher = blake3::Hasher::new();
                hasher.set_input_offset(start).update(&bytes[..len]);
                assert_eq!(
                    subtree(start, &bytes[..len]),
                    hasher.finalize_non_root(),
                    "size {size} length {len} at {start}"
                );
            }
        }
    }
}
