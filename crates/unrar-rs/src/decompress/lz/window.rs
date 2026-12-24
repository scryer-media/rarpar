//! Sliding window / ring buffer for LZ decompression.
//!
//! The window holds previously decompressed output. Length-distance pairs
//! reference bytes already written to the window. The window wraps around
//! when it reaches the dictionary size.

use std::io::Write;
use std::ptr::{self, NonNull};
use std::sync::Arc;

use crate::error::{RarError, RarResult};
use crate::window_memory::{WindowAllocator, WindowMemory};

/// Maximum incremental match length used by RAR LZ decoding.
const MAX_INC_LZ_MATCH: usize = 0x1004;

/// Longest non-overlapping match still copied with inline chunk stores instead
/// of `ptr::copy_nonoverlapping`. `copy_nonoverlapping` lowers to a `memcpy`
/// call for runtime lengths; below this size the call overhead dominates, above
/// it the libc SIMD implementation wins.
const INLINE_COPY_MAX: usize = 64;

/// Unaligned little/native-endian scalar loads and stores.
///
/// Weaver targets 64-bit and wasm32, and both handle unaligned `u64` access
/// natively through these intrinsics, so no arch-specific code is needed. The
/// value is only ever round-tripped through memory, so native endianness is
/// correct on every target.
#[inline(always)]
unsafe fn load_u64(src: *const u8) -> u64 {
    unsafe { src.cast::<u64>().read_unaligned() }
}

#[inline(always)]
unsafe fn store_u64(dst: *mut u8, value: u64) {
    unsafe { dst.cast::<u64>().write_unaligned(value) }
}

#[inline(always)]
unsafe fn load_u32(src: *const u8) -> u32 {
    unsafe { src.cast::<u32>().read_unaligned() }
}

#[inline(always)]
unsafe fn store_u32(dst: *mut u8, value: u32) {
    unsafe { dst.cast::<u32>().write_unaligned(value) }
}

#[inline(always)]
unsafe fn load_u16(src: *const u8) -> u16 {
    unsafe { src.cast::<u16>().read_unaligned() }
}

#[inline(always)]
unsafe fn store_u16(dst: *mut u8, value: u16) {
    unsafe { dst.cast::<u16>().write_unaligned(value) }
}

/// Copy a 1..=16 byte match with at most two overlapping power-of-two stores.
///
/// This is the RAR5 hot case (typical match lengths are 3..30) that the oracle
/// handles with a nested-if byte tail (unpackinline.cpp:95-102) and that
/// `ptr::copy_nonoverlapping` would turn into a `memcpy` call.
///
/// # Safety
///
/// * `[src, src + length)` and `[dst, dst + length)` must be in bounds of the
///   same allocation, and `length` must be in `1..=16`.
/// * `gap = |dst - src|` must be `>= the store width` used below, i.e. `>= 8`
///   for `length >= 8`, `>= 4` for `length >= 4`, `>= 2` for `length >= 2`.
///   Callers pass `gap >= 8`, or `gap == length` when seeding a repeating
///   pattern (where the source is entirely pre-existing data).
///
/// Exactly `length` bytes are written — deliberately no wildcopy overrun. In a
/// ring buffer the bytes just past the write cursor are also the *oldest*
/// history, which a match with `distance` within a few bytes of `dict_size`
/// still reads (the oracle allows `Distance <= MaxWinSize`), so an overrun
/// would be observable on corrupt archives.
///
/// Correctness under overlap (`src < dst`, `gap == distance`): the head store
/// runs before the tail load, and the tail load covers output-relative indices
/// `length - width - gap ..= length - 1 - gap`. With `gap >= width` and
/// `gap >= length - width` (true for the width chosen per length band below)
/// every one of those indices is either negative — pre-existing window data —
/// or already carries its final value from the head store.
#[inline(always)]
unsafe fn copy_short_exact(src: *const u8, dst: *mut u8, length: usize) {
    debug_assert!((1..=16).contains(&length));
    unsafe {
        if length >= 8 {
            store_u64(dst, load_u64(src));
            store_u64(dst.add(length - 8), load_u64(src.add(length - 8)));
        } else if length >= 4 {
            store_u32(dst, load_u32(src));
            store_u32(dst.add(length - 4), load_u32(src.add(length - 4)));
        } else if length >= 2 {
            store_u16(dst, load_u16(src));
            store_u16(dst.add(length - 2), load_u16(src.add(length - 2)));
        } else {
            *dst = *src;
        }
    }
}

/// Copy a >16 byte match in 8 or 16 byte chunks, writing exactly `length` bytes.
///
/// Mirrors the oracle's chunked `CopyString` loop (unpackinline.cpp:63-92) with
/// a wider stride when the gap allows it.
///
/// # Safety
///
/// * `[src, src + length)` and `[dst, dst + length)` must be in bounds of the
///   same allocation and `length` must be `> 16`.
/// * `gap = |dst - src|` must be `>= 8`; the 16 byte stride is used only when
///   `gap >= 16`.
///
/// Overlap reasoning, with `i` the chunk offset:
/// * `src < dst` (ordinary match, `gap == distance`): the chunk reads output
///   indices `i - gap ..= i + width - 1 - gap`, all `< i` because
///   `gap >= width`, so every byte read already holds its final value.
/// * `src > dst` (a source wrapped around the ring, only reachable for
///   `distance` within `MAX_INC_LZ_MATCH` of `dict_size`): the chunk reads
///   indices `>= i`, which this copy has not written yet — exactly what the
///   oracle's byte loop reads there.
///
/// The last chunk is one store ending at `dst + length`, which may overlap the
/// chunk before it, so nothing past `dst + length` is touched. For `src < dst`
/// its load covers indices `<= length - 1 - gap`, so `<= length - 17` with the
/// 16 byte stride and `<= length - 9` with the 8 byte one, and at least
/// `length - 16` or `length - 7` bytes have already been stored, so those are
/// final too. For `src > dst` it reads at or past `length`, as above.
#[inline(always)]
unsafe fn copy_chunked(src: *const u8, dst: *mut u8, gap: usize, length: usize) {
    debug_assert!(length > 16);
    debug_assert!(gap >= 8);
    unsafe {
        let mut i = 0usize;
        if gap >= 16 {
            while i + 16 < length {
                let chunk = src.add(i).cast::<[u8; 16]>().read();
                dst.add(i).cast::<[u8; 16]>().write(chunk);
                i += 16;
            }
            let last = src.add(length - 16).cast::<[u8; 16]>().read();
            dst.add(length - 16).cast::<[u8; 16]>().write(last);
            return;
        }
        while i + 8 <= length {
            let chunk = load_u64(src.add(i));
            store_u64(dst.add(i), chunk);
            i += 8;
        }
        if i < length {
            store_u64(dst.add(length - 8), load_u64(src.add(length - 8)));
        }
    }
}

/// Copy a match whose runs do not wrap the ring; see
/// [`Window::copy_no_wrap_fast`] for the dispatch.
///
/// # Safety
///
/// `[src, src + length)` and `[dst, dst + length)` must be in bounds of the
/// allocation behind `buf_ptr`, which must be valid for reads and writes, and
/// `length` must not be 0.
#[inline(always)]
unsafe fn copy_no_wrap(buf_ptr: *mut u8, src: usize, dst: usize, length: usize) {
    // `gap == 0` is legal: `distance == dict_size` is the largest distance
    // the oracle accepts, and it resolves to `src == dst`, i.e. the window
    // copied onto itself.
    let gap = dst.abs_diff(src);

    // SAFETY: the caller guarantees both runs are inside one allocation, so
    // every pointer formed here stays in bounds. The helper safety contracts
    // (store width vs `gap`, `length` band) are discharged by the branch
    // conditions.
    unsafe {
        let src_ptr = buf_ptr.add(src);
        let dst_ptr = buf_ptr.add(dst);

        if gap >= 8 {
            if length <= 16 {
                copy_short_exact(src_ptr, dst_ptr, length);
            } else if gap >= length && length > INLINE_COPY_MAX {
                // Provably disjoint runs (`gap >= length`) that are long
                // enough to amortize the call.
                ptr::copy_nonoverlapping(src_ptr, dst_ptr, length);
            } else {
                copy_chunked(src_ptr, dst_ptr, gap, length);
            }
        } else if src < dst {
            // Repeating pattern with a 2..=7 byte period (`distance == 1`
            // is served by the byte-fill path in `copy_advance`).
            if length <= 16 {
                // Short repeats: a byte loop of at most 16 iterations beats
                // both a `memcpy` call and the expansion bookkeeping.
                for i in 0..length {
                    *dst_ptr.add(i) = *src_ptr.add(i);
                }
            } else {
                // Long repeats: seed the period once, then double the
                // just-written prefix. This beats the oracle's byte-wise
                // loop by a wide margin, so it is preserved as-is; only the
                // small seed/first chunks avoid the `memcpy` call now.
                let mut copied = gap;
                copy_short_exact(src_ptr, dst_ptr, copied);

                while copied < length {
                    let chunk = copied.min(length - copied);
                    if chunk <= 16 {
                        copy_short_exact(dst_ptr, dst_ptr.add(copied), chunk);
                    } else {
                        ptr::copy_nonoverlapping(dst_ptr, dst_ptr.add(copied), chunk);
                    }
                    copied += chunk;
                }
            }
        } else {
            // Wrapped source sitting fewer than 8 bytes ahead of the write
            // cursor. Only reachable for `distance` within 8 bytes of
            // `dict_size`, which no real archive emits (the oracle notes
            // the same at unpackinline.cpp:83-85). Block loads here would
            // pick up bytes this copy has already written, so fall back to
            // the oracle's exact forward byte loop.
            for i in 0..length {
                *dst_ptr.add(i) = *src_ptr.add(i);
            }
        }
    }
}

/// Bytes a [`ReplaySpan`] keeps free between the last position an item may
/// start at and the end of the ring: the longest match, and the whole blocks
/// its copies are rounded up to.
const REPLAY_MARGIN: usize = MAX_INC_LZ_MATCH + REPLAY_ROUNDING;

/// Longest copy a [`ReplaySpan`] rounds up to whole blocks.
const REPLAY_ROUNDING: usize = 64;

/// Bytes a [`ReplaySpan`] moves at a time.
const REPLAY_BLOCK: usize = 16;

/// `REPEAT_BLOCK[d]` spreads a `d`-byte pattern over a whole block.
static REPEAT_BLOCK: [u128; REPLAY_BLOCK] = {
    let mut spread = [0u128; REPLAY_BLOCK];
    let mut distance = 1;
    while distance < REPLAY_BLOCK {
        let mut at = 0;
        while at < REPLAY_BLOCK {
            spread[distance] |= 1 << (8 * at);
            at += distance;
        }
        distance += 1;
    }
    spread
};

/// The block that repeats the first `distance` bytes of `block`, for a
/// `distance` in `1..REPLAY_BLOCK`.
#[inline(always)]
fn repeat_block(block: [u8; REPLAY_BLOCK], distance: usize) -> [u8; REPLAY_BLOCK] {
    debug_assert!((1..REPLAY_BLOCK).contains(&distance));
    let distance = distance % REPLAY_BLOCK;
    let pattern = u128::from_le_bytes(block) & ((1u128 << (8 * distance)) - 1);
    // The multiplier's set bits are `distance` bytes apart, so nothing carries
    // from one copy of the pattern into the next.
    pattern.wrapping_mul(REPEAT_BLOCK[distance]).to_le_bytes()
}

/// Copy `src` into an `out` of the same length, 1 to 16 bytes, and touch
/// nothing else: the safe twin of [`copy_short_exact`] for a source outside
/// the window.
#[inline(always)]
fn copy_short_slice(out: &mut [u8], src: &[u8]) {
    #[inline(always)]
    fn ends<const WIDTH: usize>(out: &mut [u8], src: &[u8]) -> bool {
        let (Some(&head), Some(&tail)) = (src.first_chunk::<WIDTH>(), src.last_chunk::<WIDTH>())
        else {
            return false;
        };
        if let Some(out) = out.first_chunk_mut::<WIDTH>() {
            *out = head;
        }
        if let Some(out) = out.last_chunk_mut::<WIDTH>() {
            *out = tail;
        }
        true
    }

    debug_assert_eq!(out.len(), src.len());
    debug_assert!((1..=REPLAY_BLOCK).contains(&src.len()));
    if !ends::<8>(out, src) && !ends::<4>(out, src) && !ends::<2>(out, src) {
        ends::<1>(out, src);
    }
}

/// Copy `length` bytes within `ring`, `WIDTH..=2 * WIDTH` of them, with two
/// stores that overlap in the middle.
///
/// Both ends are loaded before either is stored, so the source is read as it
/// was before the copy.
#[inline(always)]
fn copy_ends<const WIDTH: usize>(ring: &mut [u8], src: usize, dst: usize, length: usize) {
    debug_assert!((WIDTH..=2 * WIDTH).contains(&length));
    let run = &ring[src..src + length];
    let (Some(&head), Some(&tail)) = (run.first_chunk::<WIDTH>(), run.last_chunk::<WIDTH>()) else {
        return;
    };
    let out = &mut ring[dst..dst + length];
    if let Some(out) = out.first_chunk_mut::<WIDTH>() {
        *out = head;
    }
    if let Some(out) = out.last_chunk_mut::<WIDTH>() {
        *out = tail;
    }
}

/// A stretch of the ring that decoded items can be replayed into with no wrap,
/// flush or size check between them.
///
/// An item starts only below `stop`, which lies [`REPLAY_MARGIN`] short of the
/// end of the ring, so no destination wraps. Every method either applies its
/// item whole or changes nothing and returns false, and the caller then replays
/// that item through [`Window::put_bytes`] and [`Window::copy`], which handle
/// every case.
///
/// `FIRST_LAP` says the ring has not wrapped since its last reset. The bytes
/// past the cursor are then unwritten, a match that reaches them is zero-filled
/// instead of read, and so short copies may round up to whole blocks and leave
/// anything there. On later laps those bytes are the oldest history, which a
/// distance close to the dictionary size still reads, so every copy is exact.
///
/// Only [`copy_no_wrap`] is reached through a pointer, behind bounds that are
/// asserted; everything else indexes the ring as a slice.
pub(crate) struct ReplaySpan<'a, const FIRST_LAP: bool> {
    /// The logical dictionary.
    ring: &'a mut [u8],
    pos: usize,
    start: usize,
    stop: usize,
}

impl<const FIRST_LAP: bool> ReplaySpan<'_, FIRST_LAP> {
    /// Bytes replayed so far, for [`Window::commit_replay`].
    pub(crate) fn written(&self) -> usize {
        self.pos - self.start
    }

    #[inline(always)]
    fn load(&self, at: usize) -> [u8; REPLAY_BLOCK] {
        let mut block = [0; REPLAY_BLOCK];
        block.copy_from_slice(&self.ring[at..at + REPLAY_BLOCK]);
        block
    }

    #[inline(always)]
    fn store(&mut self, at: usize, block: [u8; REPLAY_BLOCK]) {
        self.ring[at..at + REPLAY_BLOCK].copy_from_slice(&block);
    }

    /// Replay the `count` literals at `tape[at..]`.
    ///
    /// `tape` is the whole initialised storage: a rounded copy may load bytes
    /// past the run, which then land past the cursor.
    #[inline(always)]
    pub(crate) fn literals(&mut self, tape: &[u8], at: usize, count: usize) -> bool {
        if count > self.stop.saturating_sub(self.pos) {
            return false;
        }
        self.store_literals(tape, at, count);
        self.pos += count;
        true
    }

    /// Replay 1..=4 literals, literal `i` in bits `8 * i` of `packed`.
    ///
    /// False, with nothing changed, unless they end at or below `stop`. For a
    /// caller that passes a constant `n` the store has a fixed width.
    #[inline(always)]
    pub(crate) fn short_literals(&mut self, packed: u32, n: usize) -> bool {
        debug_assert!((1..=4).contains(&n));
        let end = self.pos + n;
        if end > self.stop {
            return false;
        }
        let bytes = packed.to_le_bytes();
        // The margin past `stop` has room for the rounded store.
        let width = if FIRST_LAP { bytes.len() } else { n };
        self.ring[self.pos..self.pos + width].copy_from_slice(&bytes[..width]);
        self.pos = end;
        true
    }

    /// Replay `literals` literals at `tape[at..]` and the match after them.
    ///
    /// False, with nothing changed, unless the match also starts below `stop`,
    /// has a legal length, and reads history that is written and does not wrap.
    #[inline(always)]
    pub(crate) fn literals_and_match(
        &mut self,
        tape: &[u8],
        at: usize,
        literals: usize,
        distance: usize,
        length: usize,
    ) -> bool {
        let dst = self.pos + literals;
        if dst >= self.stop || length.wrapping_sub(1) >= MAX_INC_LZ_MATCH {
            return false;
        }
        // Distance 0 wraps to the largest value and fails both tests.
        let src = if distance.wrapping_sub(1) < dst {
            dst - distance
        } else if !FIRST_LAP && distance.wrapping_sub(1) < self.ring.len() {
            let src = self.ring.len() - (distance - dst);
            if src >= self.ring.len().saturating_sub(REPLAY_MARGIN) {
                return false;
            }
            src
        } else {
            return false;
        };

        self.store_literals(tape, at, literals);

        if distance < length && length <= REPLAY_BLOCK {
            // The match runs into its own output. This one never comes from a
            // wrapped source: its distance is more than the margin above.
            let block = repeat_block(self.load(src), distance);
            if FIRST_LAP {
                self.store(dst, block);
            } else {
                copy_short_slice(&mut self.ring[dst..dst + length], &block[..length]);
            }
        } else if FIRST_LAP && length <= REPLAY_BLOCK {
            let block = self.load(src);
            self.store(dst, block);
        } else if distance >= length && length <= 2 * REPLAY_BLOCK {
            // Everything is loaded before any of it is stored, so a source just
            // ahead of the cursor, a wrapped one, is read as the byte loop
            // reads it. A source behind the cursor ends at or before it.
            if length > REPLAY_BLOCK {
                copy_ends::<REPLAY_BLOCK>(self.ring, src, dst, length);
            } else if length >= 8 {
                copy_ends::<8>(self.ring, src, dst, length);
            } else if length >= 4 {
                copy_ends::<4>(self.ring, src, dst, length);
            } else if length >= 2 {
                copy_ends::<2>(self.ring, src, dst, length);
            } else {
                copy_ends::<1>(self.ring, src, dst, length);
            }
        } else {
            self.copy_long(src, dst, distance, length);
        }
        self.pos = dst + length;
        true
    }

    /// Store literals at the cursor without moving it. The caller has checked
    /// that they end at or below `stop`.
    #[inline(always)]
    fn store_literals(&mut self, tape: &[u8], at: usize, count: usize) {
        if FIRST_LAP
            && count <= REPLAY_BLOCK
            && let Some(&block) = tape.get(at..).and_then(<[u8]>::first_chunk)
        {
            self.store(self.pos, block);
        } else if count != 0 {
            self.store_long_literals(tape, at, count);
        }
    }

    #[inline]
    fn store_long_literals(&mut self, tape: &[u8], at: usize, count: usize) {
        if FIRST_LAP
            && count <= REPLAY_ROUNDING
            && let Some(rounded) = tape.get(at..at + REPLAY_ROUNDING)
        {
            // The margin past `stop` has room for all of it.
            let out = &mut self.ring[self.pos..self.pos + REPLAY_ROUNDING];
            let blocks = rounded.as_chunks::<REPLAY_BLOCK>().0;
            let outs = out.as_chunks_mut::<REPLAY_BLOCK>().0;
            for (out, block) in outs
                .iter_mut()
                .zip(blocks)
                .take(count.div_ceil(REPLAY_BLOCK))
            {
                *out = *block;
            }
            return;
        }
        let run = &tape[at..at + count];
        let out = &mut self.ring[self.pos..self.pos + count];
        if count <= REPLAY_BLOCK {
            copy_short_slice(out, run);
        } else {
            out.copy_from_slice(run);
        }
    }

    #[inline]
    fn copy_long(&mut self, src: usize, dst: usize, distance: usize, length: usize) {
        if distance == 1 {
            let byte = self.ring[src];
            self.ring[dst..dst + length].fill(byte);
            return;
        }
        assert!(length != 0 && src.max(dst) + length <= self.ring.len());
        // SAFETY: `ring` is exclusively borrowed and the assertion puts both
        // runs inside it; the sum cannot overflow, `src` and `dst` being indices
        // of `ring` and `length` at most `MAX_INC_LZ_MATCH`.
        unsafe { copy_no_wrap(self.ring.as_mut_ptr(), src, dst, length) };
    }
}

// Weaver only targets 64-bit, so the dictionary is always one contiguous
// allocation; the fragmented-window fallback for 32-bit address spaces is
// intentionally not ported.
//
// The bytes are addressed through `ptr`/`len` whichever owner holds them, so
// every accessor below is the same code for the heap and for caller memory and
// the hot paths carry no branch on the owner.
struct WindowStorage {
    ptr: NonNull<u8>,
    len: usize,
    owner: StorageOwner,
}

enum StorageOwner {
    /// From the global allocator through `alloc_zeroed`, freed with
    /// `Layout::array::<u8>(len)`.
    Heap,
    /// From a [`WindowAllocator`]; dropping it releases the memory.
    Caller(#[allow(dead_code)] Box<dyn WindowMemory>),
}

// SAFETY: the storage exclusively owns the bytes behind `ptr`: the global
// allocation, or caller memory that the `WindowMemory` contract makes exclusive
// to the decoder until it is dropped. That is the ownership a `Vec<u8>` has, so
// the bytes may move between threads with the storage; the caller owner itself
// is `Send` by the trait's bound.
unsafe impl Send for WindowStorage {}
// SAFETY: a shared `&WindowStorage` reaches the bytes only for reads
// (`as_slice`, `get`, `extend_from_range`, `write_range_to_writer`); every
// write takes `&mut self`. The caller owner, which is `Send` but not required
// to be `Sync`, is never touched through `&self`: after construction it is
// only held, and then dropped through `&mut self`. So sharing the storage
// shares nothing but bytes, which `u8` allows.
unsafe impl Sync for WindowStorage {}

impl Drop for WindowStorage {
    fn drop(&mut self) {
        if let StorageOwner::Heap = self.owner {
            let layout =
                std::alloc::Layout::array::<u8>(self.len).expect("layout was valid at allocation");
            // SAFETY: `ptr` came from `alloc_zeroed` with this exact layout and
            // has not been freed.
            unsafe { std::alloc::dealloc(self.ptr.as_ptr(), layout) };
        }
        // A `Caller` owner frees its memory in its own `Drop`.
    }
}

impl WindowStorage {
    fn try_contiguous(len: usize) -> Result<Self, String> {
        debug_assert!(len > 0);
        let layout = std::alloc::Layout::array::<u8>(len).map_err(|err| err.to_string())?;
        // alloc_zeroed reaches calloc/mmap for large sizes, so the OS hands
        // back lazy zero pages: a RAR7-scale dictionary (>4 GiB) reserves
        // address space up front but commits physical pages only as the
        // window fills. Vec::resize(len, 0) would memset-commit the whole
        // declared size before the first decoded byte.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(ptr) else {
            return Err(format!("allocation of {len} bytes failed"));
        };
        Ok(Self {
            ptr,
            len,
            owner: StorageOwner::Heap,
        })
    }

    /// Take `len` bytes from a caller's allocator.
    ///
    /// The memory is not zeroed and need not be: see [`Window::reset_for_reuse`]
    /// for why no decoder reads a byte it has not written since the reset.
    fn try_from_allocator(len: usize, allocator: &dyn WindowAllocator) -> RarResult<Self> {
        debug_assert!(len > 0);
        let failed = |error: std::io::Error| RarError::WindowAllocatorFailed {
            bytes: len as u64,
            error,
        };
        // A slice cannot span more than `isize::MAX` bytes; refuse before
        // asking, so no slice is ever built over such a length.
        if len > isize::MAX as usize {
            return Err(failed(std::io::Error::other(
                "window length exceeds isize::MAX",
            )));
        }
        let mut memory = allocator.allocate(len).map_err(failed)?;
        // `len` and `as_mut_ptr` are each called once, as the contract says.
        // On every refusal below, `memory` is dropped and so released.
        let supplied = memory.len();
        if supplied < len {
            return Err(failed(std::io::Error::other(format!(
                "allocator returned {supplied} bytes"
            ))));
        }
        if supplied > isize::MAX as usize {
            return Err(failed(std::io::Error::other(format!(
                "allocator returned {supplied} bytes, more than isize::MAX"
            ))));
        }
        let Some(ptr) = NonNull::new(memory.as_mut_ptr()) else {
            return Err(failed(std::io::Error::other(
                "allocator returned a null pointer",
            )));
        };
        Ok(Self {
            ptr,
            len,
            owner: StorageOwner::Caller(memory),
        })
    }

    /// Bytes for a `len`-byte window: the heap up to `source.max_owned`, the
    /// source's allocator above it.
    fn try_for(len: usize, source: &WindowSource) -> RarResult<Self> {
        if let Some(allocator) = source.allocator.as_deref()
            && len as u64 > source.max_owned
        {
            if len as u64 > source.max_allocated {
                return Err(RarError::DictionaryTooLarge {
                    size: len as u64,
                    max: source.max_allocated,
                });
            }
            return Self::try_from_allocator(len, allocator);
        }
        Self::try_contiguous(len).map_err(|_| RarError::AllocationFailed { bytes: len as u64 })
    }

    #[inline(always)]
    fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` addresses `len` initialized bytes this storage owns
        // exclusively (zeroed heap memory, or caller memory, which the
        // `WindowMemory` contract makes readable for its whole length).
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as `as_slice`, and `&mut self` makes the borrow unique.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    #[inline(always)]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline(always)]
    fn get(&self, idx: usize) -> u8 {
        self.as_slice()[idx]
    }

    #[inline(always)]
    fn set(&mut self, idx: usize, value: u8) {
        self.as_mut_slice()[idx] = value;
    }

    /// Store one byte without the slice bounds check.
    ///
    /// # Safety
    ///
    /// `idx` must be `< self.len()`.
    #[inline(always)]
    unsafe fn set_unchecked(&mut self, idx: usize, value: u8) {
        debug_assert!(idx < self.len);
        unsafe { *self.ptr.as_ptr().add(idx) = value };
    }

    fn copy_from_slice(&mut self, start: usize, bytes: &[u8]) {
        self.as_mut_slice()[start..start + bytes.len()].copy_from_slice(bytes);
    }

    fn fill(&mut self, start: usize, len: usize, value: u8) {
        self.as_mut_slice()[start..start + len].fill(value);
    }

    fn fill_all(&mut self, value: u8) {
        self.as_mut_slice().fill(value);
    }

    fn extend_from_range(&self, start: usize, len: usize, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.as_slice()[start..start + len]);
    }

    fn write_range_to_writer<W: Write + ?Sized>(
        &self,
        start: usize,
        len: usize,
        writer: &mut W,
    ) -> std::io::Result<()> {
        writer.write_all(&self.as_slice()[start..start + len])
    }

    #[cfg(test)]
    fn is_caller_memory(&self) -> bool {
        matches!(self.owner, StorageOwner::Caller(_))
    }
}

/// Where a [`Window`] gets its bytes, taken from [`Limits`](crate::Limits),
/// and where a RAR 2.9 decoder built alongside it gets its PPMd model arena.
///
/// The default puts every window and every arena in the decoder's own memory,
/// which is what a decoder built without limits always did.
#[derive(Clone)]
pub(crate) struct WindowSource {
    /// Largest window allocated on the heap when an allocator is set.
    max_owned: u64,
    allocator: Option<Arc<dyn WindowAllocator>>,
    /// Largest window the allocator is asked for.
    max_allocated: u64,
    /// Largest PPMd model arena kept in the decoder's own memory when an
    /// allocator is set.
    max_owned_ppmd_arena: u64,
}

impl Default for WindowSource {
    fn default() -> Self {
        Self {
            max_owned: u64::MAX,
            allocator: None,
            max_allocated: 0,
            max_owned_ppmd_arena: u64::MAX,
        }
    }
}

impl WindowSource {
    pub(crate) fn new(
        max_owned: u64,
        allocator: Option<Arc<dyn WindowAllocator>>,
        max_allocated: u64,
    ) -> Self {
        Self {
            max_owned,
            allocator,
            max_allocated,
            max_owned_ppmd_arena: u64::MAX,
        }
    }

    /// Lend PPMd model arenas above `bytes` from the allocator, if one is set.
    #[must_use]
    pub(crate) fn with_max_owned_ppmd_arena(mut self, bytes: u64) -> Self {
        self.max_owned_ppmd_arena = bytes;
        self
    }

    /// The allocator and the in-RAM limit PPMd model arenas are lent under,
    /// or `None` when every arena stays in the decoder's own memory.
    pub(crate) fn ppmd_arena_lender(&self) -> Option<(&Arc<dyn WindowAllocator>, u64)> {
        let allocator = self.allocator.as_ref()?;
        Some((allocator, self.max_owned_ppmd_arena))
    }

    /// Largest dictionary this source admits: the in-RAM limit, or with an
    /// allocator the larger of it and the allocator's ceiling. Never more
    /// than `isize::MAX`, so an admitted dictionary size fits a `usize` and
    /// one allocation on every target.
    pub(crate) fn max_dict_size(&self) -> u64 {
        let limit = if self.allocator.is_some() {
            self.max_owned.max(self.max_allocated)
        } else {
            self.max_owned
        };
        limit.min(isize::MAX as u64)
    }
}

/// Sliding window ring buffer used during LZ decompression.
pub struct Window {
    /// The ring buffer. `buf.len()` is the *allocated* size, which can exceed
    /// `dict_size` after a shrinking reuse — see [`Window::ensure_capacity`].
    /// Nothing outside `[0, dict_size)` is ever read or written.
    buf: WindowStorage,
    /// Where `buf` came from, and where a larger one comes from.
    source: WindowSource,
    /// Logical dictionary size, mirroring the oracle's `MaxWinSize` (which is
    /// likewise distinct from its `AllocWinSize`, unpack.cpp:107-157). Every
    /// ring/wrap computation uses this, never `buf.len()`.
    ///
    /// Invariant: `0 < dict_size <= buf.len()`.
    dict_size: usize,
    /// Current write position (wraps at `dict_size`).
    ///
    /// Invariant: `pos < dict_size` at all times. Every path that advances the
    /// cursor re-wraps before it returns, and [`Window::ensure_capacity`]
    /// re-wraps after a shrink. [`Window::put_byte`] relies on this invariant
    /// for an unchecked store on the per-literal hot path.
    pos: usize,
    /// True once the write cursor has wrapped at least once, i.e. the whole
    /// logical dictionary has been written since the last reset. Cached
    /// equivalent of `total_written >= dict_size` (the oracle's `FirstWinDone`,
    /// unpackinline.cpp:31-35) so `copy_advance` does not have to redo the
    /// widening compare for every match.
    first_win_done: bool,
    /// Total number of bytes ever written (monotonically increasing).
    total_written: u64,
    /// Absolute dictionary position consumed by the external writer.
    total_flushed: u64,
    /// Absolute output ranges that advanced the dictionary but must not be
    /// emitted to callers (truncated final matches). Almost always empty, so
    /// the visible output is derived as the complement — this keeps the
    /// per-literal hot path free of range bookkeeping.
    invisible_ranges: Vec<(u64, u64)>,
    /// Invisible bytes inside `[total_flushed, total_written)`, kept as a
    /// running total.
    ///
    /// `unflushed_bytes` is polled once per decoded symbol by both RAR4 decode
    /// loops (the yield-threshold test) and it used to derive this by walking
    /// `invisible_ranges` on every call — linear in a list that only shrinks at
    /// a flush. Maintaining the total instead makes that a subtraction: it is
    /// added to where a range is recorded, and recomputed only where
    /// `total_flushed` moves, which is a flush boundary and already cold.
    invisible_pending: u64,
}

impl Window {
    /// Create a new window with the given dictionary size.
    ///
    /// The dictionary size determines the maximum lookback distance for
    /// length-distance copies.
    pub fn new(dict_size: usize) -> Self {
        Self::try_new(dict_size).expect("window allocation failed")
    }

    /// Fallibly create a new window with the given dictionary size.
    ///
    /// Use fallible allocation on production paths so a crafted large-window
    /// archive cannot abort the daemon through Rust's infallible Vec allocation.
    pub fn try_new(dict_size: usize) -> RarResult<Self> {
        Self::try_new_in(dict_size, &WindowSource::default())
    }

    /// Fallibly create a new window whose bytes come from `source`: the heap
    /// up to its in-RAM limit, its allocator above it. The source is kept for
    /// [`Window::ensure_capacity`].
    pub(crate) fn try_new_in(dict_size: usize, source: &WindowSource) -> RarResult<Self> {
        if dict_size == 0 {
            return Err(RarError::DictionaryTooLarge { size: 0, max: 0 });
        }

        let buf = WindowStorage::try_for(dict_size, source)?;

        Ok(Self {
            buf,
            source: source.clone(),
            dict_size,
            pos: 0,
            first_win_done: false,
            total_written: 0,
            total_flushed: 0,
            invisible_ranges: Vec::new(),
            invisible_pending: 0,
        })
    }

    /// Grow the allocation if needed and set the logical dictionary size.
    ///
    /// Mirrors the oracle's `AllocWinSize` handling (unpack.cpp:107-157): a
    /// request that fits the current allocation only re-points the logical
    /// size — window contents are left untouched and no memory is faulted in.
    /// A larger request allocates a fresh buffer (zeroed on the heap, as the
    /// caller left it from a window allocator), which necessarily discards the
    /// previous history, so callers that grow must follow with
    /// [`Window::reset_for_reuse`] (or start a fresh non-solid member).
    pub fn ensure_capacity(&mut self, dict_size: usize) -> RarResult<()> {
        if dict_size == 0 {
            return Err(RarError::DictionaryTooLarge { size: 0, max: 0 });
        }

        if dict_size > self.buf.len() {
            // The old storage, caller memory included, is dropped once the new
            // one is in place.
            self.buf = WindowStorage::try_for(dict_size, &self.source)?;
        }

        self.dict_size = dict_size;
        // Restore the `pos < dict_size` invariant after a shrink; the cursor is
        // meaningless across a size change anyway and `reset_for_reuse` zeroes
        // it right after, but the unchecked store in `put_byte` must never see
        // a stale out-of-range cursor.
        if self.pos >= dict_size {
            self.pos %= dict_size;
        }
        self.first_win_done = self.total_written >= dict_size as u64;
        Ok(())
    }

    /// Reuse this window for a new non-solid member with `dict_size` bytes.
    ///
    /// Deliberately does **not** memset the buffer — the oracle dropped its own
    /// window memset for exactly this reason (unpack.cpp:149-153), because the
    /// `FirstWinDone` guard in `CopyString` already makes decoding independent
    /// of leftover bytes: with `total_written == 0`, `pos == 0` and
    /// `first_win_done == false`, every `distance >= 1` is `> pos` and routes
    /// to the zero-fill path, and once `pos` has advanced, an in-range
    /// `distance <= pos` can only reach bytes written since this reset. After
    /// the cursor wraps, `first_win_done` is true only because all `dict_size`
    /// bytes have been rewritten. Skipping the memset keeps a multi-gigabyte
    /// RAR7 dictionary from being re-committed once per member.
    ///
    /// The same guard is why window memory from a
    /// [`WindowAllocator`] needs no zeroing: a new window starts in exactly
    /// this state, so no decoder reads a byte of it before writing that byte.
    /// The other readers are bounded the same way: output and filter reads
    /// (`try_copy_output`, `copy_output_into`, `write_range_to_writer`) only
    /// reach the last `dict_size` bytes of `total_written`, and a distance-0
    /// copy, which would advance over unwritten bytes, comes from no decoder
    /// (RAR 1.5 zero-fills it, every other format decodes distances from 1).
    ///
    /// `get_byte` is the one accessor without that guard; it is used by tests
    /// only and must not be used to read pre-reset history.
    pub fn reset_for_reuse(&mut self, dict_size: usize) -> RarResult<()> {
        self.ensure_capacity(dict_size)?;
        self.pos = 0;
        self.first_win_done = false;
        self.total_written = 0;
        self.total_flushed = 0;
        self.invisible_ranges.clear();
        self.invisible_pending = 0;
        Ok(())
    }

    /// Bytes currently allocated for the ring buffer.
    ///
    /// Always `>= dict_size()`; they differ only after a shrinking reuse.
    pub fn allocated_size(&self) -> usize {
        self.buf.len()
    }

    /// Whether the ring buffer came from a [`WindowAllocator`].
    #[cfg(test)]
    pub(crate) fn uses_caller_memory(&self) -> bool {
        self.buf.is_caller_memory()
    }

    /// Record a dictionary-only advance: bytes in `[start_total,
    /// start_total + len)` advanced the window but must not reach callers.
    fn mark_invisible(&mut self, start_total: u64, len: u64) {
        if len == 0 {
            return;
        }
        // Recorded at the write frontier, so the new range is always at or
        // after `total_flushed` and entirely inside the unflushed span.
        debug_assert!(start_total >= self.total_flushed);
        self.invisible_pending += len;
        if let Some((last_start, last_len)) = self.invisible_ranges.last_mut()
            && last_start.saturating_add(*last_len) == start_total
        {
            *last_len += len;
            return;
        }
        self.invisible_ranges.push((start_total, len));
    }

    /// Sum of invisible bytes intersecting `[start, end)`.
    fn invisible_overlap(&self, start: u64, end: u64) -> u64 {
        if self.invisible_ranges.is_empty() {
            return 0;
        }
        self.invisible_ranges
            .iter()
            .map(|&(inv_start, inv_len)| {
                let inv_end = inv_start.saturating_add(inv_len);
                let overlap_start = inv_start.max(start);
                let overlap_end = inv_end.min(end);
                overlap_end.saturating_sub(overlap_start)
            })
            .sum()
    }

    /// Re-derive [`Window::invisible_pending`] after the flushed border moved.
    ///
    /// The only place the running total cannot be updated incrementally: a
    /// flush can stop part-way through an invisible range. Every caller is a
    /// flush or mark-flushed boundary, so the walk happens once per flush
    /// instead of once per decoded symbol.
    fn resync_invisible_pending(&mut self) {
        self.invisible_pending = self.invisible_overlap(self.total_flushed, self.total_written);
    }

    /// Drop invisible ranges that ended at or before the flushed border.
    fn gc_invisible(&mut self) {
        if self.invisible_ranges.is_empty() {
            return;
        }
        let border = self.total_flushed;
        self.invisible_ranges
            .retain(|&(start, len)| start.saturating_add(len) > border);
    }

    /// Write a single literal byte to the window.
    #[inline(always)]
    pub fn put_byte(&mut self, b: u8) {
        // SAFETY: `pos < dict_size <= buf.len()` is a type invariant (see the
        // field docs) — every cursor-advancing path re-wraps before returning —
        // so this store is in bounds. It is written unchecked because this is
        // the per-literal hot path and the bounds check is otherwise re-proved
        // on every decoded byte.
        unsafe { self.buf.set_unchecked(self.pos, b) };
        self.pos += 1;
        if self.pos == self.dict_size {
            self.pos = 0;
            self.first_win_done = true;
        }
        self.total_written += 1;
    }

    /// Write an up-to-8-byte literal batch from the parallel apply loop.
    ///
    /// A full batch away from the window edge compiles to one fixed 8-byte
    /// store; the variable-length `put_bytes` path costs a memmove call per
    /// batch, which dominates the apply phase on literal-heavy streams.
    #[inline(always)]
    pub fn put_literal_batch(&mut self, bytes: &[u8; 8], n: usize) {
        debug_assert!((1..=8).contains(&n));
        if n == 8 && self.pos + 8 <= self.dict_size {
            // SAFETY: `pos + 8 <= dict_size <= buf.len()`, so the 8 byte store
            // is fully in bounds. `bytes` is a caller-owned array and cannot
            // alias the window.
            unsafe {
                store_u64(
                    self.buf.as_mut_ptr().add(self.pos),
                    u64::from_ne_bytes(*bytes),
                )
            };
            self.pos += 8;
            if self.pos == self.dict_size {
                self.pos = 0;
                self.first_win_done = true;
            }
            self.total_written += 8;
            return;
        }
        self.put_bytes(&bytes[..n]);
    }

    /// Write 1..=4 literals, literal `i` in bits `8 * i` of `packed`.
    ///
    /// For a caller that passes a constant `n`, a write away from the window
    /// edge compiles to one or two fixed-width stores of exactly `n` bytes.
    #[inline(always)]
    pub(crate) fn put_short_literals(&mut self, packed: u32, n: usize) {
        debug_assert!((1..=4).contains(&n));
        let bytes = packed.to_le_bytes();
        let end = self.pos + n;
        if end < self.dict_size
            && let Some(out) = self.buf.as_mut_slice().get_mut(self.pos..end)
        {
            out.copy_from_slice(&bytes[..n]);
            self.pos = end;
            self.total_written += n as u64;
            return;
        }
        self.put_bytes(&bytes[..n]);
    }

    /// Write a contiguous slice of literal bytes to the window.
    #[inline]
    pub fn put_bytes(&mut self, bytes: &[u8]) {
        let length = bytes.len();
        if length == 0 {
            return;
        }

        let dict_size = self.dict_size;
        let dst = self.pos;

        if dst + length <= dict_size {
            if length <= 8 {
                // Short literal runs — the parallel apply loop's tail batches
                // and the RAR4 filter tails — are cheaper as inline stores than
                // as the `memcpy` call `copy_from_slice` lowers to.
                //
                // SAFETY: `dst + length <= dict_size <= buf.len()`, so every
                // store is in bounds; `bytes` is caller-owned and cannot alias
                // the window.
                unsafe {
                    let out = self.buf.as_mut_ptr().add(dst);
                    for (i, &b) in bytes.iter().enumerate() {
                        *out.add(i) = b;
                    }
                }
            } else {
                self.buf.copy_from_slice(dst, bytes);
            }
            self.pos = dst + length;
            if self.pos == dict_size {
                self.pos = 0;
                self.first_win_done = true;
            }
        } else {
            // Split the write at the dictionary boundary. A run longer than the
            // dictionary would wrap more than once; callers never do that, but
            // the loop keeps the `pos < dict_size` invariant unconditional.
            let mut rest = bytes;
            while !rest.is_empty() {
                let chunk = rest.len().min(dict_size - self.pos);
                self.buf.copy_from_slice(self.pos, &rest[..chunk]);
                self.pos += chunk;
                if self.pos == dict_size {
                    self.pos = 0;
                    self.first_win_done = true;
                }
                rest = &rest[chunk..];
            }
        }

        self.total_written += length as u64;
    }

    /// Whether the ring has wrapped since its last reset, which selects the
    /// kind of [`ReplaySpan`] it can lend.
    #[inline]
    pub(crate) fn has_wrapped(&self) -> bool {
        self.first_win_done
    }

    /// Bytes from the cursor to the last position a [`ReplaySpan`] lets an item
    /// start at; 0 when a span lent now would refuse every item.
    #[inline]
    pub(crate) fn replay_room(&self) -> usize {
        self.dict_size
            .saturating_sub(REPLAY_MARGIN)
            .saturating_sub(self.pos)
    }

    /// Lend the ring from the cursor on, for items that start within the next
    /// `budget` bytes. The caller must hand [`ReplaySpan::written`] to
    /// [`Window::commit_replay`] before it uses the window again.
    #[inline]
    pub(crate) fn replay_span<const FIRST_LAP: bool>(
        &mut self,
        budget: u64,
    ) -> ReplaySpan<'_, FIRST_LAP> {
        assert_ne!(FIRST_LAP, self.first_win_done);
        let start = self.pos;
        let budget = usize::try_from(budget).unwrap_or(usize::MAX);
        let ring = &mut self.buf.as_mut_slice()[..self.dict_size];
        let stop = ring
            .len()
            .saturating_sub(REPLAY_MARGIN)
            .min(start.saturating_add(budget));
        ReplaySpan {
            ring,
            pos: start,
            start,
            stop,
        }
    }

    /// Advance the cursor over what a [`ReplaySpan`] wrote.
    #[inline]
    pub(crate) fn commit_replay(&mut self, written: usize) {
        // Holds by the span's margin; `put_byte` depends on it.
        assert!(written < self.dict_size - self.pos);
        self.pos += written;
        self.total_written += written as u64;
    }

    /// Copy a match that is guaranteed not to wrap the ring.
    ///
    /// Callers must have checked `length <= MAX_INC_LZ_MATCH`, `src <
    /// fast_limit` and `pos < fast_limit` with `fast_limit = dict_size -
    /// MAX_INC_LZ_MATCH`, so both `src + length` and `pos + length` stay below
    /// `dict_size` and neither run wraps — the same precondition the oracle
    /// uses to drop its wrap handling (unpackinline.cpp:51-53).
    ///
    /// Everything below addresses the source through `src`, exactly like the
    /// oracle, rather than through `dst - distance`. The two coincide for an
    /// ordinary match, but a match whose source wrapped around the ring has
    /// `src > dst`, where `dst - distance` would run off the front of the
    /// buffer.
    ///
    /// Dispatch is therefore on `gap = |dst - src|`, not on `distance`: for
    /// `src < dst` they are equal, and for a wrapped source `gap = dict_size -
    /// distance`, which is what actually bounds how far a block load may reach
    /// into bytes this copy is still writing.
    #[inline]
    fn copy_no_wrap_fast(&mut self, src: usize, length: usize) {
        let dst = self.pos;
        debug_assert!(length > 0);
        debug_assert!(src + length <= self.dict_size);
        debug_assert!(dst + length <= self.dict_size);

        // SAFETY: the debug assertions above restate the caller's guarantees:
        // `src`, `dst` and both `+ length` ends are inside the single window
        // allocation.
        unsafe { copy_no_wrap(self.buf.as_mut_ptr(), src, dst, length) };

        self.pos = dst + length;
        self.total_written += length as u64;
    }

    /// Copy `length` bytes from `distance` bytes back in the output.
    ///
    /// Handles overlapping copies correctly (e.g., distance=1, length=100
    /// repeats the last byte 100 times).
    #[inline]
    fn copy_advance(&mut self, distance: usize, length: usize) -> RarResult<()> {
        let dict_size = self.dict_size;
        debug_assert_eq!(
            self.first_win_done,
            self.total_written >= dict_size as u64,
            "cached first_win_done drifted from the write counter"
        );
        if length == 0 {
            return Ok(());
        }

        // No RAR decoder can produce distance 0: RAR5/RAR3/RAR2 distances are
        // decoded as `base + 1`, and the repeat-distance caches are seeded with
        // `usize::MAX` (rar4.rs:184, rar4_old.rs:363/953, lz/mod.rs:133) so an
        // unused slot zero-fills instead of aliasing distance 0. RAR 1.5 routes
        // 0 through `copy_rar15_with_visible_len` before it gets here. But
        // `Window` is a public API (`weaver_unrar::decompress::lz::window`), so
        // an external caller can still pass 0, and the arm is what keeps that
        // from becoming a non-terminating expansion in `copy_no_wrap_fast`.
        // It stays: it costs one perfectly-predicted compare per match.
        //
        // Semantics match the oracle, whose `CopyString` with `Distance == 0`
        // has `SrcPtr == UnpPtr` and copies the window onto itself — a pure
        // cursor advance that preserves the existing dictionary bytes.
        if distance == 0 {
            self.advance_preserving_window(length);
            return Ok(());
        }

        if distance > dict_size || (distance > self.pos && !self.first_win_done) {
            self.fill_zeroes_advance(length);
            return Ok(());
        }

        let src = if distance <= self.pos {
            self.pos - distance
        } else {
            dict_size - (distance - self.pos)
        };

        // Fast path: distance=1 is byte-fill (very common RLE pattern).
        if distance == 1 {
            let byte = self.buf.get(src);
            let dst = self.pos;
            if dst + length <= dict_size {
                self.buf.fill(dst, length, byte);
                self.pos = dst + length;
                if self.pos == dict_size {
                    self.pos = 0;
                    self.first_win_done = true;
                }
            } else {
                let mut remaining = length;
                while remaining > 0 {
                    let chunk = remaining.min(dict_size - self.pos);
                    self.buf.fill(self.pos, chunk, byte);
                    self.pos += chunk;
                    if self.pos == dict_size {
                        self.pos = 0;
                        self.first_win_done = true;
                    }
                    remaining -= chunk;
                }
            }
            self.total_written += length as u64;
            return Ok(());
        }

        // If both pointers are sufficiently far
        // from the end of the window, CopyString can avoid wrap handling for
        // the maximum legal match length, not just for this specific length.
        // `pos + length < dict_size` then holds, so this path never wraps and
        // never touches `first_win_done`.
        let fast_limit = dict_size.saturating_sub(MAX_INC_LZ_MATCH);
        if length <= MAX_INC_LZ_MATCH && src < fast_limit && self.pos < fast_limit {
            self.copy_no_wrap_fast(src, length);
            return Ok(());
        }

        // General path with wrap handling and overlap support.
        // Keep it branch-light and forward-copying.
        let mut src = src;
        let mut dst = self.pos;
        let mut remaining = length;

        while remaining > 0 {
            let byte = self.buf.get(src);
            self.buf.set(dst, byte);
            src += 1;
            if src == dict_size {
                src = 0;
            }
            dst += 1;
            if dst == dict_size {
                dst = 0;
                self.first_win_done = true;
            }
            remaining -= 1;
        }

        self.pos = dst;
        self.total_written += length as u64;
        Ok(())
    }

    /// Copy `length` bytes from `distance` bytes back and expose all copied bytes.
    ///
    /// Handles overlapping copies correctly (e.g., distance=1, length=100
    /// repeats the last byte 100 times).
    #[inline]
    pub fn copy(&mut self, distance: usize, length: usize) -> RarResult<()> {
        self.copy_with_visible_len(distance, length, length)
    }

    /// Copy a full match into the dictionary while exposing only `visible_len`.
    ///
    /// Advance the sliding dictionary by the complete match even when a
    /// malformed final match crosses the declared unpacked size. Only the bytes
    /// within the declared member size are emitted to callers.
    #[inline]
    pub(crate) fn copy_with_visible_len(
        &mut self,
        distance: usize,
        length: usize,
        visible_len: usize,
    ) -> RarResult<()> {
        let start_total = self.total_written;
        self.copy_advance(distance, length)?;
        let visible = visible_len.min(length);
        if visible < length {
            self.mark_invisible(start_total + visible as u64, (length - visible) as u64);
        }
        Ok(())
    }

    /// Copy for RAR 1.5 damaged-stream compatibility.
    ///
    /// RAR 1.5 zero-fills invalid pre-window, oversize, and
    /// zero-distance matches instead of hard-failing. Valid streams never use
    /// distance zero, but this keeps damaged old-RAR recovery aligned.
    pub(crate) fn copy_rar15_with_visible_len(
        &mut self,
        distance: usize,
        length: usize,
        visible_len: usize,
    ) -> RarResult<()> {
        let start_total = self.total_written;
        if distance == 0 {
            self.fill_zeroes_advance(length);
        } else {
            self.copy_advance(distance, length)?;
        }
        let visible = visible_len.min(length);
        if visible < length {
            self.mark_invisible(start_total + visible as u64, (length - visible) as u64);
        }
        Ok(())
    }

    fn fill_zeroes_advance(&mut self, length: usize) {
        let dict_size = self.dict_size;
        let mut remaining = length;
        while remaining > 0 {
            let chunk = remaining.min(dict_size - self.pos);
            self.buf.fill(self.pos, chunk, 0);
            self.pos += chunk;
            if self.pos == dict_size {
                self.pos = 0;
                self.first_win_done = true;
            }
            remaining -= chunk;
        }
        self.total_written += length as u64;
    }

    fn advance_preserving_window(&mut self, length: usize) {
        let dict_size = self.dict_size;
        if self.pos + length >= dict_size {
            self.first_win_done = true;
        }
        self.pos = (self.pos + length) % dict_size;
        self.total_written += length as u64;
    }

    /// Get a byte at a specific distance back from the current position.
    ///
    /// `distance` is 1-based: distance=1 returns the last byte written.
    ///
    /// Unlike `copy`, this has no `first_win_done` guard, so a distance beyond
    /// what has been written since the last reset reads whatever the buffer
    /// holds there. That is zero after [`Window::try_new`] / [`Window::reset`]
    /// but stale after [`Window::reset_for_reuse`], and whatever the caller
    /// left in memory from a [`WindowAllocator`]; no decoder uses it.
    #[inline]
    pub fn get_byte(&self, distance: usize) -> u8 {
        let dict_size = self.dict_size;
        let idx = if distance <= self.pos {
            self.pos - distance
        } else {
            dict_size - (distance - self.pos)
        };
        self.buf.get(idx)
    }

    /// Total number of bytes ever written to the window.
    pub fn total_written(&self) -> u64 {
        self.total_written
    }

    /// Current write position in the ring buffer.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Get the logical dictionary size (maximum lookback distance).
    ///
    /// This is the size the ring wraps at, not the size of the underlying
    /// allocation — see [`Window::allocated_size`].
    pub fn dict_size(&self) -> usize {
        self.dict_size
    }

    /// Copy output bytes from the window into the destination buffer.
    ///
    /// `start_total` is the absolute position (based on total_written) to start copying.
    /// `len` is the number of bytes to copy.
    /// Returns the bytes copied.
    pub fn try_copy_output(&self, start_total: u64, len: usize) -> RarResult<Vec<u8>> {
        let end_total =
            start_total
                .checked_add(len as u64)
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "window output range overflows u64".to_string(),
                })?;
        if start_total > self.total_written || end_total > self.total_written {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "window output range [{start_total}, {end_total}) exceeds written output {}",
                    self.total_written
                ),
            });
        }

        let dict_size = self.dict_size;
        // Compared in u64: history 4 GiB back must not narrow into range.
        let distance = self.total_written - start_total;
        if distance > dict_size as u64 {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "window output start {start_total} is outside the {} byte dictionary history",
                    dict_size
                ),
            });
        }
        let distance = distance as usize;

        let mut result = Vec::with_capacity(len);

        let mut idx = if distance <= self.pos {
            self.pos - distance
        } else {
            dict_size - (distance - self.pos)
        };

        let mut remaining = len;
        while remaining > 0 {
            let contig = (dict_size - idx).min(remaining);
            self.buf.extend_from_range(idx, contig, &mut result);
            idx = (idx + contig) % dict_size;
            remaining -= contig;
        }

        Ok(result)
    }

    /// Borrow output bytes in place: `None` when the range wraps the ring or is
    /// one [`Window::copy_output_into`] would refuse.
    pub(crate) fn contiguous_output(&self, start_total: u64, len: usize) -> Option<&[u8]> {
        let end_total = start_total.checked_add(len as u64)?;
        let distance = self.total_written.checked_sub(start_total)?;
        if end_total > self.total_written || distance > self.dict_size as u64 {
            return None;
        }
        let distance = distance as usize;
        let start = if distance <= self.pos {
            self.pos - distance
        } else {
            self.dict_size - (distance - self.pos)
        };
        self.buf.as_slice()[..self.dict_size].get(start..start.checked_add(len)?)
    }

    /// Copy output bytes from the window into a caller-owned buffer.
    ///
    /// Same range validation and ring-wrap semantics as
    /// [`Window::try_copy_output`], but reuses `out`'s allocation instead of
    /// returning a fresh `Vec`: `out` is cleared and refilled with exactly
    /// `len` bytes. RAR4 stages every VM filter block through this, so the
    /// staging allocation is paid once per member rather than once per block.
    pub fn copy_output_into(
        &self,
        start_total: u64,
        len: usize,
        out: &mut Vec<u8>,
    ) -> RarResult<()> {
        let end_total =
            start_total
                .checked_add(len as u64)
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "window output range overflows u64".to_string(),
                })?;
        if start_total > self.total_written || end_total > self.total_written {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "window output range [{start_total}, {end_total}) exceeds written output {}",
                    self.total_written
                ),
            });
        }

        let dict_size = self.dict_size;
        // Compared in u64: history 4 GiB back must not narrow into range.
        let distance = self.total_written - start_total;
        if distance > dict_size as u64 {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "window output start {start_total} is outside the {} byte dictionary history",
                    dict_size
                ),
            });
        }
        let distance = distance as usize;

        out.clear();
        out.reserve(len);

        let mut idx = if distance <= self.pos {
            self.pos - distance
        } else {
            dict_size - (distance - self.pos)
        };

        let mut remaining = len;
        while remaining > 0 {
            let contig = (dict_size - idx).min(remaining);
            self.buf.extend_from_range(idx, contig, out);
            idx = (idx + contig) % dict_size;
            remaining -= contig;
        }

        Ok(())
    }

    #[cfg(test)]
    pub fn copy_output(&self, start_total: u64, len: usize) -> Vec<u8> {
        self.try_copy_output(start_total, len)
            .expect("valid window output range")
    }

    /// Flush unflushed bytes from the window to a writer.
    ///
    /// Writes all bytes between `total_flushed` and `total_written` to the
    /// provided writer. Handles ring buffer wrap-around correctly.
    /// Returns the number of bytes written.
    pub fn flush_to_writer<W: Write + ?Sized>(&mut self, writer: &mut W) -> std::io::Result<u64> {
        let unflushed = self.unflushed_bytes();
        if unflushed == 0 {
            self.total_flushed = self.total_written;
            self.gc_invisible();
            self.resync_invisible_pending();
            return Ok(0);
        }

        let dict_size = self.dict_size;
        if unflushed > dict_size as u64 {
            return Err(RarError::corrupt(format!(
                "window overrun: {unflushed} unflushed bytes exceeds dictionary size {dict_size}"
            ))
            .into_io());
        }
        self.write_visible_span(self.total_flushed, self.total_written, writer)?;
        self.total_flushed = self.total_written;
        self.gc_invisible();
        self.resync_invisible_pending();
        Ok(unflushed)
    }

    /// Write the visible bytes of `[start, end)` to `writer`, skipping any
    /// invisible ranges. Ranges are stored in increasing start order.
    fn write_visible_span<W: Write + ?Sized>(
        &self,
        start: u64,
        end: u64,
        writer: &mut W,
    ) -> std::io::Result<u64> {
        let mut written = 0u64;
        let mut cursor = start;
        if !self.invisible_ranges.is_empty() {
            for &(inv_start, inv_len) in &self.invisible_ranges {
                let inv_end = inv_start.saturating_add(inv_len);
                if inv_end <= cursor {
                    continue;
                }
                if inv_start >= end {
                    break;
                }
                if inv_start > cursor {
                    let gap_end = inv_start.min(end);
                    self.write_range_to_writer(cursor, (gap_end - cursor) as usize, writer)?;
                    written += gap_end - cursor;
                }
                cursor = cursor.max(inv_end.min(end));
            }
        }
        if cursor < end {
            self.write_range_to_writer(cursor, (end - cursor) as usize, writer)?;
            written += end - cursor;
        }
        Ok(written)
    }

    /// Flush visible output up to `up_to`, advancing across hidden dictionary
    /// bytes without emitting them.
    pub(crate) fn flush_visible_until<W: Write + ?Sized>(
        &mut self,
        up_to: u64,
        writer: &mut W,
    ) -> std::io::Result<u64> {
        let target = up_to.min(self.total_written);
        if target <= self.total_flushed {
            return Ok(0);
        }

        let written = self.write_visible_span(self.total_flushed, target, writer)?;
        self.total_flushed = target;
        self.gc_invisible();
        self.resync_invisible_pending();
        Ok(written)
    }

    /// Number of unflushed bytes currently in the window.
    #[inline(always)]
    pub fn unflushed_bytes(&self) -> u64 {
        let span = self.total_written.saturating_sub(self.total_flushed);
        debug_assert_eq!(
            self.invisible_pending,
            self.invisible_overlap(self.total_flushed, self.total_written),
            "invisible running total drifted from the range list"
        );
        span.saturating_sub(self.invisible_pending)
    }

    /// Absolute position up to which data has been flushed.
    pub fn total_flushed(&self) -> u64 {
        self.total_flushed
    }

    /// Write a specific absolute output range to a writer without advancing
    /// the flushed marker.
    pub fn write_range_to_writer<W: Write + ?Sized>(
        &self,
        start_total: u64,
        len: usize,
        writer: &mut W,
    ) -> std::io::Result<()> {
        if len == 0 {
            return Ok(());
        }

        let dict_size = self.dict_size;
        let end_total = start_total
            .checked_add(len as u64)
            .ok_or_else(|| RarError::corrupt("range overflow").into_io())?;
        if end_total > self.total_written {
            return Err(RarError::corrupt(format!(
                "requested range [{start_total}, {end_total}) exceeds total written {}",
                self.total_written
            ))
            .into_io());
        }
        let distance_from_end = self.total_written.checked_sub(start_total).ok_or_else(|| {
            RarError::corrupt(format!(
                "requested range start {start_total} exceeds total written {}",
                self.total_written
            ))
            .into_io()
        })?;
        if distance_from_end > dict_size as u64 {
            return Err(RarError::corrupt(format!(
                "requested range start {start_total} is older than window capacity {dict_size}"
            ))
            .into_io());
        }

        let distance = distance_from_end as usize;
        let mut idx = if distance <= self.pos {
            self.pos - distance
        } else {
            dict_size - (distance - self.pos)
        };

        let mut remaining = len;
        while remaining > 0 {
            let contig = (dict_size - idx).min(remaining);
            self.buf.write_range_to_writer(idx, contig, writer)?;
            idx = (idx + contig) % dict_size;
            remaining -= contig;
        }

        Ok(())
    }

    /// Manually mark data as flushed up to a given total position.
    /// Used when data is extracted via `copy_output` and written externally.
    pub fn mark_flushed(&mut self, up_to: u64) {
        self.total_flushed = up_to.min(self.total_written);
        self.gc_invisible();
        self.resync_invisible_pending();
    }

    /// Reset the window for a new file (non-solid mode), zeroing the buffer.
    ///
    /// Test-only in intent: the memset makes assertions about "unwritten"
    /// window bytes trivially checkable, but it commits (and dirties) the whole
    /// dictionary. Production reuse paths should call
    /// [`Window::reset_for_reuse`], which the oracle's own dropped memset
    /// (unpack.cpp:149-153) shows to be sufficient.
    pub fn reset(&mut self) {
        self.buf.fill_all(0);
        self.pos = 0;
        self.first_win_done = false;
        self.total_written = 0;
        self.total_flushed = 0;
        self.invisible_ranges.clear();
        self.invisible_pending = 0;
    }

    /// The logical dictionary contents, for tests that compare the whole ring
    /// against a reference model (this is what catches a wildcopy overrun).
    #[cfg(test)]
    fn logical_buffer(&self) -> &[u8] {
        &self.buf.as_slice()[..self.dict_size]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic, positionally distinct filler. Uniform bytes would hide
    /// off-by-one errors in the block copy paths.
    fn junk_byte(i: usize) -> u8 {
        let x = (i as u64)
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (x >> 33) as u8
    }

    /// Byte-exact model of the oracle's `CopyString` (unpackinline.cpp:13-112),
    /// written as the naive ring walk with no fast paths at all. Every block
    /// copy in `Window` must reproduce it exactly, including the bytes it does
    /// *not* touch.
    struct RefWindow {
        buf: Vec<u8>,
        pos: usize,
        total: u64,
    }

    impl RefWindow {
        fn new(dict_size: usize) -> Self {
            Self {
                buf: vec![0; dict_size],
                pos: 0,
                total: 0,
            }
        }

        fn put_byte(&mut self, b: u8) {
            let n = self.buf.len();
            self.buf[self.pos] = b;
            self.pos = (self.pos + 1) % n;
            self.total += 1;
        }

        fn copy(&mut self, distance: usize, length: usize) {
            let n = self.buf.len();
            if length == 0 {
                return;
            }
            if distance == 0 {
                self.pos = (self.pos + length) % n;
                self.total += length as u64;
                return;
            }
            if distance > n || (distance > self.pos && self.total < n as u64) {
                for _ in 0..length {
                    self.buf[self.pos] = 0;
                    self.pos = (self.pos + 1) % n;
                }
                self.total += length as u64;
                return;
            }
            let mut src = if distance <= self.pos {
                self.pos - distance
            } else {
                n - (distance - self.pos)
            };
            for _ in 0..length {
                let b = self.buf[src];
                self.buf[self.pos] = b;
                src = (src + 1) % n;
                self.pos = (self.pos + 1) % n;
            }
            self.total += length as u64;
        }
    }

    #[track_caller]
    fn assert_copy_matches_reference(
        dict_size: usize,
        prefill: usize,
        distance: usize,
        length: usize,
    ) {
        let mut window = Window::new(dict_size);
        let mut reference = RefWindow::new(dict_size);
        for i in 0..prefill {
            let b = junk_byte(i);
            window.put_byte(b);
            reference.put_byte(b);
        }

        window.copy(distance, length).unwrap();
        reference.copy(distance, length);

        let ctx = format!("dict={dict_size} prefill={prefill} distance={distance} length={length}");
        assert_eq!(window.position(), reference.pos, "position mismatch: {ctx}");
        assert_eq!(
            window.total_written(),
            reference.total,
            "total mismatch: {ctx}"
        );
        assert_eq!(
            window.logical_buffer(),
            reference.buf.as_slice(),
            "window contents mismatch: {ctx}"
        );
    }

    #[test]
    fn copy_matrix_matches_reference_in_fast_region() {
        // 8192 - MAX_INC_LZ_MATCH = 4092, so a prefill of 64 keeps both the
        // source and the cursor well inside the no-wrap fast region.
        for distance in 1..=32usize {
            for length in 1..=40usize {
                assert_copy_matches_reference(8192, 64, distance, length);
            }
        }
    }

    #[test]
    fn copy_matrix_matches_reference_near_fast_limit() {
        let fast_limit = 8192 - MAX_INC_LZ_MATCH;
        for prefill in [fast_limit - 2, fast_limit - 1, fast_limit, fast_limit + 1] {
            for distance in 1..=32usize {
                for length in 1..=40usize {
                    assert_copy_matches_reference(8192, prefill, distance, length);
                }
            }
        }
    }

    #[test]
    fn copy_matrix_matches_reference_across_wrap() {
        // 128 byte dictionary: `fast_limit` saturates to 0, so every copy takes
        // the wrap-safe path, and prefills straddle the ring boundary.
        for prefill in [10usize, 100, 127, 128, 200] {
            for distance in 1..=32usize {
                for length in 1..=40usize {
                    assert_copy_matches_reference(128, prefill, distance, length);
                }
            }
        }
        // Same, but with a dictionary large enough that the cursor leaves the
        // fast region only because it is near the end of the buffer.
        for distance in 1..=32usize {
            for length in 1..=40usize {
                assert_copy_matches_reference(8192, 8180, distance, length);
            }
        }
    }

    #[test]
    fn copy_matrix_matches_reference_for_wrapped_sources() {
        // distance close to dict_size resolves to `src >= dst`: the source has
        // wrapped around the ring and sits just *ahead* of the write cursor.
        // These are the cases where a block load could pick up bytes the same
        // copy just wrote, so they must agree with the oracle byte loop.
        let dict = 8192;
        for distance in (dict - 40)..=dict {
            for length in 1..=40usize {
                assert_copy_matches_reference(dict, dict + 100, distance, length);
            }
        }
    }

    #[test]
    fn long_match_copies_match_reference() {
        for distance in [
            2usize, 3, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 65, 100, 200,
        ] {
            for length in [
                17usize,
                24,
                31,
                32,
                33,
                63,
                64,
                65,
                100,
                255,
                1000,
                MAX_INC_LZ_MATCH - 1,
                MAX_INC_LZ_MATCH,
                MAX_INC_LZ_MATCH + 1,
            ] {
                assert_copy_matches_reference(8192, 256, distance, length);
            }
        }
    }

    #[test]
    fn short_match_copy_never_writes_past_the_match() {
        // The window starts zeroed and only the prefill is written, so any
        // non-zero byte past `pos + length` is a wildcopy overrun.
        for length in 1..=40usize {
            for distance in [1usize, 2, 3, 7, 8, 9, 15, 16, 17, 40, 63, 64] {
                let mut window = Window::new(8192);
                for i in 0..64 {
                    window.put_byte(junk_byte(i) | 1);
                }
                let guard = window.position() + length;
                window.copy(distance, length).unwrap();
                assert!(
                    window.logical_buffer()[guard..guard + 64]
                        .iter()
                        .all(|&b| b == 0),
                    "copy(distance={distance}, length={length}) wrote past the match end"
                );
            }
        }
    }

    #[test]
    fn first_win_done_tracks_the_write_counter() {
        // `copy_advance` debug-asserts the cached flag against the counter, so
        // exercising every cursor-advancing path here is what proves the cache.
        let mut window = Window::new(16);
        window.put_bytes(b"ABCDEFGH");
        window.copy(8, 4).unwrap(); // fast/slow copy, no wrap
        assert!(!window.first_win_done);
        window.put_literal_batch(b"IJKLMNOP", 4);
        assert_eq!(window.total_written(), 16);
        assert!(window.first_win_done);

        let mut window = Window::new(16);
        window.put_bytes(b"AB");
        window.copy(1, 14).unwrap(); // byte-fill path wraps
        assert!(window.first_win_done);

        let mut window = Window::new(16);
        window.put_bytes(b"AB");
        window.copy(64, 14).unwrap(); // zero-fill path wraps
        assert!(window.first_win_done);

        let mut window = Window::new(16);
        window.put_bytes(b"AB");
        window.copy(0, 14).unwrap(); // cursor-only advance wraps
        assert!(window.first_win_done);

        let mut window = Window::new(16);
        window.put_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"); // wrapping put_bytes
        assert!(window.first_win_done);
        window.copy(4, 4).unwrap();
    }

    #[test]
    fn ensure_capacity_reuses_the_allocation_when_shrinking() {
        let mut window = Window::new(64);
        assert_eq!(window.allocated_size(), 64);

        window.ensure_capacity(256).unwrap();
        assert_eq!(window.dict_size(), 256);
        assert_eq!(window.allocated_size(), 256);

        window.reset_for_reuse(32).unwrap();
        assert_eq!(window.dict_size(), 32);
        assert_eq!(window.allocated_size(), 256, "shrink must not reallocate");

        window.reset_for_reuse(256).unwrap();
        assert_eq!(window.dict_size(), 256);
        assert_eq!(window.allocated_size(), 256, "regrow within the allocation");

        assert!(matches!(
            window.ensure_capacity(0),
            Err(RarError::DictionaryTooLarge { size: 0, max: 0 })
        ));
    }

    #[test]
    fn ensure_capacity_preserves_contents_when_it_fits() {
        let mut window = Window::new(64);
        window.put_bytes(b"ABCDEFGH");

        window.ensure_capacity(32).unwrap();

        assert_eq!(window.dict_size(), 32);
        assert_eq!(window.allocated_size(), 64);
        assert_eq!(window.copy_output(0, 8), b"ABCDEFGH");
    }

    /// A decode script that leans on every stale-byte-sensitive path: a match
    /// reaching before anything written, a pre-window distance, an overlapping
    /// repeat, an RLE run, a wrap, and a full-dictionary lookback afterwards.
    fn scripted_decode(window: &mut Window) -> Vec<u8> {
        window.copy(40, 6).unwrap(); // distance beyond written-so-far
        window.put_bytes(b"hello");
        window.copy(5, 12).unwrap(); // overlapping repeat
        window.copy(1, 9).unwrap(); // RLE
        window.put_byte(b'!');
        window.copy(100, 3).unwrap(); // distance beyond the dictionary
        for i in 0..80 {
            window.put_byte(junk_byte(i * 7));
        }
        window.copy(64, 20).unwrap(); // full-dictionary lookback after the wrap
        let total = window.total_written();
        window.copy_output(total - 64, 64)
    }

    #[test]
    fn reset_for_reuse_output_is_independent_of_pre_reset_bytes() {
        let mut fresh = Window::new(64);
        let expected = scripted_decode(&mut fresh);

        let mut reused = Window::new(64);
        for i in 0..500 {
            // `| 1` guarantees every stale byte differs from the zero fill a
            // memset would have produced.
            reused.put_byte(junk_byte(i) | 1);
        }
        let stale = reused.logical_buffer().to_vec();

        reused.reset_for_reuse(64).unwrap();

        assert_eq!(reused.total_written(), 0);
        assert_eq!(reused.total_flushed(), 0);
        assert_eq!(reused.position(), 0);
        assert!(!reused.first_win_done);
        assert_eq!(
            reused.logical_buffer(),
            stale.as_slice(),
            "reset_for_reuse must not memset the dictionary"
        );

        assert_eq!(scripted_decode(&mut reused), expected);
    }

    /// Heap memory handed out as caller memory, filled with junk so a read of
    /// an unwritten byte shows up, and counted while it lives.
    struct JunkMemory {
        bytes: Box<[u8]>,
        live: Arc<std::sync::atomic::AtomicUsize>,
    }

    // SAFETY: the boxed slice is a stable heap buffer of `len` bytes owned by
    // this value alone.
    unsafe impl WindowMemory for JunkMemory {
        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.bytes.as_mut_ptr()
        }

        fn len(&self) -> usize {
            self.bytes.len()
        }
    }

    impl Drop for JunkMemory {
        fn drop(&mut self) {
            self.live.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct JunkAllocator {
        live: Arc<std::sync::atomic::AtomicUsize>,
        calls: std::sync::Mutex<Vec<usize>>,
        /// Hand back this many bytes instead of the request.
        short: Option<usize>,
        fail: bool,
    }

    impl JunkAllocator {
        fn live(&self) -> usize {
            self.live.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl WindowAllocator for JunkAllocator {
        fn allocate(&self, len: usize) -> std::io::Result<Box<dyn WindowMemory>> {
            self.calls.lock().unwrap().push(len);
            if self.fail {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "scratch file full",
                ));
            }
            let len = self.short.unwrap_or(len);
            let bytes: Box<[u8]> = (0..len).map(|i| junk_byte(i) | 1).collect();
            self.live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(JunkMemory {
                bytes,
                live: Arc::clone(&self.live),
            }))
        }
    }

    fn source_with(
        allocator: &Arc<JunkAllocator>,
        max_owned: u64,
        max_allocated: u64,
    ) -> WindowSource {
        let allocator: Arc<dyn WindowAllocator> = allocator.clone();
        WindowSource::new(max_owned, Some(allocator), max_allocated)
    }

    #[test]
    fn max_dict_size_fits_one_allocation_on_every_target() {
        let allocator = Arc::new(JunkAllocator::default());
        assert_eq!(
            source_with(&allocator, u64::MAX, u64::MAX).max_dict_size(),
            isize::MAX as u64
        );
        assert_eq!(
            WindowSource::new(u64::MAX, None, 0).max_dict_size(),
            isize::MAX as u64
        );
        assert_eq!(
            source_with(&allocator, 32, 1 << 20).max_dict_size(),
            1 << 20
        );
    }

    #[test]
    fn junk_filled_caller_memory_decodes_like_a_zeroed_heap_window() {
        let mut fresh = Window::new(64);
        let expected = scripted_decode(&mut fresh);

        let allocator = Arc::new(JunkAllocator::default());
        let mut window = Window::try_new_in(64, &source_with(&allocator, 32, 1 << 20)).unwrap();
        assert!(window.buf.is_caller_memory());
        assert!(
            window.logical_buffer().iter().all(|&b| b != 0),
            "the caller memory starts out as junk, not zeros"
        );

        assert_eq!(scripted_decode(&mut window), expected);
        assert_eq!(*allocator.calls.lock().unwrap(), vec![64]);
        drop(window);
        assert_eq!(allocator.live(), 0);
    }

    #[test]
    fn window_at_the_in_ram_limit_stays_on_the_heap() {
        let allocator = Arc::new(JunkAllocator::default());
        let window = Window::try_new_in(64, &source_with(&allocator, 64, 1 << 20)).unwrap();
        assert!(!window.buf.is_caller_memory());
        assert!(allocator.calls.lock().unwrap().is_empty());
        assert!(!Window::new(64).buf.is_caller_memory());
    }

    #[test]
    fn growth_moves_into_caller_memory_and_drops_the_old_owner() {
        let allocator = Arc::new(JunkAllocator::default());
        let mut window = Window::try_new_in(32, &source_with(&allocator, 32, 1 << 20)).unwrap();
        assert!(!window.buf.is_caller_memory());

        window.reset_for_reuse(64).unwrap();
        assert!(window.buf.is_caller_memory());
        assert_eq!(allocator.live(), 1);

        window.reset_for_reuse(128).unwrap();
        assert_eq!(window.allocated_size(), 128);
        assert_eq!(
            allocator.live(),
            1,
            "the 64-byte owner is dropped on growth"
        );

        // A shrink keeps the allocation, as on the heap.
        window.reset_for_reuse(48).unwrap();
        assert_eq!(window.allocated_size(), 128);
        assert_eq!(*allocator.calls.lock().unwrap(), vec![64, 128]);

        let mut fresh = Window::new(48);
        let expected = scripted_decode_sized(&mut fresh);
        assert_eq!(scripted_decode_sized(&mut window), expected);

        drop(window);
        assert_eq!(allocator.live(), 0);
    }

    /// `scripted_decode` for a window of any size at least 48 bytes.
    fn scripted_decode_sized(window: &mut Window) -> Vec<u8> {
        window.copy(40, 6).unwrap();
        window.put_bytes(b"hello");
        window.copy(5, 12).unwrap();
        for i in 0..200 {
            window.put_byte(junk_byte(i * 3));
        }
        window.copy(48, 20).unwrap();
        let total = window.total_written();
        window.copy_output(total - 48, 48)
    }

    #[test]
    fn window_over_the_allocator_ceiling_is_refused() {
        let allocator = Arc::new(JunkAllocator::default());
        let err = Window::try_new_in(256, &source_with(&allocator, 32, 128))
            .err()
            .unwrap();
        assert!(matches!(
            err,
            RarError::DictionaryTooLarge {
                size: 256,
                max: 128
            }
        ));
        assert!(allocator.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn allocator_failure_and_short_memory_are_window_allocator_errors() {
        let failing = Arc::new(JunkAllocator {
            fail: true,
            ..Default::default()
        });
        let err = Window::try_new_in(64, &source_with(&failing, 32, 1 << 20))
            .err()
            .unwrap();
        match err {
            RarError::WindowAllocatorFailed { bytes, error } => {
                assert_eq!(bytes, 64);
                assert_eq!(error.kind(), std::io::ErrorKind::OutOfMemory);
            }
            other => panic!("expected WindowAllocatorFailed, got {other:?}"),
        }

        let short = Arc::new(JunkAllocator {
            short: Some(63),
            ..Default::default()
        });
        let err = Window::try_new_in(64, &source_with(&short, 32, 1 << 20))
            .err()
            .unwrap();
        assert!(matches!(
            err,
            RarError::WindowAllocatorFailed { bytes: 64, .. }
        ));
        assert_eq!(short.live(), 0, "short memory is released, not kept");

        // A failed growth leaves the window as it was.
        let mut window = Window::try_new_in(32, &source_with(&failing, 32, 1 << 20)).unwrap();
        window.put_bytes(b"ABCD");
        assert!(matches!(
            window.ensure_capacity(64),
            Err(RarError::WindowAllocatorFailed { .. })
        ));
        assert_eq!(window.dict_size(), 32);
        assert_eq!(window.copy_output(0, 4), b"ABCD");
    }

    /// Memory that claims more bytes than a slice can span. It holds none: the
    /// decoder must refuse it on the length alone, without touching it.
    struct OversizedMemory {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    // SAFETY: never handed a real buffer to read or write; the decoder must
    // refuse it before using the pointer, which this test checks.
    unsafe impl WindowMemory for OversizedMemory {
        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            NonNull::dangling().as_ptr()
        }

        fn len(&self) -> usize {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            usize::MAX
        }
    }

    impl Drop for OversizedMemory {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct OversizedAllocator {
        requests: std::sync::atomic::AtomicUsize,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl WindowAllocator for OversizedAllocator {
        fn allocate(&self, _len: usize) -> std::io::Result<Box<dyn WindowMemory>> {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(OversizedMemory {
                calls: Arc::clone(&self.calls),
                dropped: Arc::clone(&self.dropped),
            }))
        }
    }

    #[test]
    fn lengths_above_isize_max_are_refused_before_any_slice() {
        let allocator = Arc::new(OversizedAllocator::default());
        let shared: Arc<dyn WindowAllocator> = allocator.clone();
        let source = WindowSource::new(32, Some(shared), u64::MAX);
        let requests = || allocator.requests.load(std::sync::atomic::Ordering::SeqCst);

        // A request above isize::MAX is refused without asking.
        let huge = isize::MAX as usize + 1;
        assert!(matches!(
            Window::try_new_in(huge, &source),
            Err(RarError::WindowAllocatorFailed { bytes, .. }) if bytes == huge as u64
        ));
        assert_eq!(requests(), 0);

        // A returned length above isize::MAX is refused, its pointer never
        // asked for, and the memory released.
        assert!(matches!(
            Window::try_new_in(64, &source),
            Err(RarError::WindowAllocatorFailed { bytes: 64, .. })
        ));
        assert_eq!(requests(), 1);
        assert_eq!(
            allocator.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only `len` was called, once"
        );
        assert!(allocator.dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn reset_for_reuse_zero_fills_matches_older_than_the_reset() {
        let mut window = Window::new(64);
        for i in 0..500 {
            window.put_byte(junk_byte(i) | 1);
        }

        window.reset_for_reuse(64).unwrap();

        // Every distance is > pos == 0 with the first window not done, so the
        // guard routes to the zero fill instead of the stale bytes.
        window.copy(64, 8).unwrap();
        assert_eq!(window.copy_output(0, 8), &[0u8; 8]);
        window.put_bytes(b"XY");
        window.copy(9, 3).unwrap();
        assert_eq!(window.copy_output(10, 3), &[0u8; 3]);
    }

    #[test]
    fn reset_for_reuse_wraps_at_the_logical_size_after_a_shrink() {
        let mut window = Window::new(256);
        for i in 0..300 {
            window.put_byte(junk_byte(i) | 1);
        }

        window.reset_for_reuse(64).unwrap();
        assert_eq!(window.dict_size(), 64);
        assert_eq!(window.allocated_size(), 256);

        for i in 0..64u8 {
            window.put_byte(i);
        }
        assert_eq!(window.position(), 0, "wrap at the logical size, not 256");
        assert!(window.first_win_done);

        window.put_byte(0xFF);
        assert_eq!(window.position(), 1);
        assert_eq!(window.get_byte(1), 0xFF);
        assert_eq!(window.get_byte(64), 1);

        window.copy(63, 4).unwrap();
        assert_eq!(window.copy_output(65, 4), &[2u8, 3, 4, 5]);
    }

    #[test]
    fn reused_window_matches_a_fresh_window_over_the_copy_matrix() {
        for distance in 1..=32usize {
            for length in 1..=40usize {
                let mut fresh = Window::new(128);
                let mut reused = Window::new(128);
                for i in 0..400 {
                    reused.put_byte(junk_byte(i) | 1);
                }
                reused.reset_for_reuse(128).unwrap();

                for i in 0..200 {
                    let b = junk_byte(i);
                    fresh.put_byte(b);
                    reused.put_byte(b);
                }
                fresh.copy(distance, length).unwrap();
                reused.copy(distance, length).unwrap();

                assert_eq!(
                    reused.logical_buffer(),
                    fresh.logical_buffer(),
                    "distance={distance} length={length}"
                );
            }
        }
    }

    #[test]
    fn try_new_rejects_zero_dictionary() {
        let Err(err) = Window::try_new(0) else {
            panic!("zero dictionary unexpectedly succeeded");
        };
        assert!(matches!(
            err,
            RarError::DictionaryTooLarge { size: 0, max: 0 }
        ));
    }

    #[test]
    fn try_new_reports_capacity_overflow_as_an_allocation_failure() {
        let Err(err) = Window::try_new(usize::MAX) else {
            panic!("usize::MAX dictionary unexpectedly succeeded");
        };
        assert!(
            matches!(err, RarError::AllocationFailed { bytes } if bytes == usize::MAX as u64),
            "{err:?}"
        );
    }

    #[test]
    fn window_reset_zeroes_storage() {
        let mut window = Window::new(10);
        window.put_bytes(b"ABCDEFGHIJ");
        window.reset();

        window.copy(5, 5).unwrap();

        assert_eq!(window.copy_output(0, 5), b"\0\0\0\0\0");
    }

    #[test]
    fn window_writes_ranges_to_writer() {
        let mut window = Window::new(12);
        window.put_bytes(b"ABCDEFGHIJKL");

        let mut out = Vec::new();
        window.write_range_to_writer(3, 7, &mut out).unwrap();

        assert_eq!(out, b"DEFGHIJ");
        assert_eq!(window.try_copy_output(2, 8).unwrap(), b"CDEFGHIJ");
    }

    #[test]
    fn test_put_byte() {
        let mut w = Window::new(16);
        w.put_byte(0xAA);
        w.put_byte(0xBB);
        assert_eq!(w.total_written(), 2);
        assert_eq!(w.position(), 2);
    }

    #[test]
    fn test_get_byte() {
        let mut w = Window::new(16);
        w.put_byte(0x01);
        w.put_byte(0x02);
        w.put_byte(0x03);
        // distance=1 -> last byte = 0x03
        assert_eq!(w.get_byte(1), 0x03);
        // distance=2 -> 0x02
        assert_eq!(w.get_byte(2), 0x02);
        // distance=3 -> 0x01
        assert_eq!(w.get_byte(3), 0x01);
    }

    #[test]
    fn test_copy_non_overlapping() {
        let mut w = Window::new(256);
        // Write "ABCD"
        w.put_byte(b'A');
        w.put_byte(b'B');
        w.put_byte(b'C');
        w.put_byte(b'D');
        // Copy from distance=4 (start of "ABCD"), length=4
        w.copy(4, 4).unwrap();
        assert_eq!(w.total_written(), 8);
        // Should have written "ABCDABCD"
        let output = w.copy_output(0, 8);
        assert_eq!(&output, b"ABCDABCD");
    }

    #[test]
    fn test_copy_overlapping() {
        let mut w = Window::new(256);
        // Write single byte
        w.put_byte(b'X');
        // Copy from distance=1, length=5 => repeat 'X' 5 times
        w.copy(1, 5).unwrap();
        assert_eq!(w.total_written(), 6);
        let output = w.copy_output(0, 6);
        assert_eq!(&output, b"XXXXXX");
    }

    #[test]
    fn test_copy_pattern_repeat() {
        let mut w = Window::new(256);
        // Write "AB"
        w.put_byte(b'A');
        w.put_byte(b'B');
        // Copy distance=2, length=6 => "ABABAB"
        w.copy(2, 6).unwrap();
        let output = w.copy_output(0, 8);
        assert_eq!(&output, b"ABABABAB");
    }

    #[test]
    fn test_wrap_around() {
        let mut w = Window::new(4);
        // Write 5 bytes, should wrap around
        w.put_byte(b'A');
        w.put_byte(b'B');
        w.put_byte(b'C');
        w.put_byte(b'D');
        w.put_byte(b'E'); // wraps, overwrites 'A'
        assert_eq!(w.position(), 1);
        assert_eq!(w.total_written(), 5);
        // Last byte (distance=1) should be 'E'
        assert_eq!(w.get_byte(1), b'E');
        // 4 back from current should be 'B' (D was at pos 3, C at 2, B at 1)
        assert_eq!(w.get_byte(4), b'B');
    }

    #[test]
    fn test_copy_across_wrap() {
        let mut w = Window::new(8);
        // Fill to near wrap point
        for b in b"ABCDEF" {
            w.put_byte(*b);
        }
        // pos is now 6. Copy distance=4, length=4 => copies "CDEF"
        // This will wrap around the buffer
        w.copy(4, 4).unwrap();
        assert_eq!(w.total_written(), 10);
        let output = w.copy_output(6, 4);
        assert_eq!(&output, b"CDEF");
    }

    #[test]
    fn test_copy_output() {
        let mut w = Window::new(256);
        for b in b"Hello, world!" {
            w.put_byte(*b);
        }
        let output = w.copy_output(0, 13);
        assert_eq!(&output, b"Hello, world!");
        let partial = w.copy_output(7, 6);
        assert_eq!(&partial, b"world!");
    }

    #[test]
    fn test_try_copy_output_rejects_future_start() {
        let mut w = Window::new(16);
        for b in b"abc" {
            w.put_byte(*b);
        }

        assert!(matches!(
            w.try_copy_output(4, 1),
            Err(RarError::CorruptArchive { .. })
        ));
    }

    #[test]
    fn test_try_copy_output_rejects_evicted_history() {
        let mut w = Window::new(4);
        for b in b"abcdef" {
            w.put_byte(*b);
        }

        assert!(matches!(
            w.try_copy_output(0, 1),
            Err(RarError::CorruptArchive { .. })
        ));
    }

    /// History 4 GiB and two bytes back is outside any dictionary. On a
    /// 32-bit target a distance narrowed before the comparison becomes two
    /// bytes and passes it.
    #[test]
    fn test_copy_output_rejects_history_4_gib_back() {
        let mut w = Window::new(16);
        w.put_bytes(b"0123456789");
        w.total_written += 1 << 32;
        let start = w.total_written - (1 << 32) - 2;
        assert!(matches!(
            w.try_copy_output(start, 1),
            Err(RarError::CorruptArchive { .. })
        ));
        let mut out = Vec::new();
        assert!(matches!(
            w.copy_output_into(start, 1, &mut out),
            Err(RarError::CorruptArchive { .. })
        ));
    }

    #[test]
    fn test_reset() {
        let mut w = Window::new(16);
        w.put_byte(0xFF);
        w.put_byte(0xAA);
        w.reset();
        assert_eq!(w.total_written(), 0);
        assert_eq!(w.position(), 0);
    }

    #[test]
    fn test_large_copy() {
        let mut w = Window::new(1024);
        // Write a pattern and copy it many times
        for i in 0..10u8 {
            w.put_byte(i);
        }
        w.copy(10, 100).unwrap(); // repeat 10-byte pattern 10 times
        assert_eq!(w.total_written(), 110);
        let output = w.copy_output(0, 110);
        for (i, &b) in output.iter().enumerate() {
            assert_eq!(b, (i % 10) as u8, "mismatch at position {i}");
        }
    }

    #[test]
    fn test_copy_single_byte_repeat() {
        // distance=1 with large length: classic RLE pattern
        let mut w = Window::new(256);
        w.put_byte(b'Z');
        w.copy(1, 255).unwrap();
        assert_eq!(w.total_written(), 256);
        let output = w.copy_output(0, 256);
        assert!(output.iter().all(|&b| b == b'Z'));
    }

    #[test]
    fn test_distance_one_fill_handles_multiple_wraps() {
        let mut w = Window::new(4);
        w.put_byte(b'Z');
        w.copy(1, 10).unwrap();

        assert_eq!(w.total_written(), 11);
        assert_eq!(w.position(), 3);
        for distance in 1..=4 {
            assert_eq!(w.get_byte(distance), b'Z');
        }
    }

    #[test]
    fn test_copy_output_partial() {
        let mut w = Window::new(256);
        for b in b"0123456789" {
            w.put_byte(*b);
        }
        // Read just the middle portion
        let output = w.copy_output(3, 4);
        assert_eq!(&output, b"3456");
    }

    #[test]
    fn test_multiple_wraps() {
        let mut w = Window::new(4);
        // Write 12 bytes through a 4-byte window (3 full wraps)
        for i in 0..12u8 {
            w.put_byte(i);
        }
        assert_eq!(w.total_written(), 12);
        assert_eq!(w.position(), 0); // 12 % 4 = 0
        // Last 4 bytes should be 8, 9, 10, 11
        assert_eq!(w.get_byte(1), 11);
        assert_eq!(w.get_byte(2), 10);
        assert_eq!(w.get_byte(3), 9);
        assert_eq!(w.get_byte(4), 8);
    }

    #[test]
    fn test_generic_zero_distance_preserves_zeroed_first_window_like_rar_behavior() {
        let mut w = Window::new(8);
        w.put_bytes(b"ABCD");

        w.copy(0, 2).unwrap();

        assert_eq!(w.total_written(), 6);
        assert_eq!(w.copy_output(4, 2), b"\0\0");
        assert_eq!(w.get_byte(1), 0);
        assert_eq!(w.get_byte(2), 0);
    }

    #[test]
    fn test_generic_zero_distance_preserves_wrapped_window_bytes_like_rar_behavior() {
        let mut w = Window::new(4);
        w.put_bytes(b"ABCD");
        w.put_byte(b'E');

        w.copy(0, 2).unwrap();

        assert_eq!(w.total_written(), 7);
        assert_eq!(w.copy_output(5, 2), b"BC");
        assert_eq!(w.get_byte(1), b'C');
        assert_eq!(w.get_byte(2), b'B');
    }

    #[test]
    fn test_rar15_zero_distance_still_zero_fills() {
        let mut w = Window::new(4);
        w.put_bytes(b"ABCD");
        w.put_byte(b'E');

        w.copy_rar15_with_visible_len(0, 2, 2).unwrap();

        assert_eq!(w.total_written(), 7);
        assert_eq!(w.copy_output(5, 2), b"\0\0");
        assert_eq!(w.get_byte(1), 0);
        assert_eq!(w.get_byte(2), 0);
    }

    #[test]
    fn test_window_valid_distance() {
        let mut w = Window::new(256);
        w.put_byte(b'A');

        assert!(w.copy(1, 1).is_ok());
    }

    #[test]
    fn test_pre_window_distance_zero_fills_like_rar_behavior() {
        let mut w = Window::new(8);
        w.put_byte(b'A');

        w.copy(4, 3).unwrap();

        assert_eq!(w.total_written(), 4);
        assert_eq!(w.get_byte(1), 0);
        assert_eq!(w.get_byte(2), 0);
        assert_eq!(w.get_byte(3), 0);
        assert_eq!(w.get_byte(4), b'A');
    }

    #[test]
    fn test_oversize_distance_zero_fills_like_rar_behavior() {
        let mut w = Window::new(8);
        w.put_bytes(b"ABCD");

        w.copy(9, 2).unwrap();

        assert_eq!(w.total_written(), 6);
        assert_eq!(w.get_byte(1), 0);
        assert_eq!(w.get_byte(2), 0);
    }

    #[test]
    fn full_match_can_advance_dictionary_past_visible_output() {
        let mut w = Window::new(16);
        w.put_bytes(b"ABCD");
        w.mark_flushed(4);

        w.copy_with_visible_len(4, 4, 2).unwrap();

        assert_eq!(w.total_written(), 8);
        assert_eq!(w.copy_output(4, 2), b"AB");
        assert_eq!(w.copy_output(6, 2), b"CD");

        let mut emitted = Vec::new();
        assert_eq!(w.flush_to_writer(&mut emitted).unwrap(), 2);
        assert_eq!(emitted, b"AB");
        assert_eq!(w.total_flushed(), w.total_written());
    }

    #[test]
    fn visible_ranges_skip_hidden_gap_before_later_output() {
        let mut w = Window::new(16);
        w.put_bytes(b"ABCD");
        w.mark_flushed(4);
        w.copy_with_visible_len(4, 4, 2).unwrap();
        w.put_bytes(b"Z");

        let mut emitted = Vec::new();
        assert_eq!(w.flush_to_writer(&mut emitted).unwrap(), 3);
        assert_eq!(emitted, b"ABZ");
        assert_eq!(w.total_flushed(), w.total_written());
    }

    #[test]
    fn flush_visible_until_stops_before_hidden_gap_boundary() {
        let mut w = Window::new(16);
        w.put_bytes(b"ABCD");
        w.mark_flushed(4);
        w.copy_with_visible_len(4, 4, 2).unwrap();
        w.put_bytes(b"Z");

        let mut emitted = Vec::new();
        assert_eq!(w.flush_visible_until(6, &mut emitted).unwrap(), 2);
        assert_eq!(emitted, b"AB");
        assert_eq!(w.total_flushed(), 6);

        let mut tail = Vec::new();
        assert_eq!(w.flush_to_writer(&mut tail).unwrap(), 1);
        assert_eq!(tail, b"Z");
        assert_eq!(w.total_flushed(), w.total_written());
    }

    #[test]
    fn test_distance_wraps_after_first_window_done() {
        let mut w = Window::new(4);
        w.put_bytes(b"ABCD");
        w.put_byte(b'E');

        w.copy(3, 2).unwrap();

        assert_eq!(w.get_byte(1), b'D');
        assert_eq!(w.get_byte(2), b'C');
    }

    #[test]
    fn overlong_match_candidate_uses_wrap_safe_copy_path() {
        let mut w = Window::new(8192);
        w.put_bytes(b"AB");

        w.copy(2, MAX_INC_LZ_MATCH + 2048).unwrap();

        assert_eq!(w.total_written(), (MAX_INC_LZ_MATCH + 2050) as u64);
        assert_eq!(w.position(), (MAX_INC_LZ_MATCH + 2050) % 8192);
    }

    #[test]
    fn test_copy_wraps_source_and_dest() {
        // Window of 8, write 6 bytes, then copy distance=6, length=8
        // This wraps both source and destination
        let mut w = Window::new(8);
        for b in b"ABCDEF" {
            w.put_byte(*b);
        }
        // pos = 6, copy from pos 0 (dist=6), length=8
        // Should produce: ABCDEF ABCDEFAB (wrapping)
        w.copy(6, 8).unwrap();
        assert_eq!(w.total_written(), 14);
        // Last 8 bytes written
        let output = w.copy_output(6, 8);
        assert_eq!(&output, b"ABCDEFAB");
    }

    #[test]
    fn test_flush_to_writer_rejects_overfull_unflushed_region() {
        let mut w = Window::new(8);
        for i in 0..16u8 {
            w.put_byte(i);
        }

        let mut out = Vec::new();
        let err = w.flush_to_writer(&mut out).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
