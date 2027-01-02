//! Huffman table construction and decoding for RAR LZ decompression.
//!
//! RAR5 uses 5 canonical Huffman tables:
//! - `HUFF_BC = 20` — bit-length bootstrap codes (used to decode other tables)
//! - `HUFF_NC = 306` — literal/length codes (256 literals + 50 length codes)
//! - `HUFF_DCB = 64` — RAR5 distance codes
//! - `HUFF_DCX = 80` — RAR7 distance codes
//! - `HUFF_LDC = 16` — lower distance bits codes
//! - `HUFF_RC = 44` — repeating/cached distance codes
//!
//! Decoding uses RAR canonical ordering with two
//! precomputed lookup layers:
//! - Quick table (9-bit lookup) for the most common short codes
//! - Full 15-bit direct lookup for longer codes
//! - No tree pointers — just flat arrays (cache-friendly)

use std::sync::OnceLock;

use crate::error::{RarError, RarResult};

use super::bitstream::{BitRead, BitReader};
use super::block_reader::BlockReader;

/// Number of bit-length bootstrap codes.
pub const HUFF_BC: usize = 20;
/// Number of literal/length codes (256 literals + 50 length codes).
pub const HUFF_NC: usize = 306;
/// Number of RAR5 distance codes.
pub const HUFF_DCB: usize = 64;
/// Number of RAR7 distance codes.
pub const HUFF_DCX: usize = 80;
/// Backward-compatible alias for RAR5 distance codes.
pub const HUFF_DC: usize = HUFF_DCB;
/// Number of lower distance bit codes.
pub const HUFF_LDC: usize = 16;
/// Number of repeating/cached distance codes.
pub const HUFF_RC: usize = 44;

/// Maximum Huffman code length in bits.
const MAX_CODE_LENGTH: usize = 15;

/// Maximum quick decode bits.
const MAX_QUICK_BITS: u8 = 9;

/// Maximum number of symbols across supported Huffman tables.
const MAX_NUM_SYMBOLS: usize = HUFF_NC;

/// Maximum quick decode table size.
const MAX_QUICK_ENTRIES: usize = 1 << MAX_QUICK_BITS;

/// A Huffman decoding table using RAR's sorted-threshold scheme.
#[derive(Clone)]
///
/// Instead of a binary tree, uses left-aligned upper-limit codes per bit
/// length (`decode_len`) and a flat symbol array (`decode_num`). The hot
/// path does a single 16-bit peek + quick table lookup. The slow path
/// scans at most 15 threshold values (fits in one cache line).
pub struct HuffmanTable {
    /// Left-aligned upper limit codes for each bit length.
    /// `decode_len[i]` is the left-aligned (16-bit) upper limit code for
    /// bit length `i`. Codes below `decode_len[i]` have bit length at most `i`.
    decode_len: [u32; 16],

    /// Start position in decode_num for each bit length.
    decode_pos: [u32; 16],

    /// Maps position in code list to alphabet symbol.
    decode_num: [u16; MAX_NUM_SYMBOLS],

    /// Quick lookup: bit length for each quick-decodable prefix.
    quick_len: [u8; MAX_QUICK_ENTRIES],

    /// Quick lookup: alphabet symbol for each quick-decodable prefix.
    quick_num: [u16; MAX_QUICK_ENTRIES],

    /// Number of bits used for quick decode (6 for small tables, 9 for NC).
    quick_bits: u8,

    /// Maximum code length in the table.
    max_length: u8,

    /// Number of symbols in this table.
    num_symbols: usize,
}

/// A contiguous range of eight-bit literal codes, with up to eight
/// missing byte values. Each gap stores the first index affected by it.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
#[derive(Clone, Copy)]
pub(crate) struct ByteLiterals {
    first: u8,
    count: u16,
    gaps: [u8; 8],
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
impl ByteLiterals {
    /// Return the number of literals committed. A refused group leaves the
    /// cursor at its first code so the ordinary loop can handle it.
    #[inline(always)]
    pub(crate) fn write_run(
        self,
        data: &[u8],
        start: usize,
        stop: usize,
        room: u64,
        mut write: impl FnMut(&[u8; 16], usize) -> bool,
    ) -> usize {
        let mut count = 0;
        let available = (stop.saturating_sub(start) / 8) as u64;
        let limit = available.min(room) as usize;
        while limit - count >= 16 {
            let Some((block, n)) = self.group(data, start + count * 8) else {
                break;
            };
            // Commit only the literal prefix. The ordinary decoder must
            // see the following code at its original bit position.
            if n != 16 {
                if write(&block, n) {
                    count += n;
                }
                break;
            }
            if !write(&block, 16) {
                break;
            }
            count += 16;
        }
        count
    }

    /// Only the first n bytes returned are literals. Later lanes may be
    /// derived from special codes or from bits past the end of that code.
    #[inline(always)]
    fn group(self, data: &[u8], pos: usize) -> Option<([u8; 16], usize)> {
        use core::arch::wasm32::{
            i8x16_sub, u8x16_ge, u8x16_splat, u16x8_shl, u16x8_shr, v128_any_true, v128_bitselect,
            v128_load, v128_store,
        };
        let bits = (pos & 7) as u32;
        let bytes = data.get(pos >> 3..)?.first_chunk::<17>()?;
        // SAFETY: each overlapping load fits in the 17-byte chunk.
        let mut codes = unsafe { v128_load(bytes.as_ptr().cast()) };
        if bits != 0 {
            // Take the high bits of each lane from this byte and the low
            // bits from the next. The mask discards cross-byte shift bits.
            // SAFETY: bytes[1..] contains exactly 16 bytes.
            let next = unsafe { v128_load(bytes.as_ptr().add(1).cast()) };
            codes = v128_bitselect(
                u16x8_shl(codes, bits),
                u16x8_shr(next, 8 - bits),
                u8x16_splat(255 << bits),
            );
        }
        let mut n = 16;
        if self.count != 256 {
            // Subtraction wraps shorter prefixes above the range, so one
            // unsigned comparison rejects them and the non-literal suffix.
            let index = i8x16_sub(codes, u8x16_splat(self.first));
            let outside = u8x16_ge(index, u8x16_splat(self.count as u8));
            if v128_any_true(outside) {
                n = core::arch::wasm32::u8x16_bitmask(outside).trailing_zeros() as usize;
                if n == 0 {
                    return None;
                }
            }
            // Each true comparison gives -1. Compare the original index
            // throughout so that adjacent gaps also increase the symbol.
            let skip = |i| u8x16_ge(index, u8x16_splat(self.gaps[i]));
            codes = i8x16_sub(index, skip(0));
            if self.count < 255 {
                codes = i8x16_sub(codes, skip(1));
                codes = i8x16_sub(codes, skip(2));
                codes = i8x16_sub(codes, skip(3));
                if self.count < 252 {
                    codes = i8x16_sub(codes, skip(4));
                    codes = i8x16_sub(codes, skip(5));
                    codes = i8x16_sub(codes, skip(6));
                    codes = i8x16_sub(codes, skip(7));
                }
            }
        }
        let mut out = [0; 16];
        // SAFETY: the destination has exactly sixteen writable bytes.
        unsafe { v128_store(out.as_mut_ptr().cast(), codes) };
        Some((out, n))
    }
}

/// Many literal alphabets consist almost entirely of one code length.
/// Treat an equal group as a single histogram update and two consecutive
/// stores into the canonical table. Mixed groups keep symbol order.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
#[inline(always)]
fn uniform_length(group: &[u8; 16]) -> Option<usize> {
    use core::arch::wasm32::{u8x16_splat, v128_any_true, v128_load, v128_xor};
    // SAFETY: the array holds a full unaligned vector.
    let lengths = unsafe { v128_load(group.as_ptr().cast()) };
    (!v128_any_true(v128_xor(lengths, u8x16_splat(group[0])))).then_some(usize::from(group[0] & 15))
}

impl HuffmanTable {
    /// Shorter codes occupy the prefixes below `first`. Within the
    /// eight-bit codes, symbols are sorted and literals precede controls.
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    #[inline]
    pub(crate) fn byte_literals(&self) -> Option<ByteLiterals> {
        let start = self.decode_pos[8] as usize;
        let end = self.decode_pos[9] as usize;
        let first = (self.decode_len[7] >> 8) as usize;
        if end - start < 248 || first + (end - start) > 256 {
            return None;
        }
        let symbols = &self.decode_num[start..end];
        let count = symbols.partition_point(|&symbol| symbol < 256);
        if count < 248 {
            return None;
        }
        // Consecutive missing symbols share the same index. An unused
        // threshold of 255 never matches a valid index when count < 256.
        let mut gaps = [255; 8];
        let mut index = 0;
        for (skipped, gap) in gaps[..256 - count].iter_mut().enumerate() {
            while index < count && symbols[index] as usize == index + skipped {
                index += 1;
            }
            *gap = index as u8;
        }
        Some(ByteLiterals {
            first: first as u8,
            count: count as u16,
            gaps,
        })
    }

    /// A table with no symbols, as storage for [`Self::rebuild`].
    pub(crate) const fn empty() -> Self {
        Self {
            decode_len: [0; 16],
            decode_pos: [0; 16],
            decode_num: [0; MAX_NUM_SYMBOLS],
            quick_len: [0; MAX_QUICK_ENTRIES],
            quick_num: [0; MAX_QUICK_ENTRIES],
            quick_bits: 0,
            max_length: 0,
            num_symbols: 0,
        }
    }

    /// Build a Huffman table from an array of bit-lengths.
    ///
    /// `bit_lengths[i]` is the code length for symbol `i`.
    /// A length of 0 means the symbol is not present.
    ///
    /// Builds the RAR decode-length/decode-position tables.
    pub fn build(bit_lengths: &[u8]) -> RarResult<Self> {
        let mut table = Self::empty();
        table.rebuild(bit_lengths)?;
        Ok(table)
    }

    /// [`Self::build`] into existing storage, whatever it held before. An error
    /// leaves the table as it was.
    pub(crate) fn rebuild(&mut self, bit_lengths: &[u8]) -> RarResult<()> {
        let num_symbols = bit_lengths.len();
        if num_symbols > MAX_NUM_SYMBOLS {
            return Err(RarError::InvalidHuffmanTable);
        }
        // MakeDecodeTables counts and fills with the same 4-bit mask
        // (unpack.cpp:255 and :301). Every reader in this crate produces
        // 0..=15, so the mask is an identity here; the assert pins that.
        debug_assert!(
            bit_lengths
                .iter()
                .all(|&bl| usize::from(bl) <= MAX_CODE_LENGTH)
        );

        // Neighbouring symbols mostly share a length, so counting them in order
        // makes every increment wait for the one before it. Two halves with
        // counters of their own run side by side. Absent symbols are counted
        // like any other length: whether one is absent is not predictable.
        // Large alphabets start with 256 literal lengths. Count those in
        // the front histogram before splitting the remaining symbols.
        let bulk = if cfg!(all(target_arch = "wasm32", target_feature = "simd128"))
            && num_symbols >= 256
        {
            256
        } else {
            0
        };
        let rest = &bit_lengths[bulk..];
        let (front, back) = rest.split_at(rest.len().div_ceil(2));
        let mut front_count = [0u32; 16];
        let mut back_count = [0u32; 16];
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        for group in bit_lengths[..bulk].as_chunks::<16>().0 {
            if let Some(length) = uniform_length(group) {
                front_count[length] += 16;
            } else {
                for &v in group {
                    front_count[usize::from(v & 15)] += 1;
                }
            }
        }
        for (&f, &b) in front.iter().zip(back) {
            front_count[usize::from(f & 0xF)] += 1;
            back_count[usize::from(b & 0xF)] += 1;
        }
        // The odd symbol out, if there is one.
        for &f in &front[back.len()..] {
            front_count[usize::from(f & 0xF)] += 1;
        }

        let mut decode_len = [0u32; 16];
        let mut decode_pos = [0u32; 16];
        let mut upper_limit: u32 = 0;
        let mut used: u32 = 0;
        let mut max_length: u8 = 0;
        for i in 1..16 {
            let count = front_count[i] + back_count[i];
            upper_limit += count;
            decode_len[i] = upper_limit << (16 - i);
            upper_limit *= 2;
            decode_pos[i] = used;
            used += count;
            if count != 0 {
                max_length = i as u8;
            }
        }

        let Self {
            decode_num,
            quick_len,
            quick_num,
            ..
        } = self;

        if used != 0 {
            // Absent symbols go behind the used ones. The back half
            // continues where the prefix and front half end. Equal runs
            // of absent symbols need no stores as the tail is cleared below.
            let mut front_pos = decode_pos;
            front_pos[0] = used;
            let mut back_pos = front_pos;
            for (pos, &count) in back_pos.iter_mut().zip(&front_count) {
                *pos += count;
            }
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            for (i, group) in bit_lengths[..bulk].as_chunks::<16>().0.iter().enumerate() {
                let base = i * 16;
                if let Some(length) = uniform_length(group) {
                    let start = front_pos[length] as usize;
                    if length != 0 {
                        for (j, slot) in decode_num[start..start + 16].iter_mut().enumerate() {
                            *slot = (base + j) as u16;
                        }
                    }
                    front_pos[length] += 16;
                } else {
                    for (j, &v) in group.iter().enumerate() {
                        let pos = &mut front_pos[usize::from(v & 15)];
                        decode_num[*pos as usize] = (base + j) as u16;
                        *pos += 1;
                    }
                }
            }
            let mut place = |next: &mut [u32; 16], sym: usize, bl: u8| {
                let next = &mut next[usize::from(bl & 0xF)];
                decode_num[*next as usize] = sym as u16;
                *next += 1;
            };
            for (sym, (&f, &b)) in front.iter().zip(back).enumerate() {
                place(&mut front_pos, bulk + sym, f);
                place(&mut back_pos, bulk + front.len() + sym, b);
            }
            for (sym, &f) in front.iter().enumerate().skip(back.len()) {
                place(&mut front_pos, bulk + sym, f);
            }
        }
        // An incomplete code can reach the positions behind the used symbols,
        // and an out-of-range one is clamped to position 0. Both read symbol 0
        // where no symbol was placed. Positions from `num_symbols` on are never
        // read, so they may keep what they held.
        decode_num[used as usize..num_symbols.max(1)].fill(0);

        // Canonical codes of ascending length occupy ascending prefixes, so the
        // quick table is filled front to back, one run per symbol. Entries past
        // the last run may keep what they held: a decoder reads one only for a
        // bit field below `decode_len[quick_bits]`. That limit is the sum of
        // `count << (16 - len)` over the lengths filled here, which is
        // `filled << (16 - quick_bits)`, so such a field indexes below
        // `filled`. For an oversubscribed code the limit can be larger, and
        // then the whole table is filled.
        let quick_bits = quick_bits_for_size(num_symbols);
        let quick_data_size = 1usize << quick_bits;
        let mut filled = 0usize;
        for len in 1..=usize::from(quick_bits.min(max_length)) {
            let first = decode_pos[len] as usize;
            let count = (front_count[len] + back_count[len]) as usize;
            let end = filled
                + fill_code_runs(
                    &mut quick_num[filled..quick_data_size],
                    &decode_num[first..first + count],
                    quick_data_size >> len,
                    |sym| sym,
                );
            quick_len[filled..end].fill(len as u8);
            filled = end;
        }

        self.decode_len = decode_len;
        self.decode_pos = decode_pos;
        self.quick_bits = quick_bits;
        self.max_length = max_length;
        self.num_symbols = num_symbols;
        Ok(())
    }

    #[inline(always)]
    fn slow_path_bits(&self, bit_field: u32) -> usize {
        let mut bits = MAX_CODE_LENGTH;
        for (i, &limit) in self.decode_len[..MAX_CODE_LENGTH]
            .iter()
            .enumerate()
            .skip(self.quick_bits as usize + 1)
        {
            if bit_field < limit {
                bits = i;
                break;
            }
        }
        bits
    }

    #[inline(always)]
    fn symbol_for_bits(&self, bit_field: u32, bits: usize) -> u16 {
        debug_assert!((1..=MAX_CODE_LENGTH).contains(&bits));
        let dist = bit_field.wrapping_sub(self.decode_len[bits - 1]);
        let dist = dist >> (16 - bits);
        let pos = (self.decode_pos[bits] + dist) as usize;
        // DecodeNumber's damaged-archive clamp (unpackinline.cpp).
        let pos = if pos >= self.num_symbols { 0 } else { pos };
        // `num_symbols <= MAX_NUM_SYMBOLS` is checked in `build`, so this is a
        // no-op; it makes the bound const so the array index check is elided.
        let pos = pos.min(MAX_NUM_SYMBOLS - 1);
        self.decode_num[pos]
    }

    /// Quick-table index for a left-aligned bit field.
    ///
    /// Masked with the const table size so the index bound is provable and the
    /// array checks disappear from the hot path.
    #[inline(always)]
    fn quick_index(&self, bit_field: u32) -> usize {
        ((bit_field >> (16 - self.quick_bits)) as usize) & (MAX_QUICK_ENTRIES - 1)
    }

    /// `DecodeLen[QuickBits]` — the quick-path threshold.
    ///
    /// `quick_bits` is only ever 6 or 9, but the mask makes that bound
    /// provable so this indexed load carries no check either.
    #[inline(always)]
    fn quick_threshold(&self) -> u32 {
        self.decode_len[(self.quick_bits as usize) & 0xF]
    }

    /// Decode the next symbol from the bitstream.
    ///
    /// DecodeNumber-style path: peek 16 left-aligned bits, try quick
    /// table, fall back to linear threshold scan.
    ///
    /// `build` fills a non-zero length into every quick entry reachable
    /// through the `decode_len[quick_bits]` test; the
    /// all-zero table leaves `decode_len[quick_bits]` at 0 and can never pass
    /// that test. The quick path therefore needs no length re-check.
    #[inline(always)]
    pub fn decode<R: BitRead>(&self, reader: &mut R) -> RarResult<u16> {
        // Peek 16 left-aligned bits, or fewer if near end of stream.
        let bit_field = reader.peek_16_left_aligned()?;

        // Quick path: if bit_field is below the threshold for quick_bits length.
        if bit_field < self.quick_threshold() {
            let code = self.quick_index(bit_field);
            reader.consume_bits(self.quick_len[code])?;
            return Ok(self.quick_num[code]);
        }

        let bits = self.slow_path_bits(bit_field);
        reader.consume_bits(bits as u8)?;
        Ok(self.symbol_for_bits(bit_field, bits))
    }

    /// Slice-reader specialization of `DecodeNumber`.
    #[inline(always)]
    pub fn decode_bitreader(&self, reader: &mut BitReader<'_>) -> RarResult<u16> {
        // One refill per symbol; the peek and the addbits below then run
        // entirely out of the accumulator register.
        reader.ensure_bits(16);
        let bit_field = reader.getbits()?;

        if bit_field < self.quick_threshold() {
            let code = self.quick_index(bit_field);
            reader.addbits(self.quick_len[code])?;
            return Ok(self.quick_num[code]);
        }

        let bits = self.slow_path_bits(bit_field);
        reader.addbits(bits as u8)?;
        Ok(self.symbol_for_bits(bit_field, bits))
    }

    /// Whether `bit_field` would take the quick path (diagnostics only).
    ///
    /// Equivalent to the quick-path test in the decoders: a reachable quick
    /// entry always has a non-zero length, so the threshold test alone decides.
    #[inline(always)]
    pub(super) fn is_quick_code(&self, bit_field: u32) -> bool {
        bit_field < self.quick_threshold()
    }

    #[inline(always)]
    pub(super) fn decode_block_reader(&self, reader: &mut BlockReader<'_>) -> (u16, bool) {
        let bit_field = u32::from(reader.peek_u16()) & 0xfffe;

        if bit_field < self.quick_threshold() {
            let code = self.quick_index(bit_field);
            reader.advance(self.quick_len[code] as usize);
            return (self.quick_num[code], true);
        }

        let bits = self.slow_path_bits(bit_field);
        reader.advance(bits);
        (self.symbol_for_bits(bit_field, bits), false)
    }

    /// Register-cursor specialization of [`Self::decode_block_reader`].
    ///
    /// Keep in lockstep with `decode_block_reader`: identical peek mask,
    /// identical quick-path threshold test, identical slow-path scan and
    /// identical advance widths. The only difference is where the bit cursor
    /// lives — a caller-owned [`BitCursor`](super::block_reader::BitCursor)
    /// copy plus its slice and logical end, instead of the reader's in-memory
    /// fields. It exists here, rather than in the decode loop, only because
    /// this table's lookup state is private to this module.
    #[inline(always)]
    pub(crate) fn decode_cursor(
        &self,
        cursor: &mut super::block_reader::BitCursor,
        data: &[u8],
        end_bit: usize,
    ) -> (u16, bool) {
        let bit_field = u32::from(super::block_reader::cursor_peek_u16(cursor, data)) & 0xfffe;

        if bit_field < self.quick_threshold() {
            let code = self.quick_index(bit_field);
            super::block_reader::cursor_advance(
                cursor,
                data,
                end_bit,
                self.quick_len[code] as usize,
            );
            return (self.quick_num[code], true);
        }

        let bits = self.slow_path_bits(bit_field);
        super::block_reader::cursor_advance(cursor, data, end_bit, bits);
        (self.symbol_for_bits(bit_field, bits), false)
    }

    /// Symbol and code length for a left-aligned bit field, bit 0 clear.
    ///
    /// The same quick test, slow scan and damaged-archive clamp as
    /// [`Self::decode`], for a caller that owns its bit state.
    #[inline(always)]
    pub(crate) fn lookup(&self, bit_field: u32) -> (u16, u32) {
        if bit_field < self.quick_threshold() {
            let code = self.quick_index(bit_field);
            return (self.quick_num[code], u32::from(self.quick_len[code]));
        }
        let bits = self.slow_path_bits(bit_field);
        (self.symbol_for_bits(bit_field, bits), bits as u32)
    }

    /// [`Self::lookup`] for the codes a [`WideTable`] does not hold.
    #[cold]
    #[inline(never)]
    fn lookup_cold(&self, bit_field: u32) -> (u16, u32) {
        self.lookup(bit_field)
    }

    /// Returns the number of symbols this table can decode.
    pub fn num_symbols(&self) -> usize {
        self.num_symbols
    }

    /// Returns the maximum code length.
    pub fn max_length(&self) -> u8 {
        self.max_length
    }
}

/// Write each symbol's entry into the next `run` slots of `dst`, in order, and
/// return how many slots were written.
///
/// `run` divides `dst.len()`. An oversubscribed code asks for more slots than
/// `dst` has; the surplus is dropped, as the first code to claim a prefix owns
/// it.
#[inline(always)]
fn fill_code_runs(
    dst: &mut [u16],
    symbols: &[u16],
    run: usize,
    entry: impl Fn(u16) -> u16,
) -> usize {
    // Most codes are close to the table's index width, so most runs are a few
    // slots: a const length turns those into plain stores.
    #[inline(always)]
    fn fixed<const RUN: usize>(dst: &mut [u16], symbols: &[u16], entry: impl Fn(u16) -> u16) {
        for (slots, &symbol) in dst.as_chunks_mut::<RUN>().0.iter_mut().zip(symbols) {
            slots.fill(entry(symbol));
        }
    }

    debug_assert!(dst.len().is_multiple_of(run));
    if symbols.is_empty() {
        return 0;
    }
    match run {
        1 => fixed::<1>(dst, symbols, entry),
        2 => fixed::<2>(dst, symbols, entry),
        4 => fixed::<4>(dst, symbols, entry),
        8 => fixed::<8>(dst, symbols, entry),
        16 => fixed::<16>(dst, symbols, entry),
        32 => fixed::<32>(dst, symbols, entry),
        64 => fixed::<64>(dst, symbols, entry),
        _ => {
            for (slots, &symbol) in dst.chunks_exact_mut(run).zip(symbols) {
                slots.fill(entry(symbol));
            }
        }
    }
    (symbols.len() * run).min(dst.len())
}

/// A single-level lookup over the leading bits of a [`HuffmanTable`]'s codes.
///
/// The quick table indexes 6 or 9 bits, and whether a code fits is close to a
/// coin toss on barely compressible data, where literal codes are 7 to 10 bits
/// long. This one is sized by its owner so that a longer code is rare, which
/// makes the test for it predictable. It holds no code the full table does not:
/// [`Self::lookup`] and [`HuffmanTable::lookup`] agree on every bit pattern.
///
/// `ENTRIES` is a power of two no larger than `1 << 14`.
pub(crate) struct WideTable<const ENTRIES: usize> {
    entries: Box<[u16; ENTRIES]>,
}

/// One [`WideTable`] slot.
///
/// Bits 0..=5 are the code length, bit 6 is set for anything that is not a
/// literal (a symbol of 256 or more, or a code too long for the table), and
/// bits 8..=15 are the low byte of the symbol. A length of zero marks a code
/// too long for the table.
#[derive(Clone, Copy)]
pub(crate) struct WideEntry(u16);

impl WideEntry {
    const LENGTH_MASK: u16 = 0x3f;
    const NOT_LITERAL: u16 = 0x40;
    const TOO_LONG: Self = Self(Self::NOT_LITERAL);

    #[inline(always)]
    fn new(symbol: u16, length: usize) -> Self {
        debug_assert!(symbol < 512);
        // Symbol bit 8 lands on the not-a-literal bit.
        Self((symbol << 8) | ((symbol >> 2) & Self::NOT_LITERAL) | length as u16)
    }

    /// Whether this is a whole code for a symbol below 256.
    #[inline(always)]
    pub(crate) fn is_literal(self) -> bool {
        self.0 & Self::NOT_LITERAL == 0
    }

    /// The literal, when [`Self::is_literal`].
    #[inline(always)]
    pub(crate) fn literal(self) -> u8 {
        (self.0 >> 8) as u8
    }

    /// Code length, or zero for a code too long for the table.
    #[inline(always)]
    pub(crate) fn length(self) -> u32 {
        u32::from(self.0 & Self::LENGTH_MASK)
    }

    #[inline(always)]
    fn symbol(self) -> u16 {
        (self.0 >> 8) | ((self.0 & Self::NOT_LITERAL) << 2)
    }
}

impl<const ENTRIES: usize> WideTable<ENTRIES> {
    const BITS: usize = {
        assert!(ENTRIES.is_power_of_two() && ENTRIES > 1 && ENTRIES <= 1 << 14);
        ENTRIES.trailing_zeros() as usize
    };

    /// A table with no codes; every lookup defers to the full table.
    pub(crate) fn new() -> Self {
        Self {
            entries: Box::new([WideEntry::TOO_LONG.0; ENTRIES]),
        }
    }

    /// The lookup over `table`.
    ///
    /// [`Self::rebuild`] writes every slot, so the storage starts out as plain
    /// zeroed memory instead of being filled with a marker first.
    fn over(table: &HuffmanTable) -> Self {
        let entries: Result<Box<[u16; ENTRIES]>, _> =
            vec![0u16; ENTRIES].into_boxed_slice().try_into();
        let mut wide = Self {
            entries: entries.expect("the slice has ENTRIES elements"),
        };
        wide.rebuild(table);
        wide
    }

    /// Refill from `table`, reusing the allocation.
    pub(crate) fn rebuild(&mut self, table: &HuffmanTable) {
        let mut filled = 0usize;
        for len in 1..=Self::BITS {
            // `decode_pos` is the running sum of the per-length code counts, so
            // both bounds are at most `num_symbols`.
            let first = table.decode_pos[len] as usize;
            let end = table.decode_pos[len + 1] as usize;
            filled += fill_code_runs(
                &mut self.entries[filled..],
                &table.decode_num[first..end],
                ENTRIES >> len,
                |symbol| WideEntry::new(symbol, len).0,
            );
        }
        self.entries[filled..].fill(WideEntry::TOO_LONG.0);
    }

    /// The slot for the code at the top of `window`.
    #[inline(always)]
    pub(crate) fn entry(&self, window: u64) -> WideEntry {
        // The mask is a no-op that makes the index bound provable.
        WideEntry(self.entries[(window >> (64 - Self::BITS)) as usize & (ENTRIES - 1)])
    }

    /// Symbol and code length for a slot read at `window`, which must hold at
    /// least 15 valid bits; `full` is the table this one was built from.
    #[inline(always)]
    pub(crate) fn resolve(&self, entry: WideEntry, window: u64, full: &HuffmanTable) -> (u16, u32) {
        if entry.length() != 0 {
            return (entry.symbol(), entry.length());
        }
        full.lookup_cold(((window >> 48) as u32) & 0xfffe)
    }

    /// Symbol and code length for the code at the top of `window`.
    #[inline(always)]
    pub(crate) fn lookup(&self, window: u64, full: &HuffmanTable) -> (u16, u32) {
        self.resolve(self.entry(window), window, full)
    }
}

/// A [`HuffmanTable`] with a [`WideTable`] over it that is built on first use.
///
/// A RAR5 block can be a few bytes long and still carry tables, so the lookup
/// is filled only once a block turns up that is large enough to repay it. It is
/// then shared, like the table itself, by every block and worker that inherits
/// the table.
pub(crate) struct LeadTable<const ENTRIES: usize> {
    full: HuffmanTable,
    wide: OnceLock<WideTable<ENTRIES>>,
    /// Storage of a lookup over codes [`Self::rebuild`] has replaced, kept for
    /// [`Self::refill_wide`]. Its contents are stale.
    spare: Option<WideTable<ENTRIES>>,
}

/// RAR5 literal/length table. 12 bits, 8 KiB: a longer code has a probability
/// below 1 in 4096, and four codes of this length fit in one
/// [`SpanCursor::refill`](super::bitstream::SpanCursor::refill).
pub(crate) type NcTable = LeadTable<4096>;

/// RAR5 distance table. 10 bits, 2 KiB; the quick table's 6 bits are fewer than
/// many distance codes take.
pub(crate) type DcTable = LeadTable<1024>;

/// Compressed bits a block needs before it is worth filling the wide lookups.
///
/// Filling both writes 10 KiB in up to 386 runs, which only a block of around a
/// thousand symbols or more can earn back.
pub(crate) const WIDE_MIN_BLOCK_BITS: usize = 8 * 1024;

impl<const ENTRIES: usize> LeadTable<ENTRIES> {
    /// Whether the wide lookup has been built.
    pub(crate) fn has_wide(&self) -> bool {
        self.wide.get().is_some()
    }

    /// The wide lookup, built now if this is its first use.
    pub(crate) fn wide(&self) -> &WideTable<ENTRIES> {
        self.wide.get_or_init(|| WideTable::over(&self.full))
    }

    /// [`HuffmanTable::rebuild`], dropping the wide lookup over the old codes.
    /// An error leaves both as they were.
    pub(crate) fn rebuild(&mut self, bit_lengths: &[u8]) -> RarResult<()> {
        self.full.rebuild(bit_lengths)?;
        if let Some(stale) = self.wide.take() {
            self.spare = Some(stale);
        }
        Ok(())
    }

    /// Build the wide lookup in storage an earlier one left behind, if there is
    /// any; otherwise [`Self::wide`] allocates it on first use.
    pub(crate) fn refill_wide(&mut self) {
        if !self.has_wide()
            && let Some(mut wide) = self.spare.take()
        {
            wide.rebuild(&self.full);
            self.wide = OnceLock::from(wide);
        }
    }
}

impl<const ENTRIES: usize> From<HuffmanTable> for LeadTable<ENTRIES> {
    fn from(full: HuffmanTable) -> Self {
        Self {
            full,
            wide: OnceLock::new(),
            spare: None,
        }
    }
}

impl<const ENTRIES: usize> std::ops::Deref for LeadTable<ENTRIES> {
    type Target = HuffmanTable;

    #[inline(always)]
    fn deref(&self) -> &HuffmanTable {
        &self.full
    }
}

#[inline(always)]
fn quick_bits_for_size(num_symbols: usize) -> u8 {
    match num_symbols {
        306 | 299 | 298 => MAX_QUICK_BITS,
        _ if MAX_QUICK_BITS > 3 => MAX_QUICK_BITS - 3,
        _ => 0,
    }
}

pub(crate) fn total_symbols(extra_dist: bool) -> usize {
    HUFF_NC + if extra_dist { HUFF_DCX } else { HUFF_DCB } + HUFF_LDC + HUFF_RC
}

/// The NC, DC, LDC and RC parts of a block's [`total_symbols`] code lengths.
pub(crate) fn split_code_lengths(all_lengths: &[u8], extra_dist: bool) -> [&[u8]; 4] {
    let dc_symbols = if extra_dist { HUFF_DCX } else { HUFF_DCB };
    let (nc_lengths, rest) = all_lengths.split_at(HUFF_NC);
    let (dc_lengths, rest) = rest.split_at(dc_symbols);
    let (ldc_lengths, rest) = rest.split_at(HUFF_LDC);
    [nc_lengths, dc_lengths, ldc_lengths, &rest[..HUFF_RC]]
}

/// The four tables over the [`total_symbols`] code lengths of a block.
pub(crate) fn build_tables(
    all_lengths: &[u8],
    extra_dist: bool,
) -> RarResult<(HuffmanTable, HuffmanTable, HuffmanTable, HuffmanTable)> {
    let [nc_lengths, dc_lengths, ldc_lengths, rc_lengths] =
        split_code_lengths(all_lengths, extra_dist);

    // Built where they are returned from: a table is over 2 KiB, and one passed
    // through a `Result` of its own is copied on the way.
    let mut tables = (
        HuffmanTable::empty(),
        HuffmanTable::empty(),
        HuffmanTable::empty(),
        HuffmanTable::empty(),
    );
    tables.0.rebuild(nc_lengths)?;
    tables.1.rebuild(dc_lengths)?;
    tables.2.rebuild(ldc_lengths)?;
    tables.3.rebuild(rc_lengths)?;
    Ok(tables)
}

/// Set the `count` lengths from `at` on to `value`, stopping at `end`, and
/// return the index after the last one set. `at` is at most `end`.
#[inline(always)]
fn fill_lengths(lengths: &mut [u8], at: usize, count: usize, end: usize, value: u8) -> usize {
    let stop = (at + count).min(end);
    lengths[at..stop].fill(value);
    stop
}

/// Read the 5 Huffman tables from the bitstream (called at the start of an LZ block
/// when table_present is set).
///
/// `prev_lengths` carries code lengths across blocks for delta encoding.
/// On first call, pass a zero-initialized vec of length `HUFF_NC + HUFF_DC + HUFF_LDC + HUFF_RC`.
///
/// Returns (nc_table, dc_table, ldc_table, rc_table).
pub fn read_tables<R: BitRead>(
    reader: &mut R,
    prev_lengths: &mut [u8],
    extra_dist: bool,
) -> RarResult<(HuffmanTable, HuffmanTable, HuffmanTable, HuffmanTable)> {
    read_code_lengths(reader, prev_lengths, extra_dist)?;
    build_tables(prev_lengths, extra_dist)
}

/// The reading half of [`read_tables`]: the code lengths alone, for a caller
/// that builds the tables in storage of its own.
///
/// Everything that can fail on damaged input fails here, before any table is
/// touched. `prev_lengths` may then be partly overwritten.
pub(crate) fn read_code_lengths<R: BitRead>(
    reader: &mut R,
    prev_lengths: &mut [u8],
    extra_dist: bool,
) -> RarResult<()> {
    let mut bc_lengths = [0u8; HUFF_BC];
    let mut i = 0;
    while i < HUFF_BC {
        let length = reader.read_bits(4)? as u8;
        if length == 15 {
            let mut zero_count = reader.read_bits(4)? as usize;
            if zero_count == 0 {
                bc_lengths[i] = 15;
            } else {
                zero_count += 2;
                while zero_count > 0 && i < HUFF_BC {
                    bc_lengths[i] = 0;
                    i += 1;
                    zero_count -= 1;
                }
                continue;
            }
        } else {
            bc_lengths[i] = length;
        }
        i += 1;
    }
    let bc_table = HuffmanTable::build(&bc_lengths)?;

    let total_symbols = total_symbols(extra_dist);
    let all_lengths = prev_lengths;
    let mut i = 0;

    while i < total_symbols {
        if reader.bits_remaining() == 0 {
            // Fail the whole table read when input runs out mid-table; building
            // from a partial array would leak stale lengths from the previous
            // block's tables.
            return Err(RarError::CorruptArchive {
                detail: format!("RAR5 Huffman table truncated: {i} of {total_symbols} lengths"),
            });
        }

        let sym = bc_table.decode(reader)? as usize;

        if sym < 16 {
            all_lengths[i] = sym as u8;
            i += 1;
        } else if sym < 18 {
            let count = if sym == 16 {
                reader.read_bits(3)? as usize + 3
            } else {
                reader.read_bits(7)? as usize + 11
            };
            if i == 0 {
                return Err(RarError::CorruptArchive {
                    detail: "RAR5 table repeat used at index zero".into(),
                });
            }
            let value = all_lengths[i - 1];
            i = fill_lengths(all_lengths, i, count, total_symbols, value);
        } else {
            let count = if sym == 18 {
                reader.read_bits(3)? as usize + 3
            } else {
                reader.read_bits(7)? as usize + 11
            };
            i = fill_lengths(all_lengths, i, count, total_symbols, 0);
        }
    }

    Ok(())
}

#[cfg(test)]
pub fn read_tables_bitreader(
    reader: &mut BitReader<'_>,
    prev_lengths: &mut [u8],
    extra_dist: bool,
) -> RarResult<(HuffmanTable, HuffmanTable, HuffmanTable, HuffmanTable)> {
    read_code_lengths_bitreader(reader, prev_lengths, extra_dist)?;
    build_tables(prev_lengths, extra_dist)
}

/// Slice-reader form of [`read_code_lengths`].
pub(crate) fn read_code_lengths_bitreader(
    reader: &mut BitReader<'_>,
    prev_lengths: &mut [u8],
    extra_dist: bool,
) -> RarResult<()> {
    let mut bc_lengths = [0u8; HUFF_BC];
    let mut i = 0usize;
    while i < HUFF_BC {
        // `getbits()` clears the LSB (the DecodeNumber shape); these are raw
        // fixed-width fields, so use the faithful `fgetbits` analogue instead.
        reader.ensure_bits(16);
        let length = (reader.peek_16_raw()? >> 12) as u8;
        reader.addbits(4)?;
        if length == 15 {
            reader.ensure_bits(16);
            let mut zero_count = (reader.peek_16_raw()? >> 12) as usize;
            reader.addbits(4)?;
            if zero_count == 0 {
                bc_lengths[i] = 15;
            } else {
                zero_count += 2;
                while zero_count > 0 && i < HUFF_BC {
                    bc_lengths[i] = 0;
                    i += 1;
                    zero_count -= 1;
                }
                continue;
            }
        } else {
            bc_lengths[i] = length;
        }
        i += 1;
    }

    let bc_table = HuffmanTable::build(&bc_lengths)?;
    let total_symbols = total_symbols(extra_dist);
    let all_lengths = prev_lengths;
    let mut i = 0usize;

    while i < total_symbols {
        if !reader.has_bits() {
            return Err(RarError::CorruptArchive {
                detail: format!("RAR5 Huffman table truncated: {i} of {total_symbols} lengths"),
            });
        }

        let number = bc_table.decode_bitreader(reader)? as usize;
        if number < 16 {
            all_lengths[i] = number as u8;
            i += 1;
        } else if number < 18 {
            reader.ensure_bits(16);
            let count = if number == 16 {
                ((reader.peek_16_raw()? >> 13) as usize) + 3
            } else {
                ((reader.peek_16_raw()? >> 9) as usize) + 11
            };
            reader.addbits(if number == 16 { 3 } else { 7 })?;
            if i == 0 {
                return Err(RarError::CorruptArchive {
                    detail: "RAR5 table repeat used at index zero".into(),
                });
            }
            let value = all_lengths[i - 1];
            i = fill_lengths(all_lengths, i, count, total_symbols, value);
        } else {
            reader.ensure_bits(16);
            let count = if number == 18 {
                ((reader.peek_16_raw()? >> 13) as usize) + 3
            } else {
                ((reader.peek_16_raw()? >> 9) as usize) + 11
            };
            reader.addbits(if number == 18 { 3 } else { 7 })?;
            i = fill_lengths(all_lengths, i, count, total_symbols, 0);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack_bits(bit_string: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut current = 0u8;
        let mut count = 0u8;

        for bit in bit_string.bytes() {
            current <<= 1;
            if bit == b'1' {
                current |= 1;
            }
            count += 1;
            if count == 8 {
                bytes.push(current);
                current = 0;
                count = 0;
            }
        }

        if count > 0 {
            current <<= 8 - count;
            bytes.push(current);
        }

        bytes
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    #[test]
    fn literal_groups_match_canonical_decode_at_every_alignment() {
        for gap in 0..=256 {
            let mut lengths = [8; 257];
            lengths[gap] = 0;
            let table = HuffmanTable::build(&lengths).unwrap();
            let map = table.byte_literals().unwrap();
            for shift in 0..8 {
                let mut data = [0u8; 17];
                // Each lane exercises both halves of an unaligned load.
                let mut expected = [0; 16];
                for (i, byte) in expected.iter_mut().enumerate() {
                    let code = ((gap + 37 * i + shift) % 255) as u8;
                    data[i] |= code >> shift;
                    data[i + 1] |= ((code as u16) << (8 - shift)) as u8;
                    *byte = code + u8::from(usize::from(code) >= gap);
                }
                assert_eq!(map.group(&data, shift), Some((expected, 16)));
            }
            let mut special = [0; 17];
            special[gap % 16] = 255;
            let valid = if gap == 256 { 16 } else { gap % 16 };
            assert_eq!(map.group(&special, 0).map_or(0, |(_, n)| n), valid);
        }
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    #[test]
    fn literal_groups_match_scalar_across_short_codes_and_gaps() {
        // Every possible prefix, including short literals, an eight-bit
        // control code, longer codes and gaps at either end of the alphabet.
        for missing in [
            &[0, 1, 2, 3][..],
            &[0, 23, 24, 255],
            &[37, 95, 137, 215],
            &[252, 253, 254, 255],
            &[0, 47, 48, 233, 255],
            &[0, 1, 2, 3, 4, 5, 6],
            &[0, 8, 32, 33, 34, 35, 254, 255],
            &[248, 249, 250, 251, 252, 253, 254, 255],
        ] {
            for short in 0..=missing.len() / 2 {
                let mut lengths = [8; 259];
                for (i, &symbol) in missing.iter().enumerate() {
                    lengths[symbol] = if i < short { 7 } else { 0 };
                }
                lengths[256..].copy_from_slice(match missing.len() - 2 * short {
                    0 => &[0, 0, 0],
                    1 => &[8, 0, 0],
                    _ => &[8, 9, 9],
                });
                let table = HuffmanTable::build(&lengths).unwrap();
                let map = table.byte_literals().unwrap();
                for code in 0..=255u8 {
                    let data = [code; 17];
                    let actual = map.group(&data, 0);
                    if (2 * short..2 * short + 256 - missing.len()).contains(&usize::from(code)) {
                        let mut reader = BitReader::new(&data);
                        let expected = table.decode(&mut reader).unwrap();
                        assert!(expected < 256);
                        assert_eq!(actual, Some(([expected as u8; 16], 16)));
                    } else {
                        assert_eq!(actual, None);
                    }
                }
            }
        }
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    #[test]
    fn literal_run_respects_limits_and_declined_groups() {
        let mut lengths = [8; 257];
        lengths[23] = 9;
        lengths[256] = 9;
        let map = HuffmanTable::build(&lengths)
            .unwrap()
            .byte_literals()
            .unwrap();
        let mut data = [0; 49];
        assert_eq!(map.write_run(&data, 3, 259, 32, |_, _| true), 32);
        assert_eq!(map.write_run(&data, 3, 258, 32, |_, _| true), 16);
        assert_eq!(map.write_run(&data, 3, 259, 31, |_, _| true), 16);
        assert_eq!(map.write_run(&data, 3, 259, 32, |_, _| false), 0);
        assert_eq!(map.write_run(&data[..16], 3, 259, 32, |_, _| true), 0);
        data[17] = 255;
        assert_eq!(map.write_run(&data, 0, 384, 48, |_, _| true), 17);
        // An output that refuses the partial group keeps the previous 16.
        assert_eq!(map.write_run(&data, 0, 384, 48, |_, n| n == 16), 16);
        for at in 0..16 {
            let mut bytes = [2; 17];
            bytes[at] = 255;
            let mut written = Vec::new();
            let n = map.write_run(&bytes, 0, 128, 16, |block, n| {
                written.extend_from_slice(&block[..n]);
                true
            });
            assert_eq!(n, at);
            assert_eq!(written, vec![2; at]);
        }

        // A seven-bit code occupies prefixes 0 and 1. After the
        // missing literal, the last eight-bit prefix is still a literal.
        let mut lengths = [8; 255];
        lengths[10] = 7;
        let map = HuffmanTable::build(&lengths)
            .unwrap()
            .byte_literals()
            .unwrap();
        assert_eq!(map.group(&[1; 17], 0), None);
        assert_eq!(map.group(&[2; 17], 0), Some(([0; 16], 16)));
        assert_eq!(map.group(&[12; 17], 0), Some(([11; 16], 16)));
        assert_eq!(map.group(&[255; 17], 0), Some(([254; 16], 16)));
        // Four short prefixes would overfill this eight-bit table.
        lengths[10] = 6;
        assert!(
            HuffmanTable::build(&lengths)
                .unwrap()
                .byte_literals()
                .is_none()
        );
        assert!(
            HuffmanTable::build(&[8; 247])
                .unwrap()
                .byte_literals()
                .is_none()
        );
    }

    #[test]
    fn test_build_empty_table() {
        let lengths = [0u8; 10];
        let table = HuffmanTable::build(&lengths).unwrap();
        assert_eq!(table.max_length, 0);
        assert_eq!(table.num_symbols(), 10);
    }

    #[test]
    fn truncated_table_read_fails_instead_of_building_stale_tables() {
        // 20 BC nibbles (length 5 each) fill the bootstrap table, then the
        // input ends before any of the main code lengths. This must fail;
        // building from the leftover prev_lengths would leak the previous
        // block's table tail.
        let input = [0x55u8; 10];
        let mut lengths = vec![0u8; total_symbols(false)];

        let mut reader = BitReader::new(&input);
        let Err(err) = read_tables_bitreader(&mut reader, &mut lengths, false) else {
            panic!("truncated table read must fail");
        };

        assert!(matches!(
            err,
            RarError::CorruptArchive { ref detail } if detail.contains("truncated")
        ));
    }

    #[test]
    fn test_single_symbol() {
        // One symbol with length 1: code 0
        let mut lengths = [0u8; 4];
        lengths[0] = 1;
        let table = HuffmanTable::build(&lengths).unwrap();
        assert_eq!(table.max_length, 1);

        // Bit 0 should decode to symbol 0
        let data = [0x00]; // 00000000
        let mut reader = BitReader::new(&data);
        let sym = table.decode(&mut reader).unwrap();
        assert_eq!(sym, 0);
    }

    #[test]
    fn test_two_symbols() {
        // Two symbols: symbol 0 = length 1 (code 0), symbol 1 = length 1 (code 1)
        let mut lengths = [0u8; 4];
        lengths[0] = 1;
        lengths[1] = 1;
        let table = HuffmanTable::build(&lengths).unwrap();

        // 0b10 = symbol 1, then symbol 0
        let data = [0b10000000];
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 1);
        assert_eq!(table.decode(&mut reader).unwrap(), 0);
    }

    #[test]
    fn test_canonical_three_symbols() {
        // Symbol A(0): length 1 -> code 0
        // Symbol B(1): length 2 -> code 10
        // Symbol C(2): length 2 -> code 11
        let mut lengths = [0u8; 3];
        lengths[0] = 1; // A
        lengths[1] = 2; // B
        lengths[2] = 2; // C

        let table = HuffmanTable::build(&lengths).unwrap();

        // Encode: A(0) B(10) C(11) A(0) = 0_10_11_0_0 = 0b01011000
        let data = [0b01011000];
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 0); // A
        assert_eq!(table.decode(&mut reader).unwrap(), 1); // B
        assert_eq!(table.decode(&mut reader).unwrap(), 2); // C
        assert_eq!(table.decode(&mut reader).unwrap(), 0); // A
    }

    #[test]
    fn test_decode_deeper_tree() {
        // Build a table with varied lengths to test tree walk.
        // sym 0: len 1 -> code 0
        // sym 1: len 3 -> code 100
        // sym 2: len 3 -> code 101
        // sym 3: len 3 -> code 110
        // sym 4: len 3 -> code 111
        let mut lengths = [0u8; 5];
        lengths[0] = 1;
        lengths[1] = 3;
        lengths[2] = 3;
        lengths[3] = 3;
        lengths[4] = 3;

        let table = HuffmanTable::build(&lengths).unwrap();

        // Encode: sym0(0) sym4(111) sym2(101)
        // = 0_111_101_? = 0b01111010
        let data = [0b01111010];
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 0);
        assert_eq!(table.decode(&mut reader).unwrap(), 4);
        assert_eq!(table.decode(&mut reader).unwrap(), 2);
    }

    #[test]
    fn test_build_accepts_maximum_code_length() {
        // MakeDecodeTables masks bit lengths to 4 bits and has no reject path
        // for them; the only hard error left is an oversized alphabet.
        let mut lengths = [0u8; 4];
        lengths[0] = 15;
        lengths[1] = 15;
        let table = HuffmanTable::build(&lengths).unwrap();
        assert_eq!(table.max_length, 15);
    }

    #[test]
    fn test_build_rejects_oversized_alphabet() {
        let lengths = vec![1u8; MAX_NUM_SYMBOLS + 1];
        assert!(matches!(
            HuffmanTable::build(&lengths),
            Err(RarError::InvalidHuffmanTable)
        ));
    }

    #[test]
    fn test_bc_table_constants() {
        assert_eq!(HUFF_BC, 20);
        assert_eq!(HUFF_NC, 306);
        assert_eq!(HUFF_DC, 64);
        assert_eq!(HUFF_LDC, 16);
        assert_eq!(HUFF_RC, 44);
    }

    #[test]
    fn test_total_symbol_count() {
        // Verify the total matches what read_tables expects
        assert_eq!(HUFF_NC + HUFF_DC + HUFF_LDC + HUFF_RC, 430);
    }

    #[test]
    fn test_empty_table_decode_matches_zero_symbol_recovery() {
        // All-zero tables for damaged archives follow the DecodeNumber slow
        // path, clamp out-of-range positions to 0, and return DecodeNum[0],
        // which is zero-initialized.
        let lengths = [0u8; 8];
        let table = HuffmanTable::build(&lengths).unwrap();
        let data = [0xFF, 0xFF];
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 0);
        assert_eq!(reader.position(), 15);

        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode_bitreader(&mut reader).unwrap(), 0);
        assert_eq!(reader.position(), 15);
    }

    #[test]
    fn test_large_table() {
        // Build a table with many symbols where all lengths fit in quick bits
        let mut lengths = [0u8; 256];
        for item in lengths.iter_mut().take(128) {
            *item = 8;
        }
        for item in lengths.iter_mut().take(192).skip(128) {
            *item = 9;
        }
        for item in lengths.iter_mut().skip(192) {
            *item = 10;
        }

        let table = HuffmanTable::build(&lengths).unwrap();
        assert_eq!(table.num_symbols(), 256);
        assert_eq!(table.max_length, 10);
    }

    #[test]
    fn test_table_with_tree_walk() {
        // Build a table where some codes exceed quick bits
        // 4 symbols: lengths 1, 2, 3, 11
        // This forces one symbol through the slow path
        let mut lengths = [0u8; 4];
        lengths[0] = 1; // code: 0
        lengths[1] = 3; // code: 100
        lengths[2] = 3; // code: 101
        lengths[3] = 11; // long code requiring slow path

        let table = HuffmanTable::build(&lengths).unwrap();
        assert_eq!(table.max_length, 11);

        // Verify symbol 0 decodes correctly (length 1, code 0)
        let data = [0x00]; // 00000000
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 0);
    }

    #[test]
    fn test_long_symbol_uses_full_lookup() {
        let mut lengths = [0u8; 4];
        lengths[0] = 1;
        lengths[1] = 3;
        lengths[2] = 3;
        lengths[3] = 11;

        let table = HuffmanTable::build(&lengths).unwrap();

        // Canonical code for the lone 11-bit symbol after 0, 100, 101 is 11000000000.
        let data = [0b11000000, 0b00000000];
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 3);

        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode_bitreader(&mut reader).unwrap(), 3);
    }

    #[test]
    fn test_sequential_decode() {
        // Build table: sym 0=len 2, sym 1=len 2, sym 2=len 2, sym 3=len 2
        // Codes: 00, 01, 10, 11
        let lengths = [2u8; 4];
        let table = HuffmanTable::build(&lengths).unwrap();

        // Encode: sym0(00) sym1(01) sym2(10) sym3(11) = 0b00011011
        let data = [0b00011011];
        let mut reader = BitReader::new(&data);
        assert_eq!(table.decode(&mut reader).unwrap(), 0);
        assert_eq!(table.decode(&mut reader).unwrap(), 1);
        assert_eq!(table.decode(&mut reader).unwrap(), 2);
        assert_eq!(table.decode(&mut reader).unwrap(), 3);
        assert!(reader.is_empty());
    }

    #[test]
    fn test_bc_table_sym14_vs_sym19() {
        // Exact BC table from our test fixture.
        let bc_lengths: [u8; 20] = [6, 0, 5, 4, 3, 4, 4, 4, 3, 4, 6, 4, 4, 4, 4, 0, 5, 6, 6, 4];
        let table = HuffmanTable::build(&bc_lengths).unwrap();

        // sym 14: code=12=1100 (len 4), sym 19: code=13=1101 (len 4)
        // Code 1101 → sym 19
        let data_19 = [0b11010000]; // 1101 0000
        let mut r = BitReader::new(&data_19);
        let sym = table.decode(&mut r).unwrap();
        assert_eq!(sym, 19, "code 1101 should be sym 19, got {}", sym);
        assert_eq!(r.position(), 4);

        // Code 1100 → sym 14
        let data_14 = [0b11000000]; // 1100 0000
        let mut r = BitReader::new(&data_14);
        let sym = table.decode(&mut r).unwrap();
        assert_eq!(sym, 14, "code 1100 should be sym 14, got {}", sym);
        assert_eq!(r.position(), 4);
    }

    #[test]
    fn test_decode_bitreader_matches_generic_decode() {
        let mut lengths = [0u8; 5];
        lengths[0] = 1;
        lengths[1] = 3;
        lengths[2] = 3;
        lengths[3] = 3;
        lengths[4] = 3;

        let table = HuffmanTable::build(&lengths).unwrap();
        let data = [0b01111010, 0b00000000];
        let mut generic = BitReader::new(&data);
        let mut specialized = BitReader::new(&data);

        for _ in 0..3 {
            assert_eq!(
                table.decode(&mut generic).unwrap(),
                table.decode_bitreader(&mut specialized).unwrap()
            );
            assert_eq!(generic.position(), specialized.position());
        }
    }

    #[test]
    fn test_read_tables_bitreader_matches_generic() {
        let mut bits = String::new();

        for _ in 0..18 {
            bits.push_str("0000");
        }
        bits.push_str("0001");
        bits.push_str("0001");

        for _ in 0..3 {
            bits.push('1');
            bits.push_str("1111111");
        }
        for _ in 0..2 {
            bits.push('0');
            bits.push_str("101");
        }

        let data = pack_bits(&bits);
        let mut prev_generic = vec![0u8; HUFF_NC + HUFF_DC + HUFF_LDC + HUFF_RC];
        let mut prev_specialized = prev_generic.clone();
        let mut generic = BitReader::new(&data);
        let mut specialized = BitReader::new(&data);

        let (generic_nc, generic_dc, generic_ldc, generic_rc) =
            read_tables(&mut generic, &mut prev_generic, false).unwrap();
        let (specialized_nc, specialized_dc, specialized_ldc, specialized_rc) =
            read_tables_bitreader(&mut specialized, &mut prev_specialized, false).unwrap();

        assert_eq!(generic.position(), specialized.position());
        assert_eq!(prev_generic, prev_specialized);
        assert_eq!(generic_nc.max_length(), specialized_nc.max_length());
        assert_eq!(generic_dc.max_length(), specialized_dc.max_length());
        assert_eq!(generic_ldc.max_length(), specialized_ldc.max_length());
        assert_eq!(generic_rc.max_length(), specialized_rc.max_length());
    }

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn wide_table_agrees_with_the_full_table_on_every_bit_pattern() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut wide = WideTable::<4096>::new();
        let mut narrow = WideTable::<1024>::new();
        // Reused across trials, so a rebuild that leaves an old slot shows up.
        for trial in 0..24 {
            let num_symbols = [299, 60, HUFF_NC][trial % 3];
            let mut lengths = vec![0u8; num_symbols];
            // Trial 0 is the empty table. The rest run from undersubscribed
            // (long codes only) to heavily oversubscribed (short codes too).
            if trial > 0 {
                let shortest = [8, 1, 9, 13][trial % 4];
                let span = 16 - shortest;
                for slot in lengths.iter_mut() {
                    let value = xorshift(&mut state);
                    if value % 8 > 1 {
                        *slot = (shortest + (value >> 8) % span) as u8;
                    }
                }
            }
            let table = HuffmanTable::build(&lengths).unwrap();
            wide.rebuild(&table);
            narrow.rebuild(&table);

            for bits in 0..=u16::MAX {
                let data = bits.to_be_bytes();
                let mut reader = BitReader::new(&data);
                let symbol = table.decode(&mut reader).unwrap();
                let expected = (symbol, reader.position() as u32);
                let window = (u64::from(bits) << 48) | (xorshift(&mut state) >> 16);
                assert_eq!(table.lookup(u32::from(bits) & 0xfffe), expected);
                assert_eq!(wide.lookup(window, &table), expected, "{trial} {bits:#x}");
                assert_eq!(narrow.lookup(window, &table), expected, "{trial} {bits:#x}");
                let entry = wide.entry(window);
                if entry.is_literal() {
                    assert_eq!((u16::from(entry.literal()), entry.length()), expected);
                }
            }
        }
    }

    #[test]
    fn all_decode_paths_agree_on_randomized_tables_and_streams() {
        use super::super::block_reader::LOOKAHEAD_BYTES;

        for trial in 0..8u64 {
            let mut state = 0x9e37_79b9_7f4a_7c15 ^ trial.wrapping_mul(0x1234_5678_9abc_def1);
            // Alternate the alphabet size to exercise both quick_bits regimes
            // (9 bits for NC, 6 bits for the small tables).
            let num_symbols = if trial % 2 == 0 { HUFF_NC } else { HUFF_RC };
            let mut lengths = vec![0u8; num_symbols];
            for slot in lengths.iter_mut() {
                let value = xorshift(&mut state);
                *slot = if value % 8 < 2 {
                    0
                } else {
                    ((value >> 8) % (MAX_CODE_LENGTH as u64)) as u8 + 1
                };
            }
            let table = HuffmanTable::build(&lengths).unwrap();

            let mut data = vec![0u8; 384];
            for byte in data.iter_mut() {
                *byte = (xorshift(&mut state) >> 24) as u8;
            }
            let mut staged = data.clone();
            staged.resize(data.len() + LOOKAHEAD_BYTES, 0);

            let end_bit = data.len() * 8;
            let mut generic = BitReader::new(&data);
            let mut specialized = BitReader::new(&data);
            let mut block = BlockReader::new(&staged, 0, end_bit).unwrap();
            // The fourth path: the same table driven off a detached register
            // cursor, which is what the parallel worker's fast loop runs.
            let mut cursor_block = BlockReader::new(&staged, 0, end_bit).unwrap();
            let mut cursor = cursor_block.export_cursor();

            let mut symbols = 0usize;
            // Stop well before the end so no reader sees a short final peek.
            while generic.position() + 64 <= end_bit {
                let expected = table.decode(&mut generic).unwrap();
                assert_eq!(
                    table.decode_bitreader(&mut specialized).unwrap(),
                    expected,
                    "trial {trial} symbol {symbols}"
                );
                let (block_symbol, block_quick) = table.decode_block_reader(&mut block);
                assert_eq!(block_symbol, expected, "trial {trial} symbol {symbols}");
                let (cursor_symbol, cursor_quick) =
                    table.decode_cursor(&mut cursor, &staged, end_bit);
                assert_eq!(cursor_symbol, expected, "trial {trial} symbol {symbols}");
                // The quick/slow classification feeds the diagnostics counters,
                // so the two block paths have to agree on it as well.
                assert_eq!(cursor_quick, block_quick, "trial {trial} symbol {symbols}");
                assert_eq!(specialized.position(), generic.position());
                assert_eq!(block.position(), generic.position());
                assert_eq!(cursor.pos, generic.position());
                symbols += 1;
            }
            assert!(symbols > 32, "trial {trial} decoded only {symbols} symbols");
            block.validate_end().unwrap();
            cursor_block.import_cursor(cursor);
            assert_eq!(cursor_block, block);
            cursor_block.validate_end().unwrap();
        }
    }

    /// Symbol and length for every 15-bit pattern, straight from the canonical
    /// code definition: the shortest length whose codes reach the pattern, and
    /// 15 when none does. A position with no symbol reads as symbol 0, and one
    /// past the alphabet as the first symbol of the code.
    fn reference_decode(lengths: &[u8]) -> Vec<(u16, u32)> {
        let mut ordered: Vec<(u8, u16)> = lengths
            .iter()
            .enumerate()
            .filter(|&(_, &len)| len != 0)
            .map(|(symbol, &len)| (len, symbol as u16))
            .collect();
        ordered.sort_unstable();
        let mut positions: Vec<u16> = ordered.iter().map(|&(_, symbol)| symbol).collect();
        positions.resize(lengths.len().max(1), 0);

        (0..1u32 << 15)
            .map(|pattern| {
                let field = pattern << 1;
                let mut start = 0u32;
                let mut position = 0usize;
                for len in 1..=15u32 {
                    let count = ordered
                        .iter()
                        .filter(|&&(l, _)| u32::from(l) == len)
                        .count();
                    let end = start + ((count as u32) << (16 - len));
                    if field < end || len == 15 {
                        let at = position + ((field - start) >> (16 - len)) as usize;
                        let at = if at < lengths.len() { at } else { 0 };
                        return (positions[at], len);
                    }
                    start = end;
                    position += count;
                }
                unreachable!()
            })
            .collect()
    }

    /// Lengths of a complete code of `used` symbols scattered over `num_symbols`.
    fn complete_code(state: &mut u64, num_symbols: usize, used: usize) -> Vec<u8> {
        let mut leaves = vec![1u8, 1];
        while leaves.len() < used {
            let at = xorshift(state) as usize % leaves.len();
            if usize::from(leaves[at]) < MAX_CODE_LENGTH {
                leaves[at] += 1;
                leaves.push(leaves[at]);
            }
        }
        leaves.resize(num_symbols, 0);
        for i in (1..num_symbols).rev() {
            leaves.swap(i, xorshift(state) as usize % (i + 1));
        }
        leaves
    }

    fn code_length_vectors() -> Vec<Vec<u8>> {
        let mut state = 0x6a09_e667_f3bc_c908u64;
        let mut vectors = vec![vec![]];
        for num_symbols in [1usize, 2, 3, 16, 20, 44, 60, 64, 80, 298, 299, 306] {
            vectors.push(vec![0; num_symbols]);
            // Single symbol, at either end of the alphabet.
            for len in [1u8, 6, 9, 10, 15] {
                for at in [0, num_symbols - 1] {
                    let mut lengths = vec![0; num_symbols];
                    lengths[at] = len;
                    vectors.push(lengths);
                }
            }
            // One length throughout: oversubscribed when short, incomplete when
            // long, and the maximum length.
            for len in [1u8, 4, 8, 9, 15] {
                vectors.push(vec![len; num_symbols]);
            }
            if num_symbols >= 2 {
                for used in [2, num_symbols.div_ceil(2).max(2), num_symbols] {
                    let complete = complete_code(&mut state, num_symbols, used);
                    let mut incomplete = complete.clone();
                    let mut oversubscribed = complete.clone();
                    for (short, long) in incomplete.iter_mut().zip(&mut oversubscribed) {
                        match xorshift(&mut state) % 4 {
                            0 => *short = 0,
                            1 => *long = (xorshift(&mut state) % 15) as u8 + 1,
                            _ => {}
                        }
                    }
                    vectors.extend([complete, incomplete, oversubscribed]);
                }
            }
        }
        // Mix large and small alphabets, so storage reused in this order goes
        // from every kind of table to every other.
        for i in (1..vectors.len()).rev() {
            vectors.swap(i, xorshift(&mut state) as usize % (i + 1));
        }
        vectors
    }

    #[test]
    fn build_decodes_every_pattern_like_the_reference() {
        let mut reused = HuffmanTable::empty();
        let mut reused_wide = WideTable::<1024>::new();
        for lengths in code_length_vectors() {
            let expected = reference_decode(&lengths);
            let fresh = NcTable::from(HuffmanTable::build(&lengths).unwrap());
            reused.rebuild(&lengths).unwrap();
            reused_wide.rebuild(&reused);
            for table in [&fresh.full, &reused] {
                assert_eq!(table.num_symbols(), lengths.len());
                assert_eq!(
                    table.max_length(),
                    lengths.iter().copied().max().unwrap_or(0)
                );
            }
            for (pattern, &expected) in expected.iter().enumerate() {
                let field = (pattern as u32) << 1;
                let window = u64::from(field) << 48;
                assert_eq!(fresh.lookup(field), expected, "{lengths:?} {field:#x}");
                assert_eq!(reused.lookup(field), expected, "{lengths:?} {field:#x}");
                assert_eq!(
                    fresh.wide().lookup(window, &fresh),
                    expected,
                    "{lengths:?} {field:#x}"
                );
                assert_eq!(
                    reused_wide.lookup(window, &reused),
                    expected,
                    "{lengths:?} {field:#x}"
                );
            }
        }
    }

    #[test]
    fn rejected_rebuild_leaves_the_table_alone() {
        let mut table = HuffmanTable::build(&[1, 2, 2]).unwrap();
        assert!(matches!(
            table.rebuild(&[1; MAX_NUM_SYMBOLS + 1]),
            Err(RarError::InvalidHuffmanTable)
        ));
        assert_eq!(table.num_symbols(), 3);
        assert_eq!(table.lookup(0b1100_0000_0000_0000), (2, 2));
    }

    #[test]
    fn repeat_runs_stop_at_the_end_of_the_lengths() {
        // Bootstrap symbols 5 and 17 have the one-bit codes 0 and 1. One length
        // of 5, then four repeats of 138, which overrun the 430 lengths.
        let mut bits = String::new();
        for symbol in 0..HUFF_BC {
            bits.push_str(if symbol == 5 || symbol == 17 {
                "0001"
            } else {
                "0000"
            });
        }
        bits.push('0');
        bits.push_str(&"11111111".repeat(4));
        let consumed = bits.len();
        bits.push_str(&"0".repeat(64));
        let data = pack_bits(&bits);

        let mut generic_lengths = vec![0u8; total_symbols(false)];
        let mut generic = BitReader::new(&data);
        assert!(read_tables(&mut generic, &mut generic_lengths, false).is_ok());
        let mut slice_lengths = vec![0u8; total_symbols(false)];
        let mut slice = BitReader::new(&data);
        assert!(read_tables_bitreader(&mut slice, &mut slice_lengths, false).is_ok());

        assert_eq!(generic_lengths, vec![5u8; total_symbols(false)]);
        assert_eq!(slice_lengths, generic_lengths);
        assert_eq!(generic.position(), consumed);
        assert_eq!(slice.position(), consumed);
    }
}
