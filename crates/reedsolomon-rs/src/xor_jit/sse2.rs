//! SSE2 XOR-JIT tier for x86-64 CPUs without AVX2, ported from ParPar's
//! GF16 XOR-JIT (Public Domain/CC0).
//!
//! Sources, pinned to the reference used for this port:
//! <https://github.com/animetosho/par2cmdline-turbo/tree/3e60f6fcfed52bf257e79c46deae616cb6135d59/parpar/gf16>
//! (par2cmdline-turbo 1.5.0) `gf16_xor_sse2.c` (lookup-table builder, body
//! writer and finish), `gf16_xor_common.h` (code layout and loop back-edge),
//! `gf16_xor_common_funcs.h` (prepare) and `gf16_bitdep_init_sse2.h`
//! (dependency tables); upstream licensing:
//! <https://github.com/animetosho/ParPar#license>.
//!
//! The port keeps the reference's structure: 256-byte blocks of sixteen
//! 128-bit bit planes (plane `p` holds word-bit `15-p`); a prologue that
//! advances both pointers and loads input planes 3..15 into `xmm3..xmm15`
//! while planes 0..2 stay memory operands; per output pair, `xmm0`/`xmm1`
//! accumulate the two planes and `xmm2` the terms they share, the first shared
//! term turned from `PXOR` into `MOVDQA`; code assembled from six
//! precomputed instruction tables indexed by 6- or 4-bit dependency fields;
//! and `cmp rdx, rcx; jl` back to the prologue. Only the multiply-add mode is
//! ported, without the reference's disabled no-common-queue variant.
//!
//! Differences the surrounding framework requires:
//! - Bodies are generated once per factor into a write-then-execute arena
//!   instead of being rewritten in place before every call, so the optional
//!   prefetch stream is selected at run time: `test rsi, rsi; jz` skips the
//!   reference's prefetch sequence when no stream is passed.
//! - The tables are built once per process rather than per multiplier object.
//!
//! Register convention of a body (the reference's): `rax` = source − 128,
//! `rdx` = destination − 128, `rcx` = destination end − 128, `rsi` =
//! prefetch stream − 128 or zero. Source and destination must be 16-byte
//! aligned: the body uses `MOVAPS`/`MOVDQA` and legacy-SSE memory operands.
#![allow(unsafe_op_in_unsafe_fn)]

use core::arch::x86_64::*;
use std::sync::OnceLock;

/// Bytes per bit-planar SSE2 block (128 words × 2 bytes).
pub const BLOCK_BYTES: usize = 256;
/// Bytes per plane (128 bits).
pub const PLANE_BYTES: usize = 16;
/// Upper bound on one encoded body: the reference's code buffer size. The
/// heaviest factor stays well below it; `every_factor_body_fits` pins it.
pub const MAX_BODY_BYTES: usize = 1280;

const AX: u8 = 0;
const CX: u8 = 1;
const DX: u8 = 2;
const SI: u8 = 6;
const JL: u8 = 0xC;
/// `_MM_HINT_T1`.
const PREFETCH_T1: u8 = 2;
/// GF(2^16) polynomial of PAR2.
const POLYNOMIAL: u32 = 0x1100B;

/// Failure while assembling one bounded SSE2 body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sse2EmitError {
    /// The fixed body bound was exceeded.
    BodyTooLarge,
}

impl std::fmt::Display for Sse2EmitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BodyTooLarge => formatter.write_str("SSE2 XOR-JIT body exceeds 1280 bytes"),
        }
    }
}

impl std::error::Error for Sse2EmitError {}

/// One instruction-table entry: up to 16 bytes of code.
#[derive(Clone, Copy, Default)]
struct CodeEntry {
    bytes: [u8; 16],
    len: usize,
}

impl CodeEntry {
    fn push(&mut self, byte: u8) {
        self.bytes[self.len] = byte;
        self.len += 1;
    }
}

/// The reference's `gf16_xor_jit_scratch_sse2` lookup tables and dependency
/// masks (`deps`, `GF16_BITDEP_INIT128_GEN_XORJIT` layout).
struct Tables {
    code1: [CodeEntry; 64],
    code2: [CodeEntry; 64],
    code3: [CodeEntry; 16],
    code4: [CodeEntry; 64],
    code5: [CodeEntry; 64],
    code6: [CodeEntry; 16],
    info_mem: [u16; 64],
    info_reg: [u16; 64],
    /// Entry `val * 4 + j`: the interleaved dependency masks contributed by
    /// nibble `j` of a factor equal to `val`, as eight `lumask` words.
    deps: [[u32; 8]; 64],
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Box<Tables>> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut tables = Box::new(Tables {
            code1: [CodeEntry::default(); 64],
            code2: [CodeEntry::default(); 64],
            code3: [CodeEntry::default(); 16],
            code4: [CodeEntry::default(); 64],
            code5: [CodeEntry::default(); 64],
            code6: [CodeEntry::default(); 16],
            info_mem: [0; 64],
            info_reg: [0; 64],
            deps: [[0; 8]; 64],
        });
        create_jit_lut(&mut tables);
        // SAFETY: SSE2 is part of the x86-64 baseline.
        unsafe { bitdep_init128(&mut tables.deps) };
        tables
    })
}

// Instruction encoders, after the reference's `x86_jit.h` helpers.

fn rex_pref(out: &mut CodeEntry, xreg: u8, xreg2: u8) {
    if xreg > 7 || xreg2 > 7 {
        out.push(0x40 | (xreg2 >> 3) | ((xreg >> 1) & 4));
    }
}

/// `_jit_xorps_mod`: `XORPS xreg, [mreg + disp8]`, always a disp8 form.
fn xorps_mod(out: &mut CodeEntry, xreg: u8, mreg: u8, offs: i32) {
    rex_pref(out, xreg, 0);
    out.push(0x0F);
    out.push(0x57);
    out.push(0x40 | ((xreg & 7) << 3) | mreg);
    out.push(offs as u8);
}

/// `_jit_pxor_mod`: `PXOR xreg, [mreg + disp8]`, always a disp8 form.
fn pxor_mod(out: &mut CodeEntry, xreg: u8, mreg: u8, offs: i32) {
    out.push(0x66);
    rex_pref(out, xreg, 0);
    out.push(0x0F);
    out.push(0xEF);
    out.push(0x40 | ((xreg & 7) << 3) | mreg);
    out.push(offs as u8);
}

/// `_jit_xorps_r`: `XORPS xreg2, xreg1`.
fn xorps_r(out: &mut CodeEntry, xreg2: u8, xreg1: u8) {
    rex_pref(out, xreg2, xreg1);
    out.push(0x0F);
    out.push(0x57);
    out.push(0xC0 | ((xreg2 & 7) << 3) | (xreg1 & 7));
}

/// `_jit_pxor_r`: `PXOR xreg2, xreg1`.
fn pxor_r(out: &mut CodeEntry, xreg2: u8, xreg1: u8) {
    out.push(0x66);
    rex_pref(out, xreg2, xreg1);
    out.push(0x0F);
    out.push(0xEF);
    out.push(0xC0 | ((xreg2 & 7) << 3) | (xreg1 & 7));
}

/// `gf16_xor_create_jit_lut_sse2` (x86-64 path).
///
/// Entry `i` of a table holds the code for a 6-bit (or 4-bit) dependency
/// field: two bits per input plane, bit 0 for output plane A (`xmm0`, via
/// `XORPS`), bit 1 for output plane B (`xmm1`, via `PXOR`), both for the
/// shared queue (`xmm2`, via `PXOR`). Info nibbles: 0 = code length,
/// 1/2/3 = position of the first A/B/shared opcode byte (0 when absent).
fn create_jit_lut(tables: &mut Tables) {
    for i in 0..64usize {
        let mut m = i;
        let mut pos_m = [0u16; 4];
        let mut pos_r = [0u16; 4];
        let small = i < 16;
        for j in 0..3i32 {
            let msk = m & 3;
            if msk == 1 {
                // XORPS
                xorps_mod(&mut tables.code1[i], 0, AX, (j - 8) << 4);
                xorps_r(&mut tables.code2[i], 0, (j + 3) as u8);
                xorps_r(&mut tables.code4[i], 0, (j + 8) as u8);
                xorps_r(&mut tables.code5[i], 0, (j + 11) as u8);
                if small {
                    xorps_r(&mut tables.code3[i], 0, (j + 6) as u8);
                    xorps_r(&mut tables.code6[i], 0, (j + 14) as u8);
                }
                // transformation target (XORPS -> MOVAPS)
                if pos_m[1] == 0 {
                    pos_m[1] = pos_m[0] + 1;
                }
                if pos_r[1] == 0 {
                    pos_r[1] = pos_r[0] + 1;
                }
            } else if msk != 0 {
                let reg = 1 + u8::from(msk == 3);
                // PXOR
                pxor_mod(&mut tables.code1[i], reg, AX, (j - 8) << 4);
                pxor_r(&mut tables.code2[i], reg, (j + 3) as u8);
                pxor_r(&mut tables.code4[i], reg, (j + 8) as u8);
                pxor_r(&mut tables.code5[i], reg, (j + 11) as u8);
                if small {
                    pxor_r(&mut tables.code3[i], reg, (j + 6) as u8);
                    pxor_r(&mut tables.code6[i], reg, (j + 14) as u8);
                }
                // transformation target (PXOR -> MOVDQA)
                let slot = usize::from(reg) + 1;
                if pos_m[slot] == 0 {
                    pos_m[slot] = pos_m[0] + 2;
                }
                if pos_r[slot] == 0 {
                    pos_r[slot] = pos_r[0] + 2;
                }
            }
            if msk != 0 {
                // only bit 0 set -> XORPS, one byte shorter
                let xb = u16::from(msk != 1);
                pos_m[0] += 4 + xb;
                pos_r[0] += 3 + xb;
            }
            m >>= 2;
        }
        tables.info_mem[i] = pos_m[0] | (pos_m[1] << 4) | (pos_m[2] << 8) | (pos_m[3] << 12);
        tables.info_reg[i] = pos_r[0] | (pos_r[1] << 4) | (pos_r[2] << 8) | (pos_r[3] << 12);
    }
}

/// `gf16_bitdep128_store` in `GF16_BITDEP_INIT128_GEN_XORJIT` mode.
unsafe fn bitdep128_store(dst: &mut [u32; 8], depmask1: __m128i, depmask2: __m128i) {
    // emulate PACKUSDW with SSE2 shuffles: 01234567 -> 02461357
    let even_odd = |v: __m128i| {
        _mm_shuffle_epi32::<0xD8>(_mm_shufflelo_epi16::<0xD8>(_mm_shufflehi_epi16::<0xD8>(v)))
    };
    let tmp1 = even_odd(depmask1);
    let tmp2 = even_odd(depmask2);
    // [02461357, 8ACE9BDF] -> [02468ACE, 13579BDF]
    let depmask1 = _mm_unpacklo_epi64(tmp1, tmp2);
    let depmask2 = _mm_unpackhi_epi64(tmp1, tmp2);

    let lmask = _mm_set1_epi8(0xF);
    // interleave bits for faster lookups
    let tmp3l = _mm_and_si128(depmask1, lmask);
    let tmp3h = _mm_and_si128(_mm_srli_epi16::<4>(depmask1), lmask);
    let tmp4l = _mm_and_si128(depmask2, lmask);
    let tmp4h = _mm_and_si128(_mm_srli_epi16::<4>(depmask2), lmask);
    let round2 = |src: __m128i| {
        _mm_and_si128(
            _mm_or_si128(src, _mm_slli_epi16::<2>(src)),
            _mm_set1_epi16(0x3333),
        )
    };
    let round1 = |src: __m128i| {
        _mm_and_si128(
            _mm_or_si128(src, _mm_add_epi16(src, src)),
            _mm_set1_epi16(0x5555),
        )
    };
    // 8-bit -> 16-bit convert, with 4-bit interleave
    let tmp1 = round1(round2(_mm_unpacklo_epi8(tmp3l, tmp3h)));
    let tmp2 = round1(round2(_mm_unpacklo_epi8(tmp4l, tmp4h)));
    let out1 = _mm_or_si128(tmp1, _mm_add_epi16(tmp2, tmp2));
    let tmp1 = round1(round2(_mm_unpackhi_epi8(tmp3l, tmp3h)));
    let tmp2 = round1(round2(_mm_unpackhi_epi8(tmp4l, tmp4h)));
    let out2 = _mm_or_si128(tmp1, _mm_add_epi16(tmp2, tmp2));

    _mm_storeu_si128(dst.as_mut_ptr().cast(), out1);
    _mm_storeu_si128(dst.as_mut_ptr().add(4).cast(), out2);
}

/// `gf16_bitdep_init128` in `GF16_BITDEP_INIT128_GEN_XORJIT` mode.
unsafe fn bitdep_init128(dst: &mut [[u32; 8]; 64]) {
    // duplicate each bit in the polynomial 16 times
    let poly = _mm_set1_epi16((POLYNOMIAL & 0xFFFF) as u16 as i16);
    let mut polymask1 = _mm_and_si128(
        poly,
        _mm_set_epi16(
            0x0100,
            0x0200,
            0x0400,
            0x0800,
            0x1000,
            0x2000,
            0x4000,
            0x8000u16 as i16,
        ),
    );
    let mut polymask2 = _mm_and_si128(
        poly,
        _mm_set_epi16(0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80),
    );
    polymask1 = _mm_cmpeq_epi16(_mm_setzero_si128(), polymask1);
    polymask2 = _mm_cmpeq_epi16(_mm_setzero_si128(), polymask2);
    polymask1 = _mm_xor_si128(polymask1, _mm_set1_epi8(-1));
    polymask2 = _mm_xor_si128(polymask2, _mm_set1_epi8(-1));

    let addvals1 = _mm_set_epi16(0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01);
    let addvals2 = _mm_set_epi16(
        0x8000u16 as i16,
        0x4000,
        0x2000,
        0x1000,
        0x0800,
        0x0400,
        0x0200,
        0x0100,
    );

    let rotate = |depmask1: &mut __m128i, depmask2: &mut __m128i| {
        let last = _mm_shuffle_epi32::<0>(_mm_shufflelo_epi16::<0>(*depmask1));
        *depmask1 = _mm_or_si128(
            _mm_srli_si128::<2>(*depmask1),
            _mm_slli_si128::<14>(*depmask2),
        );
        *depmask2 = _mm_srli_si128::<2>(*depmask2);
        // XOR poly
        *depmask1 = _mm_xor_si128(*depmask1, _mm_and_si128(polymask1, last));
        *depmask2 = _mm_xor_si128(*depmask2, _mm_and_si128(polymask2, last));
    };

    for val in 0..16usize {
        let mut valtest = _mm_set1_epi16((val << 12) as u16 as i16);
        let mut addmask = _mm_srai_epi16::<15>(valtest);
        let mut depmask1 = _mm_and_si128(addvals1, addmask);
        let mut depmask2 = _mm_and_si128(addvals2, addmask);
        for _ in 0..3 {
            rotate(&mut depmask1, &mut depmask2);
            valtest = _mm_add_epi16(valtest, valtest);
            addmask = _mm_srai_epi16::<15>(valtest);
            depmask1 = _mm_xor_si128(depmask1, _mm_and_si128(addvals1, addmask));
            depmask2 = _mm_xor_si128(depmask2, _mm_and_si128(addvals2, addmask));
        }
        bitdep128_store(&mut dst[val * 4], depmask1, depmask2);
        for j in 1..4usize {
            for _ in 0..4 {
                rotate(&mut depmask1, &mut depmask2);
            }
            bitdep128_store(&mut dst[val * 4 + j], depmask1, depmask2);
        }
    }
}

/// The eight interleaved dependency words of `val` (the reference's
/// `lumask`): word `b` covers output planes `2b` (even bits) and `2b + 1`
/// (odd bits), two bits per input plane.
fn lumask(tables: &Tables, val: u16) -> [u32; 8] {
    let val = usize::from(val);
    let parts = [
        &tables.deps[(val & 0xF) * 4],
        &tables.deps[((val >> 4) & 0xF) * 4 + 1],
        &tables.deps[((val >> 8) & 0xF) * 4 + 2],
        &tables.deps[(val >> 12) * 4 + 3],
    ];
    core::array::from_fn(|word| parts.iter().fold(0, |acc, part| acc ^ part[word]))
}

/// `xor_jit_bitpair3`: append one table entry and track the first shared op.
fn bitpair3(
    out: &mut Vec<u8>,
    mask: u64,
    code: &[CodeEntry],
    info: &[u16; 64],
    pos_c: &mut isize,
    mov_c: &mut bool,
    is_r64: isize,
) {
    let index = (mask >> 1) as usize;
    let info = info[index];
    let p_c = isize::from((info >> 12) as u8);
    let len = usize::from(info & 0xF);
    debug_assert_eq!(code[index].len, len);
    out.extend_from_slice(&code[index].bytes[..len]);
    if *mov_c {
        *pos_c = p_c + is_r64;
    }
    *pos_c -= len as isize;
    if p_c != 0 {
        *mov_c = false;
    }
}

/// `_jit_movaps_load(xreg, AX, offs)` for the prologue's plane loads.
fn movaps_load_ax(out: &mut Vec<u8>, xreg: u8, offs: i32) {
    if xreg > 7 {
        out.push(0x44);
    }
    let reg = (xreg & 7) << 3;
    if offs != 0 {
        out.extend_from_slice(&[0x0F, 0x28, 0x40 | reg | AX, offs as u8]);
    } else {
        out.extend_from_slice(&[0x0F, 0x28, reg | AX]);
    }
}

/// Append one multiply-add body for nonzero `factor` to `out`, returning its
/// length: `xor_write_init_jit` (normal prologue), `xor_write_jit_sse` in
/// `XORDEP_JIT_MODE_MULADD`, and the back-edge of `gf16_xorjit_write_jit`.
pub(crate) fn append_muladd_body(out: &mut Vec<u8>, factor: u16) -> Result<usize, Sse2EmitError> {
    let tables = tables();
    let lumask = lumask(tables, factor);
    let start = out.len();

    // Prologue (loop head): add rax, 256; add rdx, 256; load planes 3..15.
    out.extend_from_slice(&[0x48, 0x05, 0x00, 0x01, 0x00, 0x00]);
    out.extend_from_slice(&[0x48, 0x81, 0xC0 | DX, 0x00, 0x01, 0x00, 0x00]);
    for plane in 3..16u8 {
        movaps_load_ax(out, plane, (i32::from(plane) - 8) << 4);
    }

    // Prefetch: add rsi, 128; prefetcht1 [rsi]; prefetcht1 [rsi + 64],
    // skipped at run time when no stream is passed.
    out.extend_from_slice(&[0x48, 0x85, 0xF6, 0x74, 14]);
    out.extend_from_slice(&[0x48, 0x81, 0xC0 | SI, 0x80, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&[0x0F, 0x18, (PREFETCH_T1 << 3) | SI]);
    out.extend_from_slice(&[0x0F, 0x18, 0x40 | (PREFETCH_T1 << 3) | SI, 64]);

    for (bit, &word) in lumask.iter().enumerate() {
        let dest_offs = ((bit << 5) as i32 - 128) as u8;
        let dest_offs2 = dest_offs.wrapping_add(16);
        let mut mov_c = true;
        let mut pos_c: isize = 0;
        let mut mask = u64::from(word);
        // movaps xmm0, [rdx + destOffs]; movdqa xmm1, [rdx + destOffs2]
        out.extend_from_slice(&[0x0F, 0x28, 0x40 | DX, dest_offs]);
        out.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x40 | (1 << 3) | DX, dest_offs2]);

        let groups: [(&[CodeEntry], u32, &[u16; 64], isize); 5] = [
            (&tables.code2, 6, &tables.info_reg, 0),
            (&tables.code3, 4, &tables.info_reg, 0),
            (&tables.code4, 6, &tables.info_mem, 1),
            (&tables.code5, 6, &tables.info_mem, 1),
            (&tables.code6, 4, &tables.info_mem, 1),
        ];
        bitpair3(
            out,
            (mask << 1) & 0x7E,
            &tables.code1,
            &tables.info_mem,
            &mut pos_c,
            &mut mov_c,
            0,
        );
        mask >>= 6;
        mask <<= 1;
        for (code, bits, info, is_r64) in groups {
            let field = mask & ((2u64 << bits) - 2);
            bitpair3(out, field, code, info, &mut pos_c, &mut mov_c, is_r64);
            mask >>= bits;
        }

        if !mov_c {
            // first shared op: PXOR -> MOVDQA
            let at = (out.len() as isize + pos_c) as usize;
            out[at] = 0x6F;
            // xorps xmm0, xmm2; pxor xmm1, xmm2
            out.extend_from_slice(&[0x0F, 0x57, 0xC2, 0x66, 0x0F, 0xEF, 0xCA]);
        }
        // movaps [rdx + destOffs], xmm0; movaps [rdx + destOffs2], xmm1
        out.extend_from_slice(&[0x0F, 0x29, 0x40 | DX, dest_offs]);
        out.extend_from_slice(&[0x0F, 0x29, 0x40 | (1 << 3) | DX, dest_offs2]);
    }

    // cmp rdx, rcx; jl <prologue>; ret
    out.extend_from_slice(&[0x48, 0x39, 0xC0 | (CX << 3) | DX, 0x0F, 0x80 | JL]);
    let back = start as isize - (out.len() as isize + 4);
    out.extend_from_slice(&(back as i32).to_le_bytes());
    out.push(0xC3);

    let len = out.len() - start;
    if len > MAX_BODY_BYTES {
        out.truncate(start);
        return Err(Sse2EmitError::BodyTooLarge);
    }
    Ok(len)
}

/// `gf16_xor_prep_write`: plane `8*i` (relative) gets bit `7-i` of every byte.
#[inline(always)]
unsafe fn prep_write(dst: *mut u16, mut bytes: __m128i) {
    dst.write_unaligned(_mm_movemask_epi8(bytes) as u16);
    for i in 1..8usize {
        bytes = _mm_add_epi8(bytes, bytes);
        dst.add(i * 8)
            .write_unaligned(_mm_movemask_epi8(bytes) as u16);
    }
}

/// `gf16_xor_prepare_block`: transpose one 256-byte block of little-endian
/// `u16` words (`src`) into the 16-plane layout (`dst`).
pub fn prepare_block(src: &[u8; BLOCK_BYTES], dst: &mut [u8; BLOCK_BYTES]) {
    // SAFETY: SSE2 is part of the x86-64 baseline. Iteration `j` loads bytes
    // `32*j..32*j+32` of `src` and writes `u16` index `j + 8*i` (and `+64`)
    // of `dst`, `i < 8`, all inside the 256-byte arrays.
    unsafe {
        let source = src.as_ptr();
        let planes = dst.as_mut_ptr().cast::<u16>();
        let low_mask = _mm_set1_epi16(0xff);
        for j in 0..8usize {
            let ta = _mm_loadu_si128(source.add(j * 32).cast());
            let tb = _mm_loadu_si128(source.add(j * 32 + 16).cast());
            // split to high/low parts
            let th = _mm_packus_epi16(_mm_srli_epi16::<8>(ta), _mm_srli_epi16::<8>(tb));
            let tl = _mm_packus_epi16(_mm_and_si128(ta, low_mask), _mm_and_si128(tb, low_mask));
            prep_write(planes.add(j), th);
            prep_write(planes.add(j + 64), tl);
        }
    }
}

/// `gf16_xor_prepare_blocku`: transpose a partial block, zero-padded.
pub fn prepare_block_partial(src: &[u8], dst: &mut [u8; BLOCK_BYTES]) {
    let mut block = [0u8; BLOCK_BYTES];
    block[..src.len()].copy_from_slice(src);
    prepare_block(&block, dst);
}

/// `gf16_xor_finish_block_sse2`: invert [`prepare_block`] in place.
pub fn finish_block(buf: &mut [u8; BLOCK_BYTES]) {
    // SAFETY: SSE2 is part of the x86-64 baseline. Every load reads 8 bytes
    // at `u16` index `120 + 4*upper - 8*a` (`a < 16`, `upper < 2`) and every
    // store writes 2 or 8 bytes at `u16` index below 128, all inside the
    // 256-byte array. The second half's planes are read before the saved
    // first-half words that overlap them are stored.
    unsafe {
        let dst = buf.as_mut_ptr().cast::<u16>();
        let src = dst as *const u16;

        macro_rules! load_halves {
            ($a:expr, $b:expr, $upper:expr) => {
                _mm_castpd_si128(_mm_loadh_pd(
                    _mm_castsi128_pd(_mm_loadl_epi64(src.add(120 + $upper * 4 - ($a) * 8).cast())),
                    src.add(120 + $upper * 4 - ($b) * 8).cast(),
                ))
            };
        }
        macro_rules! load_x4 {
            ($offs:expr, $upper:expr) => {{
                let src02 = load_halves!($offs, $offs + 2, $upper);
                let src13 = load_halves!($offs + 1, $offs + 3, $upper);
                let src01 = _mm_unpacklo_epi8(src02, src13);
                let src23 = _mm_unpackhi_epi8(src02, src13);
                (
                    _mm_unpacklo_epi16(src01, src23),
                    _mm_unpackhi_epi16(src01, src23),
                )
            }};
        }
        let unpack_vects = |d0: (__m128i, __m128i),
                            d4: (__m128i, __m128i),
                            d8: (__m128i, __m128i),
                            d12: (__m128i, __m128i)| {
            let q0a = _mm_unpacklo_epi32(d0.0, d4.0);
            let q0b = _mm_unpackhi_epi32(d0.0, d4.0);
            let q0c = _mm_unpacklo_epi32(d0.1, d4.1);
            let q0d = _mm_unpackhi_epi32(d0.1, d4.1);
            let q8a = _mm_unpacklo_epi32(d8.0, d12.0);
            let q8b = _mm_unpackhi_epi32(d8.0, d12.0);
            let q8c = _mm_unpacklo_epi32(d8.1, d12.1);
            let q8d = _mm_unpackhi_epi32(d8.1, d12.1);
            [
                _mm_unpacklo_epi64(q0a, q8a),
                _mm_unpackhi_epi64(q0a, q8a),
                _mm_unpacklo_epi64(q0b, q8b),
                _mm_unpackhi_epi64(q0b, q8b),
                _mm_unpacklo_epi64(q0c, q8c),
                _mm_unpackhi_epi64(q0c, q8c),
                _mm_unpacklo_epi64(q0d, q8d),
                _mm_unpackhi_epi64(q0d, q8d),
            ]
        };

        // load 16x 64-bit inputs
        let d0 = load_x4!(0, 0);
        let d4 = load_x4!(4, 0);
        let d8 = load_x4!(8, 0);
        let d12 = load_x4!(12, 0);
        let mut dq = unpack_vects(d0, d4, d8, d12);

        // write half of these vectors, and keep the other half for later
        macro_rules! extract_bits_half {
            ($target:expr, $targ:ident, $upper:literal, $src:expr) => {{
                let mut src_vec = $src;
                let msk_d = _mm_movemask_epi8(src_vec);
                src_vec = _mm_add_epi8(src_vec, src_vec);
                let msk_c = _mm_movemask_epi8(src_vec);
                src_vec = _mm_add_epi8(src_vec, src_vec);
                let msk_b = _mm_movemask_epi8(src_vec);
                src_vec = _mm_add_epi8(src_vec, src_vec);
                let msk_a = _mm_movemask_epi8(src_vec);
                if $upper == 1 {
                    $targ = _mm_insert_epi16::<4>($targ, msk_a);
                    $targ = _mm_insert_epi16::<5>($targ, msk_b);
                    $targ = _mm_insert_epi16::<6>($targ, msk_c);
                    $targ = _mm_insert_epi16::<7>($targ, msk_d);
                } else {
                    $targ = _mm_cvtsi32_si128(msk_a);
                    $targ = _mm_insert_epi16::<1>($targ, msk_b);
                    $targ = _mm_insert_epi16::<2>($targ, msk_c);
                    $targ = _mm_insert_epi16::<3>($targ, msk_d);
                }
                for i in (0..4usize).rev() {
                    src_vec = _mm_add_epi8(src_vec, src_vec);
                    $target
                        .add(i)
                        .write_unaligned(_mm_movemask_epi8(src_vec) as u16);
                }
            }};
        }
        let mut dst_a = _mm_setzero_si128();
        let mut dst_b = _mm_setzero_si128();
        let mut dst_c = _mm_setzero_si128();
        let mut dst_d = _mm_setzero_si128();
        extract_bits_half!(dst, dst_a, 0, dq[0]);
        extract_bits_half!(dst.add(8), dst_a, 1, dq[1]);
        extract_bits_half!(dst.add(16), dst_b, 0, dq[2]);
        extract_bits_half!(dst.add(24), dst_b, 1, dq[3]);
        extract_bits_half!(dst.add(32), dst_c, 0, dq[4]);
        extract_bits_half!(dst.add(40), dst_c, 1, dq[5]);
        extract_bits_half!(dst.add(48), dst_d, 0, dq[6]);
        extract_bits_half!(dst.add(56), dst_d, 1, dq[7]);

        // load second half & write saved output once source has been read
        let d12 = load_x4!(12, 1);
        _mm_storel_epi64(dst.add(4).cast(), dst_a);
        _mm_storeh_pd(dst.add(12).cast(), _mm_castsi128_pd(dst_a));
        _mm_storel_epi64(dst.add(20).cast(), dst_b);
        _mm_storeh_pd(dst.add(28).cast(), _mm_castsi128_pd(dst_b));

        let d8 = load_x4!(8, 1);
        _mm_storel_epi64(dst.add(36).cast(), dst_c);
        _mm_storeh_pd(dst.add(44).cast(), _mm_castsi128_pd(dst_c));
        _mm_storel_epi64(dst.add(52).cast(), dst_d);
        _mm_storeh_pd(dst.add(60).cast(), _mm_castsi128_pd(dst_d));

        let d4 = load_x4!(4, 1);
        let d0 = load_x4!(0, 1);
        dq = unpack_vects(d0, d4, d8, d12);

        // extract & write all bits
        for (index, mut src_vec) in dq.into_iter().enumerate() {
            let target = dst.add(64 + index * 8);
            target
                .add(7)
                .write_unaligned(_mm_movemask_epi8(src_vec) as u16);
            for i in (0..7usize).rev() {
                src_vec = _mm_add_epi8(src_vec, src_vec);
                target
                    .add(i)
                    .write_unaligned(_mm_movemask_epi8(src_vec) as u16);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gf;
    use crate::xor_jit::deps;
    use crate::xor_jit::memory::JitCode;

    fn sample(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    /// A 16-byte-aligned byte buffer.
    struct Aligned {
        storage: Vec<u128>,
        len: usize,
    }

    impl Aligned {
        fn zeroed(len: usize) -> Self {
            Self {
                storage: vec![0; len.div_ceil(16)],
                len,
            }
        }

        fn bytes(&self) -> &[u8] {
            // SAFETY: `storage` holds at least `len` initialized bytes.
            unsafe { core::slice::from_raw_parts(self.storage.as_ptr().cast(), self.len) }
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: `storage` holds at least `len` initialized bytes.
            unsafe { core::slice::from_raw_parts_mut(self.storage.as_mut_ptr().cast(), self.len) }
        }
    }

    /// Plain words -> planar blocks, zero-padding a partial final block.
    fn to_planar(words: &[u8], blocks: usize) -> Aligned {
        let mut planar = Aligned::zeroed(blocks * BLOCK_BYTES);
        for (block, out) in planar.bytes_mut().chunks_exact_mut(BLOCK_BYTES).enumerate() {
            let start = (block * BLOCK_BYTES).min(words.len());
            let end = ((block + 1) * BLOCK_BYTES).min(words.len());
            prepare_block_partial(&words[start..end], out.try_into().unwrap());
        }
        planar
    }

    fn from_planar(planar: &Aligned, len: usize) -> Vec<u8> {
        let mut words = planar.bytes().to_vec();
        for block in words.chunks_exact_mut(BLOCK_BYTES) {
            finish_block(block.try_into().unwrap());
        }
        words.truncate(len);
        words
    }

    fn scalar_muladd(factor: u16, source: &[u8], target: &mut [u8]) {
        for (word, out) in source.chunks_exact(2).zip(target.chunks_exact_mut(2)) {
            let value = u16::from_le_bytes([word[0], word[1]]);
            let acc = u16::from_le_bytes([out[0], out[1]]) ^ gf::mul(value, factor);
            out.copy_from_slice(&acc.to_le_bytes());
        }
    }

    /// The SSSE3 shuffle kernel's result, or `None` without SSSE3.
    fn shuffle_muladd(factor: u16, source: &[u8], target: &[u8]) -> Option<Vec<u8>> {
        if !std::is_x86_feature_detected!("ssse3") {
            return None;
        }
        let tables = crate::gf_simd::precompute_mul_tables(factor);
        let mut out = target.to_vec();
        // SAFETY: SSSE3 was detected; the slices have equal even length.
        unsafe { crate::gf_simd::mul_acc_region_ssse3(&tables, source, &mut out) };
        Some(out)
    }

    /// Run `code` over word buffers of `len` bytes through prepare/finish.
    fn run_words(
        code: &JitCode,
        source: &[u8],
        target: &[u8],
        prefetch: Option<*const u8>,
    ) -> Vec<u8> {
        let blocks = source.len().div_ceil(BLOCK_BYTES).max(1);
        let planar_source = to_planar(source, blocks);
        let mut planar_target = to_planar(target, blocks);
        unsafe {
            code.run_muladd_sse2(
                planar_source.bytes().as_ptr(),
                planar_target.bytes_mut().as_mut_ptr(),
                blocks * BLOCK_BYTES,
                prefetch,
            );
        }
        from_planar(&planar_target, target.len())
    }

    #[test]
    fn prepare_finish_roundtrip() {
        for seed in 0..16u64 {
            let original: [u8; BLOCK_BYTES] = sample(seed, BLOCK_BYTES).try_into().unwrap();
            let mut planes = [0u8; BLOCK_BYTES];
            prepare_block(&original, &mut planes);
            let mut back = planes;
            finish_block(&mut back);
            assert_eq!(back, original, "roundtrip mismatch at seed {seed}");
        }
    }

    #[test]
    fn plane_holds_word_bit_15_minus_p() {
        for bit in 0..16u32 {
            let mut src = [0u8; BLOCK_BYTES];
            for word in src.chunks_exact_mut(2) {
                word.copy_from_slice(&(1u16 << bit).to_le_bytes());
            }
            let mut planes = [0u8; BLOCK_BYTES];
            prepare_block(&src, &mut planes);
            for plane in 0..16usize {
                let bytes = &planes[plane * PLANE_BYTES..(plane + 1) * PLANE_BYTES];
                let expected = if plane == 15 - bit as usize { 0xff } else { 0 };
                assert!(
                    bytes.iter().all(|&byte| byte == expected),
                    "bit {bit} plane {plane}"
                );
            }
        }
    }

    /// The ported dependency tables agree with the crate's own dependency
    /// rows for every factor: `lumask[b]` bit `2i` is "plane `2b` reads input
    /// plane `i`", bit `2i + 1` the same for plane `2b + 1`.
    #[test]
    fn lumask_matches_dependency_rows() {
        let tables = tables();
        for factor in 1..=u16::MAX {
            let rows = deps::compute_deps(factor).rows;
            let words = lumask(tables, factor);
            for (pair, &word) in words.iter().enumerate() {
                for input in 0..16 {
                    assert_eq!(
                        (word >> (2 * input)) & 1,
                        u32::from((rows[2 * pair] >> input) & 1),
                        "factor {factor:#06x} plane {} input {input}",
                        2 * pair
                    );
                    assert_eq!(
                        (word >> (2 * input + 1)) & 1,
                        u32::from((rows[2 * pair + 1] >> input) & 1),
                        "factor {factor:#06x} plane {} input {input}",
                        2 * pair + 1
                    );
                }
            }
        }
    }

    #[test]
    fn every_factor_body_fits() {
        let mut body = Vec::with_capacity(MAX_BODY_BYTES);
        let mut largest = 0;
        for factor in 1..=u16::MAX {
            body.clear();
            largest = largest.max(append_muladd_body(&mut body, factor).unwrap());
        }
        assert!(largest <= MAX_BODY_BYTES, "largest body {largest}");
    }

    /// Every nonzero factor's body against the word-wise field multiply and
    /// the SSSE3 shuffle kernel, over two blocks.
    #[test]
    fn every_factor_matches_scalar_and_shuffle() {
        let len = 2 * BLOCK_BYTES;
        let source = sample(1, len);
        let target = sample(2, len);
        let before = super::super::sse2_executions();
        let factors: Vec<u16> = (1..=u16::MAX).collect();
        for chunk in factors.chunks(2048) {
            let bodies: Vec<Vec<u8>> = chunk
                .iter()
                .map(|&factor| {
                    let mut body = Vec::new();
                    append_muladd_body(&mut body, factor).unwrap();
                    body
                })
                .collect();
            let codes = JitCode::new_batch(&bodies).unwrap();
            for (&factor, code) in chunk.iter().zip(&codes) {
                let mut expected = target.clone();
                scalar_muladd(factor, &source, &mut expected);
                let actual = run_words(code, &source, &target, None);
                assert_eq!(actual, expected, "factor {factor:#06x} vs scalar");
                if let Some(shuffled) = shuffle_muladd(factor, &source, &target) {
                    assert_eq!(actual, shuffled, "factor {factor:#06x} vs shuffle");
                }
            }
        }
        assert!(super::super::sse2_executions() >= before + factors.len());
    }

    /// Odd byte lengths, partial final blocks and multi-block loops, with and
    /// without the prefetch stream, over each class of factor.
    #[test]
    fn lengths_tails_and_prefetch_match_scalar() {
        let mut factors: Vec<u16> = vec![1, 2, 3, 0x100b, 0x8000, 0xffff, 0x1234, 0x00ff, 0xff00];
        factors.extend((0..16).map(|bit| 1u16 << bit));
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            factors.push((state as u16).max(1));
        }
        // Byte lengths: single words, partial and whole blocks, loops of up
        // to eight blocks.
        let lengths: [usize; 11] = [2, 30, 254, 256, 258, 510, 512, 770, 1000, 1792, 1798];
        let prefetch_target = Aligned::zeroed(8 * BLOCK_BYTES);
        let before = super::super::sse2_executions();
        let mut runs = 0;
        for (index, &factor) in factors.iter().enumerate() {
            let mut body = Vec::new();
            append_muladd_body(&mut body, factor).unwrap();
            let code = JitCode::new(&body).unwrap();
            for &len in &lengths {
                let source = sample(index as u64 * 31 + len as u64, len);
                let target = sample(index as u64 * 37 + len as u64 + 1, len);
                let mut expected = target.clone();
                scalar_muladd(factor, &source, &mut expected);
                for prefetch in [None, Some(prefetch_target.bytes().as_ptr())] {
                    let actual = run_words(&code, &source, &target, prefetch);
                    assert_eq!(actual, expected, "factor {factor:#06x} len {len}");
                    runs += 1;
                }
            }
        }
        assert!(super::super::sse2_executions() >= before + runs);
    }
}
