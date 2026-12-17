//! ParPar's paired MD5 assembly (Public Domain/CC0), ported to `asm!`.
//!
//! Instruction sources, pinned to the reference used for this port:
//! <https://github.com/animetosho/par2cmdline-turbo/tree/3e60f6fcfed52bf257e79c46deae616cb6135d59/parpar/hasher>
//! `md5x2-x86-asm.h`, `md5x2-arm-asm.h` and the SSE2 and AVX-512VL routines
//! of `md5x2-sse-asm.h`, with its `md5_constants_sse` table from
//! `tables.cpp`; upstream licensing:
//! <https://github.com/animetosho/ParPar#license>.
//!
//! The instruction streams retain the two-chain scheduling and preloads.
//! Rust supplies registers, iteration and feed-forward. The x86 template's
//! assembler conditionals select the original baseline or BMI1 G/I rounds at
//! compile time. Only the BMI1 entry point needs an optional CPU feature;
//! AArch64 uses baseline integer instructions, without CRC, SHA3 or NEON.
//!
//! x86-64 hosts with AVX-512F and AVX-512VL run the vector routine instead:
//! both chains share 128-bit registers (dwords 0 and 2), with `vpternlogd`
//! round functions and `vprord` rotates. It stays in `xmm0`-`xmm15`, so it
//! needs no 256- or 512-bit state. MD5 is one serial dependency chain per
//! stream, so the routine is only as fast as its rotate: AMD families 19h and
//! 1Ah execute vector rotates with two cycles of latency, and there the BMI1
//! routine stays selected, as in the reference (see
//! [`vector_rotate_is_slow`]).
//!
//! x86-64 hosts with neither AVX nor BMI1 run the SSE2 routine: the same two
//! chains in dwords 0 and 2, rotated with `pshufd` and `psrlq`, the eight
//! message vectors held in `xmm8`-`xmm15` for rounds two to four. The AVX x2
//! routine is not part of dispatch.
//!
//! 32-bit x86 runs the SSE2 routine rewritten for `xmm0`-`xmm7`
//! (`md5_pair_x86_sse2_32.inc`): the eight message vectors are stored to an
//! aligned buffer in round one and read back as memory operands.
//!
//! ARMv7 (ARM and Thumb-2) runs `md5_pair_arm.inc`, two interleaved
//! scalar-register chains over all blocks in one naked function, with the
//! constants of [`K_ARM`].

#[cfg(not(target_arch = "arm"))]
use core::arch::asm;

/// Equal whole-block streams, possibly unaligned or sharing immutable bytes.
pub(crate) fn compress_pair(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    assert_eq!(x.len(), y.len());
    assert_eq!(x.len() % 64, 0);
    if x.is_empty() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    if avx512vl_selected() {
        // SAFETY: CPU detection establishes AVX2, AVX-512F and AVX-512VL;
        // slices establish the exact readable bounds.
        unsafe { blocks_avx512vl(left, right, x, y) };
    } else if std::is_x86_feature_detected!("bmi1") {
        // SAFETY: CPU detection establishes BMI1; slices establish the exact
        // readable bounds. Independent mutable states cannot alias inputs.
        unsafe { blocks_bmi1(left, right, x, y) };
    } else if sse2_selected() {
        // SAFETY: SSE2 is baseline on x86-64; same slice bounds as above.
        unsafe { blocks_sse2(left, right, x, y) };
    } else {
        // SAFETY: baseline x86-64 instructions; same slice bounds as above.
        unsafe { blocks_x86::<false>(left, right, x, y) };
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the module is native little-endian AArch64 only. No optional
    // instructions are used; each load is within a complete 64-byte block.
    unsafe {
        blocks_aarch64(left, right, x, y)
    };
    #[cfg(target_arch = "arm")]
    blocks_arm(left, right, x, y);
    #[cfg(target_arch = "x86")]
    if std::is_x86_feature_detected!("sse2") {
        // SAFETY: CPU detection establishes SSE2; slices establish the exact
        // readable bounds.
        unsafe { blocks_sse2_32(left, right, x, y) };
    } else {
        crate::md5_asm::blocks(left, x);
        crate::md5_asm::blocks(right, y);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi1")]
unsafe fn blocks_bmi1(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    // SAFETY: inherited whole-block bounds and this entry's BMI1 requirement.
    unsafe { blocks_x86::<true>(left, right, x, y) };
}

/// # Safety
/// Both slices must contain equally many complete blocks. BMI requires BMI1.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
unsafe fn blocks_x86<const BMI: bool>(
    left: &mut [u32; 4],
    right: &mut [u32; 4],
    x: &[u8],
    y: &[u8],
) {
    #[cfg(test)]
    if !x.is_empty() {
        record_execution(if BMI { 2 } else { 1 });
    }
    let [mut a1, mut b1, mut c1, mut d1] = *left;
    let [mut a2, mut b2, mut c2, mut d2] = *right;
    for (x, y) in x.as_chunks::<64>().0.iter().zip(y.as_chunks::<64>().0) {
        let previous = [a1, b1, c1, d1, a2, b2, c2, d2];
        // SAFETY: only 32-bit loads at offsets 0..=60 of both blocks. Every
        // modified register is an early output or in/out operand, preventing
        // overlap with still-live input pointers. The template touches no
        // stack, calls no function and writes no memory. Rust preserves the
        // platform ABI's callee-saved registers, including Windows x64.
        unsafe {
            asm!(
                include_str!("md5_pair_x86.inc"),
                a1 = inout(reg) a1, b1 = inout(reg) b1,
                c1 = inout(reg) c1, d1 = inout(reg) d1,
                a2 = inout(reg) a2, b2 = inout(reg) b2,
                c2 = inout(reg) c2, d2 = inout(reg) d2,
                tmp1 = out(reg) _, tmp2 = out(reg) _,
                x = in(reg) x.as_ptr(), y = in(reg) y.as_ptr(),
                bmi1 = const BMI as u8,
                options(att_syntax, nostack, readonly),
            );
        }
        a1 = a1.wrapping_add(previous[0]);
        b1 = b1.wrapping_add(previous[1]);
        c1 = c1.wrapping_add(previous[2]);
        d1 = d1.wrapping_add(previous[3]);
        a2 = a2.wrapping_add(previous[4]);
        b2 = b2.wrapping_add(previous[5]);
        c2 = c2.wrapping_add(previous[6]);
        d2 = d2.wrapping_add(previous[7]);
    }
    *left = [a1, b1, c1, d1];
    *right = [a2, b2, c2, d2];
}

/// Whether the vector routine's instruction sets are all present.
#[cfg(target_arch = "x86_64")]
pub(crate) fn avx512vl_supported() -> bool {
    std::is_x86_feature_detected!("avx512f")
        && std::is_x86_feature_detected!("avx512vl")
        && std::is_x86_feature_detected!("avx2")
}

/// Whether dispatch runs the vector routine: its instruction sets are present
/// and the CPU rotates vectors in one cycle.
#[cfg(target_arch = "x86_64")]
pub(crate) fn avx512vl_selected() -> bool {
    static SELECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SELECTED.get_or_init(|| avx512vl_supported() && !vector_rotate_is_slow())
}

/// AMD families 19h and 1Ah (Zen 4 and Zen 5) give `vprord` two cycles of
/// latency. Each MD5 step is rotate-bound, so the two-chain vector routine
/// costs more cycles there than two scalar chains despite retiring fewer
/// instructions. No CPUID feature bit reports this; the reference makes the
/// same family test.
#[cfg(target_arch = "x86_64")]
fn vector_rotate_is_slow() -> bool {
    let vendor = core::arch::x86_64::__cpuid(0);
    // "AuthenticAMD" in EBX, EDX, ECX.
    if (vendor.ebx, vendor.edx, vendor.ecx) != (0x6874_7541, 0x6974_6e65, 0x444d_4163) {
        return false;
    }
    let signature = core::arch::x86_64::__cpuid(1).eax;
    let family = ((signature >> 8) & 0xf) + ((signature >> 20) & 0xff);
    matches!(family, 0x19 | 0x1a)
}

/// MD5's sine constants in round order.
#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm"))]
pub(crate) const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// The constants as the vector routines add them: two per 128-bit operand,
/// each repeated for the second chain, in the dword order the routines shift
/// their message words out. Within a group of four steps `[p, q, r, s]` gives
/// the constant indices of dwords 0 and 1 of the first operand, then of the
/// second. This is the first 128 entries of the reference's
/// `md5_constants_sse`.
#[cfg(target_arch = "x86_64")]
static AVX512VL_CONSTANTS: [u32; 128] = VECTOR_CONSTANTS;

/// [`VECTOR_CONSTANTS`] on a 16-byte boundary: the SSE2 routine loads and
/// adds them as aligned 128-bit memory operands (`movdqa`, `paddd`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
static SSE2_CONSTANTS: Aligned16 = Aligned16(VECTOR_CONSTANTS);

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[repr(C, align(16))]
struct Aligned16([u32; 128]);

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const VECTOR_CONSTANTS: [u32; 128] = {
    const ORDER: [[usize; 4]; 4] = [[0, 1, 2, 3], [3, 0, 1, 2], [1, 0, 3, 2], [0, 1, 2, 3]];
    let mut table = [0u32; 128];
    let mut group = 0;
    while group < 16 {
        let order = ORDER[group / 4];
        let mut operand = 0;
        while operand < 2 {
            let low = K[group * 4 + order[operand * 2]];
            let high = K[group * 4 + order[operand * 2 + 1]];
            let at = group * 8 + operand * 4;
            table[at] = low;
            table[at + 1] = high;
            table[at + 2] = low;
            table[at + 3] = high;
            operand += 1;
        }
        group += 1;
    }
    table
};

/// # Safety
/// Both slices must contain equally many complete blocks, and the CPU must
/// support AVX2, AVX-512F and AVX-512VL. Unaligned is valid.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
#[inline(never)]
unsafe fn blocks_avx512vl(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    use core::arch::x86_64::{_mm_add_epi32, _mm_cvtsi128_si32, _mm_extract_epi32, _mm_set_epi32};
    #[cfg(test)]
    if !x.is_empty() {
        record_execution(3);
    }
    // Chain one in dword 0, chain two in dword 2; the odd dwords are scratch.
    let pair = |one: u32, two: u32| _mm_set_epi32(0, two as i32, 0, one as i32);
    let mut a = pair(left[0], right[0]);
    let mut b = pair(left[1], right[1]);
    let mut c = pair(left[2], right[2]);
    let mut d = pair(left[3], right[3]);
    for (x, y) in x.as_chunks::<64>().0.iter().zip(y.as_chunks::<64>().0) {
        let previous = [a, b, c, d];
        // SAFETY: only unaligned 128-bit loads at offsets 0, 16, 32 and 48 of
        // both blocks and unaligned reads inside the 512-byte constant table.
        // Every vector register the template names is declared, so Rust saves
        // the callee-saved ones on Windows x64. The template touches no
        // stack, flags or general register, calls nothing and writes no
        // memory.
        unsafe {
            asm!(
                include_str!("md5_pair_x86_avx512.inc"),
                inout("xmm0") a, inout("xmm1") b, inout("xmm2") c, inout("xmm3") d,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                x = in(reg) x.as_ptr(), y = in(reg) y.as_ptr(),
                k = in(reg) AVX512VL_CONSTANTS.as_ptr(),
                options(att_syntax, nostack, readonly, preserves_flags),
            );
        }
        a = _mm_add_epi32(a, previous[0]);
        b = _mm_add_epi32(b, previous[1]);
        c = _mm_add_epi32(c, previous[2]);
        d = _mm_add_epi32(d, previous[3]);
    }
    let one = |v| _mm_cvtsi128_si32(v) as u32;
    let two = |v| _mm_extract_epi32::<2>(v) as u32;
    *left = [one(a), one(b), one(c), one(d)];
    *right = [two(a), two(b), two(c), two(d)];
}

/// Whether dispatch runs the SSE2 routine: only once the AVX-512VL and BMI1
/// routines are out, and only on CPUs without AVX.
#[cfg(target_arch = "x86_64")]
fn sse2_selected() -> bool {
    !std::is_x86_feature_detected!("avx")
}

/// # Safety
/// Both slices must contain equally many complete blocks. Unaligned is valid;
/// SSE2 is part of the x86-64 baseline.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
#[inline(never)]
unsafe fn blocks_sse2(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_cvtsi128_si32, _mm_set_epi32, _mm_shuffle_epi32,
    };
    #[cfg(test)]
    if !x.is_empty() {
        record_execution(4);
    }
    // Chain one in dword 0, chain two in dword 2; the odd dwords are scratch.
    let pair = |one: u32, two: u32| _mm_set_epi32(0, two as i32, 0, one as i32);
    let mut a = pair(left[0], right[0]);
    let mut b = pair(left[1], right[1]);
    let mut c = pair(left[2], right[2]);
    let mut d = pair(left[3], right[3]);
    for (x, y) in x.as_chunks::<64>().0.iter().zip(y.as_chunks::<64>().0) {
        let previous = [a, b, c, d];
        // SAFETY: only unaligned 128-bit loads (`movdqu`) at offsets 0, 16, 32
        // and 48 of both blocks, and aligned 128-bit reads inside the 512-byte
        // constant table, which `Aligned16` places on a 16-byte boundary.
        // Every vector register the template names is declared, so Rust saves
        // the callee-saved ones on Windows x64. The template touches no
        // stack, flags or general register, calls nothing and writes no
        // memory.
        unsafe {
            asm!(
                include_str!("md5_pair_x86_sse2.inc"),
                inout("xmm0") a, inout("xmm1") b, inout("xmm2") c, inout("xmm3") d,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                x = in(reg) x.as_ptr(), y = in(reg) y.as_ptr(),
                k = in(reg) SSE2_CONSTANTS.0.as_ptr(),
                options(att_syntax, nostack, readonly, preserves_flags),
            );
        }
        a = _mm_add_epi32(a, previous[0]);
        b = _mm_add_epi32(b, previous[1]);
        c = _mm_add_epi32(c, previous[2]);
        d = _mm_add_epi32(d, previous[3]);
    }
    let one = |v| _mm_cvtsi128_si32(v) as u32;
    let two = |v: __m128i| _mm_cvtsi128_si32(_mm_shuffle_epi32::<0b10>(v)) as u32;
    *left = [one(a), one(b), one(c), one(d)];
    *right = [two(a), two(b), two(c), two(d)];
}

/// # Safety
/// Both slices must contain equally many complete blocks, and the CPU must
/// support SSE2. Unaligned is valid.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "sse2")]
#[inline(never)]
unsafe fn blocks_sse2_32(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    use core::arch::x86::{
        __m128i, _mm_add_epi32, _mm_cvtsi128_si32, _mm_set_epi32, _mm_shuffle_epi32,
    };
    #[cfg(test)]
    if !x.is_empty() {
        record_execution(4);
    }
    // Chain one in dword 0, chain two in dword 2; the odd dwords are scratch.
    let pair = |one: u32, two: u32| _mm_set_epi32(0, two as i32, 0, one as i32);
    let mut a = pair(left[0], right[0]);
    let mut b = pair(left[1], right[1]);
    let mut c = pair(left[2], right[2]);
    let mut d = pair(left[3], right[3]);
    // The eight interleaved message vectors of one block.
    let mut message = Aligned16([0; 128]);
    let m = message.0.as_mut_ptr();
    for (x, y) in x.as_chunks::<64>().0.iter().zip(y.as_chunks::<64>().0) {
        let previous = [a, b, c, d];
        // SAFETY: only unaligned 128-bit loads (`movdqu`) at offsets 0, 16, 32
        // and 48 of both blocks, aligned 128-bit reads inside the 512-byte
        // constant table, and aligned 128-bit writes and reads of the first
        // 128 bytes of `message`, both `Aligned16`. Every vector register is
        // declared. The template touches no stack, flags or general register
        // and calls nothing.
        unsafe {
            asm!(
                include_str!("md5_pair_x86_sse2_32.inc"),
                inout("xmm0") a, inout("xmm1") b, inout("xmm2") c, inout("xmm3") d,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                x = in(reg) x.as_ptr(), y = in(reg) y.as_ptr(),
                k = in(reg) SSE2_CONSTANTS.0.as_ptr(), m = in(reg) m,
                options(att_syntax, nostack, preserves_flags),
            );
        }
        a = _mm_add_epi32(a, previous[0]);
        b = _mm_add_epi32(b, previous[1]);
        c = _mm_add_epi32(c, previous[2]);
        d = _mm_add_epi32(d, previous[3]);
    }
    let one = |v| _mm_cvtsi128_si32(v) as u32;
    let two = |v: __m128i| _mm_cvtsi128_si32(_mm_shuffle_epi32::<0b10>(v)) as u32;
    *left = [one(a), one(b), one(c), one(d)];
    *right = [two(a), two(b), two(c), two(d)];
}

/// # Safety
/// Both slices must contain equally many complete blocks. Unaligned is valid.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn blocks_aarch64(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    #[cfg(test)]
    if !x.is_empty() {
        record_execution(0);
    }
    let [mut a1, mut b1, mut c1, mut d1] = *left;
    let [mut a2, mut b2, mut c2, mut d2] = *right;
    for (x, y) in x
        .as_chunks::<64>()
        .0
        .iter()
        .zip(y.as_chunks::<64>().0.iter())
    {
        let previous = [a1, b1, c1, d1, a2, b2, c2, d2];
        // SAFETY: only ordinary-memory 32-bit loads at offsets 0..=60. All
        // clobbers are declared; early outputs cannot overlap input pointers.
        // No hard-coded/reserved registers, stack, calls, writes or flag-
        // modifying instructions occur. Rust handles the platform ABI.
        unsafe {
            asm!(
                include_str!("md5_pair_aarch64.inc"),
                a1 = inout(reg) a1, b1 = inout(reg) b1,
                c1 = inout(reg) c1, d1 = inout(reg) d1,
                a2 = inout(reg) a2, b2 = inout(reg) b2,
                c2 = inout(reg) c2, d2 = inout(reg) d2,
                tmp1 = out(reg) _, tmp2 = out(reg) _,
                x = in(reg) x.as_ptr(), y = in(reg) y.as_ptr(),
                options(nostack, readonly, preserves_flags),
            );
        }
        a1 = a1.wrapping_add(previous[0]);
        b1 = b1.wrapping_add(previous[1]);
        c1 = c1.wrapping_add(previous[2]);
        d1 = d1.wrapping_add(previous[3]);
        a2 = a2.wrapping_add(previous[4]);
        b2 = b2.wrapping_add(previous[5]);
        c2 = c2.wrapping_add(previous[6]);
        d2 = d2.wrapping_add(previous[7]);
    }
    *left = [a1, b1, c1, d1];
    *right = [a2, b2, c2, d2];
}

/// [`K`] as the ARMv7 routines add it: the fourth round subtracts
/// `(d & !b) ^ c`, the complement of its function, so its constants are one
/// less.
#[cfg(target_arch = "arm")]
pub(crate) static K_ARM: [u32; 64] = {
    let mut k = K;
    let mut i = 48;
    while i < 64 {
        k[i] = k[i].wrapping_sub(1);
        i += 1;
    }
    k
};

/// Both slices hold equally many complete blocks (checked by the caller).
#[cfg(target_arch = "arm")]
fn blocks_arm(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    #[cfg(test)]
    if !x.is_empty() {
        record_execution(0);
    }
    compress_lanes(left, right, x, y);
}

/// [`compress_pair`] for the ARMv7 multi-buffer MD5, which counts its runs
/// under its own kernel name rather than as a paired stream.
#[cfg(target_arch = "arm")]
pub(crate) fn compress_lanes(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    assert_eq!(x.len(), y.len());
    assert_eq!(x.len() % 64, 0);
    let nblocks = x.len() / 64;
    if nblocks == 0 {
        return;
    }
    // SAFETY: `x` and `y` each hold `nblocks` complete blocks; the routine
    // reads only those, the constants and the two states, and writes only the
    // states, which cannot alias the shared input slices.
    unsafe {
        md5_pair_arm(
            left.as_mut_ptr(),
            right.as_mut_ptr(),
            x.as_ptr(),
            y.as_ptr(),
            nblocks,
            K_ARM.as_ptr(),
        )
    }
}

/// `r0`/`r1` states, `r2`/`r3` data, then block count and constants on the
/// stack. Unaligned word loads of the message are valid on ARMv7.
#[cfg(target_arch = "arm")]
#[unsafe(naked)]
unsafe extern "C" fn md5_pair_arm(
    _left: *mut u32,
    _right: *mut u32,
    _x: *const u8,
    _y: *const u8,
    _nblocks: usize,
    _k: *const u32,
) {
    core::arch::naked_asm!(include_str!("md5_pair_arm.inc"))
}

#[cfg(test)]
std::thread_local! {
    static EXECUTIONS: std::cell::Cell<[usize; 5]> = const { std::cell::Cell::new([0; 5]) };
}

#[cfg(test)]
fn record_execution(backend: usize) {
    EXECUTIONS.with(|counts| {
        let mut value = counts.get();
        value[backend] += 1;
        counts.set(value);
    });
}

#[cfg(test)]
pub(crate) fn executions() -> [usize; 5] {
    EXECUTIONS.with(std::cell::Cell::get)
}

/// Exercise every routine the CPU can run, whichever one dispatch selects:
/// always the baseline and SSE2, and BMI1 and AVX-512VL where the CPU has
/// them.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn compress_baseline(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    assert_eq!(x.len(), y.len());
    assert_eq!(x.len() % 64, 0);
    let (mut bmi_left, mut bmi_right) = (*left, *right);
    let (mut vl_left, mut vl_right) = (*left, *right);
    let (mut sse2_left, mut sse2_right) = (*left, *right);
    // SAFETY: checked whole-block bounds and baseline x86-64 instructions.
    unsafe { blocks_x86::<false>(left, right, x, y) };
    if std::is_x86_feature_detected!("bmi1") {
        // SAFETY: checked whole-block bounds; detection establishes BMI1.
        unsafe { blocks_bmi1(&mut bmi_left, &mut bmi_right, x, y) };
        assert_eq!((bmi_left, bmi_right), (*left, *right));
    }
    if avx512vl_supported() && !x.is_empty() {
        // SAFETY: checked whole-block bounds; detection establishes AVX2,
        // AVX-512F and AVX-512VL.
        unsafe { blocks_avx512vl(&mut vl_left, &mut vl_right, x, y) };
        assert_eq!((vl_left, vl_right), (*left, *right));
    }
    // SAFETY: checked whole-block bounds; SSE2 is baseline on x86-64.
    unsafe { blocks_sse2(&mut sse2_left, &mut sse2_right, x, y) };
    assert_eq!((sse2_left, sse2_right), (*left, *right));
}

/// Exercise every routine the CPU can run, whichever one dispatch selects:
/// the single-stream routine on each chain, then the SSE2 routine where the
/// CPU has it.
#[cfg(all(test, target_arch = "x86"))]
pub(crate) fn compress_baseline(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    assert_eq!(x.len(), y.len());
    assert_eq!(x.len() % 64, 0);
    let (mut sse2_left, mut sse2_right) = (*left, *right);
    crate::md5_asm::blocks_scalar(left, x);
    crate::md5_asm::blocks_scalar(right, y);
    if std::is_x86_feature_detected!("sse2") {
        // SAFETY: checked whole-block bounds; detection establishes SSE2.
        unsafe { blocks_sse2_32(&mut sse2_left, &mut sse2_right, x, y) };
        assert_eq!((sse2_left, sse2_right), (*left, *right));
    }
}
