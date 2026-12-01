//! ParPar's single-stream AVX-512VL MD5 assembly (Public Domain/CC0), ported
//! to `asm!`.
//!
//! Instruction source, pinned to the reference used for this port:
//! <https://github.com/animetosho/par2cmdline-turbo/tree/3e60f6fcfed52bf257e79c46deae616cb6135d59/parpar/hasher>
//! `md5-avx512-asm.h`; upstream licensing:
//! <https://github.com/animetosho/ParPar#license>.
//!
//! The instruction stream keeps the reference's scheduling: the state lives in
//! dword 0 of `xmm0`-`xmm3`, round functions are `vpternlogd` and rotates are
//! `vprord`, and the message words are loaded four at a time with each
//! round's constants already added, so a step adds one register instead of a
//! word and a constant. The reference's three `asm` statements, split there
//! only to stay within the compiler's operand limit, run as one. Rust supplies
//! registers, iteration and feed-forward. It stays in `xmm0`-`xmm13`, so it
//! needs no 256- or 512-bit state.
//!
//! [`crate::md5_asm`] runs it for single-stream MD5 where the paired
//! AVX-512VL routine runs, and for the same reason it is not selected on AMD
//! families 19h and 1Ah, whose vector rotate has two cycles of latency (see
//! [`crate::md5_pair_asm::avx512vl_selected`]).

use core::arch::asm;
use core::arch::x86_64::{__m128i, _mm_add_epi32, _mm_cvtsi32_si128, _mm_cvtsi128_si32};

use crate::md5_pair_asm::K;

/// The constants as the routine adds them, indexed by message word: round
/// one's constant for each word, then for rounds two to four the difference
/// between that round's constant for the word and the previous round's. The
/// routine adds each 16-byte row to the message words it already holds, so
/// the words carry each round's constants in turn.
static CONSTANTS: [u32; 64] = {
    // The message word each step of a round reads.
    const fn word(round: usize, step: usize) -> usize {
        match round {
            0 => step,
            1 => (1 + 5 * step) % 16,
            2 => (5 + 3 * step) % 16,
            _ => (7 * step) % 16,
        }
    }
    let mut by_word = [[0u32; 16]; 4];
    let mut round = 0;
    while round < 4 {
        let mut step = 0;
        while step < 16 {
            by_word[round][word(round, step)] = K[round * 16 + step];
            step += 1;
        }
        round += 1;
    }
    let mut table = [0u32; 64];
    let mut at = 0;
    while at < 64 {
        let (round, word) = (at / 16, at % 16);
        table[at] = if round == 0 {
            by_word[0][word]
        } else {
            by_word[round][word].wrapping_sub(by_word[round - 1][word])
        };
        at += 1;
    }
    table
};

/// Whole 64-byte blocks of one stream, possibly unaligned.
///
/// # Safety
/// The CPU must support AVX2, AVX-512F and AVX-512VL.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
#[inline(never)]
pub(crate) unsafe fn blocks(state: &mut [u32; 4], data: &[u8]) {
    debug_assert_eq!(data.len() % 64, 0);
    #[cfg(test)]
    if !data.is_empty() {
        record_execution();
    }
    let mut s: [__m128i; 4] = state.map(|word| _mm_cvtsi32_si128(word as i32));
    for block in data.as_chunks::<64>().0 {
        let (a, b, c, d): (__m128i, __m128i, __m128i, __m128i);
        // SAFETY: only unaligned 128-bit loads at offsets 0, 16, 32 and 48 of
        // the block and reads inside the 256-byte constant table. Every vector
        // register the template writes is declared as an output, so Rust saves
        // the callee-saved ones on Windows x64; the state inputs in
        // `xmm10`-`xmm13` are only read. The template touches no stack, flags
        // or general register, calls nothing and writes no memory.
        unsafe {
            asm!(
                include_str!("md5_x86_avx512.inc"),
                out("xmm0") a, out("xmm1") b, out("xmm2") c, out("xmm3") d,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _,
                in("xmm10") s[0], in("xmm11") s[1], in("xmm12") s[2], in("xmm13") s[3],
                x = in(reg) block.as_ptr(),
                k = in(reg) CONSTANTS.as_ptr(),
                options(att_syntax, nostack, readonly, preserves_flags),
            );
        }
        s = [
            _mm_add_epi32(a, s[0]),
            _mm_add_epi32(b, s[1]),
            _mm_add_epi32(c, s[2]),
            _mm_add_epi32(d, s[3]),
        ];
    }
    *state = s.map(|v| _mm_cvtsi128_si32(v) as u32);
}

#[cfg(test)]
std::thread_local! {
    static EXECUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_execution() {
    EXECUTIONS.with(|count| count.set(count.get() + 1));
}

/// How many non-empty calls this thread has made into the routine.
#[cfg(test)]
pub(crate) fn executions() -> usize {
    EXECUTIONS.with(std::cell::Cell::get)
}

/// Run the routine directly where the CPU supports it, whether or not
/// dispatch selects it. Returns whether it ran.
#[cfg(test)]
pub(crate) fn blocks_if_supported(state: &mut [u32; 4], data: &[u8]) -> bool {
    assert_eq!(data.len() % 64, 0);
    if !crate::md5_pair_asm::avx512vl_supported() {
        return false;
    }
    // SAFETY: detection establishes AVX2, AVX-512F and AVX-512VL; the slice
    // holds whole blocks.
    unsafe { blocks(state, data) };
    true
}
