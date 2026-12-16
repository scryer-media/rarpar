//! 32-bit ARM NEON kernels: the counterparts of the aarch64 NEON region
//! kernels, written as whole loops in assembly because the NEON intrinsics and
//! `#[target_feature(enable = "neon")]` are not stable on `arm`.
//!
//! Every routine assumes NEON, which [`neon`] reports from the auxiliary
//! vector. The assembler is switched to NEON for each routine and back to the
//! target's VFPv3-D16 base after it.
//!
//! GF(2^16) routines take the eight 16-byte nibble tables of
//! [`crate::gf_simd::MulTables`] and work on 32-byte blocks: `vld2.8 {d0-d3}`
//! leaves the low bytes of sixteen symbols in `q0` and their high bytes in
//! `q1`, and `vst2.8` weaves two such planes back. GF(2^8) routines take a
//! 32-byte `[low | high]` nibble table pair.

use std::arch::naked_asm;
use std::sync::OnceLock;

/// Whether the NEON routines are selected: the CPU has NEON and
/// `RARPAR_ARM_NEON=0` does not pin the scalar tier. Read once.
pub(crate) fn neon() -> bool {
    static NEON: OnceLock<bool> = OnceLock::new();
    *NEON.get_or_init(|| detected() && !pinned_off())
}

/// Whether the executing CPU has NEON (`AT_HWCAP` bit 12).
pub(crate) fn detected() -> bool {
    hwcap() & (1 << 12) != 0
}

/// `RARPAR_ARM_NEON=0`: run the scalar tier on a NEON core.
pub(crate) fn pinned_off() -> bool {
    std::env::var_os("RARPAR_ARM_NEON").is_some_and(|v| v == "0")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn hwcap() -> u32 {
    unsafe extern "C" {
        fn getauxval(kind: core::ffi::c_ulong) -> core::ffi::c_ulong;
    }
    const AT_HWCAP: core::ffi::c_ulong = 16;
    // SAFETY: getauxval only reads the process's auxiliary vector and returns
    // zero for an absent entry.
    unsafe { getauxval(AT_HWCAP) as u32 }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn hwcap() -> u32 {
    0
}

/// One source or destination of a grouped table kernel: its region and its
/// tables. A null `tables` marks a plain XOR input.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TableEntry {
    pub(crate) region: *const u8,
    pub(crate) tables: *const u8,
}

/// One source or destination of a carry-less kernel: its region and the
/// factor's bytes `[lo, hi, lo ^ hi, 0]`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ClmulEntry {
    pub(crate) region: *const u8,
    pub(crate) coeff: [u8; 4],
}

impl ClmulEntry {
    pub(crate) fn new(region: *const u8, factor: u16) -> Self {
        let [lo, hi] = factor.to_le_bytes();
        Self {
            region,
            coeff: [lo, hi, lo ^ hi, 0],
        }
    }
}

/// Arguments of the grouped-input kernels: `blocks` 32-byte destination
/// blocks, the sources' blocks `stride` bytes apart.
#[repr(C)]
pub(crate) struct BatchArgs<E> {
    pub(crate) dst: *mut u8,
    pub(crate) blocks: usize,
    pub(crate) stride: usize,
    pub(crate) entries: *const E,
    pub(crate) count: usize,
}

/// Arguments of [`gf16_radix4_fwd`] and [`gf16_radix4_inv`].
#[repr(C)]
pub(crate) struct Radix4Args {
    pub(crate) tables: [*const u8; 3],
    pub(crate) rows: [*mut u8; 4],
    pub(crate) blocks: usize,
}

/// Arguments of [`gf16_accumulate_pair`].
#[repr(C)]
pub(crate) struct PairArgs {
    pub(crate) tables: [*const u8; 2],
    pub(crate) src: [*const u8; 2],
    pub(crate) dst: *mut u8,
    pub(crate) blocks: usize,
}

/// Arguments of [`gf8_batch`]: `bytes` is a multiple of 64.
#[repr(C)]
pub(crate) struct Gf8BatchArgs {
    pub(crate) dst: *mut u8,
    pub(crate) bytes: usize,
    pub(crate) entries: *const TableEntry,
    pub(crate) count: usize,
}

macro_rules! neon_on {
    () => {
        ".fpu neon\n"
    };
}

macro_rules! neon_off {
    () => {
        ".fpu vfpv3-d16\n"
    };
}

/// Load the eight GF(2^16) tables at `r12` into q8-q15 (advances `r12`).
macro_rules! load_t16 {
    () => {
        concat!(
            "vld1.8 {{d16-d19}}, [r12]!\n",
            "vld1.8 {{d20-d23}}, [r12]!\n",
            "vld1.8 {{d24-d27}}, [r12]!\n",
            "vld1.8 {{d28-d31}}, [r12]\n",
        )
    };
}

/// Split the planes q0 (low bytes) and q1 (high bytes) into the nibble
/// indices n0 = q3, n1 = q0, n2 = q7, n3 = q1. q2 holds 0x0f.
macro_rules! nib16 {
    () => {
        concat!(
            "vand q3, q0, q2\n",
            "vshr.u8 q0, q0, #4\n",
            "vand q7, q1, q2\n",
            "vshr.u8 q1, q1, #4\n",
        )
    };
}

/// XOR the products of one nibble index into q4 (low) and q5 (high),
/// keeping the index; q6 is scratch.
#[rustfmt::skip]
macro_rules! pair_keep {
    ($tl:literal, $th:literal, $i0:literal, $i1:literal) => {
        concat!(
            "vtbl.8 d12, {{", $tl, "}}, ", $i0, "\n",
            "vtbl.8 d13, {{", $tl, "}}, ", $i1, "\n",
            "veor q4, q4, q6\n",
            "vtbl.8 d12, {{", $th, "}}, ", $i0, "\n",
            "vtbl.8 d13, {{", $th, "}}, ", $i1, "\n",
            "veor q5, q5, q6\n",
        )
    };
}

/// As [`pair_keep`], overwriting the index with the high product.
#[rustfmt::skip]
macro_rules! pair_eat {
    ($tl:literal, $th:literal, $iq:literal, $i0:literal, $i1:literal) => {
        concat!(
            "vtbl.8 d12, {{", $tl, "}}, ", $i0, "\n",
            "vtbl.8 d13, {{", $tl, "}}, ", $i1, "\n",
            "vtbl.8 ", $i0, ", {{", $th, "}}, ", $i0, "\n",
            "vtbl.8 ", $i1, ", {{", $th, "}}, ", $i1, "\n",
            "veor q4, q4, q6\n",
            "veor q5, q5, ", $iq, "\n",
        )
    };
}

/// (q4, q5) ^= map(q0, q1) with the tables in q8-q15; consumes q0, q1 and
/// clobbers q3, q6, q7.
macro_rules! map16_eat {
    () => {
        concat!(
            nib16!(),
            pair_eat!("d16, d17", "d18, d19", "q3", "d6", "d7"),
            pair_eat!("d20, d21", "d22, d23", "q0", "d0", "d1"),
            pair_eat!("d24, d25", "d26, d27", "q7", "d14", "d15"),
            pair_eat!("d28, d29", "d30, d31", "q1", "d2", "d3"),
        )
    };
}

/// (q4, q5) ^= map of the nibble indices [`nib16`] left, which survive.
macro_rules! map16_keep {
    () => {
        concat!(
            pair_keep!("d16, d17", "d18, d19", "d6", "d7"),
            pair_keep!("d20, d21", "d22, d23", "d0", "d1"),
            pair_keep!("d24, d25", "d26, d27", "d14", "d15"),
            pair_keep!("d28, d29", "d30, d31", "d2", "d3"),
        )
    };
}

/// Forward butterfly on the blocks at `$l` and `$r`: `l ^= m(r); r ^= l`.
#[rustfmt::skip]
macro_rules! bf16_fwd {
    ($l:literal, $r:literal) => {
        concat!(
            "vld2.8 {{d8-d11}}, [", $l, "]\n",
            "vld2.8 {{d0-d3}}, [", $r, "]\n",
            map16_eat!(),
            "vst2.8 {{d8-d11}}, [", $l, "]\n",
            "vld2.8 {{d0-d3}}, [", $r, "]\n",
            "veor q0, q0, q4\n",
            "veor q1, q1, q5\n",
            "vst2.8 {{d0-d3}}, [", $r, "]\n",
        )
    };
}

/// Inverse butterfly on the blocks at `$l` and `$r`: `r ^= l; l ^= m(r)`.
#[rustfmt::skip]
macro_rules! bf16_inv {
    ($l:literal, $r:literal) => {
        concat!(
            "vld2.8 {{d8-d11}}, [", $l, "]\n",
            "vld2.8 {{d0-d3}}, [", $r, "]\n",
            "veor q0, q0, q4\n",
            "veor q1, q1, q5\n",
            "vst2.8 {{d0-d3}}, [", $r, "]\n",
            map16_eat!(),
            "vst2.8 {{d8-d11}}, [", $l, "]\n",
        )
    };
}

/// `dst ^= map(src)` over `blocks` 32-byte blocks.
///
/// # Safety
/// NEON; `tables` addresses 128 bytes, `src` and `dst` `32 * blocks` bytes
/// each, not overlapping.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_mul_acc(
    tables: *const u8,
    src: *const u8,
    dst: *mut u8,
    blocks: usize,
) {
    naked_asm!(
        neon_on!(),
        "vpush {{d8-d15}}",
        "mov r12, r0",
        load_t16!(),
        "vmov.i8 q2, #15",
        "cmp r3, #0",
        "beq 2f",
        "1:",
        "vld2.8 {{d0-d3}}, [r1]!",
        "vld2.8 {{d8-d11}}, [r2]",
        map16_eat!(),
        "vst2.8 {{d8-d11}}, [r2]!",
        "subs r3, r3, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "bx lr",
        neon_off!(),
    )
}

/// `dst = map(src)` over `blocks` 32-byte blocks.
///
/// # Safety
/// NEON; `tables` addresses 128 bytes, `src` and `dst` `32 * blocks` bytes
/// each, either equal or not overlapping.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_map(
    tables: *const u8,
    src: *const u8,
    dst: *mut u8,
    blocks: usize,
) {
    naked_asm!(
        neon_on!(),
        "vpush {{d8-d15}}",
        "mov r12, r0",
        load_t16!(),
        "vmov.i8 q2, #15",
        "cmp r3, #0",
        "beq 2f",
        "1:",
        "vld2.8 {{d0-d3}}, [r1]!",
        "vmov.i8 q4, #0",
        "vmov.i8 q5, #0",
        map16_eat!(),
        "vst2.8 {{d8-d11}}, [r2]!",
        "subs r3, r3, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "bx lr",
        neon_off!(),
    )
}

/// Forward butterflies over `blocks` 32-byte blocks of two rows.
///
/// # Safety
/// NEON; `tables` addresses 128 bytes, each row `32 * blocks` bytes, the rows
/// not overlapping.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_butterfly_fwd(
    tables: *const u8,
    left: *mut u8,
    right: *mut u8,
    blocks: usize,
) {
    naked_asm!(
        neon_on!(),
        "vpush {{d8-d15}}",
        "mov r12, r0",
        load_t16!(),
        "vmov.i8 q2, #15",
        "cmp r3, #0",
        "beq 2f",
        "1:",
        bf16_fwd!("r1", "r2"),
        "add r1, r1, #32",
        "add r2, r2, #32",
        "subs r3, r3, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "bx lr",
        neon_off!(),
    )
}

/// Inverse butterflies over `blocks` 32-byte blocks of two rows.
///
/// # Safety
/// As [`gf16_butterfly_fwd`].
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_butterfly_inv(
    tables: *const u8,
    left: *mut u8,
    right: *mut u8,
    blocks: usize,
) {
    naked_asm!(
        neon_on!(),
        "vpush {{d8-d15}}",
        "mov r12, r0",
        load_t16!(),
        "vmov.i8 q2, #15",
        "cmp r3, #0",
        "beq 2f",
        "1:",
        bf16_inv!("r1", "r2"),
        "add r1, r1, #32",
        "add r2, r2, #32",
        "subs r3, r3, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "bx lr",
        neon_off!(),
    )
}

/// Forward radix-4 steps: outer (a, c), (b, d), then inner (a, b), (c, d).
///
/// # Safety
/// NEON; three 128-byte table sets, four non-overlapping rows of
/// `32 * blocks` bytes.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_radix4_fwd(args: *const Radix4Args) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        "ldr r4, [r0, #12]",
        "ldr r5, [r0, #16]",
        "ldr r6, [r0, #20]",
        "ldr r8, [r0, #24]",
        "ldr r1, [r0, #28]",
        "vmov.i8 q2, #15",
        "cmp r1, #0",
        "beq 2f",
        "1:",
        "ldr r12, [r0]",
        load_t16!(),
        bf16_fwd!("r4", "r6"),
        bf16_fwd!("r5", "r8"),
        "ldr r12, [r0, #4]",
        load_t16!(),
        bf16_fwd!("r4", "r5"),
        "ldr r12, [r0, #8]",
        load_t16!(),
        bf16_fwd!("r6", "r8"),
        "add r4, r4, #32",
        "add r5, r5, #32",
        "add r6, r6, #32",
        "add r8, r8, #32",
        "subs r1, r1, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// Inverse radix-4 steps: inner (a, b), (c, d), then outer (a, c), (b, d).
///
/// # Safety
/// As [`gf16_radix4_fwd`].
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_radix4_inv(args: *const Radix4Args) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        "ldr r4, [r0, #12]",
        "ldr r5, [r0, #16]",
        "ldr r6, [r0, #20]",
        "ldr r8, [r0, #24]",
        "ldr r1, [r0, #28]",
        "vmov.i8 q2, #15",
        "cmp r1, #0",
        "beq 2f",
        "1:",
        "ldr r12, [r0, #4]",
        load_t16!(),
        bf16_inv!("r4", "r5"),
        "ldr r12, [r0, #8]",
        load_t16!(),
        bf16_inv!("r6", "r8"),
        "ldr r12, [r0]",
        load_t16!(),
        bf16_inv!("r4", "r6"),
        bf16_inv!("r5", "r8"),
        "add r4, r4, #32",
        "add r5, r5, #32",
        "add r6, r6, #32",
        "add r8, r8, #32",
        "subs r1, r1, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// `dst ^= map_a(src_a) ^ map_b(src_b)` over 32-byte blocks.
///
/// # Safety
/// NEON; two 128-byte table sets, three regions of `32 * blocks` bytes, the
/// destination overlapping neither source.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_accumulate_pair(args: *const PairArgs) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        "ldr r4, [r0, #8]",
        "ldr r5, [r0, #12]",
        "ldr r6, [r0, #16]",
        "ldr r1, [r0, #20]",
        "vmov.i8 q2, #15",
        "cmp r1, #0",
        "beq 2f",
        "1:",
        "vld2.8 {{d8-d11}}, [r6]",
        "ldr r12, [r0]",
        load_t16!(),
        "vld2.8 {{d0-d3}}, [r4]!",
        map16_eat!(),
        "ldr r12, [r0, #4]",
        load_t16!(),
        "vld2.8 {{d0-d3}}, [r5]!",
        map16_eat!(),
        "vst2.8 {{d8-d11}}, [r6]!",
        "subs r1, r1, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// One source, many destinations: for every entry, `entry.region ^=
/// map(src)` over `blocks` 32-byte blocks. Every entry carries tables.
///
/// # Safety
/// NEON; `count >= 1` entries; every region `32 * blocks` bytes, no
/// destination overlapping the source or another destination.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_multi(
    src: *const u8,
    entries: *const TableEntry,
    count: usize,
    blocks: usize,
) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        "vmov.i8 q2, #15",
        "mov r4, #0",
        "cmp r3, #0",
        "beq 3f",
        "1:",
        "vld2.8 {{d0-d3}}, [r0]!",
        nib16!(),
        "mov r6, r1",
        "mov r8, r2",
        "2:",
        "ldr r10, [r6], #4",
        "ldr r12, [r6], #4",
        "add r10, r10, r4",
        load_t16!(),
        "vld2.8 {{d8-d11}}, [r10]",
        map16_keep!(),
        "vst2.8 {{d8-d11}}, [r10]",
        "subs r8, r8, #1",
        "bne 2b",
        "add r4, r4, #32",
        "subs r3, r3, #1",
        "bne 1b",
        "3:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// Many sources, one destination: `dst ^= sum(map_k(src_k))` over
/// `args.blocks` 32-byte blocks, source blocks `args.stride` bytes apart. An
/// entry without tables is XORed in.
///
/// # Safety
/// NEON; `count >= 1`; every source readable for `32` bytes at each
/// `block * stride`; `dst` `32 * blocks` bytes overlapping no source.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_batch(args: *const BatchArgs<TableEntry>) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        "ldr r1, [r0]",
        "ldr r2, [r0, #4]",
        "ldr r5, [r0, #8]",
        "ldr r3, [r0, #12]",
        "ldr r0, [r0, #16]",
        "vmov.i8 q2, #15",
        "mov r4, #0",
        "cmp r2, #0",
        "beq 5f",
        "1:",
        "vld2.8 {{d8-d11}}, [r1]",
        "mov r6, r3",
        "mov r8, r0",
        "2:",
        "ldr r10, [r6], #4",
        "ldr r12, [r6], #4",
        "add r10, r10, r4",
        "vld2.8 {{d0-d3}}, [r10]",
        "cmp r12, #0",
        "beq 3f",
        load_t16!(),
        map16_eat!(),
        "b 4f",
        "3:",
        "veor q4, q4, q0",
        "veor q5, q5, q1",
        "4:",
        "subs r8, r8, #1",
        "bne 2b",
        "vst2.8 {{d8-d11}}, [r1]!",
        "add r4, r4, r5",
        "subs r2, r2, #1",
        "bne 1b",
        "5:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// `dst ^= src` over `blocks` 32-byte blocks, source blocks `stride` bytes
/// apart.
///
/// # Safety
/// NEON; `src` readable for 32 bytes at each `block * stride`, `dst`
/// `32 * blocks` bytes, not overlapping.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn xor_blocks(
    dst: *mut u8,
    src: *const u8,
    blocks: usize,
    stride: usize,
) {
    naked_asm!(
        neon_on!(),
        "cmp r2, #0",
        "beq 2f",
        "1:",
        "vld1.8 {{d0-d3}}, [r1]",
        "vld1.8 {{d4-d7}}, [r0]",
        "veor q0, q0, q2",
        "veor q1, q1, q3",
        "vst1.8 {{d0-d3}}, [r0]!",
        "add r1, r1, r3",
        "subs r2, r2, #1",
        "bne 1b",
        "2:",
        "bx lr",
        neon_off!(),
    )
}

/// The six Karatsuba products of one source block into q10-q15, with the
/// planes in q0 (lo), q1 (hi), q2 (lo ^ hi) and the coefficient bytes
/// broadcast in d6 (lo), d7 (hi), d8 (lo ^ hi).
macro_rules! clmul_set {
    () => {
        concat!(
            "vmull.p8 q10, d0, d6\n",
            "vmull.p8 q11, d1, d6\n",
            "vmull.p8 q12, d4, d8\n",
            "vmull.p8 q13, d5, d8\n",
            "vmull.p8 q14, d2, d7\n",
            "vmull.p8 q15, d3, d7\n",
        )
    };
}

/// As [`clmul_set`], XORed into q10-q15 through q5 and q6.
macro_rules! clmul_acc {
    () => {
        concat!(
            "vmull.p8 q5, d0, d6\n",
            "vmull.p8 q6, d1, d6\n",
            "veor q10, q10, q5\n",
            "veor q11, q11, q6\n",
            "vmull.p8 q5, d4, d8\n",
            "vmull.p8 q6, d5, d8\n",
            "veor q12, q12, q5\n",
            "veor q13, q13, q6\n",
            "vmull.p8 q5, d2, d7\n",
            "vmull.p8 q6, d3, d7\n",
            "veor q14, q14, q5\n",
            "veor q15, q15, q6\n",
        )
    };
}

/// Packed Barrett reduction (polynomial 0x1100b) of the products in
/// q10-q15: leaves the even byte plane in q10 and the odd one in q11.
/// q7 holds 0x0b in every byte and `$tbl` the fold table
/// [0, 1, 2, 3, 5, 4, 7, 6]. Clobbers q12-q15.
#[rustfmt::skip]
macro_rules! clmul_reduce {
    ($tbl:literal) => {
        concat!(
            "vuzp.8 q10, q11\n",
            "vuzp.8 q12, q13\n",
            "vuzp.8 q14, q15\n",
            "veor q14, q14, q11\n",
            "veor q11, q14, q10\n",
            "veor q11, q11, q12\n",
            "veor q13, q13, q14\n",
            "veor q13, q13, q15\n",
            "vshl.i8 q12, q15, #4\n",
            "vsri.8 q12, q13, #4\n",
            "vshr.u8 q14, q15, #4\n",
            "veor q14, q14, q15\n",
            "veor q12, q12, q14\n",
            "veor q12, q12, q13\n",
            "vshr.u8 q13, q12, #5\n",
            "vtbl.8 d26, {{", $tbl, "}}, d26\n",
            "vtbl.8 d27, {{", $tbl, "}}, d27\n",
            "vshr.u8 q15, q15, #5\n",
            "veor q12, q12, q15\n",
            "vsli.8 q13, q12, #4\n",
            "vmul.p8 q14, q14, q7\n",
            "vmul.p8 q12, q12, q7\n",
            "veor q10, q10, q12\n",
            "veor q13, q13, q14\n",
            "veor q11, q11, q13\n",
        )
    };
}

/// q7 = 0x0b in every byte and `$tbl` = the reduction's fold table.
#[rustfmt::skip]
macro_rules! clmul_constants {
    ($tbl:literal) => {
        concat!(
            "vmov.i8 q7, #0x0b\n",
            "movw r12, #0x0100\n",
            "movt r12, #0x0302\n",
            "movw lr, #0x0405\n",
            "movt lr, #0x0607\n",
            "vmov ", $tbl, ", r12, lr\n",
        )
    };
}

/// One source, many destinations, carry-less: for every entry,
/// `entry.region ^= entry.factor * src` over `blocks` 32-byte blocks.
///
/// # Safety
/// NEON; `count >= 1`; every region `32 * blocks` bytes, no destination
/// overlapping the source or another destination.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_clmul_multi(
    src: *const u8,
    entries: *const ClmulEntry,
    count: usize,
    blocks: usize,
) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        clmul_constants!("d9"),
        "mov r4, #0",
        "cmp r3, #0",
        "beq 3f",
        "1:",
        "vld2.8 {{d0-d3}}, [r0]!",
        "veor q2, q0, q1",
        "mov r6, r1",
        "mov r8, r2",
        "2:",
        "ldr r10, [r6], #4",
        "vld3.8 {{d6[], d7[], d8[]}}, [r6]",
        "add r6, r6, #4",
        "add r10, r10, r4",
        clmul_set!(),
        clmul_reduce!("d9"),
        "vld2.8 {{d10-d13}}, [r10]",
        "veor q5, q5, q10",
        "veor q6, q6, q11",
        "vst2.8 {{d10-d13}}, [r10]",
        "subs r8, r8, #1",
        "bne 2b",
        "add r4, r4, #32",
        "subs r3, r3, #1",
        "bne 1b",
        "3:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// Many sources, one destination, carry-less: `dst ^= sum(factor_k *
/// src_k)` over `args.blocks` 32-byte blocks, one reduction per block.
///
/// # Safety
/// As [`gf16_batch`]; every entry carries a factor.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_clmul_batch(args: *const BatchArgs<ClmulEntry>) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        clmul_constants!("d9"),
        "ldr r1, [r0]",
        "ldr r2, [r0, #4]",
        "ldr r5, [r0, #8]",
        "ldr r3, [r0, #12]",
        "ldr r0, [r0, #16]",
        "mov r4, #0",
        "cmp r2, #0",
        "beq 4f",
        "1:",
        "mov r6, r3",
        "mov r8, r0",
        "ldr r10, [r6], #4",
        "vld3.8 {{d6[], d7[], d8[]}}, [r6]",
        "add r6, r6, #4",
        "add r10, r10, r4",
        "vld2.8 {{d0-d3}}, [r10]",
        "veor q2, q0, q1",
        clmul_set!(),
        "subs r8, r8, #1",
        "beq 3f",
        "2:",
        "ldr r10, [r6], #4",
        "vld3.8 {{d6[], d7[], d8[]}}, [r6]",
        "add r6, r6, #4",
        "add r10, r10, r4",
        "vld2.8 {{d0-d3}}, [r10]",
        "veor q2, q0, q1",
        clmul_acc!(),
        "subs r8, r8, #1",
        "bne 2b",
        "3:",
        clmul_reduce!("d9"),
        "vld2.8 {{d10-d13}}, [r1]",
        "veor q5, q5, q10",
        "veor q6, q6, q11",
        "vst2.8 {{d10-d13}}, [r1]!",
        "add r4, r4, r5",
        "subs r2, r2, #1",
        "bne 1b",
        "4:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}

/// `dst = a * b` symbol by symbol over `blocks` 32-byte blocks.
///
/// # Safety
/// NEON; three regions of `32 * blocks` bytes, `dst` overlapping neither
/// operand.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf16_pmul(dst: *mut u8, a: *const u8, b: *const u8, blocks: usize) {
    naked_asm!(
        neon_on!(),
        "push {{r4, lr}}",
        "vpush {{d8-d15}}",
        clmul_constants!("d10"),
        "cmp r3, #0",
        "beq 2f",
        "1:",
        "vld2.8 {{d0-d3}}, [r1]!",
        "vld2.8 {{d6-d9}}, [r2]!",
        "veor q2, q0, q1",
        "veor q6, q3, q4",
        "vmull.p8 q10, d0, d6",
        "vmull.p8 q11, d1, d7",
        "vmull.p8 q12, d4, d12",
        "vmull.p8 q13, d5, d13",
        "vmull.p8 q14, d2, d8",
        "vmull.p8 q15, d3, d9",
        clmul_reduce!("d10"),
        "vst2.8 {{d20-d23}}, [r0]!",
        "subs r3, r3, #1",
        "bne 1b",
        "2:",
        "vpop {{d8-d15}}",
        "pop {{r4, pc}}",
        neon_off!(),
    )
}

/// `$out = map($src)` for one 16-byte vector with the GF(2^8) tables `$lo`
/// and `$hi` (D-register pairs) and 0x0f in `$mask`; `$src` survives.
#[rustfmt::skip]
macro_rules! map8 {
    (
        $src:literal, $out:literal, $o0:literal, $o1:literal,
        $tmp:literal, $t0:literal, $t1:literal, $lo:literal, $hi:literal, $mask:literal
    ) => {
        concat!(
            "vshr.u8 ", $tmp, ", ", $src, ", #4\n",
            "vand ", $out, ", ", $src, ", ", $mask, "\n",
            "vtbl.8 ", $o0, ", {{", $lo, "}}, ", $o0, "\n",
            "vtbl.8 ", $o1, ", {{", $lo, "}}, ", $o1, "\n",
            "vtbl.8 ", $t0, ", {{", $hi, "}}, ", $t0, "\n",
            "vtbl.8 ", $t1, ", {{", $hi, "}}, ", $t1, "\n",
            "veor ", $out, ", ", $out, ", ", $tmp, "\n",
        )
    };
}

/// q0-q3 = map(q0-q3) with the tables in q8 (low) and q9 (high) and 0x0f in
/// q10; clobbers q4-q7.
macro_rules! map8_x4 {
    () => {
        concat!(
            "vshr.u8 q4, q0, #4\n",
            "vshr.u8 q5, q1, #4\n",
            "vshr.u8 q6, q2, #4\n",
            "vshr.u8 q7, q3, #4\n",
            "vand q0, q0, q10\n",
            "vand q1, q1, q10\n",
            "vand q2, q2, q10\n",
            "vand q3, q3, q10\n",
            "vtbl.8 d0, {{d16, d17}}, d0\n",
            "vtbl.8 d1, {{d16, d17}}, d1\n",
            "vtbl.8 d2, {{d16, d17}}, d2\n",
            "vtbl.8 d3, {{d16, d17}}, d3\n",
            "vtbl.8 d4, {{d16, d17}}, d4\n",
            "vtbl.8 d5, {{d16, d17}}, d5\n",
            "vtbl.8 d6, {{d16, d17}}, d6\n",
            "vtbl.8 d7, {{d16, d17}}, d7\n",
            "vtbl.8 d8, {{d18, d19}}, d8\n",
            "vtbl.8 d9, {{d18, d19}}, d9\n",
            "vtbl.8 d10, {{d18, d19}}, d10\n",
            "vtbl.8 d11, {{d18, d19}}, d11\n",
            "vtbl.8 d12, {{d18, d19}}, d12\n",
            "vtbl.8 d13, {{d18, d19}}, d13\n",
            "vtbl.8 d14, {{d18, d19}}, d14\n",
            "vtbl.8 d15, {{d18, d19}}, d15\n",
            "veor q0, q0, q4\n",
            "veor q1, q1, q5\n",
            "veor q2, q2, q6\n",
            "veor q3, q3, q7\n",
        )
    };
}

/// q0 = map(q0) with the tables in q8, q9 and 0x0f in q10; clobbers q4.
macro_rules! map8_x1 {
    () => {
        concat!(
            "vshr.u8 q4, q0, #4\n",
            "vand q0, q0, q10\n",
            "vtbl.8 d0, {{d16, d17}}, d0\n",
            "vtbl.8 d1, {{d16, d17}}, d1\n",
            "vtbl.8 d8, {{d18, d19}}, d8\n",
            "vtbl.8 d9, {{d18, d19}}, d9\n",
            "veor q0, q0, q4\n",
        )
    };
}

/// `dst ^= map(src)` over the whole 16-byte vectors of `len` bytes; returns
/// the bytes done.
///
/// # Safety
/// NEON; `tables` addresses 32 bytes, `src` and `dst` `len` bytes each, not
/// overlapping.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_acc(
    tables: *const u8,
    src: *const u8,
    dst: *mut u8,
    len: usize,
) -> usize {
    naked_asm!(
        neon_on!(),
        "vpush {{d8-d15}}",
        "vld1.8 {{d16-d19}}, [r0]",
        "vmov.i8 q10, #15",
        "mov r0, #0",
        "1:",
        "cmp r3, #64",
        "blo 2f",
        "vld1.8 {{d0-d3}}, [r1]!",
        "vld1.8 {{d4-d7}}, [r1]!",
        map8_x4!(),
        "mov r12, r2",
        "vld1.8 {{d8-d11}}, [r12]!",
        "vld1.8 {{d12-d15}}, [r12]",
        "veor q0, q0, q4",
        "veor q1, q1, q5",
        "veor q2, q2, q6",
        "veor q3, q3, q7",
        "vst1.8 {{d0-d3}}, [r2]!",
        "vst1.8 {{d4-d7}}, [r2]!",
        "sub r3, r3, #64",
        "add r0, r0, #64",
        "b 1b",
        "2:",
        "cmp r3, #16",
        "blo 3f",
        "vld1.8 {{d0, d1}}, [r1]!",
        map8_x1!(),
        "vld1.8 {{d8, d9}}, [r2]",
        "veor q0, q0, q4",
        "vst1.8 {{d0, d1}}, [r2]!",
        "sub r3, r3, #16",
        "add r0, r0, #16",
        "b 2b",
        "3:",
        "vpop {{d8-d15}}",
        "bx lr",
        neon_off!(),
    )
}

/// `dst = map(src)` over the whole 16-byte vectors of `len` bytes; returns
/// the bytes done.
///
/// # Safety
/// NEON; `tables` addresses 32 bytes, `src` and `dst` `len` bytes each,
/// either equal or not overlapping.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_map(
    tables: *const u8,
    src: *const u8,
    dst: *mut u8,
    len: usize,
) -> usize {
    naked_asm!(
        neon_on!(),
        "vpush {{d8-d15}}",
        "vld1.8 {{d16-d19}}, [r0]",
        "vmov.i8 q10, #15",
        "mov r0, #0",
        "1:",
        "cmp r3, #64",
        "blo 2f",
        "vld1.8 {{d0-d3}}, [r1]!",
        "vld1.8 {{d4-d7}}, [r1]!",
        map8_x4!(),
        "vst1.8 {{d0-d3}}, [r2]!",
        "vst1.8 {{d4-d7}}, [r2]!",
        "sub r3, r3, #64",
        "add r0, r0, #64",
        "b 1b",
        "2:",
        "cmp r3, #16",
        "blo 3f",
        "vld1.8 {{d0, d1}}, [r1]!",
        map8_x1!(),
        "vst1.8 {{d0, d1}}, [r2]!",
        "sub r3, r3, #16",
        "add r0, r0, #16",
        "b 2b",
        "3:",
        "vpop {{d8-d15}}",
        "bx lr",
        neon_off!(),
    )
}

/// Forward butterfly with the tables `$lo`/`$hi` on the vectors `$l`, `$r`,
/// temporaries `q4`/`q5` unless named.
#[rustfmt::skip]
macro_rules! bf8_fwd {
    ($l:literal, $r:literal, $lo:literal, $hi:literal) => {
        bf8_fwd!($l, $r, $lo, $hi, "q4", "d8", "d9", "q5", "d10", "d11")
    };
    (
        $l:literal, $r:literal, $lo:literal, $hi:literal,
        $o:literal, $o0:literal, $o1:literal, $t:literal, $t0:literal, $t1:literal
    ) => {
        concat!(
            map8!($r, $o, $o0, $o1, $t, $t0, $t1, $lo, $hi, "q14"),
            "veor ", $l, ", ", $l, ", ", $o, "\n",
            "veor ", $r, ", ", $r, ", ", $l, "\n",
        )
    };
}

/// Inverse butterfly with the tables `$lo`/`$hi` on the vectors `$l`, `$r`,
/// temporaries `q4`/`q5` unless named.
#[rustfmt::skip]
macro_rules! bf8_inv {
    ($l:literal, $r:literal, $lo:literal, $hi:literal) => {
        bf8_inv!($l, $r, $lo, $hi, "q4", "d8", "d9", "q5", "d10", "d11")
    };
    (
        $l:literal, $r:literal, $lo:literal, $hi:literal,
        $o:literal, $o0:literal, $o1:literal, $t:literal, $t0:literal, $t1:literal
    ) => {
        concat!(
            "veor ", $r, ", ", $r, ", ", $l, "\n",
            map8!($r, $o, $o0, $o1, $t, $t0, $t1, $lo, $hi, "q14"),
            "veor ", $l, ", ", $l, ", ", $o, "\n",
        )
    };
}

/// Shared frame of the GF(2^8) butterflies: tables at r0, rows at r1 and
/// r2, `len` in r3; returns the bytes done in r0. The main loop takes 32
/// bytes of each row as two independent butterflies (`q0`/`q2` and `q1`/`q3`)
/// and tests at the bottom; one 16-byte step finishes. `$step` names its
/// vectors and temporaries.
macro_rules! gf8_butterfly_body {
    ($step:ident) => {
        naked_asm!(
            neon_on!(),
            "vpush {{d8-d15}}",
            "vld1.8 {{d16-d19}}, [r0]",
            "vmov.i8 q14, #15",
            "bic r0, r3, #15",
            "subs r3, r3, #32",
            "blo 2f",
            ".p2align 4",
            "1:",
            "vld1.8 {{d0-d3}}, [r1]",
            "vld1.8 {{d4-d7}}, [r2]",
            $step!("q0", "q2", "d16, d17", "d18, d19"),
            $step!(
                "q1", "q3", "d16, d17", "d18, d19", "q6", "d12", "d13", "q7", "d14", "d15"
            ),
            "vst1.8 {{d0-d3}}, [r1]!",
            "vst1.8 {{d4-d7}}, [r2]!",
            "subs r3, r3, #32",
            "bhs 1b",
            "2:",
            "tst r3, #16",
            "beq 3f",
            "vld1.8 {{d0, d1}}, [r1]",
            "vld1.8 {{d4, d5}}, [r2]",
            $step!("q0", "q2", "d16, d17", "d18, d19"),
            "vst1.8 {{d0, d1}}, [r1]",
            "vst1.8 {{d4, d5}}, [r2]",
            "3:",
            "vpop {{d8-d15}}",
            "bx lr",
            neon_off!(),
        )
    };
}

/// Forward butterflies over the whole 16-byte vectors of two rows of `len`
/// bytes; returns the bytes done.
///
/// # Safety
/// NEON; `tables` addresses 32 bytes, two non-overlapping rows of `len`
/// bytes.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_butterfly_fwd(
    tables: *const u8,
    left: *mut u8,
    right: *mut u8,
    len: usize,
) -> usize {
    gf8_butterfly_body!(bf8_fwd)
}

/// Inverse butterflies; as [`gf8_butterfly_fwd`].
///
/// # Safety
/// As [`gf8_butterfly_fwd`].
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_butterfly_inv(
    tables: *const u8,
    left: *mut u8,
    right: *mut u8,
    len: usize,
) -> usize {
    gf8_butterfly_body!(bf8_inv)
}

/// Shared frame of the GF(2^8) radix-4 steps: 96 bytes of tables (outer,
/// inner a, inner b) at r0, the four row pointers at r1, `len` in r2;
/// returns the bytes done in r0.
macro_rules! gf8_radix4_body {
    ($step:expr) => {
        naked_asm!(
            neon_on!(),
            "push {{r4, r5, r6, lr}}",
            "vpush {{d8-d15}}",
            "ldm r1, {{r3, r4, r5, r6}}",
            "vld1.8 {{d16-d19}}, [r0]!",
            "vld1.8 {{d20-d23}}, [r0]!",
            "vld1.8 {{d24-d27}}, [r0]",
            "vmov.i8 q14, #15",
            "mov r0, #0",
            "1:",
            "cmp r2, #16",
            "blo 2f",
            "vld1.8 {{d0, d1}}, [r3]",
            "vld1.8 {{d2, d3}}, [r4]",
            "vld1.8 {{d4, d5}}, [r5]",
            "vld1.8 {{d6, d7}}, [r6]",
            $step,
            "vst1.8 {{d0, d1}}, [r3]!",
            "vst1.8 {{d2, d3}}, [r4]!",
            "vst1.8 {{d4, d5}}, [r5]!",
            "vst1.8 {{d6, d7}}, [r6]!",
            "sub r2, r2, #16",
            "add r0, r0, #16",
            "b 1b",
            "2:",
            "vpop {{d8-d15}}",
            "pop {{r4, r5, r6, pc}}",
            neon_off!(),
        )
    };
}

/// Forward radix-4 steps over the whole 16-byte vectors of four rows of
/// `len` bytes; returns the bytes done.
///
/// # Safety
/// NEON; `tables` addresses 96 bytes, `rows` four non-overlapping rows of
/// `len` bytes.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_radix4_fwd(
    tables: *const u8,
    rows: *const [*mut u8; 4],
    len: usize,
) -> usize {
    gf8_radix4_body!(concat!(
        bf8_fwd!("q0", "q2", "d16, d17", "d18, d19"),
        bf8_fwd!("q1", "q3", "d16, d17", "d18, d19"),
        bf8_fwd!("q0", "q1", "d20, d21", "d22, d23"),
        bf8_fwd!("q2", "q3", "d24, d25", "d26, d27"),
    ))
}

/// Inverse radix-4 steps; as [`gf8_radix4_fwd`].
///
/// # Safety
/// As [`gf8_radix4_fwd`].
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_radix4_inv(
    tables: *const u8,
    rows: *const [*mut u8; 4],
    len: usize,
) -> usize {
    gf8_radix4_body!(concat!(
        bf8_inv!("q0", "q1", "d20, d21", "d22, d23"),
        bf8_inv!("q2", "q3", "d24, d25", "d26, d27"),
        bf8_inv!("q0", "q2", "d16, d17", "d18, d19"),
        bf8_inv!("q1", "q3", "d16, d17", "d18, d19"),
    ))
}

/// Many sources, one destination: `dst ^= sum(map_k(src_k))` over
/// `args.bytes` bytes, a multiple of 64; the 64-byte destination strip stays
/// in q12-q15 while every source streams past it.
///
/// # Safety
/// NEON; `count >= 1`; every entry's tables 32 bytes, every region
/// `args.bytes` bytes, no source overlapping `dst`.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn gf8_batch(args: *const Gf8BatchArgs) {
    naked_asm!(
        neon_on!(),
        "push {{r4, r5, r6, r8, r10, lr}}",
        "vpush {{d8-d15}}",
        "ldr r1, [r0]",
        "ldr r2, [r0, #4]",
        "ldr r3, [r0, #8]",
        "ldr r4, [r0, #12]",
        "vmov.i8 q10, #15",
        "mov r5, #0",
        "1:",
        "cmp r5, r2",
        "bhs 3f",
        "add r10, r1, r5",
        "vld1.8 {{d24-d27}}, [r10]!",
        "vld1.8 {{d28-d31}}, [r10]",
        "mov r6, r3",
        "mov r8, r4",
        "2:",
        "ldr r10, [r6], #4",
        "ldr r12, [r6], #4",
        "add r10, r10, r5",
        "vld1.8 {{d16-d19}}, [r12]",
        "vld1.8 {{d0-d3}}, [r10]!",
        "vld1.8 {{d4-d7}}, [r10]",
        map8_x4!(),
        "veor q12, q12, q0",
        "veor q13, q13, q1",
        "veor q14, q14, q2",
        "veor q15, q15, q3",
        "subs r8, r8, #1",
        "bne 2b",
        "add r10, r1, r5",
        "vst1.8 {{d24-d27}}, [r10]!",
        "vst1.8 {{d28-d31}}, [r10]",
        "add r5, r5, #64",
        "b 1b",
        "3:",
        "vpop {{d8-d15}}",
        "pop {{r4, r5, r6, r8, r10, pc}}",
        neon_off!(),
    )
}
