//! Multi-buffer MD5: compute several *independent* MD5 digests at once by
//! putting one message per SIMD lane.
//!
//! A single MD5 stream is a serial dependency chain — every round feeds the
//! next, so no amount of SIMD widens one message. Multi-buffer sidesteps that:
//! each 32-bit lane of a vector register holds a different message's `a/b/c/d`,
//! and one vector round instruction advances *N* messages at once. PAR2 is a
//! natural fit because a file's per-slice checksums are N independent messages
//! over consecutive, already-resident bytes.
//!
//! Lane widths, selected by ISA only (no per-uarch tuning, no `target-cpu`):
//!
//! | ISA                    | lanes | vector             |
//! |------------------------|-------|--------------------|
//! | x86_64 + AVX-512F/VL   | 32    | 2 x `__m512i`      |
//! | x86_64/x86 + AVX2      | 8     | `__m256i`          |
//! | x86_64 (SSE2 baseline) | 4     | `__m128i`          |
//! | aarch64 (NEON baseline)| 8     | 2 x `uint32x4_t`   |
//! | ARMv7 + NEON (asm)     | 8     | 2 x Q register     |
//! | wasm32 + simd128       | 4     | `v128`             |
//! | anything else          | 1     | `u32` (scalar)     |
//!
//! A batch narrower than the widest kernel takes the narrower one: on
//! AVX-512 a batch of eight to sixteen runs one 16-lane `__m512i` set and a
//! batch of three to seven the 8-lane `__m256i` kernel, all with the same
//! `vpternlogd`/`vprold` rounds, and on AVX2 a batch of three or four
//! runs the SSE2 kernel. On AArch64 a batch of three or four runs as
//! independent scalar chains and five to eight as two interleaved 4-lane sets,
//! using SVE2 `xar` rotates and SHA3 `eor3` for H when the CPU has them and
//! plain NEON otherwise; a single 4-lane set is one vector dependency chain and
//! is slower than four scalar chains, so no batch uses it alone. With the
//! native MD5 backend on x86-64, 32-bit x86 and AArch64, a batch of one goes to the
//! single-stream assembly and a batch of two to the paired assembly, since a
//! lane kernel's block costs the same however few lanes are live. AArch64
//! builds without it (`crypto-rust`) hash those on scalar chains. ARMv7
//! follows AArch64: scalar chains up to four messages and, with the native
//! backend and NEON reported in `AT_HWCAP`, two interleaved 4-lane sets in
//! one assembly loop (`md5_neon_arm.inc`) from five; without NEON its widest
//! batch is four. The 16-lane kernel is chosen over the 8-lane one on measurement: each
//! block step is a latency-bound chain, so doubling the lanes nearly doubles
//! throughput (about 9.0 against 4.9 GB/s per core on Sapphire Rapids for
//! sixteen 1 MiB messages). The 32-lane kernel issues each step for two
//! independent 16-lane sets, filling the ports one set's chain leaves idle
//! (about 11.0 against 9.0 GB/s for thirty-two 1 MiB messages).
//!
//! Every kernel shares one round schedule (the `md5_block_rounds!` macro), so
//! the scalar fallback is the same arithmetic with a lane count of one rather
//! than a separate implementation that could drift.
//!
//! ## No padded copies
//!
//! The kernel never materializes a padded copy of a message. Its lane plan
//! resolves each 64-byte block to one of four sources:
//!
//! 1. a pointer straight into the caller's buffer (the overwhelming majority),
//! 2. a 64-byte scratch block straddling the end of the real data,
//! 3. a 128-byte scratch holding the final one or two blocks (`0x80`, the
//!    zero run, and the little-endian bit length),
//! 4. a shared all-zero block for PAR2 tail padding and for lanes that have
//!    already finished.
//!
//! Peak scratch is 192 bytes per lane regardless of message size, so hashing a
//! 4 MiB slice costs no allocation and no `memcpy` of the payload.
//!
//! ## Ragged batches
//!
//! Messages in one batch may have different lengths. Lanes run to the longest
//! message's block count; a lane's digest is extracted at the block where that
//! lane finishes and the lane is fed zero blocks afterwards (its state is no
//! longer read). PAR2's own batches are uniform — `pad_to` lifts a short final
//! slice to the full slice size — so the ragged path costs the common case
//! nothing.
//!
//! ## Messages fed in pieces
//!
//! A lane may start from a carried chaining value instead of the MD5 initial
//! state, and a middle piece of whole blocks ends without MD5 padding, its
//! extracted "digest" being the chaining value to carry on. The kernel loads
//! carried values through its own block load, laid out as the first four
//! words of a 64-byte block per lane. `Md5MultiStream` builds on this so a
//! caller can hash many large messages side by side while holding only a
//! piece of each.

#[cfg(test)]
use md5::{Digest, Md5};

// MD5 initial state.
const MD5_A0: u32 = 0x6745_2301;
const MD5_B0: u32 = 0xEFCD_AB89;
const MD5_C0: u32 = 0x98BA_DCFE;
const MD5_D0: u32 = 0x1032_5476;

/// Bytes per MD5 block.
const BLOCK: usize = 64;

/// Blocks held in a lane's tail scratch. The `0x80` terminator sits at byte
/// `effective_len` and the 8-byte length occupies the very end of the final
/// block; those are always within the last two blocks, so two is sufficient.
const TAIL_BLOCKS: usize = 2;

/// Shared source for all-zero blocks: PAR2 tail padding, the zero run inside
/// MD5 padding, and the filler fed to lanes that have already finished.
static ZERO_BLOCK: [u8; BLOCK] = [0u8; BLOCK];

// ---------------------------------------------------------------------------
// Block planning
// ---------------------------------------------------------------------------

/// Where each 64-byte block of one lane's message comes from.
///
/// Built once per message; costs no allocation and copies at most 192 bytes
/// regardless of how long the message is.
struct LanePlan<'a> {
    /// The caller's buffer. Blocks below `data_full_blocks` are read from here
    /// in place.
    data: &'a [u8],
    /// Number of leading blocks that lie entirely inside `data`.
    data_full_blocks: u64,
    /// Block index served by `straddle`, or `u64::MAX` when unused.
    straddle_index: u64,
    /// The block spanning the end of `data`: real bytes then zeros.
    straddle: [u8; BLOCK],
    /// First block index served by `tail`.
    tail_start: u64,
    /// The final one or two blocks, holding `0x80` and the bit length.
    tail: [u8; TAIL_BLOCKS * BLOCK],
    /// Total blocks in the padded message. Blocks at or above this index are
    /// zero filler for a finished lane.
    total_blocks: u64,
    /// Chaining value the lane starts from, or `None` for the MD5 initial
    /// state. Set when earlier pieces of the message were already compressed
    /// (see [`Md5MultiStream`]).
    init: Option<[u32; 4]>,
}

impl<'a> LanePlan<'a> {
    /// Plan `data`, logically zero-extended to `pad_to` bytes when that is
    /// longer (PAR2 short-final-slice semantics).
    fn new(data: &'a [u8], pad_to: Option<u64>) -> Self {
        Self::last_piece(data, None, 0, pad_to)
    }

    /// Plan a middle piece of a message: whole blocks compressed from `init`
    /// with no MD5 padding, so the lane's extracted "digest" is its chaining
    /// value afterwards. `data` is a non-zero whole number of blocks.
    fn piece(data: &'a [u8], init: Option<[u32; 4]>) -> Self {
        debug_assert!(!data.is_empty() && data.len().is_multiple_of(BLOCK));
        let blocks = (data.len() / BLOCK) as u64;
        Self {
            data,
            data_full_blocks: blocks,
            straddle_index: u64::MAX,
            straddle: [0u8; BLOCK],
            tail_start: blocks,
            tail: [0u8; TAIL_BLOCKS * BLOCK],
            total_blocks: blocks,
            init,
        }
    }

    /// Plan the final piece of a message whose first `prefix` bytes, a whole
    /// number of blocks, are already compressed into `init`. `pad_to` is the
    /// padded length of the whole message, and the MD5 length field counts
    /// the prefix.
    fn last_piece(
        data: &'a [u8],
        init: Option<[u32; 4]>,
        prefix: u64,
        pad_to: Option<u64>,
    ) -> Self {
        debug_assert!(prefix.is_multiple_of(BLOCK as u64));
        let raw = data.len() as u64;
        let effective_len = match pad_to {
            Some(target) if target > prefix + raw => target - prefix,
            _ => raw,
        };

        // Padded length is `effective_len` + 0x80 + zeros + 8 length bytes,
        // rounded up to a block. `+ 9` covers the terminator and the length.
        let total_blocks = (effective_len + 9).div_ceil(BLOCK as u64);
        let tail_start = total_blocks.saturating_sub(TAIL_BLOCKS as u64);
        let data_full_blocks = raw / BLOCK as u64;

        let mut plan = Self {
            data,
            data_full_blocks,
            straddle_index: u64::MAX,
            straddle: [0u8; BLOCK],
            tail_start,
            tail: [0u8; TAIL_BLOCKS * BLOCK],
            total_blocks,
            init,
        };

        // Tail scratch: real bytes that reach into the tail region, then the
        // MD5 terminator and length. Zeros between them are already in place.
        let tail_start_byte = tail_start * BLOCK as u64;
        if raw > tail_start_byte {
            // `raw <= effective_len < total_blocks * BLOCK`, so this copy is
            // bounded by the scratch.
            let from = tail_start_byte as usize;
            let len = data.len() - from;
            plan.tail[..len].copy_from_slice(&data[from..]);
        }
        // `tail_start * BLOCK <= effective_len < total_blocks * BLOCK` holds
        // for every message length, so the terminator lands inside the tail.
        plan.tail[(effective_len - tail_start_byte) as usize] = 0x80;
        let tail_len_blocks = (total_blocks - tail_start) as usize;
        let length_at = tail_len_blocks * BLOCK - 8;
        plan.tail[length_at..length_at + 8]
            .copy_from_slice(&((prefix + effective_len) * 8).to_le_bytes());

        // Straddle scratch: only needed when the end of the real data falls in
        // a block the tail scratch does not already cover.
        if !raw.is_multiple_of(BLOCK as u64) && data_full_blocks < tail_start {
            let from = (data_full_blocks * BLOCK as u64) as usize;
            let len = data.len() - from;
            plan.straddle[..len].copy_from_slice(&data[from..]);
            plan.straddle_index = data_full_blocks;
        }

        plan
    }

    /// Pointer to the 64 bytes making up block `index`.
    ///
    /// Ordered so the finished/inactive check comes first and the in-place
    /// data read — the case that covers all but a handful of blocks — is next.
    #[inline(always)]
    fn block_ptr(&self, index: u64) -> *const u8 {
        if index >= self.total_blocks {
            return ZERO_BLOCK.as_ptr();
        }
        if index >= self.tail_start {
            let offset = (index - self.tail_start) as usize * BLOCK;
            // In range: `index < total_blocks` and `total_blocks -
            // tail_start <= TAIL_BLOCKS`.
            return unsafe { self.tail.as_ptr().add(offset) };
        }
        if index < self.data_full_blocks {
            // In range: the block lies entirely inside `data`.
            return unsafe { self.data.as_ptr().add(index as usize * BLOCK) };
        }
        if index == self.straddle_index {
            return self.straddle.as_ptr();
        }
        ZERO_BLOCK.as_ptr()
    }

    /// Highest block index below which *every* block of this lane is read
    /// straight out of `data`. Used to hoist pointer resolution out of the
    /// hot loop.
    #[inline(always)]
    fn in_place_blocks(&self) -> u64 {
        self.data_full_blocks.min(self.tail_start)
    }
}

// ---------------------------------------------------------------------------
// Round schedule (shared by every kernel)
// ---------------------------------------------------------------------------

// The four MD5 auxiliary functions, each written as one step of the classic
// unrolled form:
//
//     a = b + rotl(a + F(b, c, d) + K + M, s)
//
// with `(a, b, c, d)` rotated by the caller each round.
//
// Two scheduling rules, both taken from ParPar's `md5-base.h`:
//
// 1. The `K + M` add does not depend on this round's mixing function, so it is
//    issued first. The chain through the state is then
//    `mix -> accumulate -> rotl -> add` rather than carrying an extra add.
// 2. The mixing function and its accumulate into `a` are one ISA-level
//    operation (`acc_f` .. `acc_i`, ParPar's `ADDF`) rather than a fixed
//    `add(a, mix(b, c, d))`. That lets an ISA reassociate the two so the
//    dependency on `b` — the newest and therefore latest-arriving input — is
//    deferred as far as possible, which is the whole game in a
//    latency-bound kernel. See the per-ISA macros for what each one picks.
//
// `splat_i` exists for the same reason: an ISA that computes the I round via
// the `~x = -x - 1` identity folds the resulting `-1` into the round constant.

macro_rules! md5_step_f {
    ($op:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:literal, $rs:literal) => {
        $a = $op!(add, $a, $op!(add, $op!(splat, $k), $m));
        $a = $op!(acc_f, $a, $b, $c, $d);
        $a = $op!(add, $b, $op!(rotl, $a, $s, $rs));
    };
}

macro_rules! md5_step_g {
    ($op:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:literal, $rs:literal) => {
        $a = $op!(add, $a, $op!(add, $op!(splat, $k), $m));
        $a = $op!(acc_g, $a, $b, $c, $d);
        $a = $op!(add, $b, $op!(rotl, $a, $s, $rs));
    };
}

macro_rules! md5_step_h {
    ($op:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:literal, $rs:literal) => {
        $a = $op!(add, $a, $op!(add, $op!(splat, $k), $m));
        $a = $op!(acc_h, $a, $b, $c, $d);
        $a = $op!(add, $b, $op!(rotl, $a, $s, $rs));
    };
}

macro_rules! md5_step_i {
    ($op:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:literal, $rs:literal) => {
        $a = $op!(add, $a, $op!(add, $op!(splat_i, $k), $m));
        $a = $op!(acc_i, $a, $b, $c, $d);
        $a = $op!(add, $b, $op!(rotl, $a, $s, $rs));
    };
}

/// The 64 MD5 rounds, fully unrolled so every rotate amount and round constant
/// is a compile-time literal. `$op` names an ISA primitive macro; `$m` is a
/// 16-element array of transposed message words.
macro_rules! md5_block_rounds {
    ($op:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:ident) => {
        md5_step_f!($op, $a, $b, $c, $d, $m[0], 0xd76a_a478u32, 7, 25);
        md5_step_f!($op, $d, $a, $b, $c, $m[1], 0xe8c7_b756u32, 12, 20);
        md5_step_f!($op, $c, $d, $a, $b, $m[2], 0x2420_70dbu32, 17, 15);
        md5_step_f!($op, $b, $c, $d, $a, $m[3], 0xc1bd_ceeeu32, 22, 10);
        md5_step_f!($op, $a, $b, $c, $d, $m[4], 0xf57c_0fafu32, 7, 25);
        md5_step_f!($op, $d, $a, $b, $c, $m[5], 0x4787_c62au32, 12, 20);
        md5_step_f!($op, $c, $d, $a, $b, $m[6], 0xa830_4613u32, 17, 15);
        md5_step_f!($op, $b, $c, $d, $a, $m[7], 0xfd46_9501u32, 22, 10);
        md5_step_f!($op, $a, $b, $c, $d, $m[8], 0x6980_98d8u32, 7, 25);
        md5_step_f!($op, $d, $a, $b, $c, $m[9], 0x8b44_f7afu32, 12, 20);
        md5_step_f!($op, $c, $d, $a, $b, $m[10], 0xffff_5bb1u32, 17, 15);
        md5_step_f!($op, $b, $c, $d, $a, $m[11], 0x895c_d7beu32, 22, 10);
        md5_step_f!($op, $a, $b, $c, $d, $m[12], 0x6b90_1122u32, 7, 25);
        md5_step_f!($op, $d, $a, $b, $c, $m[13], 0xfd98_7193u32, 12, 20);
        md5_step_f!($op, $c, $d, $a, $b, $m[14], 0xa679_438eu32, 17, 15);
        md5_step_f!($op, $b, $c, $d, $a, $m[15], 0x49b4_0821u32, 22, 10);

        md5_step_g!($op, $a, $b, $c, $d, $m[1], 0xf61e_2562u32, 5, 27);
        md5_step_g!($op, $d, $a, $b, $c, $m[6], 0xc040_b340u32, 9, 23);
        md5_step_g!($op, $c, $d, $a, $b, $m[11], 0x265e_5a51u32, 14, 18);
        md5_step_g!($op, $b, $c, $d, $a, $m[0], 0xe9b6_c7aau32, 20, 12);
        md5_step_g!($op, $a, $b, $c, $d, $m[5], 0xd62f_105du32, 5, 27);
        md5_step_g!($op, $d, $a, $b, $c, $m[10], 0x0244_1453u32, 9, 23);
        md5_step_g!($op, $c, $d, $a, $b, $m[15], 0xd8a1_e681u32, 14, 18);
        md5_step_g!($op, $b, $c, $d, $a, $m[4], 0xe7d3_fbc8u32, 20, 12);
        md5_step_g!($op, $a, $b, $c, $d, $m[9], 0x21e1_cde6u32, 5, 27);
        md5_step_g!($op, $d, $a, $b, $c, $m[14], 0xc337_07d6u32, 9, 23);
        md5_step_g!($op, $c, $d, $a, $b, $m[3], 0xf4d5_0d87u32, 14, 18);
        md5_step_g!($op, $b, $c, $d, $a, $m[8], 0x455a_14edu32, 20, 12);
        md5_step_g!($op, $a, $b, $c, $d, $m[13], 0xa9e3_e905u32, 5, 27);
        md5_step_g!($op, $d, $a, $b, $c, $m[2], 0xfcef_a3f8u32, 9, 23);
        md5_step_g!($op, $c, $d, $a, $b, $m[7], 0x676f_02d9u32, 14, 18);
        md5_step_g!($op, $b, $c, $d, $a, $m[12], 0x8d2a_4c8au32, 20, 12);

        md5_step_h!($op, $a, $b, $c, $d, $m[5], 0xfffa_3942u32, 4, 28);
        md5_step_h!($op, $d, $a, $b, $c, $m[8], 0x8771_f681u32, 11, 21);
        md5_step_h!($op, $c, $d, $a, $b, $m[11], 0x6d9d_6122u32, 16, 16);
        md5_step_h!($op, $b, $c, $d, $a, $m[14], 0xfde5_380cu32, 23, 9);
        md5_step_h!($op, $a, $b, $c, $d, $m[1], 0xa4be_ea44u32, 4, 28);
        md5_step_h!($op, $d, $a, $b, $c, $m[4], 0x4bde_cfa9u32, 11, 21);
        md5_step_h!($op, $c, $d, $a, $b, $m[7], 0xf6bb_4b60u32, 16, 16);
        md5_step_h!($op, $b, $c, $d, $a, $m[10], 0xbebf_bc70u32, 23, 9);
        md5_step_h!($op, $a, $b, $c, $d, $m[13], 0x289b_7ec6u32, 4, 28);
        md5_step_h!($op, $d, $a, $b, $c, $m[0], 0xeaa1_27fau32, 11, 21);
        md5_step_h!($op, $c, $d, $a, $b, $m[3], 0xd4ef_3085u32, 16, 16);
        md5_step_h!($op, $b, $c, $d, $a, $m[6], 0x0488_1d05u32, 23, 9);
        md5_step_h!($op, $a, $b, $c, $d, $m[9], 0xd9d4_d039u32, 4, 28);
        md5_step_h!($op, $d, $a, $b, $c, $m[12], 0xe6db_99e5u32, 11, 21);
        md5_step_h!($op, $c, $d, $a, $b, $m[15], 0x1fa2_7cf8u32, 16, 16);
        md5_step_h!($op, $b, $c, $d, $a, $m[2], 0xc4ac_5665u32, 23, 9);

        md5_step_i!($op, $a, $b, $c, $d, $m[0], 0xf429_2244u32, 6, 26);
        md5_step_i!($op, $d, $a, $b, $c, $m[7], 0x432a_ff97u32, 10, 22);
        md5_step_i!($op, $c, $d, $a, $b, $m[14], 0xab94_23a7u32, 15, 17);
        md5_step_i!($op, $b, $c, $d, $a, $m[5], 0xfc93_a039u32, 21, 11);
        md5_step_i!($op, $a, $b, $c, $d, $m[12], 0x655b_59c3u32, 6, 26);
        md5_step_i!($op, $d, $a, $b, $c, $m[3], 0x8f0c_cc92u32, 10, 22);
        md5_step_i!($op, $c, $d, $a, $b, $m[10], 0xffef_f47du32, 15, 17);
        md5_step_i!($op, $b, $c, $d, $a, $m[1], 0x8584_5dd1u32, 21, 11);
        md5_step_i!($op, $a, $b, $c, $d, $m[8], 0x6fa8_7e4fu32, 6, 26);
        md5_step_i!($op, $d, $a, $b, $c, $m[15], 0xfe2c_e6e0u32, 10, 22);
        md5_step_i!($op, $c, $d, $a, $b, $m[6], 0xa301_4314u32, 15, 17);
        md5_step_i!($op, $b, $c, $d, $a, $m[13], 0x4e08_11a1u32, 21, 11);
        md5_step_i!($op, $a, $b, $c, $d, $m[4], 0xf753_7e82u32, 6, 26);
        md5_step_i!($op, $d, $a, $b, $c, $m[11], 0xbd3a_f235u32, 10, 22);
        md5_step_i!($op, $c, $d, $a, $b, $m[2], 0x2ad7_d2bbu32, 15, 17);
        md5_step_i!($op, $b, $c, $d, $a, $m[9], 0xeb86_d391u32, 21, 11);
    };
}

// ---------------------------------------------------------------------------
// Kernel driver (shared by every kernel)
// ---------------------------------------------------------------------------

/// Generates a multi-buffer kernel for one ISA.
///
/// `$op` names the primitive macro (`add`/`splat`/`f`/`g`/`h`/`i`/`rotl`/
/// `zero`/`store`), `$load` the block-load-and-transpose macro, and `$lanes`
/// the lane count. Everything else — block planning, the ragged-tail
/// bookkeeping, digest extraction — is identical across ISAs and lives here.
macro_rules! md5_multi_kernel {
    ($name:ident, $vec:ty, $lanes:expr, $op:ident, $load:ident $(, $feature:literal)?) => {
        $(#[target_feature(enable = $feature)])?
        unsafe fn $name(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
            const LANES: usize = $lanes;
            debug_assert!(plans.len() <= LANES);
            debug_assert_eq!(plans.len(), out.len());

            if plans.is_empty() {
                return;
            }
            #[cfg(test)]
            record_kernel(stringify!($name));

            let max_blocks = plans
                .iter()
                .map(|plan| plan.total_blocks)
                .max()
                .unwrap_or(0);
            let min_blocks = plans
                .iter()
                .map(|plan| plan.total_blocks)
                .min()
                .unwrap_or(0);
            // Below this index every lane reads in place, so the pointer
            // resolution collapses to a single add per lane.
            let in_place_blocks = plans
                .iter()
                .map(|plan| plan.in_place_blocks())
                .min()
                .unwrap_or(0);

            unsafe {
                let (mut a, mut b, mut c, mut d);
                if plans.iter().all(|plan| plan.init.is_none()) {
                    a = $op!(splat, MD5_A0);
                    b = $op!(splat, MD5_B0);
                    c = $op!(splat, MD5_C0);
                    d = $op!(splat, MD5_D0);
                } else {
                    // Resumed lanes: lay each chaining value out as the
                    // first four words of a block, so the ISA's own
                    // load-and-transpose puts lane `i`'s `a..d` in slot
                    // `i` of `m[0..4]`. Spare slots load the zero block.
                    let mut words = [[0u8; BLOCK]; LANES];
                    let mut sources: [*const u8; LANES] = [ZERO_BLOCK.as_ptr(); LANES];
                    for ((block, source), plan) in
                        words.iter_mut().zip(sources.iter_mut()).zip(plans)
                    {
                        let state = plan.init.unwrap_or([MD5_A0, MD5_B0, MD5_C0, MD5_D0]);
                        for (word, value) in block.chunks_exact_mut(4).zip(state) {
                            word.copy_from_slice(&value.to_le_bytes());
                        }
                        *source = block.as_ptr();
                    }
                    let m: [$vec; 16] = $load!(sources);
                    a = m[0];
                    b = m[1];
                    c = m[2];
                    d = m[3];
                }

                // A batch narrower than the vector leaves the spare slots
                // pointing at the shared zero block for the whole run: they
                // are hashed alongside the rest but never extracted.
                let mut ptrs: [*const u8; LANES] = [ZERO_BLOCK.as_ptr(); LANES];

                for index in 0..max_blocks {
                    if index < in_place_blocks {
                        let offset = index as usize * BLOCK;
                        for (slot, plan) in ptrs.iter_mut().zip(plans) {
                            *slot = plan.data.as_ptr().add(offset);
                        }
                    } else {
                        for (slot, plan) in ptrs.iter_mut().zip(plans) {
                            *slot = plan.block_ptr(index);
                        }
                    }

                    let m: [$vec; 16] = $load!(ptrs);

                    let (oa, ob, oc, od) = (a, b, c, d);
                    md5_block_rounds!($op, a, b, c, d, m);
                    a = $op!(add, a, oa);
                    b = $op!(add, b, ob);
                    c = $op!(add, c, oc);
                    d = $op!(add, d, od);

                    // No lane can finish before `min_blocks`, so the common
                    // case is one predictable branch per block.
                    if index + 1 >= min_blocks {
                        let mut aw = [0u32; LANES];
                        let mut bw = [0u32; LANES];
                        let mut cw = [0u32; LANES];
                        let mut dw = [0u32; LANES];
                        let mut extracted = false;
                        for (lane, plan) in plans.iter().enumerate() {
                            if plan.total_blocks != index + 1 {
                                continue;
                            }
                            if !extracted {
                                $op!(store, a, aw);
                                $op!(store, b, bw);
                                $op!(store, c, cw);
                                $op!(store, d, dw);
                                extracted = true;
                            }
                            out[lane][0..4].copy_from_slice(&aw[lane].to_le_bytes());
                            out[lane][4..8].copy_from_slice(&bw[lane].to_le_bytes());
                            out[lane][8..12].copy_from_slice(&cw[lane].to_le_bytes());
                            out[lane][12..16].copy_from_slice(&dw[lane].to_le_bytes());
                        }
                    }
                }
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Scalar kernel (also the wasm baseline and the differential-test oracle)
// ---------------------------------------------------------------------------

macro_rules! scalar_op {
    (add, $x:expr, $y:expr) => {
        $x.wrapping_add($y)
    };
    (splat, $k:expr) => {
        $k as u32
    };
    (splat_i, $k:expr) => {
        $k as u32
    };
    // Textbook forms: a scalar core has no bit-select and reassociating buys
    // nothing against a 1-cycle ALU, so this arm stays the plain definition
    // and doubles as the differential oracle for the vector rewrites.
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        $a.wrapping_add(($b & $c) | (!$b & $d))
    };
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        $a.wrapping_add(($d & $b) | (!$d & $c))
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        $a.wrapping_add($b ^ $c ^ $d)
    };
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        $a.wrapping_add($c ^ ($b | !$d))
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        $v.rotate_left($s)
    };
    (store, $v:expr, $dst:expr) => {
        $dst[0] = $v
    };
}

// Two independent dependency chains, scheduled round by round as in ParPar's
// md5_update_block_x2 (Public Domain/CC0). This reuses our round schedule and
// does not copy the GPL par2cmdline wrapper. Both states may start anywhere
// in their streams; neither is reset by this compression operation.
#[cfg(all(test, par2_md5_asm))]
macro_rules! pair_op {
    (splat, $k:expr) => {
        [$k as u32; 2]
    };
    (splat_i, $k:expr) => {
        [$k as u32; 2]
    };
    (add, $x:expr, $y:expr) => {
        [scalar_op!(add, $x[0], $y[0]), scalar_op!(add, $x[1], $y[1])]
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        [
            scalar_op!(rotl, $v[0], $s, $rs),
            scalar_op!(rotl, $v[1], $s, $rs),
        ]
    };
    ($op:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {
        [
            scalar_op!($op, $a[0], $b[0], $c[0], $d[0]),
            scalar_op!($op, $a[1], $b[1], $c[1], $d[1]),
        ]
    };
}

/// Advance two MD5 states over equally many whole blocks. Safe loads also
/// permit unaligned input, including different prefixes and slice resets.
#[cfg(all(test, par2_md5_asm))]
pub(crate) fn compress_pair(left: &mut [u32; 4], right: &mut [u32; 4], x: &[u8], y: &[u8]) {
    assert_eq!(x.len(), y.len());
    assert_eq!(x.len() % BLOCK, 0);
    let mut a = [left[0], right[0]];
    let mut b = [left[1], right[1]];
    let mut c = [left[2], right[2]];
    let mut d = [left[3], right[3]];
    for (x, y) in x
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .zip(y.as_chunks::<BLOCK>().0.iter())
    {
        let mut m = [[0u32; 2]; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = [
                u32::from_le_bytes(x[i * 4..i * 4 + 4].try_into().unwrap()),
                u32::from_le_bytes(y[i * 4..i * 4 + 4].try_into().unwrap()),
            ];
        }
        let (aa, bb, cc, dd) = (a, b, c, d);
        md5_block_rounds!(pair_op, a, b, c, d, m);
        a = pair_op!(add, a, aa);
        b = pair_op!(add, b, bb);
        c = pair_op!(add, c, cc);
        d = pair_op!(add, d, dd);
    }
    *left = [a[0], b[0], c[0], d[0]];
    *right = [a[1], b[1], c[1], d[1]];
}

/// Independent one-state textbook rounds for paired-assembly differentials.
#[cfg(all(test, par2_md5_asm))]
pub(crate) fn compress_scalar_state(state: &mut [u32; 4], data: &[u8]) {
    assert_eq!(data.len() % BLOCK, 0);
    let [mut a, mut b, mut c, mut d] = *state;
    for block in data.as_chunks::<BLOCK>().0.iter() {
        let m: [u32; 16] = std::array::from_fn(|i| {
            u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap())
        });
        let (aa, bb, cc, dd) = (a, b, c, d);
        md5_block_rounds!(scalar_op, a, b, c, d, m);
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    *state = [a, b, c, d];
}

macro_rules! scalar_load {
    ($ptrs:expr) => {{
        let mut words = [0u32; 16];
        let base = $ptrs[0];
        for (word, slot) in words.iter_mut().enumerate() {
            let mut bytes = [0u8; 4];
            std::ptr::copy_nonoverlapping(base.add(word * 4), bytes.as_mut_ptr(), 4);
            *slot = u32::from_le_bytes(bytes);
        }
        words
    }};
}

md5_multi_kernel!(md5_multi_scalar_kernel, u32, 1, scalar_op, scalar_load);

// ---------------------------------------------------------------------------
// aarch64 NEON primitives: 4 lanes in uint32x4_t (driven in pairs below)
// ---------------------------------------------------------------------------

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
macro_rules! neon_op {
    (add, $x:expr, $y:expr) => {
        std::arch::aarch64::vaddq_u32($x, $y)
    };
    (splat, $k:expr) => {
        std::arch::aarch64::vdupq_n_u32($k as u32)
    };
    (splat_i, $k:expr) => {
        std::arch::aarch64::vdupq_n_u32($k as u32)
    };
    // NEON has a real bit-select, so F and G are one instruction each and no
    // reassociation is worth doing. BSL selects on its first operand:
    // `vbslq_u32(m, x, y)` is `(m & x) | (~m & y)`. F is that with `m = b`;
    // G is the same function with the arguments rotated (`m = d`).
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::aarch64::vaddq_u32($a, std::arch::aarch64::vbslq_u32($b, $c, $d))
    };
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::aarch64::vaddq_u32($a, std::arch::aarch64::vbslq_u32($d, $b, $c))
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::aarch64::vaddq_u32(
            $a,
            std::arch::aarch64::veorq_u32(std::arch::aarch64::veorq_u32($c, $d), $b),
        )
    };
    // ORN gives `b | ~d` in one instruction, so I costs two. ParPar carries a
    // `-1`/BSL variant here but has it commented out as measuring worse than
    // ORN on NEON, so this follows their shipped choice.
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::aarch64::vaddq_u32(
            $a,
            std::arch::aarch64::veorq_u32($c, std::arch::aarch64::vornq_u32($b, $d)),
        )
    };
    // A 16-bit rotate of a 32-bit lane is a halfword reverse: one instruction
    // instead of two. MD5 uses s=16 four times per block.
    (rotl, $v:expr, 16, 16) => {
        std::arch::aarch64::vreinterpretq_u32_u16(std::arch::aarch64::vrev32q_u16(
            std::arch::aarch64::vreinterpretq_u16_u32($v),
        ))
    };
    // SHL then SRI (shift-right-and-insert) rotates in two instructions
    // instead of the three a shift/shift/or triple would need.
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        std::arch::aarch64::vsriq_n_u32::<$rs>(std::arch::aarch64::vshlq_n_u32::<$s>($v), $v)
    };
    (store, $v:expr, $dst:expr) => {
        std::arch::aarch64::vst1q_u32($dst.as_mut_ptr(), $v)
    };
}

/// Load one block from each of four lanes and transpose 4x4 word groups so
/// lane `l`'s word `w` lands in element `l` of `m[w]`.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
macro_rules! neon_load {
    ($ptrs:expr) => {{
        use std::arch::aarch64::*;
        let mut m = [vdupq_n_u32(0); 16];
        for group in 0..4 {
            let offset = group * 16;
            let r0 = vld1q_u32($ptrs[0].add(offset) as *const u32);
            let r1 = vld1q_u32($ptrs[1].add(offset) as *const u32);
            let r2 = vld1q_u32($ptrs[2].add(offset) as *const u32);
            let r3 = vld1q_u32($ptrs[3].add(offset) as *const u32);

            let t0 = vreinterpretq_u64_u32(vzip1q_u32(r0, r1));
            let t1 = vreinterpretq_u64_u32(vzip2q_u32(r0, r1));
            let t2 = vreinterpretq_u64_u32(vzip1q_u32(r2, r3));
            let t3 = vreinterpretq_u64_u32(vzip2q_u32(r2, r3));

            m[group * 4] = vreinterpretq_u32_u64(vzip1q_u64(t0, t2));
            m[group * 4 + 1] = vreinterpretq_u32_u64(vzip2q_u64(t0, t2));
            m[group * 4 + 2] = vreinterpretq_u32_u64(vzip1q_u64(t1, t3));
            m[group * 4 + 3] = vreinterpretq_u32_u64(vzip2q_u64(t1, t3));
        }
        m
    }};
}

// ---------------------------------------------------------------------------
// aarch64 scalar chains: up to four messages
// ---------------------------------------------------------------------------

/// Independent scalar chains, one message each, as arrays the compiler
/// schedules together on the integer pipes. `LANES` is the kernel's own
/// constant. A 4-lane vector set is one dependency chain whose every step
/// pays vector latency, so up to four messages run faster this way.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(
        target_arch = "arm",
        target_endian = "little",
        any(test, not(par2_md5_asm))
    )
))]
macro_rules! chains_op {
    (splat, $k:expr) => {
        [$k as u32; LANES]
    };
    (splat_i, $k:expr) => {
        [$k as u32; LANES]
    };
    (add, $x:expr, $y:expr) => {
        std::array::from_fn::<u32, LANES, _>(|i| scalar_op!(add, $x[i], $y[i]))
    };
    (rotl, $x:expr, $s:literal, $rs:literal) => {
        std::array::from_fn::<u32, LANES, _>(|i| scalar_op!(rotl, $x[i], $s, $rs))
    };
    (store, $v:expr, $dst:expr) => {
        $dst = $v
    };
    ($round:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::array::from_fn::<u32, LANES, _>(|i| scalar_op!($round, $a[i], $b[i], $c[i], $d[i]))
    };
}

#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(
        target_arch = "arm",
        target_endian = "little",
        any(test, not(par2_md5_asm))
    )
))]
macro_rules! chains_load {
    ($ptrs:expr) => {{
        let mut m = [[0u32; LANES]; 16];
        for (lane, ptr) in $ptrs.iter().enumerate() {
            for (word, slot) in m.iter_mut().enumerate() {
                slot[lane] =
                    u32::from_le(std::ptr::read_unaligned(ptr.add(word * 4) as *const u32));
            }
        }
        m
    }};
}

#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(
        target_arch = "arm",
        target_endian = "little",
        any(test, not(par2_md5_asm))
    )
))]
md5_multi_kernel!(md5_chains2, [u32; 2], 2, chains_op, chains_load);
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(
        target_arch = "arm",
        target_endian = "little",
        any(test, not(par2_md5_asm))
    )
))]
md5_multi_kernel!(md5_chains3, [u32; 3], 3, chains_op, chains_load);
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    all(
        target_arch = "arm",
        target_endian = "little",
        any(test, not(par2_md5_asm))
    )
))]
md5_multi_kernel!(md5_chains4, [u32; 4], 4, chains_op, chains_load);

// ---------------------------------------------------------------------------
// aarch64 vector kernels: two interleaved 4-lane sets, 8 messages
// ---------------------------------------------------------------------------

/// Two 4-lane NEON sets per step: two independent vector dependency chains
/// for the out-of-order core to overlap. One set alone leaves the vector
/// pipes waiting on its own latency.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
macro_rules! neonx_op {
    (splat, $k:expr) => {
        [std::arch::aarch64::vdupq_n_u32($k as u32); LANES / 4]
    };
    (splat_i, $k:expr) => {
        [std::arch::aarch64::vdupq_n_u32($k as u32); LANES / 4]
    };
    (add, $x:expr, $y:expr) => {{
        let (x, y) = ($x, $y);
        std::array::from_fn::<_, { LANES / 4 }, _>(|i| neon_op!(add, x[i], y[i]))
    }};
    // `$s` arrives as a forwarded fragment, which cannot match `neon_op`'s
    // literal 16 arm, so the halfword-reverse rotate is chosen here.
    (rotl, $x:expr, $s:literal, $rs:literal) => {{
        let x = $x;
        std::array::from_fn::<_, { LANES / 4 }, _>(|i| {
            if $s == 16 {
                neon_op!(rotl, x[i], 16, 16)
            } else {
                neon_op!(rotl, x[i], $s, $rs)
            }
        })
    }};
    (store, $v:expr, $dst:expr) => {
        for (set, v) in $v.iter().enumerate() {
            std::arch::aarch64::vst1q_u32($dst[set * 4..].as_mut_ptr(), *v)
        }
    };
    ($round:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {{
        let (a, b, c, d) = ($a, $b, $c, $d);
        std::array::from_fn::<_, { LANES / 4 }, _>(|i| neon_op!($round, a[i], b[i], c[i], d[i]))
    }};
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
macro_rules! neonx_load {
    ($ptrs:expr) => {{
        let ptrs = $ptrs;
        let sets: [[std::arch::aarch64::uint32x4_t; 16]; LANES / 4] =
            std::array::from_fn(|set| neon_load!(&ptrs[set * 4..set * 4 + 4]));
        std::array::from_fn::<_, 16, _>(|word| std::array::from_fn(|set| sets[set][word]))
    }};
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
md5_multi_kernel!(
    md5_neon_x2,
    [std::arch::aarch64::uint32x4_t; 2],
    8,
    neonx_op,
    neonx_load,
    "neon"
);

/// `neonx_op` with two SVE2/SHA3 replacements: `xar` (exclusive-or and
/// rotate right) against a zero register rotates in one instruction instead
/// of SHL plus SRI, and `eor3` makes H one instruction instead of two.
///
/// Only the low 128 bits of each register carry lanes. `xar` also rewrites
/// the bits above 128 on a wider SVE implementation, which no Rust value
/// occupies, so the kernel is correct at every vector length; it never asks
/// for more than four lanes per set. The `.req` aliases let the template name
/// the `z` register behind an allocated `v` register.
#[cfg(all(par2_md5_asm, target_arch = "aarch64", target_endian = "little"))]
macro_rules! sve2x_op {
    (rotl, $x:expr, $s:literal, $rs:literal) => {{
        let x = $x;
        std::array::from_fn::<_, { LANES / 4 }, _>(|i| {
            let mut v = x[i];
            // SAFETY: one register-only SVE2 instruction. The kernel is
            // compiled with `sve2` and selected only after runtime detection.
            std::arch::asm!(
                ".arch_extension sve2",
                ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
                "z_v\\n .req z\\n",
                ".endr",
                "xar z_{v:v}.s, z_{v:v}.s, z_{zero:v}.s, #{rs}",
                v = inout(vreg) v,
                zero = in(vreg) std::arch::aarch64::vdupq_n_u32(0),
                rs = const $rs,
                options(pure, nomem, nostack, preserves_flags),
            );
            v
        })
    }};
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {{
        let (a, b, c, d) = ($a, $b, $c, $d);
        std::array::from_fn::<_, { LANES / 4 }, _>(|i| {
            let h: std::arch::aarch64::uint32x4_t;
            // SAFETY: one register-only SHA3 instruction, compiled and
            // detected as for `xar`.
            std::arch::asm!(
                ".arch_extension sha3",
                "eor3 {h:v}.16b, {b:v}.16b, {c:v}.16b, {d:v}.16b",
                h = lateout(vreg) h,
                b = in(vreg) b[i],
                c = in(vreg) c[i],
                d = in(vreg) d[i],
                options(pure, nomem, nostack, preserves_flags),
            );
            std::arch::aarch64::vaddq_u32(a[i], h)
        })
    }};
    ($($t:tt)*) => {
        neonx_op!($($t)*)
    };
}

#[cfg(all(par2_md5_asm, target_arch = "aarch64", target_endian = "little"))]
md5_multi_kernel!(
    md5_sve2_x2,
    [std::arch::aarch64::uint32x4_t; 2],
    8,
    sve2x_op,
    neonx_load,
    "neon,sve2,sha3"
);

#[cfg(all(par2_md5_asm, target_arch = "aarch64", target_endian = "little"))]
fn sve2_available() -> bool {
    static SVE2: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SVE2.get_or_init(|| {
        std::arch::is_aarch64_feature_detected!("sve2")
            && std::arch::is_aarch64_feature_detected!("sha3")
    })
}

// ---------------------------------------------------------------------------
// ARMv7 NEON kernel: two interleaved 4-lane sets, 8 messages, in assembly
// ---------------------------------------------------------------------------

/// NEON on 32-bit ARM: `HWCAP_NEON` (bit 12) of `AT_HWCAP`, read once.
/// `RARPAR_ARM_NEON=0` pins the scalar kernels on a NEON core. Other systems
/// report nothing and keep the scalar kernels.
#[cfg(all(par2_md5_asm, target_arch = "arm"))]
fn arm_neon_available() -> bool {
    static NEON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *NEON.get_or_init(|| {
        if std::env::var_os("RARPAR_ARM_NEON").is_some_and(|v| v == "0") {
            return false;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: getauxval has no preconditions.
            (unsafe { libc::getauxval(libc::AT_HWCAP) } & (1 << 12)) != 0
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            false
        }
    })
}

/// The `md5_multi_kernel!` driver for the ARMv7 assembly: one call runs every
/// block that all lanes read in place before any lane can finish, then one
/// call per remaining block, with extraction as in the macro. Lanes past
/// `plans.len()` follow lane 0 through the in-place run and read the zero
/// block afterwards; they are never extracted.
///
/// # Safety
///
/// NEON must be present; `plans.len() <= 8`.
#[cfg(all(par2_md5_asm, target_arch = "arm"))]
unsafe fn md5_neon_x2_arm(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
    const LANES: usize = 8;
    debug_assert!(plans.len() <= LANES);
    debug_assert_eq!(plans.len(), out.len());
    if plans.is_empty() {
        return;
    }
    #[cfg(test)]
    record_kernel("md5_neon_x2_arm");

    let max_blocks = plans
        .iter()
        .map(|plan| plan.total_blocks)
        .max()
        .unwrap_or(0);
    let min_blocks = plans
        .iter()
        .map(|plan| plan.total_blocks)
        .min()
        .unwrap_or(0);
    let in_place_blocks = plans
        .iter()
        .map(|plan| plan.in_place_blocks())
        .min()
        .unwrap_or(0);

    // a, b, c, d for lanes 0..8, the layout the routine loads into q0-q7.
    let mut state = [
        [MD5_A0; LANES],
        [MD5_B0; LANES],
        [MD5_C0; LANES],
        [MD5_D0; LANES],
    ];
    for (lane, plan) in plans.iter().enumerate() {
        if let Some(init) = plan.init {
            for (word, value) in state.iter_mut().zip(init) {
                word[lane] = value;
            }
        }
    }

    let mut ptrs: [*const u8; LANES] = [ZERO_BLOCK.as_ptr(); LANES];
    // No lane finishes before block `min_blocks - 1`.
    let bulk = in_place_blocks.min(min_blocks.saturating_sub(1));
    if bulk > 0 {
        for (lane, slot) in ptrs.iter_mut().enumerate() {
            *slot = plans.get(lane).unwrap_or(&plans[0]).data.as_ptr();
        }
        // SAFETY: every lane (spares follow lane 0) holds `bulk` whole blocks
        // in place; `bulk` blocks of `data` fit in `usize`.
        unsafe { md5_neon_x2_arm_blocks(&mut state, &ptrs, bulk as usize, ARM_K.as_ptr()) };
        ptrs = [ZERO_BLOCK.as_ptr(); LANES];
    }
    for index in bulk..max_blocks {
        for (slot, plan) in ptrs.iter_mut().zip(plans) {
            *slot = plan.block_ptr(index);
        }
        // SAFETY: each pointer is one readable 64-byte block.
        unsafe { md5_neon_x2_arm_blocks(&mut state, &ptrs, 1, ARM_K.as_ptr()) };
        if index + 1 >= min_blocks {
            for (lane, plan) in plans.iter().enumerate() {
                if plan.total_blocks != index + 1 {
                    continue;
                }
                for (word, chunk) in state.iter().zip(out[lane].as_chunks_mut::<4>().0) {
                    chunk.copy_from_slice(&word[lane].to_le_bytes());
                }
            }
        }
    }
}

/// The round constants at a fixed address for the routine.
#[cfg(all(par2_md5_asm, target_arch = "arm"))]
static ARM_K: [u32; 64] = crate::md5_pair_asm::K;

/// One or two messages on the ARMv7 stream assembly: the paired routine while
/// both lanes have blocks, the single routine for the longer lane's rest.
#[cfg(all(par2_md5_asm, target_arch = "arm"))]
fn md5_pair_lanes_arm(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
    debug_assert!(plans.len() <= 2);
    debug_assert_eq!(plans.len(), out.len());
    #[cfg(test)]
    record_kernel("md5_pair_lanes_arm");

    fn block<'a>(plan: &'a LanePlan<'_>, index: u64) -> &'a [u8] {
        // SAFETY: `block_ptr` returns one readable 64-byte block that lives
        // as long as the plan.
        unsafe { std::slice::from_raw_parts(plan.block_ptr(index), BLOCK) }
    }
    fn rest(plan: &LanePlan<'_>, state: &mut [u32; 4], mut from: u64) {
        let in_place = plan.in_place_blocks();
        if from < in_place {
            let bytes = &plan.data[from as usize * BLOCK..in_place as usize * BLOCK];
            crate::md5_asm::blocks(state, bytes);
            from = in_place;
        }
        for index in from..plan.total_blocks {
            crate::md5_asm::blocks(state, block(plan, index));
        }
    }
    let start = |plan: &LanePlan<'_>| plan.init.unwrap_or([MD5_A0, MD5_B0, MD5_C0, MD5_D0]);

    let mut states = [[0u32; 4]; 2];
    match plans {
        [x] => {
            states[0] = start(x);
            rest(x, &mut states[0], 0);
        }
        [x, y] => {
            let (mut left, mut right) = (start(x), start(y));
            let common = x.in_place_blocks().min(y.in_place_blocks());
            let bytes = common as usize * BLOCK;
            crate::md5_pair_asm::compress_lanes(
                &mut left,
                &mut right,
                &x.data[..bytes],
                &y.data[..bytes],
            );
            let both = x.total_blocks.min(y.total_blocks);
            for index in common..both {
                crate::md5_pair_asm::compress_lanes(
                    &mut left,
                    &mut right,
                    block(x, index),
                    block(y, index),
                );
            }
            rest(x, &mut left, both);
            rest(y, &mut right, both);
            states = [left, right];
        }
        _ => return,
    }
    for (digest, state) in out.iter_mut().zip(states) {
        for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
    }
}

/// `r0` state (`[a; 8], [b; 8], [c; 8], [d; 8]`), `r1` the eight block
/// pointers, `r2` the block count (nonzero), `r3` the 64 constants. Each
/// pointer advances 64 bytes per block; element loads take any alignment.
#[cfg(all(par2_md5_asm, target_arch = "arm"))]
#[unsafe(naked)]
unsafe extern "C" fn md5_neon_x2_arm_blocks(
    _state: &mut [[u32; 8]; 4],
    _ptrs: &[*const u8; 8],
    _nblocks: usize,
    _k: *const u32,
) {
    core::arch::naked_asm!(include_str!("md5_neon_arm.inc"), arm_fpu_restore!())
}

/// The target's own `.fpu`, restored after a routine that selects NEON.
#[cfg(all(par2_md5_asm, target_arch = "arm", par2_arm_neon_target))]
macro_rules! arm_fpu_restore {
    () => {
        ".fpu neon"
    };
}
#[cfg(all(par2_md5_asm, target_arch = "arm", not(par2_arm_neon_target)))]
macro_rules! arm_fpu_restore {
    () => {
        ".fpu vfpv3-d16"
    };
}
#[cfg(all(par2_md5_asm, target_arch = "arm"))]
use arm_fpu_restore;

// ---------------------------------------------------------------------------
// x86 SSE2 kernel: 4 lanes in __m128i
// ---------------------------------------------------------------------------

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
macro_rules! sse2_op {
    (add, $x:expr, $y:expr) => {
        crate::md5_simd::x86_arch::_mm_add_epi32($x, $y)
    };
    (splat, $k:expr) => {
        crate::md5_simd::x86_arch::_mm_set1_epi32($k as u32 as i32)
    };
    (splat_i, $k:expr) => {
        crate::md5_simd::x86_arch::_mm_set1_epi32($k as u32 as i32)
    };
    // F as `((c ^ d) & b) ^ d`. Same three operations as the OR form, but
    // `c ^ d` does not involve `b`, so only two of them sit on the chain from
    // `b` instead of the OR form's `and`/`andnot` pair plus `or`.
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm_xor_si128(
                crate::md5_simd::x86_arch::_mm_and_si128(
                    crate::md5_simd::x86_arch::_mm_xor_si128($c, $d),
                    $b,
                ),
                $d,
            ),
        )
    };
    // G's two terms `(~d & c)` and `(d & b)` are disjoint, so the OR is an
    // ADD, which lets the accumulate be split: fold `~d & c` into `a` first
    // and add the `b`-dependent term last. Two operations from `b`.
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm_add_epi32(
            crate::md5_simd::x86_arch::_mm_add_epi32(
                $a,
                crate::md5_simd::x86_arch::_mm_andnot_si128($d, $c),
            ),
            crate::md5_simd::x86_arch::_mm_and_si128($d, $b),
        )
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm_xor_si128(
                crate::md5_simd::x86_arch::_mm_xor_si128($c, $d),
                $b,
            ),
        )
    };
    // `andnot(d, ones)` is `~d`; SSE2 has no ORN. The `~x = -x - 1` identity
    // the AVX2 arm uses is deliberately not applied here: without VEX's
    // three-operand encoding, its PANDN forces `b` to be copied, which
    // lengthens exactly the chain the rewrite is meant to shorten.
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm_xor_si128(
                $c,
                crate::md5_simd::x86_arch::_mm_or_si128(
                    $b,
                    crate::md5_simd::x86_arch::_mm_andnot_si128(
                        $d,
                        crate::md5_simd::x86_arch::_mm_set1_epi32(-1),
                    ),
                ),
            ),
        )
    };
    // Rotating a 32-bit lane by 16 is a halfword swap: two shuffles, no
    // shift/shift/or triple and no extra temporary.
    (rotl, $v:expr, 16, 16) => {
        crate::md5_simd::x86_arch::_mm_shufflehi_epi16::<0b10_11_00_01>(
            crate::md5_simd::x86_arch::_mm_shufflelo_epi16::<0b10_11_00_01>($v),
        )
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        crate::md5_simd::x86_arch::_mm_or_si128(
            crate::md5_simd::x86_arch::_mm_slli_epi32::<$s>($v),
            crate::md5_simd::x86_arch::_mm_srli_epi32::<$rs>($v),
        )
    };
    (store, $v:expr, $dst:expr) => {
        crate::md5_simd::x86_arch::_mm_storeu_si128($dst.as_mut_ptr().cast(), $v)
    };
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
macro_rules! sse2_load {
    ($ptrs:expr) => {{
        use crate::md5_simd::x86_arch::*;
        let mut m = [_mm_setzero_si128(); 16];
        for group in 0..4 {
            let offset = group * 16;
            let r0 = _mm_loadu_si128($ptrs[0].add(offset).cast());
            let r1 = _mm_loadu_si128($ptrs[1].add(offset).cast());
            let r2 = _mm_loadu_si128($ptrs[2].add(offset).cast());
            let r3 = _mm_loadu_si128($ptrs[3].add(offset).cast());

            let t0 = _mm_unpacklo_epi32(r0, r1);
            let t1 = _mm_unpackhi_epi32(r0, r1);
            let t2 = _mm_unpacklo_epi32(r2, r3);
            let t3 = _mm_unpackhi_epi32(r2, r3);

            m[group * 4] = _mm_unpacklo_epi64(t0, t2);
            m[group * 4 + 1] = _mm_unpackhi_epi64(t0, t2);
            m[group * 4 + 2] = _mm_unpacklo_epi64(t1, t3);
            m[group * 4 + 3] = _mm_unpackhi_epi64(t1, t3);
        }
        m
    }};
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
md5_multi_kernel!(
    md5_multi_sse2,
    crate::md5_simd::x86_arch::__m128i,
    4,
    sse2_op,
    sse2_load,
    "sse2"
);

// ---------------------------------------------------------------------------
// x86 AVX2 kernel: 8 lanes in __m256i
// ---------------------------------------------------------------------------

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
macro_rules! avx2_op {
    (add, $x:expr, $y:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32($x, $y)
    };
    (splat, $k:expr) => {
        crate::md5_simd::x86_arch::_mm256_set1_epi32($k as u32 as i32)
    };
    // The I rounds below compute `~(c ^ (~b & d))` as `-(c ^ (~b & d)) - 1`
    // and subtract instead of adding, so the `-1` is folded into the round
    // constant here and costs nothing at run time.
    (splat_i, $k:expr) => {
        crate::md5_simd::x86_arch::_mm256_set1_epi32(($k as u32).wrapping_sub(1) as i32)
    };
    // Same rewrites as the SSE2 arm; see there for why each form is chosen.
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_xor_si256(
                crate::md5_simd::x86_arch::_mm256_and_si256(
                    crate::md5_simd::x86_arch::_mm256_xor_si256($c, $d),
                    $b,
                ),
                $d,
            ),
        )
    };
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            crate::md5_simd::x86_arch::_mm256_add_epi32(
                $a,
                crate::md5_simd::x86_arch::_mm256_andnot_si256($d, $c),
            ),
            crate::md5_simd::x86_arch::_mm256_and_si256($d, $b),
        )
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_xor_si256(
                crate::md5_simd::x86_arch::_mm256_xor_si256($c, $d),
                $b,
            ),
        )
    };
    // `c ^ (b | ~d)` is `~(c ^ (~b & d))`, and `~x` is `-x - 1`. VEX's
    // three-operand encoding means the VPANDN needs no copy of `b`, so unlike
    // SSE2 this form is a straight win: it drops the all-ones register and one
    // operation, with the `-1` already folded into `splat_i`.
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_sub_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_xor_si256(
                $c,
                crate::md5_simd::x86_arch::_mm256_andnot_si256($b, $d),
            ),
        )
    };
    // A 16-bit rotate is a halfword swap, which VPSHUFB does in one
    // instruction (the control repeats across both 128-bit halves).
    (rotl, $v:expr, 16, 16) => {
        crate::md5_simd::x86_arch::_mm256_shuffle_epi8(
            $v,
            crate::md5_simd::x86_arch::_mm256_setr_epi8(
                2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10,
                11, 8, 9, 14, 15, 12, 13,
            ),
        )
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        crate::md5_simd::x86_arch::_mm256_or_si256(
            crate::md5_simd::x86_arch::_mm256_slli_epi32::<$s>($v),
            crate::md5_simd::x86_arch::_mm256_srli_epi32::<$rs>($v),
        )
    };
    (store, $v:expr, $dst:expr) => {
        crate::md5_simd::x86_arch::_mm256_storeu_si256($dst.as_mut_ptr().cast(), $v)
    };
}

/// Load one block from each of eight lanes and transpose two 8x8 word groups.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
macro_rules! avx2_load {
    ($ptrs:expr) => {{
        use crate::md5_simd::x86_arch::*;
        let mut m = [_mm256_setzero_si256(); 16];
        for group in 0..2 {
            let offset = group * 32;
            let r0 = _mm256_loadu_si256($ptrs[0].add(offset).cast());
            let r1 = _mm256_loadu_si256($ptrs[1].add(offset).cast());
            let r2 = _mm256_loadu_si256($ptrs[2].add(offset).cast());
            let r3 = _mm256_loadu_si256($ptrs[3].add(offset).cast());
            let r4 = _mm256_loadu_si256($ptrs[4].add(offset).cast());
            let r5 = _mm256_loadu_si256($ptrs[5].add(offset).cast());
            let r6 = _mm256_loadu_si256($ptrs[6].add(offset).cast());
            let r7 = _mm256_loadu_si256($ptrs[7].add(offset).cast());

            let t0 = _mm256_unpacklo_epi32(r0, r1);
            let t1 = _mm256_unpackhi_epi32(r0, r1);
            let t2 = _mm256_unpacklo_epi32(r2, r3);
            let t3 = _mm256_unpackhi_epi32(r2, r3);
            let t4 = _mm256_unpacklo_epi32(r4, r5);
            let t5 = _mm256_unpackhi_epi32(r4, r5);
            let t6 = _mm256_unpacklo_epi32(r6, r7);
            let t7 = _mm256_unpackhi_epi32(r6, r7);

            let s0 = _mm256_unpacklo_epi64(t0, t2);
            let s1 = _mm256_unpackhi_epi64(t0, t2);
            let s2 = _mm256_unpacklo_epi64(t1, t3);
            let s3 = _mm256_unpackhi_epi64(t1, t3);
            let s4 = _mm256_unpacklo_epi64(t4, t6);
            let s5 = _mm256_unpackhi_epi64(t4, t6);
            let s6 = _mm256_unpacklo_epi64(t5, t7);
            let s7 = _mm256_unpackhi_epi64(t5, t7);

            let base = group * 8;
            m[base] = _mm256_permute2x128_si256::<0x20>(s0, s4);
            m[base + 1] = _mm256_permute2x128_si256::<0x20>(s1, s5);
            m[base + 2] = _mm256_permute2x128_si256::<0x20>(s2, s6);
            m[base + 3] = _mm256_permute2x128_si256::<0x20>(s3, s7);
            m[base + 4] = _mm256_permute2x128_si256::<0x31>(s0, s4);
            m[base + 5] = _mm256_permute2x128_si256::<0x31>(s1, s5);
            m[base + 6] = _mm256_permute2x128_si256::<0x31>(s2, s6);
            m[base + 7] = _mm256_permute2x128_si256::<0x31>(s3, s7);
        }
        m
    }};
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
md5_multi_kernel!(
    md5_multi_avx2,
    crate::md5_simd::x86_arch::__m256i,
    8,
    avx2_op,
    avx2_load,
    "avx2"
);

// ---------------------------------------------------------------------------
// x86-64 AVX-512 kernels: 8 lanes in __m256i (VL) and 16 lanes in __m512i (F)
// ---------------------------------------------------------------------------
//
// AVX-512 gives each round function one `vpternlogd` and each rotate one
// `vprold`. With the `K + M` add issued first, the chain from `b` is then
// ternary-logic, accumulate, rotate, add: four operations per step against
// six for AVX2 (two-operation F, three-operation shift/shift/or rotate).
//
// `vpternlogd`'s immediate is the truth table of `f(x, y, z)` indexed by
// `x << 2 | y << 1 | z`, with `(x, y, z) = (b, c, d)` in every call below:
// F `b ? c : d` is 0xCA, G `d ? b : c` is 0xE4, H `b ^ c ^ d` is 0x96 and
// I `c ^ (b | ~d)` is 0x39.

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
macro_rules! avx512vl_op {
    (add, $x:expr, $y:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32($x, $y)
    };
    (splat, $k:expr) => {
        crate::md5_simd::x86_arch::_mm256_set1_epi32($k as u32 as i32)
    };
    (splat_i, $k:expr) => {
        crate::md5_simd::x86_arch::_mm256_set1_epi32($k as u32 as i32)
    };
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_ternarylogic_epi32::<0xCA>($b, $c, $d),
        )
    };
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_ternarylogic_epi32::<0xE4>($b, $c, $d),
        )
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_ternarylogic_epi32::<0x96>($b, $c, $d),
        )
    };
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm256_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm256_ternarylogic_epi32::<0x39>($b, $c, $d),
        )
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        crate::md5_simd::x86_arch::_mm256_rol_epi32::<$s>($v)
    };
    (store, $v:expr, $dst:expr) => {
        crate::md5_simd::x86_arch::_mm256_storeu_si256($dst.as_mut_ptr().cast(), $v)
    };
}

// The same 8x8 transposes as the AVX2 kernel: only the rounds change.
#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
md5_multi_kernel!(
    md5_multi_avx512vl,
    crate::md5_simd::x86_arch::__m256i,
    8,
    avx512vl_op,
    avx2_load,
    "avx2,avx512f,avx512vl"
);

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
macro_rules! avx512f_op {
    (add, $x:expr, $y:expr) => {
        crate::md5_simd::x86_arch::_mm512_add_epi32($x, $y)
    };
    (splat, $k:expr) => {
        crate::md5_simd::x86_arch::_mm512_set1_epi32($k as u32 as i32)
    };
    (splat_i, $k:expr) => {
        crate::md5_simd::x86_arch::_mm512_set1_epi32($k as u32 as i32)
    };
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm512_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm512_ternarylogic_epi32::<0xCA>($b, $c, $d),
        )
    };
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm512_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm512_ternarylogic_epi32::<0xE4>($b, $c, $d),
        )
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm512_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm512_ternarylogic_epi32::<0x96>($b, $c, $d),
        )
    };
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        crate::md5_simd::x86_arch::_mm512_add_epi32(
            $a,
            crate::md5_simd::x86_arch::_mm512_ternarylogic_epi32::<0x39>($b, $c, $d),
        )
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        crate::md5_simd::x86_arch::_mm512_rol_epi32::<$s>($v)
    };
    (store, $v:expr, $dst:expr) => {
        crate::md5_simd::x86_arch::_mm512_storeu_si512($dst.as_mut_ptr().cast(), $v)
    };
}

/// Load one whole block from each of sixteen lanes and transpose the 16x16
/// word matrix, so lane `l`'s word `w` lands in element `l` of `m[w]`.
///
/// Two unpack stages leave, for each group of four lanes and each word
/// residue `q`, a register whose 128-bit chunk `j` holds word `4j + q` of
/// those four lanes. What remains is a 4x4 transpose of 128-bit chunks across
/// the four lane groups, which two rounds of `vshufi32x4` finish.
#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
macro_rules! avx512f_load {
    ($ptrs:expr) => {{
        use crate::md5_simd::x86_arch::*;
        let mut m = [_mm512_setzero_si512(); 16];
        // `u[g][q]`: lanes `4g..4g + 4`, words `q`, `q + 4`, `q + 8`, `q + 12`.
        let mut u = [[_mm512_setzero_si512(); 4]; 4];
        for (group, lanes) in u.iter_mut().enumerate() {
            let at = group * 4;
            let r0 = _mm512_loadu_si512($ptrs[at].cast());
            let r1 = _mm512_loadu_si512($ptrs[at + 1].cast());
            let r2 = _mm512_loadu_si512($ptrs[at + 2].cast());
            let r3 = _mm512_loadu_si512($ptrs[at + 3].cast());

            let t0 = _mm512_unpacklo_epi32(r0, r1);
            let t1 = _mm512_unpackhi_epi32(r0, r1);
            let t2 = _mm512_unpacklo_epi32(r2, r3);
            let t3 = _mm512_unpackhi_epi32(r2, r3);

            lanes[0] = _mm512_unpacklo_epi64(t0, t2);
            lanes[1] = _mm512_unpackhi_epi64(t0, t2);
            lanes[2] = _mm512_unpacklo_epi64(t1, t3);
            lanes[3] = _mm512_unpackhi_epi64(t1, t3);
        }
        for q in 0..4 {
            // Chunks 0-1 and 2-3 of groups 0 and 1, then of groups 2 and 3.
            let v0 = _mm512_shuffle_i32x4::<0x44>(u[0][q], u[1][q]);
            let v1 = _mm512_shuffle_i32x4::<0xEE>(u[0][q], u[1][q]);
            let v2 = _mm512_shuffle_i32x4::<0x44>(u[2][q], u[3][q]);
            let v3 = _mm512_shuffle_i32x4::<0xEE>(u[2][q], u[3][q]);
            m[q] = _mm512_shuffle_i32x4::<0x88>(v0, v2);
            m[4 + q] = _mm512_shuffle_i32x4::<0xDD>(v0, v2);
            m[8 + q] = _mm512_shuffle_i32x4::<0x88>(v1, v3);
            m[12 + q] = _mm512_shuffle_i32x4::<0xDD>(v1, v3);
        }
        m
    }};
}

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
md5_multi_kernel!(
    md5_multi_avx512f,
    crate::md5_simd::x86_arch::__m512i,
    16,
    avx512f_op,
    avx512f_load,
    "avx2,avx512f,avx512vl"
);

// Thirty-two lanes as two independent 16-lane sets, each step issued for both
// sets back to back. One set's dependency chain leaves the vector ports idle
// between steps; the second set fills them (about 11.0 against 9.0 GB/s per
// core on Sapphire Rapids for thirty-two 1 MiB messages).
#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
macro_rules! avx512f2_op {
    (add, $x:expr, $y:expr) => {{
        let (x, y) = ($x, $y);
        [avx512f_op!(add, x[0], y[0]), avx512f_op!(add, x[1], y[1])]
    }};
    (splat, $k:expr) => {{
        let k = avx512f_op!(splat, $k);
        [k, k]
    }};
    (splat_i, $k:expr) => {{
        let k = avx512f_op!(splat_i, $k);
        [k, k]
    }};
    (rotl, $v:expr, $s:literal, $rs:literal) => {{
        let v = $v;
        [
            avx512f_op!(rotl, v[0], $s, $rs),
            avx512f_op!(rotl, v[1], $s, $rs),
        ]
    }};
    (store, $v:expr, $dst:expr) => {{
        let v = $v;
        crate::md5_simd::x86_arch::_mm512_storeu_si512($dst.as_mut_ptr().cast(), v[0]);
        crate::md5_simd::x86_arch::_mm512_storeu_si512($dst.as_mut_ptr().add(16).cast(), v[1]);
    }};
    ($round:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {{
        let (a, b, c, d) = ($a, $b, $c, $d);
        [
            avx512f_op!($round, a[0], b[0], c[0], d[0]),
            avx512f_op!($round, a[1], b[1], c[1], d[1]),
        ]
    }};
}

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
macro_rules! avx512f2_load {
    ($ptrs:expr) => {{
        let ptrs = $ptrs;
        let mut lo = [ZERO_BLOCK.as_ptr(); 16];
        let mut hi = [ZERO_BLOCK.as_ptr(); 16];
        lo.copy_from_slice(&ptrs[..16]);
        hi.copy_from_slice(&ptrs[16..]);
        let a = avx512f_load!(lo);
        let b = avx512f_load!(hi);
        let mut m = [[crate::md5_simd::x86_arch::_mm512_setzero_si512(); 2]; 16];
        for w in 0..16 {
            m[w] = [a[w], b[w]];
        }
        m
    }};
}

#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
md5_multi_kernel!(
    md5_multi_avx512f2,
    [crate::md5_simd::x86_arch::__m512i; 2],
    32,
    avx512f2_op,
    avx512f2_load,
    "avx2,avx512f,avx512vl"
);

/// One import path for both x86 widths so the kernel macros do not need to
/// repeat the `x86` / `x86_64` split at every intrinsic.
#[cfg(all(target_arch = "x86", target_endian = "little"))]
pub(crate) use std::arch::x86 as x86_arch;
#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
pub(crate) use std::arch::x86_64 as x86_arch;

// ---------------------------------------------------------------------------
// wasm32 simd128 kernel: 4 lanes in v128
// ---------------------------------------------------------------------------
//
// wasm has no runtime feature detection, so this arm is selected at compile
// time by `target_feature = "simd128"` exactly as the GF(2^16) kernels are.
// The portable wasm build keeps the scalar kernel.

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
macro_rules! simd128_op {
    (add, $x:expr, $y:expr) => {
        std::arch::wasm32::u32x4_add($x, $y)
    };
    (splat, $k:expr) => {
        std::arch::wasm32::u32x4_splat($k as u32)
    };
    (splat_i, $k:expr) => {
        std::arch::wasm32::u32x4_splat($k as u32)
    };
    // simd128 has a bit-select, so F and G cost one operation each, as on
    // NEON. `v128_bitselect(x, y, m)` is `(m & x) | (~m & y)`.
    (acc_f, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::wasm32::u32x4_add($a, std::arch::wasm32::v128_bitselect($c, $d, $b))
    };
    (acc_g, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::wasm32::u32x4_add($a, std::arch::wasm32::v128_bitselect($b, $c, $d))
    };
    (acc_h, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::wasm32::u32x4_add(
            $a,
            std::arch::wasm32::v128_xor(std::arch::wasm32::v128_xor($c, $d), $b),
        )
    };
    (acc_i, $a:expr, $b:expr, $c:expr, $d:expr) => {
        std::arch::wasm32::u32x4_add(
            $a,
            std::arch::wasm32::v128_xor(
                $c,
                std::arch::wasm32::v128_or($b, std::arch::wasm32::v128_not($d)),
            ),
        )
    };
    (rotl, $v:expr, $s:literal, $rs:literal) => {
        std::arch::wasm32::v128_or(
            std::arch::wasm32::u32x4_shl($v, $s),
            std::arch::wasm32::u32x4_shr($v, $rs),
        )
    };
    (store, $v:expr, $dst:expr) => {
        std::arch::wasm32::v128_store($dst.as_mut_ptr().cast(), $v)
    };
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
macro_rules! simd128_load {
    ($ptrs:expr) => {{
        use std::arch::wasm32::*;
        let mut m = [u32x4_splat(0); 16];
        for group in 0..4 {
            let offset = group * 16;
            let r0 = v128_load($ptrs[0].add(offset).cast());
            let r1 = v128_load($ptrs[1].add(offset).cast());
            let r2 = v128_load($ptrs[2].add(offset).cast());
            let r3 = v128_load($ptrs[3].add(offset).cast());

            let t0 = u32x4_shuffle::<0, 4, 1, 5>(r0, r1);
            let t1 = u32x4_shuffle::<2, 6, 3, 7>(r0, r1);
            let t2 = u32x4_shuffle::<0, 4, 1, 5>(r2, r3);
            let t3 = u32x4_shuffle::<2, 6, 3, 7>(r2, r3);

            m[group * 4] = u32x4_shuffle::<0, 1, 4, 5>(t0, t2);
            m[group * 4 + 1] = u32x4_shuffle::<2, 3, 6, 7>(t0, t2);
            m[group * 4 + 2] = u32x4_shuffle::<0, 1, 4, 5>(t1, t3);
            m[group * 4 + 3] = u32x4_shuffle::<2, 3, 6, 7>(t1, t3);
        }
        m
    }};
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
md5_multi_kernel!(
    md5_multi_simd128,
    std::arch::wasm32::v128,
    4,
    simd128_op,
    simd128_load,
    "simd128"
);

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// How many independent messages the active kernel hashes per pass.
///
/// Callers should size their batches by this so a wider host is used fully.
/// Detection is per-ISA only and is cached after the first call.
pub fn max_lanes() -> usize {
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_endian = "little"
    ))]
    {
        return x86_kernel().lanes();
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // NEON is part of the aarch64 baseline: two 4-lane sets per pass.
        return 8;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    {
        // Two 4-lane NEON sets where the assembly is built and NEON is
        // reported; four scalar chains otherwise.
        #[cfg(par2_md5_asm)]
        if arm_neon_available() {
            return 8;
        }
        return 4;
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        return 4;
    }

    #[allow(unreachable_code)]
    1
}

/// The widest x86 kernel dispatch drives; narrower batches may still take a
/// narrower kernel (see [`md5_batch`]).
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X86Kernel {
    /// AVX-512F + VL: the 32-lane kernel (two interleaved zmm sets) for
    /// batches over sixteen, the 16-lane zmm kernel for eight to sixteen and
    /// the 8-lane ymm kernel below that. All use `vpternlogd` rounds and
    /// `vprold` rotates.
    #[cfg(target_arch = "x86_64")]
    Avx512,
    Avx2,
    Sse2,
    Scalar,
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
impl X86Kernel {
    fn lanes(self) -> usize {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::Avx512 => 32,
            Self::Avx2 => 8,
            Self::Sse2 => 4,
            Self::Scalar => 1,
        }
    }
}

/// Whether the AVX-512 kernels' instruction sets are all present. Both
/// kernels require the full set, so the 8-lane one is always available to
/// a host that runs the 16-lane one.
#[cfg(all(target_arch = "x86_64", target_endian = "little"))]
fn avx512_available() -> bool {
    static AVX512: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVX512.get_or_init(|| {
        std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512vl")
    })
}

/// The x86 kernel selection, cached: the widest instruction set present.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_endian = "little"
))]
fn x86_kernel() -> X86Kernel {
    static SELECTED: std::sync::OnceLock<X86Kernel> = std::sync::OnceLock::new();
    *SELECTED.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        if avx512_available() {
            return X86Kernel::Avx512;
        }
        if std::is_x86_feature_detected!("avx2") {
            X86Kernel::Avx2
        } else if cfg!(target_arch = "x86_64") || std::is_x86_feature_detected!("sse2") {
            X86Kernel::Sse2
        } else {
            X86Kernel::Scalar
        }
    })
}

/// Hash one batch of at most [`max_lanes`] messages.
fn md5_batch(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_endian = "little"
    ))]
    {
        let kernel = x86_kernel();
        let width = kernel.lanes();
        if plans.len() > width {
            // Wider batch than the selected kernel takes: split it.
            let (head_plans, tail_plans) = plans.split_at(width);
            let (head_out, tail_out) = out.split_at_mut(width);
            md5_batch(head_plans, head_out);
            md5_batch(tail_plans, tail_out);
            return;
        }
        match kernel {
            // Past sixteen lanes, one pass of the two-set kernel costs less
            // than a 16-lane pass plus a pass for the rest.
            #[cfg(target_arch = "x86_64")]
            X86Kernel::Avx512 if plans.len() > 16 => {
                // SAFETY: selection established AVX2, AVX-512F and AVX-512VL;
                // `plans.len() <= 32`.
                unsafe { md5_multi_avx512f2(plans, out) };
            }
            #[cfg(target_arch = "x86_64")]
            X86Kernel::Avx512 if plans.len() >= 8 => {
                // SAFETY: selection established AVX2, AVX-512F and AVX-512VL;
                // `plans.len() <= 16`.
                unsafe { md5_multi_avx512f(plans, out) };
            }
            // Below eight lanes the 8-lane kernel is faster than the 16-lane
            // one and, at four lanes, than the SSE2 kernel.
            #[cfg(target_arch = "x86_64")]
            X86Kernel::Avx512 => {
                // SAFETY: selection established AVX2, AVX-512F and AVX-512VL;
                // `plans.len() < 8`.
                unsafe { md5_multi_avx512vl(plans, out) };
            }
            X86Kernel::Avx2 if plans.len() > 4 => {
                // SAFETY: selection established AVX2; `plans.len() <= 8`.
                unsafe { md5_multi_avx2(plans, out) };
            }
            X86Kernel::Avx2 | X86Kernel::Sse2 => {
                // SAFETY: SSE2 is implied by AVX2 and otherwise detected;
                // `plans.len() <= 4`.
                unsafe { md5_multi_sse2(plans, out) };
            }
            X86Kernel::Scalar => md5_batch_scalar(plans, out),
        }
        return;
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // A single 4-lane vector set is slower than independent scalar chains
        // for up to four messages; two interleaved sets win from five on. With
        // the native MD5 backend, batches of one and two never get here (see
        // `short_batch`).
        match plans.len() {
            // SAFETY: the chain kernels use only baseline instructions; each
            // call passes at most its lane count.
            1 | 2 => unsafe { md5_chains2(plans, out) },
            // SAFETY: as above.
            3 => unsafe { md5_chains3(plans, out) },
            // SAFETY: as above.
            4 => unsafe { md5_chains4(plans, out) },
            // SAFETY: SVE2 and SHA3 were detected at run time; `plans.len()
            // <= 8`.
            #[cfg(par2_md5_asm)]
            _ if sve2_available() => unsafe { md5_sve2_x2(plans, out) },
            // SAFETY: NEON is part of the aarch64 baseline; `plans.len() <= 8`.
            _ => unsafe { md5_neon_x2(plans, out) },
        }
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little", par2_md5_asm))]
    {
        // By thread CPU time on ARMv7, the paired stream assembly beats the
        // scalar chains at every width and the NEON kernel up to six lanes;
        // the NEON kernel wins at seven and eight.
        if plans.len() >= 7 && arm_neon_available() {
            // SAFETY: NEON was detected at run time; `plans.len() <= 8`.
            unsafe { md5_neon_x2_arm(plans, out) };
        } else {
            for (plans, out) in plans.chunks(2).zip(out.chunks_mut(2)) {
                md5_pair_lanes_arm(plans, out);
            }
        }
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little", not(par2_md5_asm)))]
    {
        match plans.len() {
            // SAFETY: the chain kernels use only baseline instructions; each
            // call passes at most its lane count.
            0..=2 => unsafe { md5_chains2(plans, out) },
            // SAFETY: as above.
            3 => unsafe { md5_chains3(plans, out) },
            // SAFETY: as above.
            4 => unsafe { md5_chains4(plans, out) },
            _ => {
                let (head_plans, tail_plans) = plans.split_at(4);
                let (head_out, tail_out) = out.split_at_mut(4);
                md5_batch(head_plans, head_out);
                md5_batch(tail_plans, tail_out);
            }
        }
        return;
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        unsafe { md5_multi_simd128(plans, out) };
        return;
    }

    #[allow(unreachable_code)]
    md5_batch_scalar(plans, out);
}

/// One message per pass through the shared round schedule.
#[cfg_attr(
    any(
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_endian = "little"
        ),
        all(target_arch = "aarch64", target_endian = "little"),
        all(target_arch = "arm", target_endian = "little"),
        all(target_arch = "wasm32", target_feature = "simd128"),
    ),
    allow(dead_code)
)]
fn md5_batch_scalar(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
    for (plan, digest) in plans.iter().zip(out.iter_mut()) {
        unsafe {
            md5_multi_scalar_kernel(std::slice::from_ref(plan), std::slice::from_mut(digest));
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Compute the MD5 of every input, hashing [`max_lanes`] of them at a time.
///
/// Each input is an independent message. When `pad_to` is `Some(n)`, every
/// input shorter than `n` is logically zero-extended to `n` bytes before
/// finalizing — PAR2's short-final-slice rule — without materializing the
/// padding. Inputs may have different lengths.
///
/// Returns one digest per input, in order.
pub fn md5_multi(inputs: &[&[u8]], pad_to: Option<u64>) -> Vec<[u8; 16]> {
    let mut out = vec![[0u8; 16]; inputs.len()];
    md5_multi_into(inputs, pad_to, &mut out);
    out
}

/// [`md5_multi`] writing into a caller-owned slice, for hot loops that would
/// otherwise allocate a `Vec` per batch.
///
/// # Panics
///
/// Panics when `out` is not exactly as long as `inputs`.
pub fn md5_multi_into(inputs: &[&[u8]], pad_to: Option<u64>, out: &mut [[u8; 16]]) {
    assert_eq!(
        inputs.len(),
        out.len(),
        "md5_multi_into requires one output slot per input"
    );
    if inputs.is_empty() {
        return;
    }

    let lanes = max_lanes();
    let mut plans: Vec<LanePlan<'_>> = Vec::with_capacity(lanes.min(inputs.len()));
    for (chunk, digests) in inputs.chunks(lanes).zip(out.chunks_mut(lanes)) {
        #[cfg(all(
            par2_md5_asm,
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ))]
        if short_batch(chunk, pad_to, digests) {
            continue;
        }
        plans.clear();
        plans.extend(chunk.iter().map(|input| LanePlan::new(input, pad_to)));
        md5_batch(&plans, digests);
    }
}

/// [`md5_multi`] over messages too long to hold at once, fed a piece at a
/// time with every message advancing together.
///
/// A caller holding `n` messages of `L` bytes needs `n * L` bytes resident
/// for one [`md5_multi`] call. Feeding equal pieces instead bounds that by
/// `n` times the piece size while keeping every lane of the kernel busy, so
/// a memory budget no longer forces a large message onto a narrow batch.
/// Each lane's chaining value is carried between calls; the digests equal
/// [`md5_multi`]'s over the concatenated pieces.
pub(crate) struct Md5MultiStream {
    chains: Chains,
    /// Bytes fed to every message so far, a whole number of blocks.
    fed: u64,
}

enum Chains {
    /// One or two messages ride the stream assembly, as in [`md5_multi`].
    #[cfg(all(
        par2_md5_asm,
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ))]
    Short(Vec<crate::checksum::Md5State>),
    /// Chaining values in digest byte order, one per message.
    Lanes(Vec<[u8; 16]>),
}

impl Md5MultiStream {
    /// A stream of `messages` independent messages, none fed yet.
    pub(crate) fn new(messages: usize) -> Self {
        #[cfg(all(
            par2_md5_asm,
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ))]
        if (1..=2).contains(&messages) {
            return Self {
                chains: Chains::Short(
                    (0..messages)
                        .map(|_| crate::checksum::Md5State::new())
                        .collect(),
                ),
                fed: 0,
            };
        }
        Self {
            chains: Chains::Lanes(vec![[0u8; 16]; messages]),
            fed: 0,
        }
    }

    /// Feed the next piece of every message, `pieces[i]` to message `i`.
    ///
    /// # Panics
    ///
    /// Panics unless there is one piece per message and every piece has the
    /// same non-zero length, a multiple of 64 bytes.
    pub(crate) fn update(&mut self, pieces: &[&[u8]]) {
        let len = pieces.first().map_or(0, |piece| piece.len());
        assert!(
            len > 0 && len.is_multiple_of(BLOCK) && pieces.iter().all(|p| p.len() == len),
            "every piece is the same whole number of blocks"
        );
        match &mut self.chains {
            #[cfg(all(
                par2_md5_asm,
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ))]
            Chains::Short(states) => {
                assert_eq!(states.len(), pieces.len(), "one piece per message");
                match states.as_mut_slice() {
                    [one] => one.update(pieces[0]),
                    [left, right] => left.update_two(right, pieces[0], pieces[1]),
                    _ => unreachable!("short chains hold one or two messages"),
                }
            }
            Chains::Lanes(states) => {
                assert_eq!(states.len(), pieces.len(), "one piece per message");
                let resumed = self.fed > 0;
                let lanes = max_lanes();
                let mut plans: Vec<LanePlan<'_>> = Vec::with_capacity(lanes.min(pieces.len()));
                for (chunk, states) in pieces.chunks(lanes).zip(states.chunks_mut(lanes)) {
                    plans.clear();
                    plans.extend(chunk.iter().zip(states.iter()).map(|(piece, state)| {
                        LanePlan::piece(piece, resumed.then(|| chaining_words(state)))
                    }));
                    md5_batch(&plans, states);
                }
            }
        }
        self.fed += len as u64;
    }

    /// Feed the last piece of every message and write the digests to `out`.
    ///
    /// Last pieces may have any length, and may differ. When `pad_to` is
    /// `Some(n)`, a message shorter than `n` bytes in total is zero-extended
    /// to `n` before finalizing, as in [`md5_multi`].
    ///
    /// # Panics
    ///
    /// Panics unless there is one last piece and one output slot per message.
    pub(crate) fn finish(self, last: &[&[u8]], pad_to: Option<u64>, out: &mut [[u8; 16]]) {
        assert_eq!(last.len(), out.len(), "one output slot per message");
        let fed = self.fed;
        match self.chains {
            #[cfg(all(
                par2_md5_asm,
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "arm"
                )
            ))]
            Chains::Short(mut states) => {
                assert_eq!(states.len(), last.len(), "one last piece per message");
                if let ([left, right], [x, y]) = (states.as_mut_slice(), last)
                    && x.len() == y.len()
                {
                    left.update_two(right, x, y);
                } else {
                    for (state, piece) in states.iter_mut().zip(last) {
                        state.update(piece);
                    }
                }
                for ((mut state, piece), digest) in states.into_iter().zip(last).zip(out) {
                    let total = fed + piece.len() as u64;
                    let mut zeros = pad_to.map_or(0, |pad| pad.saturating_sub(total));
                    while zeros > 0 {
                        let take = zeros.min(ZERO_PAD.len() as u64) as usize;
                        state.update(&ZERO_PAD[..take]);
                        zeros -= take as u64;
                    }
                    *digest = state.finalize();
                }
            }
            Chains::Lanes(states) => {
                assert_eq!(states.len(), last.len(), "one last piece per message");
                let lanes = max_lanes();
                let mut plans: Vec<LanePlan<'_>> = Vec::with_capacity(lanes.min(last.len()));
                for ((chunk, states), digests) in last
                    .chunks(lanes)
                    .zip(states.chunks(lanes))
                    .zip(out.chunks_mut(lanes))
                {
                    plans.clear();
                    plans.extend(chunk.iter().zip(states).map(|(piece, state)| {
                        let init = (fed > 0).then(|| chaining_words(state));
                        LanePlan::last_piece(piece, init, fed, pad_to)
                    }));
                    md5_batch(&plans, digests);
                }
            }
        }
    }
}

/// One step of an independent MD5 message on the lane kernels.
///
/// `chain` holds the chaining value after `fed` bytes (ignored while `fed`
/// is 0). A middle step feeds `piece`, a non-zero whole number of blocks, and
/// leaves the new chaining value in `chain`. A last step feeds `piece` of any
/// length, zero-extends the whole message to `pad_to` when that is longer,
/// and leaves the digest in `chain`.
pub(crate) struct Md5LaneStep<'a> {
    pub(crate) piece: &'a [u8],
    pub(crate) fed: u64,
    pub(crate) last: bool,
}

/// Advance each message in `steps` by its piece, [`max_lanes`] messages to
/// a kernel pass. Unlike [`Md5MultiStream`] the messages need not advance
/// together: each carries its own position, and pieces may differ in length.
pub(crate) fn md5_lane_steps(
    steps: &[Md5LaneStep<'_>],
    chains: &mut [[u8; 16]],
    pad_to: Option<u64>,
) {
    assert_eq!(steps.len(), chains.len(), "one chain per step");
    let lanes = max_lanes();
    let mut plans: Vec<LanePlan<'_>> = Vec::with_capacity(lanes.min(steps.len()));
    for (steps, chains) in steps.chunks(lanes).zip(chains.chunks_mut(lanes)) {
        plans.clear();
        plans.extend(steps.iter().zip(chains.iter()).map(|(step, chain)| {
            let init = (step.fed > 0).then(|| chaining_words(chain));
            if step.last {
                LanePlan::last_piece(step.piece, init, step.fed, pad_to)
            } else {
                assert!(
                    !step.piece.is_empty() && step.piece.len().is_multiple_of(BLOCK),
                    "a middle piece is a whole number of blocks"
                );
                LanePlan::piece(step.piece, init)
            }
        }));
        md5_batch(&plans, chains);
    }
}

/// A chaining value stored in digest byte order, as the kernel's `a..d`.
fn chaining_words(state: &[u8; 16]) -> [u32; 4] {
    std::array::from_fn(|word| {
        u32::from_le_bytes([
            state[word * 4],
            state[word * 4 + 1],
            state[word * 4 + 2],
            state[word * 4 + 3],
        ])
    })
}

/// Zeros fed to the stream routines for PAR2 padding, a segment at a time.
#[cfg(all(
    par2_md5_asm,
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm"
    )
))]
static ZERO_PAD: [u8; 64 * 1024] = [0u8; 64 * 1024];

/// One or two messages on the stream assembly instead of a lane kernel.
///
/// A lane kernel's block costs the same however few lanes are live, so a
/// batch of one runs faster on the single-stream routine and a batch of two
/// on the paired one; from three messages on, the lane kernels (on AArch64,
/// the scalar chain kernels) win. The same holds on x86-64, 32-bit x86 and
/// AArch64.
/// Returns `false`, untouched, for any other batch size.
#[cfg(all(
    par2_md5_asm,
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm"
    )
))]
fn short_batch(inputs: &[&[u8]], pad_to: Option<u64>, out: &mut [[u8; 16]]) -> bool {
    use crate::checksum::Md5State;

    let padded = |data: &[u8]| pad_to.map_or(data.len() as u64, |n| n.max(data.len() as u64));
    // The message bytes from `at` on, or a run of padding zeros once the data
    // is spent. Never empty while `at < len`.
    fn segment(data: &[u8], len: u64, at: u64) -> &[u8] {
        match usize::try_from(at) {
            Ok(at) if at < data.len() => &data[at..],
            _ => &ZERO_PAD[..(len - at).min(ZERO_PAD.len() as u64) as usize],
        }
    }
    fn finish(state: &mut Md5State, data: &[u8], len: u64, mut at: u64) {
        while at < len {
            let bytes = segment(data, len, at);
            state.update(bytes);
            at += bytes.len() as u64;
        }
    }

    match inputs {
        [x] => {
            let mut state = Md5State::new();
            finish(&mut state, x, padded(x), 0);
            out[0] = state.finalize();
        }
        [x, y] => {
            let (x_len, y_len) = (padded(x), padded(y));
            let (mut left, mut right) = (Md5State::new(), Md5State::new());
            // Both streams advance by the same count, so they stay at the same
            // block offset and `update_two` keeps them on the paired routine.
            let mut at = 0u64;
            while at < x_len.min(y_len) {
                let (a, b) = (segment(x, x_len, at), segment(y, y_len, at));
                let step = a.len().min(b.len());
                left.update_two(&mut right, &a[..step], &b[..step]);
                at += step as u64;
            }
            finish(&mut left, x, x_len, at);
            finish(&mut right, y, y_len, at);
            out[0] = left.finalize();
            out[1] = right.finalize();
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
std::thread_local! {
    static KERNEL_RUNS: std::cell::RefCell<Vec<(&'static str, usize)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Count one kernel call on this thread, so tests can show which kernel ran.
#[cfg(test)]
fn record_kernel(name: &'static str) {
    KERNEL_RUNS.with(|runs| {
        let mut runs = runs.borrow_mut();
        match runs.iter_mut().find(|(kernel, _)| *kernel == name) {
            Some((_, count)) => *count += 1,
            None => runs.push((name, 1)),
        }
    });
}

#[cfg(test)]
fn kernel_runs(name: &str) -> usize {
    KERNEL_RUNS.with(|runs| {
        runs.borrow()
            .iter()
            .find(|(kernel, _)| *kernel == name)
            .map_or(0, |(_, count)| *count)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_md5(data: &[u8]) -> [u8; 16] {
        Md5::digest(data).into()
    }

    fn reference_md5_padded(data: &[u8], pad_to: u64) -> [u8; 16] {
        let mut padded = data.to_vec();
        if (padded.len() as u64) < pad_to {
            padded.resize(pad_to as usize, 0);
        }
        Md5::digest(&padded).into()
    }

    /// Force the scalar kernel regardless of host ISA, so its arithmetic is
    /// checked on every platform rather than only on the fallback ones.
    fn scalar_md5_multi(inputs: &[&[u8]], pad_to: Option<u64>) -> Vec<[u8; 16]> {
        let plans: Vec<LanePlan<'_>> = inputs
            .iter()
            .map(|input| LanePlan::new(input, pad_to))
            .collect();
        let mut out = vec![[0u8; 16]; inputs.len()];
        md5_batch_scalar(&plans, &mut out);
        out
    }

    struct Xorshift(u64);

    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| self.next() as u8).collect()
        }
    }

    #[test]
    fn max_lanes_is_a_supported_width() {
        assert!(matches!(max_lanes(), 1 | 4 | 8 | 32));
    }

    #[test]
    fn single_input_matches_reference() {
        let data = b"hello world";
        let result = md5_multi(&[data], None);
        assert_eq!(result[0], reference_md5(data));
    }

    #[test]
    fn empty_input() {
        let data: &[u8] = b"";
        let result = md5_multi(&[data], None);
        assert_eq!(result[0], reference_md5(data));
    }

    /// The exhaustive length sweep: every length from empty through more than
    /// three blocks, which covers every offset mod 64 and both padding shapes
    /// (terminator with room for the length, and terminator spilling into an
    /// extra block).
    #[test]
    fn every_length_through_three_blocks_matches_reference() {
        let mut rng = Xorshift(0x0BAD_F00D_DEAD_BEEF);
        let data = rng.bytes(256);
        for len in 0..=224usize {
            let input = &data[..len];
            let dispatched = md5_multi(&[input], None);
            let scalar = scalar_md5_multi(&[input], None);
            let expected = reference_md5(input);
            assert_eq!(dispatched[0], expected, "dispatched mismatch at len={len}");
            assert_eq!(scalar[0], expected, "scalar mismatch at len={len}");
        }
    }

    /// The same sweep under PAR2 padding: a short message zero-extended to a
    /// fixed slice size must equal hashing the materialized zero-padded copy.
    #[test]
    fn every_length_with_padding_matches_reference() {
        let mut rng = Xorshift(0xFEED_FACE_C0FF_EE01);
        let data = rng.bytes(200);
        for pad_to in [1u64, 55, 56, 63, 64, 65, 119, 120, 128, 200, 257] {
            for len in 0..=(pad_to as usize).min(data.len()) {
                let input = &data[..len];
                let dispatched = md5_multi(&[input], Some(pad_to));
                let scalar = scalar_md5_multi(&[input], Some(pad_to));
                let expected = reference_md5_padded(input, pad_to);
                assert_eq!(
                    dispatched[0], expected,
                    "dispatched mismatch at len={len} pad_to={pad_to}"
                );
                assert_eq!(
                    scalar[0], expected,
                    "scalar mismatch at len={len} pad_to={pad_to}"
                );
            }
        }
    }

    /// Lane-count x message-length matrix with every batch size from one lane
    /// up past the widest kernel, so partially filled vectors and multi-batch
    /// chunking are both exercised.
    #[test]
    fn lane_count_by_length_matrix() {
        let mut rng = Xorshift(0x1234_5678_9ABC_DEF0);
        for count in 1..=17usize {
            for len in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1000] {
                let inputs: Vec<Vec<u8>> = (0..count).map(|_| rng.bytes(len)).collect();
                let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
                let results = md5_multi(&refs, None);
                assert_eq!(results.len(), count);
                for (lane, input) in inputs.iter().enumerate() {
                    assert_eq!(
                        results[lane],
                        reference_md5(input),
                        "mismatch at count={count} len={len} lane={lane}"
                    );
                }
            }
        }
    }

    /// The hard case: messages of *different* lengths batched together, so
    /// lanes retire at different block indices and the per-lane freeze path
    /// runs. Includes ragged batches that straddle the widest kernel.
    #[test]
    fn ragged_batches_match_reference() {
        let mut rng = Xorshift(0xC0DE_1234_5678_9ABC);
        for count in 1..=16usize {
            for round in 0..8usize {
                let inputs: Vec<Vec<u8>> = (0..count)
                    .map(|lane| {
                        let len = (rng.next() as usize % 600) + lane + round;
                        rng.bytes(len)
                    })
                    .collect();
                let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
                let results = md5_multi(&refs, None);
                let scalar = scalar_md5_multi(&refs, None);
                for (lane, input) in inputs.iter().enumerate() {
                    let expected = reference_md5(input);
                    assert_eq!(
                        results[lane],
                        expected,
                        "dispatched ragged mismatch count={count} round={round} lane={lane} len={}",
                        input.len()
                    );
                    assert_eq!(
                        scalar[lane], expected,
                        "scalar ragged mismatch count={count} round={round} lane={lane}"
                    );
                }
            }
        }
    }

    /// Ragged *and* padded: the PAR2 shape where a file's final slice is short
    /// but every slice pads to the same size, mixed with genuinely ragged
    /// batches that cannot be uniformized.
    #[test]
    fn ragged_batches_with_padding_match_reference() {
        let mut rng = Xorshift(0xABCD_0123_4567_89EF);
        let pad_to = 512u64;
        for count in 1..=16usize {
            let inputs: Vec<Vec<u8>> = (0..count)
                .map(|lane| {
                    let len = if lane % 3 == 0 {
                        rng.next() as usize % 512
                    } else {
                        512
                    };
                    rng.bytes(len)
                })
                .collect();
            let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
            let results = md5_multi(&refs, Some(pad_to));
            for (lane, input) in inputs.iter().enumerate() {
                assert_eq!(
                    results[lane],
                    reference_md5_padded(input, pad_to),
                    "mismatch count={count} lane={lane} len={}",
                    input.len()
                );
            }
        }
    }

    /// Four lanes that share a block count, the shape AArch64 hashes as four
    /// scalar chains: equal lengths, and short lanes padded to a common size
    /// whose real bytes still reach the final two blocks.
    #[test]
    fn four_uniform_lanes_match_reference() {
        let mut rng = Xorshift(0x0F0F_1234_ABCD_9876);
        for pad_to in [128u64, 129, 183, 184, 191, 192, 512, 768, 4096 + 37] {
            let floor = (pad_to + 9).div_ceil(BLOCK as u64).saturating_sub(2) * BLOCK as u64;
            for short in [floor, floor + 1, (floor + pad_to) / 2, pad_to - 1, pad_to] {
                let lens = [pad_to, short, pad_to, short.max(floor)];
                let inputs: Vec<Vec<u8>> =
                    lens.iter().map(|&len| rng.bytes(len as usize)).collect();
                let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
                for pad in [Some(pad_to), None] {
                    let results = md5_multi(&refs, pad);
                    assert_eq!(results, scalar_md5_multi(&refs, pad));
                    for (lane, input) in inputs.iter().enumerate() {
                        let expected = match pad {
                            Some(pad) => reference_md5_padded(input, pad),
                            None => reference_md5(input),
                        };
                        assert_eq!(results[lane], expected, "pad_to={pad_to} lane={lane}");
                    }
                }
            }
        }
    }

    /// Randomized property sweep over lengths and contents.
    #[test]
    fn random_property_sweep() {
        let mut rng = Xorshift(0x5EED_0000_1111_2222);
        for case in 0..400usize {
            let count = 1 + (rng.next() as usize % 9);
            let inputs: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let len = rng.next() as usize % 4096;
                    rng.bytes(len)
                })
                .collect();
            let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
            let pad_to = if case % 2 == 0 { None } else { Some(4096) };
            let results = md5_multi(&refs, pad_to);
            let scalar = scalar_md5_multi(&refs, pad_to);
            for (lane, input) in inputs.iter().enumerate() {
                let expected = match pad_to {
                    Some(target) => reference_md5_padded(input, target),
                    None => reference_md5(input),
                };
                assert_eq!(
                    results[lane],
                    expected,
                    "dispatched mismatch case={case} lane={lane} len={}",
                    input.len()
                );
                assert_eq!(
                    scalar[lane],
                    expected,
                    "scalar mismatch case={case} lane={lane} len={}",
                    input.len()
                );
            }
        }
    }

    /// Padding much larger than the payload: the plan must resolve the long
    /// zero run to the shared zero block rather than materializing it.
    #[test]
    fn tiny_payload_with_large_padding() {
        for len in [0usize, 1, 63, 64, 65] {
            let data = vec![0xA5u8; len];
            let pad_to = 64 * 1024u64;
            let result = md5_multi(&[&data], Some(pad_to));
            assert_eq!(
                result[0],
                reference_md5_padded(&data, pad_to),
                "mismatch at len={len}"
            );
        }
    }

    #[test]
    fn pad_to_with_exact_length_is_noop() {
        let data = vec![0xABu8; 256];
        assert_eq!(
            md5_multi(&[&data], None)[0],
            md5_multi(&[&data], Some(256))[0]
        );
    }

    #[test]
    fn pad_to_shorter_than_data_is_ignored() {
        let data = vec![0x5Au8; 300];
        assert_eq!(
            md5_multi(&[&data], Some(64))[0],
            reference_md5(&data),
            "pad_to below the data length must not truncate"
        );
    }

    #[test]
    fn large_inputs_match_reference() {
        let mut rng = Xorshift(0x9999_8888_7777_6666);
        let inputs: Vec<Vec<u8>> = (0..8).map(|_| rng.bytes(65_536 + 17)).collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let results = md5_multi(&refs, None);
        for (lane, input) in inputs.iter().enumerate() {
            assert_eq!(results[lane], reference_md5(input), "mismatch lane={lane}");
        }
    }

    #[test]
    fn md5_multi_into_matches_md5_multi() {
        let mut rng = Xorshift(0x0F0F_0F0F_1E1E_1E1E);
        let inputs: Vec<Vec<u8>> = (0..11).map(|lane| rng.bytes(100 + lane * 37)).collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let expected = md5_multi(&refs, None);
        let mut out = vec![[0u8; 16]; refs.len()];
        md5_multi_into(&refs, None, &mut out);
        assert_eq!(out, expected);
    }

    #[test]
    fn empty_batch_is_a_noop() {
        assert!(md5_multi(&[], None).is_empty());
        md5_multi_into(&[], None, &mut []);
    }

    /// Every AArch64 lane kernel the host can run, at every batch size it
    /// takes, ragged and padded, against the reference digest. The SVE2
    /// kernel runs wherever detection finds SVE2 and SHA3; `PAR2_EXPECT_SVE2`
    /// makes its absence a failure on a host that should have it.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    fn aarch64_kernels_match_reference() {
        type Kernel = unsafe fn(&[LanePlan<'_>], &mut [[u8; 16]]);
        #[allow(unused_mut)]
        let mut kernels: Vec<(&str, usize, Kernel)> = vec![
            ("md5_chains2", 2, md5_chains2),
            ("md5_chains3", 3, md5_chains3),
            ("md5_chains4", 4, md5_chains4),
            ("md5_neon_x2", 8, md5_neon_x2),
        ];
        #[cfg(par2_md5_asm)]
        if sve2_available() {
            kernels.push(("md5_sve2_x2", 8, md5_sve2_x2));
        }
        if std::env::var_os("PAR2_EXPECT_SVE2").is_some() {
            assert!(kernels.iter().any(|(name, ..)| *name == "md5_sve2_x2"));
        }

        let mut rng = Xorshift(0x5eed_aa64_0000_0001);
        let inputs: Vec<Vec<u8>> = (0..8)
            .map(|lane| rng.bytes(64 * (lane % 5 + 3) + lane * 13))
            .collect();
        for (name, width, kernel) in kernels {
            let before = kernel_runs(name);
            for pad in [None, Some(64 * 9 + 5)] {
                for count in 1..=width {
                    let plans: Vec<LanePlan<'_>> = inputs[..count]
                        .iter()
                        .map(|input| LanePlan::new(input, pad))
                        .collect();
                    let mut out = vec![[0u8; 16]; count];
                    // SAFETY: the list holds only kernels this host supports;
                    // `count <= width`.
                    unsafe { kernel(&plans, &mut out) };
                    for (lane, input) in inputs[..count].iter().enumerate() {
                        let expected = match pad {
                            Some(pad) => reference_md5_padded(input, pad),
                            None => reference_md5(input),
                        };
                        assert_eq!(out[lane], expected, "{name} count={count} lane={lane}");
                    }
                }
            }
            assert!(kernel_runs(name) > before, "{name} did not run");
        }
    }

    /// Public dispatch on AArch64 reaches the kernel chosen for each batch
    /// size: the stream assembly for one or two messages (with the native
    /// backend), scalar chains up to four and two vector sets above that.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    #[test]
    fn dispatch_runs_the_selected_aarch64_kernel() {
        let mut rng = Xorshift(0x0DD5_EED5_AA64_4321);
        let inputs: Vec<Vec<u8>> = (0..max_lanes()).map(|_| rng.bytes(777)).collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let names = [
            "md5_chains2",
            "md5_chains3",
            "md5_chains4",
            "md5_neon_x2",
            "md5_sve2_x2",
        ];
        #[cfg(par2_md5_asm)]
        let wide = if sve2_available() {
            "md5_sve2_x2"
        } else {
            "md5_neon_x2"
        };
        #[cfg(not(par2_md5_asm))]
        let wide = "md5_neon_x2";
        for count in 1..=refs.len() {
            let before = names.map(kernel_runs);
            let digests = md5_multi(&refs[..count], Some(1024));
            for (lane, input) in refs[..count].iter().enumerate() {
                assert_eq!(digests[lane], reference_md5_padded(input, 1024));
            }
            let ran = names.map(kernel_runs);
            let expected = match count {
                1 | 2 if cfg!(par2_md5_asm) => None,
                1 | 2 => Some("md5_chains2"),
                3 => Some("md5_chains3"),
                4 => Some("md5_chains4"),
                _ => Some(wide),
            };
            for (at, name) in names.iter().enumerate() {
                let delta = ran[at] - before[at];
                if Some(*name) == expected {
                    assert!(delta > 0, "{name} must run for count={count}");
                } else {
                    assert_eq!(delta, 0, "{name} must not run for count={count}");
                }
            }
        }
    }

    /// The ARMv7 NEON kernel over the wide-kernel matrix, then every start
    /// alignment 0 to 15 (each lane offset differently) at every length up to
    /// three blocks past the in-place run, against the scalar kernel.
    /// `PAR2_EXPECT_NEON` makes a host without NEON a failure.
    #[cfg(all(par2_md5_asm, target_arch = "arm"))]
    #[test]
    fn arm_neon_kernel_matches_scalar() {
        if !arm_neon_available() {
            assert!(
                std::env::var_os("PAR2_EXPECT_NEON").is_none(),
                "NEON expected but not reported"
            );
            eprintln!("SKIP: NEON not selected (not reported, or RARPAR_ARM_NEON=0)");
            return;
        }
        let before = kernel_runs("md5_neon_x2_arm");
        wide_kernel_matches_scalar("md5_neon_x2_arm", 8, md5_neon_x2_arm);
        let mut rng = Xorshift(0xa7a7_0032_0000_0001);
        let data: Vec<Vec<u8>> = (0..8).map(|_| rng.bytes(5 * 64 + 16)).collect();
        for offset in 0..16 {
            for len in 0..=5 * 64 {
                for count in [5, 8] {
                    let refs: Vec<&[u8]> = (0..count)
                        .map(|lane| {
                            let at = (offset + lane * 5) % 16;
                            &data[lane][at..at + len]
                        })
                        .collect();
                    for pad in [None, Some(len as u64 + 64)] {
                        let plans: Vec<LanePlan<'_>> =
                            refs.iter().map(|input| LanePlan::new(input, pad)).collect();
                        let mut out = vec![[0u8; 16]; count];
                        // SAFETY: NEON checked above; `count <= 8`.
                        unsafe { md5_neon_x2_arm(&plans, &mut out) };
                        let mut expected = vec![[0u8; 16]; count];
                        md5_batch_scalar(&plans, &mut expected);
                        assert_eq!(out, expected, "offset={offset} len={len} count={count}");
                    }
                }
            }
        }
        assert!(kernel_runs("md5_neon_x2_arm") > before);
    }

    /// Public dispatch on ARMv7 reaches the kernel chosen for each batch
    /// size. With the native backend: the stream state for one or two
    /// messages, the paired stream assembly up to six and the NEON kernel at
    /// seven and eight. Without it: the scalar chains.
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    #[test]
    fn dispatch_runs_the_selected_arm_kernel() {
        let mut rng = Xorshift(0x0DD5_EED5_A732_4321);
        let inputs: Vec<Vec<u8>> = (0..max_lanes()).map(|_| rng.bytes(777)).collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let names = [
            "md5_chains2",
            "md5_chains3",
            "md5_chains4",
            "md5_pair_lanes_arm",
            "md5_neon_x2_arm",
        ];
        for count in 1..=refs.len() {
            let before = names.map(kernel_runs);
            let digests = md5_multi(&refs[..count], Some(1024));
            for (lane, input) in refs[..count].iter().enumerate() {
                assert_eq!(digests[lane], reference_md5_padded(input, 1024));
            }
            let ran = names.map(kernel_runs);
            let expected = match count {
                1 | 2 if cfg!(par2_md5_asm) => None,
                3..=6 if cfg!(par2_md5_asm) => Some("md5_pair_lanes_arm"),
                _ if cfg!(par2_md5_asm) => Some("md5_neon_x2_arm"),
                1 | 2 => Some("md5_chains2"),
                3 => Some("md5_chains3"),
                _ => Some("md5_chains4"),
            };
            for (at, name) in names.iter().enumerate() {
                let delta = ran[at] - before[at];
                if Some(*name) == expected {
                    assert!(delta > 0, "{name} must run for count={count}");
                } else {
                    assert_eq!(delta, 0, "{name} must not run for count={count}");
                }
            }
        }
        eprintln!(
            "multi-buffer MD5 dispatch: arm, lanes={}, {}",
            max_lanes(),
            if max_lanes() == 8 {
                "NEON kernel from seven"
            } else {
                "no NEON kernel"
            }
        );
    }

    /// Thread CPU time in seconds.
    #[cfg(all(target_arch = "arm", any(target_os = "linux", target_os = "android")))]
    fn thread_cpu() -> f64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid out-pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
    }

    /// Every ARMv7 route for n 1 MiB messages, n from 1 to 8, by thread CPU
    /// time, the routes alternating within each of six rounds: dispatch, the
    /// NEON kernel, scalar chains (split at four) and the paired stream
    /// assembly (split at two). Run with `--ignored --nocapture` on a release
    /// build.
    #[cfg(all(target_arch = "arm", any(target_os = "linux", target_os = "android")))]
    #[test]
    #[ignore = "benchmark"]
    fn arm_kernel_throughput() {
        const MESSAGE: usize = 1 << 20;
        const ROUNDS: usize = 6;
        fn split(
            plans: &[LanePlan<'_>],
            out: &mut [[u8; 16]],
            at: usize,
            run: fn(&[LanePlan<'_>], &mut [[u8; 16]]),
        ) {
            for (plans, out) in plans.chunks(at).zip(out.chunks_mut(at)) {
                run(plans, out);
            }
        }
        fn chains(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
            split(plans, out, 4, |plans, out| match plans.len() {
                // SAFETY: baseline instructions; at most the chain count.
                0..=2 => unsafe { md5_chains2(plans, out) },
                3 => unsafe { md5_chains3(plans, out) },
                _ => unsafe { md5_chains4(plans, out) },
            });
        }
        #[cfg(par2_md5_asm)]
        fn pairs(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
            split(plans, out, 2, md5_pair_lanes_arm);
        }
        #[cfg(par2_md5_asm)]
        fn neon(plans: &[LanePlan<'_>], out: &mut [[u8; 16]]) {
            // SAFETY: listed only when NEON is available; at most 8 lanes.
            unsafe { md5_neon_x2_arm(plans, out) }
        }
        type Route = fn(&[LanePlan<'_>], &mut [[u8; 16]]);
        #[allow(unused_mut)]
        let mut routes: Vec<(&str, Route)> = vec![("dispatch", md5_batch), ("chains", chains)];
        #[cfg(par2_md5_asm)]
        routes.push(("pairs", pairs));
        #[cfg(par2_md5_asm)]
        if arm_neon_available() {
            routes.push(("neon", neon));
        }

        let mut rng = Xorshift(0x7E57_7E57_A732_0008);
        let inputs: Vec<Vec<u8>> = (0..8).map(|_| rng.bytes(MESSAGE)).collect();
        let plans: Vec<LanePlan<'_>> = inputs
            .iter()
            .map(|input| LanePlan::new(input, None))
            .collect();
        let mut expected = vec![[0u8; 16]; 8];
        md5_batch_scalar(&plans, &mut expected);
        for n in 1..=8 {
            let mut times = vec![Vec::with_capacity(ROUNDS); routes.len()];
            for _ in 0..ROUNDS {
                for ((name, run), samples) in routes.iter().zip(times.iter_mut()) {
                    let mut out = vec![[0u8; 16]; n];
                    let start = thread_cpu();
                    run(&plans[..n], &mut out);
                    samples.push(thread_cpu() - start);
                    assert_eq!(out, expected[..n], "{name}");
                }
            }
            for ((name, _), samples) in routes.iter().zip(times.iter_mut()) {
                samples.sort_by(f64::total_cmp);
                let rate = |secs: f64| (n * MESSAGE) as f64 / secs / 1e6;
                eprintln!(
                    "md5 arm route n={n} {name:>8}: best {:.0} median {:.0} MB/s (cpu)",
                    rate(samples[0]),
                    rate(samples[ROUNDS / 2])
                );
            }
        }
    }

    /// Every kernel the host can reach must agree with the scalar reference,
    /// not merely the one runtime dispatch happens to select.
    #[test]
    fn every_available_kernel_matches_scalar() {
        let mut rng = Xorshift(0x7777_1111_2222_3333);
        let inputs: Vec<Vec<u8>> = (0..8)
            .map(|lane| rng.bytes(64 * (lane + 1) + lane * 7))
            .collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();

        let check = |name: &str, count: usize, digests: &[[u8; 16]]| {
            for (lane, input) in inputs[..count].iter().enumerate() {
                assert_eq!(
                    digests[lane],
                    reference_md5(input),
                    "{name} mismatch lane={lane}"
                );
            }
        };

        for count in 1..=4usize {
            let plans: Vec<LanePlan<'_>> = refs[..count]
                .iter()
                .map(|input| LanePlan::new(input, None))
                .collect();
            let mut out = vec![[0u8; 16]; count];

            #[cfg(all(
                any(target_arch = "x86", target_arch = "x86_64"),
                target_endian = "little"
            ))]
            {
                unsafe { md5_multi_sse2(&plans, &mut out) };
                check("sse2", count, &out);
            }
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            {
                unsafe { md5_multi_simd128(&plans, &mut out) };
                check("simd128", count, &out);
            }
            md5_batch_scalar(&plans, &mut out);
            check("scalar", count, &out);
        }

        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_endian = "little"
        ))]
        if std::is_x86_feature_detected!("avx2") {
            for count in 1..=8usize {
                let plans: Vec<LanePlan<'_>> = refs[..count]
                    .iter()
                    .map(|input| LanePlan::new(input, None))
                    .collect();
                let mut out = vec![[0u8; 16]; count];
                unsafe { md5_multi_avx2(&plans, &mut out) };
                check("avx2", count, &out);
            }
        }

        #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
        if avx512_available() {
            for count in 1..=8usize {
                let plans: Vec<LanePlan<'_>> = refs[..count]
                    .iter()
                    .map(|input| LanePlan::new(input, None))
                    .collect();
                let mut out = vec![[0u8; 16]; count];
                unsafe { md5_multi_avx512vl(&plans, &mut out) };
                check("avx512vl", count, &out);
                unsafe { md5_multi_avx512f(&plans, &mut out) };
                check("avx512f", count, &out);
            }
        }
    }

    /// Run one wide kernel over a lane-count x length x padding matrix, plus
    /// ragged batches and unaligned starts, against the scalar kernel and
    /// the independent RustCrypto digest.
    #[cfg(any(
        all(target_arch = "x86_64", target_endian = "little"),
        all(par2_md5_asm, target_arch = "arm")
    ))]
    fn wide_kernel_matches_scalar(
        name: &str,
        lanes: usize,
        kernel: unsafe fn(&[LanePlan<'_>], &mut [[u8; 16]]),
    ) {
        let mut rng = Xorshift(0x5151_A5A5_0F0F_C3C3 ^ lanes as u64);
        let run = |inputs: &[&[u8]], pad_to: Option<u64>, what: &str| {
            let plans: Vec<LanePlan<'_>> = inputs
                .iter()
                .map(|input| LanePlan::new(input, pad_to))
                .collect();
            let mut out = vec![[0u8; 16]; inputs.len()];
            // SAFETY: the caller checked the kernel's instruction sets, and
            // `inputs.len() <= lanes`.
            unsafe { kernel(&plans, &mut out) };
            let mut expected = vec![[0u8; 16]; inputs.len()];
            md5_batch_scalar(&plans, &mut expected);
            assert_eq!(out, expected, "{name} vs scalar: {what}");
            for (lane, input) in inputs.iter().enumerate() {
                let reference = match pad_to {
                    Some(pad) => reference_md5_padded(input, pad),
                    None => reference_md5(input),
                };
                assert_eq!(
                    out[lane], reference,
                    "{name} vs reference: {what} lane={lane}"
                );
            }
        };

        let lengths = [
            0usize,
            1,
            55,
            56,
            63,
            64,
            65,
            119,
            120,
            127,
            128,
            129,
            1000,
            4096 + 37,
        ];
        for count in 1..=lanes {
            for len in lengths {
                let inputs: Vec<Vec<u8>> = (0..count).map(|_| rng.bytes(len + 64)).collect();
                for offset in [0usize, 1, 13, 63] {
                    let refs: Vec<&[u8]> =
                        inputs.iter().map(|v| &v[offset..offset + len]).collect();
                    for pad_to in [None, Some(len as u64), Some(len as u64 + 61), Some(4096)] {
                        run(
                            &refs,
                            pad_to,
                            &format!("count={count} len={len} offset={offset} pad={pad_to:?}"),
                        );
                    }
                }
            }
            for round in 0..16usize {
                let inputs: Vec<Vec<u8>> = (0..count)
                    .map(|lane| {
                        let len = rng.next() as usize % 2000 + lane * round;
                        rng.bytes(len)
                    })
                    .collect();
                let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
                let what = format!("ragged count={count} round={round}");
                run(&refs, None, &what);
                run(&refs, Some(2048), &what);
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
    #[test]
    fn avx512vl_kernel_matches_scalar() {
        if !avx512_available() {
            eprintln!("AVX-512VL multi-buffer MD5 not supported here; skipped");
            return;
        }
        let before = kernel_runs("md5_multi_avx512vl");
        wide_kernel_matches_scalar("avx512vl", 8, md5_multi_avx512vl);
        assert!(kernel_runs("md5_multi_avx512vl") > before);
    }

    #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
    #[test]
    fn avx512f_kernel_matches_scalar() {
        if !avx512_available() {
            eprintln!("AVX-512F multi-buffer MD5 not supported here; skipped");
            return;
        }
        let before = kernel_runs("md5_multi_avx512f");
        wide_kernel_matches_scalar("avx512f", 16, md5_multi_avx512f);
        assert!(kernel_runs("md5_multi_avx512f") > before);
    }

    #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
    #[test]
    fn avx512f2_kernel_matches_scalar() {
        if !avx512_available() {
            eprintln!("AVX-512F multi-buffer MD5 not supported here; skipped");
            return;
        }
        let before = kernel_runs("md5_multi_avx512f2");
        wide_kernel_matches_scalar("avx512f2", 32, md5_multi_avx512f2);
        assert!(kernel_runs("md5_multi_avx512f2") > before);
    }

    /// Batches of one and two on the stream assembly: unequal lengths, PAR2
    /// padding past the data and past the 64 KiB zero segment, and no padding.
    #[cfg(all(
        par2_md5_asm,
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ))]
    #[test]
    fn short_batches_match_scalar() {
        let mut rng = Xorshift(0x5407_7BA7_C400_0002);
        let lengths = [0usize, 1, 55, 63, 64, 65, 1000, 4133, 70_000];
        let inputs: Vec<Vec<u8>> = lengths.iter().map(|&len| rng.bytes(len)).collect();
        let pads = [None, Some(64), Some(4133), Some(200_000)];
        let paired_before = crate::md5_pair_asm::executions().iter().sum::<usize>();
        for pad in pads {
            let expected = |input: &[u8]| match pad {
                Some(pad) => reference_md5_padded(input, pad),
                None => Md5::digest(input).into(),
            };
            for x in &inputs {
                assert_eq!(md5_multi(&[x], pad), [expected(x)], "len={}", x.len());
                for y in &inputs {
                    assert_eq!(
                        md5_multi(&[x, y], pad),
                        [expected(x), expected(y)],
                        "lens={},{} pad={pad:?}",
                        x.len(),
                        y.len()
                    );
                }
            }
        }
        assert!(crate::md5_pair_asm::executions().iter().sum::<usize>() > paired_before);
    }

    /// Public dispatch reaches the kernel selection names: on an AVX-512 host
    /// that is an AVX-512 kernel for every batch width it drives.
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_endian = "little"
    ))]
    #[test]
    fn dispatch_runs_the_selected_x86_kernel() {
        let mut rng = Xorshift(0x0DD5_EED5_1234_4321);
        let inputs: Vec<Vec<u8>> = (0..max_lanes()).map(|_| rng.bytes(777)).collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let names = [
            "md5_multi_avx512f2",
            "md5_multi_avx512f",
            "md5_multi_avx512vl",
            "md5_multi_avx2",
            "md5_multi_sse2",
            "md5_multi_scalar_kernel",
        ];
        #[cfg(par2_md5_asm)]
        let paired_runs = || crate::md5_pair_asm::executions().iter().sum::<usize>();
        for count in 1..=refs.len() {
            let before = names.map(kernel_runs);
            #[cfg(par2_md5_asm)]
            let paired_before = paired_runs();
            let digests = md5_multi(&refs[..count], Some(1024));
            for (lane, input) in refs[..count].iter().enumerate() {
                assert_eq!(digests[lane], reference_md5_padded(input, 1024));
            }
            let ran = names.map(kernel_runs);
            // One or two messages take the stream assembly, no lane kernel.
            #[cfg(par2_md5_asm)]
            if count <= 2 {
                assert_eq!(ran, before, "no lane kernel for count={count}");
                assert_eq!(paired_runs() > paired_before, count == 2);
                continue;
            }
            let expected = match x86_kernel() {
                #[cfg(target_arch = "x86_64")]
                X86Kernel::Avx512 if count > 16 => "md5_multi_avx512f2",
                #[cfg(target_arch = "x86_64")]
                X86Kernel::Avx512 if count >= 8 => "md5_multi_avx512f",
                #[cfg(target_arch = "x86_64")]
                X86Kernel::Avx512 => "md5_multi_avx512vl",
                X86Kernel::Avx2 if count > 4 => "md5_multi_avx2",
                X86Kernel::Avx2 | X86Kernel::Sse2 => "md5_multi_sse2",
                X86Kernel::Scalar => "md5_multi_scalar_kernel",
            };
            for (at, name) in names.iter().enumerate() {
                let delta = ran[at] - before[at];
                if *name == expected {
                    assert!(delta > 0, "{name} must run for count={count}");
                } else {
                    assert_eq!(delta, 0, "{name} must not run for count={count}");
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if avx512_available() {
            assert_eq!(x86_kernel(), X86Kernel::Avx512);
        }
        eprintln!(
            "multi-buffer MD5 dispatch: kernel={:?}, lanes={}",
            x86_kernel(),
            max_lanes()
        );
    }

    /// Kernel throughput over sixteen 1 MiB messages, for choosing the
    /// x86 default. Run with `--ignored --nocapture` on a release build.
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_endian = "little"
    ))]
    #[test]
    #[ignore = "benchmark"]
    fn x86_kernel_throughput() {
        const MESSAGE: usize = 1 << 20;
        let mut rng = Xorshift(0x7E57_7E57_7E57_7E57);
        let inputs: Vec<Vec<u8>> = (0..16).map(|_| rng.bytes(MESSAGE)).collect();
        let refs: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
        let plans: Vec<LanePlan<'_>> = refs
            .iter()
            .map(|input| LanePlan::new(input, None))
            .collect();
        let mut expected = vec![[0u8; 16]; 16];
        md5_batch_scalar(&plans, &mut expected);
        let mut kernels: Vec<(&str, usize, Kernel)> = vec![("sse2", 4, md5_multi_sse2)];
        if std::is_x86_feature_detected!("avx2") {
            kernels.push(("avx2", 8, md5_multi_avx2));
        }
        #[cfg(target_arch = "x86_64")]
        if avx512_available() {
            kernels.push(("avx512vl", 8, md5_multi_avx512vl));
            kernels.push(("avx512f", 16, md5_multi_avx512f));
            // Partial batches: the kernel a narrower batch should take.
            for (name, lanes, kernel) in [
                (
                    "vl8@8",
                    8,
                    md5_multi_avx512vl as unsafe fn(&[LanePlan<'_>], &mut [[u8; 16]]),
                ),
                ("f16@8", 8, md5_multi_avx512f),
                ("vl8@4", 4, md5_multi_avx512vl),
                ("f16@4", 4, md5_multi_avx512f),
                ("sse2@4", 4, md5_multi_sse2),
            ] {
                let mut best = f64::MAX;
                for _ in 0..7 {
                    let mut out = vec![[0u8; 16]; lanes];
                    let start = std::time::Instant::now();
                    // SAFETY: instruction sets checked above.
                    unsafe { kernel(&plans[..lanes], &mut out) };
                    best = best.min(start.elapsed().as_secs_f64());
                    assert_eq!(out, expected[..lanes], "{name}");
                }
                eprintln!(
                    "md5 partial batch {name:>7}: {:.3} ms per batch of {lanes} x 1 MiB",
                    best * 1e3
                );
            }
        }
        for (name, lanes, kernel) in kernels {
            let mut best = f64::MAX;
            for _ in 0..7 {
                let mut out = vec![[0u8; 16]; 16];
                let start = std::time::Instant::now();
                for (chunk, digests) in plans.chunks(lanes).zip(out.chunks_mut(lanes)) {
                    // SAFETY: instruction sets checked above; chunks of at
                    // most `lanes` plans.
                    unsafe { kernel(chunk, digests) };
                }
                best = best.min(start.elapsed().as_secs_f64());
                assert_eq!(out, expected, "{name}");
            }
            let bytes = (16 * MESSAGE) as f64;
            eprintln!(
                "md5 multi-buffer {name:>9} x{lanes:<2}: {:.0} MB/s ({:.3} ms per 16 MiB)",
                bytes / best / 1e6,
                best * 1e3
            );
        }
    }

    /// Two interleaved 16-lane sets against one, over thirty-two 1 MiB
    /// messages. Run with `--ignored --nocapture` on a release build.
    #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
    #[test]
    #[ignore = "benchmark"]
    fn x86_two_set_throughput() {
        if !avx512_available() {
            return;
        }
        wide_kernel_matches_scalar("avx512f2", 32, md5_multi_avx512f2);
        const MESSAGE: usize = 1 << 20;
        let mut rng = Xorshift(0x7E57_7E57_7E57_0032);
        let inputs: Vec<Vec<u8>> = (0..32).map(|_| rng.bytes(MESSAGE)).collect();
        let plans: Vec<LanePlan<'_>> = inputs
            .iter()
            .map(|input| LanePlan::new(input, None))
            .collect();
        let mut expected = vec![[0u8; 16]; 32];
        md5_batch_scalar(&plans, &mut expected);
        let kernels: [(&str, usize, Kernel); 2] = [
            ("avx512f x16", 16, md5_multi_avx512f),
            ("avx512f2 x32", 32, md5_multi_avx512f2),
        ];
        for round in 0..2 {
            for (name, lanes, kernel) in kernels {
                let mut best = f64::MAX;
                for _ in 0..7 {
                    let mut out = vec![[0u8; 16]; 32];
                    let start = std::time::Instant::now();
                    for (chunk, digests) in plans.chunks(lanes).zip(out.chunks_mut(lanes)) {
                        // SAFETY: AVX-512 checked above; chunks of at most
                        // `lanes` plans.
                        unsafe { kernel(chunk, digests) };
                    }
                    best = best.min(start.elapsed().as_secs_f64());
                    assert_eq!(out, expected, "{name}");
                }
                eprintln!(
                    "md5 two-set r{round} {name:>13}: {:.0} MB/s ({:.3} ms per 32 MiB)",
                    (32 * MESSAGE) as f64 / best / 1e6,
                    best * 1e3
                );
            }
        }
    }

    /// Short batches: wall time to hash `n` 1 MiB messages through each
    /// candidate, for finding the count at which a lane kernel overtakes the
    /// single-stream and paired routines. Run with `--ignored --nocapture` on
    /// a release build.
    #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
    #[test]
    #[ignore = "benchmark"]
    fn x86_short_batch_throughput() {
        use crate::checksum::Md5State;
        const MESSAGE: usize = 1 << 20;
        let mut rng = Xorshift(0x5407_7BA7_C400_0001);
        let inputs: Vec<Vec<u8>> = (0..16).map(|_| rng.bytes(MESSAGE)).collect();
        let plans: Vec<LanePlan<'_>> = inputs
            .iter()
            .map(|input| LanePlan::new(input, None))
            .collect();
        let mut expected = vec![[0u8; 16]; 16];
        md5_batch_scalar(&plans, &mut expected);
        let time = |run: &dyn Fn(&mut [[u8; 16]]), n: usize| {
            let mut best = f64::MAX;
            for _ in 0..7 {
                let mut out = vec![[0u8; 16]; n];
                let start = std::time::Instant::now();
                run(&mut out);
                best = best.min(start.elapsed().as_secs_f64());
                assert_eq!(out, expected[..n]);
            }
            best * 1e3
        };
        let avx2 = std::is_x86_feature_detected!("avx2");
        let avx512 = avx512_available();
        for n in 1..=16usize {
            let mut row = format!("md5 short n={n:<2}");
            let single = time(
                &|out| {
                    for (input, digest) in inputs.iter().zip(out.iter_mut()) {
                        let mut state = Md5State::new();
                        state.update(input);
                        *digest = state.finalize();
                    }
                },
                n,
            );
            row += &format!(" single {single:.3}");
            let paired = time(
                &|out| {
                    let mut at = 0;
                    while at + 2 <= out.len() {
                        let (mut x, mut y) = (Md5State::new(), Md5State::new());
                        x.update_two(&mut y, &inputs[at], &inputs[at + 1]);
                        out[at] = x.finalize();
                        out[at + 1] = y.finalize();
                        at += 2;
                    }
                    if at < out.len() {
                        let mut state = Md5State::new();
                        state.update(&inputs[at]);
                        out[at] = state.finalize();
                    }
                },
                n,
            );
            row += &format!(" paired {paired:.3}");
            let mut kernels: Vec<(&str, usize, Kernel)> = vec![("sse2", 4, md5_multi_sse2)];
            if avx2 {
                kernels.push(("avx2", 8, md5_multi_avx2));
            }
            if avx512 {
                kernels.push(("vl8", 8, md5_multi_avx512vl));
                kernels.push(("f16", 16, md5_multi_avx512f));
            }
            for (name, lanes, kernel) in kernels {
                let ms = time(
                    &|out| {
                        for (chunk, digests) in plans[..n].chunks(lanes).zip(out.chunks_mut(lanes))
                        {
                            // SAFETY: instruction sets checked above; chunks
                            // of at most `lanes` plans.
                            unsafe { kernel(chunk, digests) };
                        }
                    },
                    n,
                );
                row += &format!(" {name} {ms:.3}");
            }
            eprintln!("{row} (ms)");
        }
    }

    type Kernel = unsafe fn(&[LanePlan<'_>], &mut [[u8; 16]]);

    /// Every lane kernel the host can run, with its width.
    fn host_kernels() -> Vec<(&'static str, usize, Kernel)> {
        #[allow(unused_mut)]
        let mut kernels: Vec<(&'static str, usize, Kernel)> =
            vec![("md5_multi_scalar_kernel", 1, md5_multi_scalar_kernel)];
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_endian = "little"
        ))]
        {
            kernels.push(("md5_multi_sse2", 4, md5_multi_sse2));
            if std::is_x86_feature_detected!("avx2") {
                kernels.push(("md5_multi_avx2", 8, md5_multi_avx2));
            }
        }
        #[cfg(all(target_arch = "x86_64", target_endian = "little"))]
        if avx512_available() {
            kernels.push(("md5_multi_avx512vl", 8, md5_multi_avx512vl));
            kernels.push(("md5_multi_avx512f", 16, md5_multi_avx512f));
            kernels.push(("md5_multi_avx512f2", 32, md5_multi_avx512f2));
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            kernels.push(("md5_chains2", 2, md5_chains2));
            kernels.push(("md5_chains3", 3, md5_chains3));
            kernels.push(("md5_chains4", 4, md5_chains4));
            kernels.push(("md5_neon_x2", 8, md5_neon_x2));
            #[cfg(par2_md5_asm)]
            if sve2_available() {
                kernels.push(("md5_sve2_x2", 8, md5_sve2_x2));
            }
        }
        #[cfg(all(target_arch = "arm", target_endian = "little"))]
        {
            kernels.push(("md5_chains2", 2, md5_chains2));
            kernels.push(("md5_chains3", 3, md5_chains3));
            kernels.push(("md5_chains4", 4, md5_chains4));
            #[cfg(par2_md5_asm)]
            kernels.push(("md5_pair_lanes_arm", 2, md5_pair_lanes_arm));
            #[cfg(par2_md5_asm)]
            if arm_neon_available() {
                kernels.push(("md5_neon_x2_arm", 8, md5_neon_x2_arm));
            }
        }
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        kernels.push(("md5_multi_simd128", 4, md5_multi_simd128));
        kernels
    }

    /// Each kernel resumed from carried chaining values — one middle piece
    /// from the initial state, one from a carried state, then the last piece
    /// with and without PAR2 padding — gives the reference digest of the
    /// whole message at every batch size it takes.
    #[test]
    fn every_kernel_resumes_from_a_chaining_value() {
        for (name, width, kernel) in host_kernels() {
            let before = kernel_runs(name);
            let mut rng = Xorshift(0xC0DE_5EED_0000_0001 ^ width as u64);
            for count in 1..=width {
                let inputs: Vec<Vec<u8>> = (0..count)
                    .map(|lane| rng.bytes(64 * 5 + lane * 29))
                    .collect();
                let mut first = vec![[0u8; 16]; count];
                let plans: Vec<LanePlan<'_>> = inputs
                    .iter()
                    .map(|input| LanePlan::piece(&input[..64], None))
                    .collect();
                // SAFETY: the list holds only kernels this host supports;
                // `count <= width`.
                unsafe { kernel(&plans, &mut first) };
                let mut second = vec![[0u8; 16]; count];
                let plans: Vec<LanePlan<'_>> = inputs
                    .iter()
                    .zip(&first)
                    .map(|(input, state)| {
                        LanePlan::piece(&input[64..192], Some(chaining_words(state)))
                    })
                    .collect();
                // SAFETY: as above.
                unsafe { kernel(&plans, &mut second) };
                for pad in [None, Some(64 * 9 + 5)] {
                    let plans: Vec<LanePlan<'_>> = inputs
                        .iter()
                        .zip(&second)
                        .map(|(input, state)| {
                            LanePlan::last_piece(
                                &input[192..],
                                Some(chaining_words(state)),
                                192,
                                pad,
                            )
                        })
                        .collect();
                    let mut out = vec![[0u8; 16]; count];
                    // SAFETY: as above.
                    unsafe { kernel(&plans, &mut out) };
                    for (lane, input) in inputs.iter().enumerate() {
                        let expected = match pad {
                            Some(pad) => reference_md5_padded(input, pad),
                            None => reference_md5(input),
                        };
                        assert_eq!(out[lane], expected, "{name} count={count} lane={lane}");
                    }
                }
            }
            assert!(kernel_runs(name) > before, "{name} did not run");
        }
    }

    /// The stream over the dispatched kernels equals [`md5_multi`] over the
    /// whole messages: one, two and many messages, more messages than the
    /// kernel has lanes, any number of middle pieces, ragged last pieces and
    /// padding.
    #[test]
    fn stream_matches_whole_messages() {
        let mut rng = Xorshift(0x57EA_3A11_0B0B_0C0C);
        for count in [1usize, 2, 3, 4, 5, max_lanes(), max_lanes() + 3] {
            for (piece, pieces) in [(64usize, 1usize), (128, 3), (4096, 2), (192, 0)] {
                let inputs: Vec<Vec<u8>> = (0..count)
                    .map(|lane| rng.bytes(piece * pieces + lane * 41 % 300))
                    .collect();
                for pad in [None, Some((piece * pieces + 1000) as u64)] {
                    let mut stream = Md5MultiStream::new(count);
                    for round in 0..pieces {
                        let at = round * piece;
                        let parts: Vec<&[u8]> =
                            inputs.iter().map(|input| &input[at..at + piece]).collect();
                        stream.update(&parts);
                    }
                    let last: Vec<&[u8]> = inputs
                        .iter()
                        .map(|input| &input[piece * pieces..])
                        .collect();
                    let mut out = vec![[0u8; 16]; count];
                    stream.finish(&last, pad, &mut out);
                    let whole: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
                    assert_eq!(
                        out,
                        md5_multi(&whole, pad),
                        "count={count} piece={piece} pieces={pieces} pad={pad:?}"
                    );
                }
            }
        }
    }
}
