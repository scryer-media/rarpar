//! RAR5 post-decompression filters.
//!
//! RAR5 uses fixed filter types (no VM) applied to specific byte ranges
//! of the decompressed output. Filters reverse transformations that were applied
//! during compression to improve redundancy for specific data patterns.

use memchr::{memchr, memchr2};

/// RAR5 filter types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterType {
    Delta,
    E8,
    E8E9,
    Arm,
    /// Unknown filter types consume the covered block without writing
    /// transformed bytes and let the final CRC report corruption.
    Unsupported(u8),
}

impl FilterType {
    /// Parse a filter type from its 3-bit code.
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => FilterType::Delta,
            1 => FilterType::E8,
            2 => FilterType::E8E9,
            3 => FilterType::Arm,
            _ => FilterType::Unsupported(code),
        }
    }

    pub fn emits_output(self) -> bool {
        !matches!(self, FilterType::Unsupported(_))
    }
}

/// A filter that is pending application to a range of output bytes.
#[derive(Debug, Clone)]
pub struct PendingFilter {
    /// The type of filter to apply.
    pub filter_type: FilterType,
    /// Absolute byte offset in the output where this filter's block starts.
    pub block_start: u64,
    /// Length of the filter block in bytes.
    pub block_length: usize,
    /// Number of channels for DELTA filter (1-32).
    pub channels: u8,
}

/// Add a pending RAR5 filter, keeping the queue ordered by `block_start`.
///
/// Descriptors arrive in near-monotonic order — a filter's start is the current
/// output position plus a non-negative delta — so the common case is a plain
/// append and the fix-up walk stops after one comparison. Keeping the queue
/// sorted here means the flush path never has to sort it.
pub(crate) fn push_pending_filter(filters: &mut Vec<PendingFilter>, filter: PendingFilter) {
    let position = filters
        .iter()
        .rposition(|pending| pending.block_start <= filter.block_start)
        .map_or(0, |index| index + 1);
    if position == filters.len() {
        filters.push(filter);
    } else {
        filters.insert(position, filter);
    }
}

/// Apply the DELTA filter in-place.
///
/// RAR5 stores bytes from the same channel in contiguous groups, so decoding
/// must both reverse the subtractive delta and de-interleave the channels.
pub fn apply_delta(data: &mut [u8], channels: u8) {
    let ch = channels as usize;
    if ch == 0 {
        return;
    }

    let src = data.to_vec();
    apply_delta_into(&src, data, channels);
}

/// [`apply_delta`] from the encoded bytes in `src` into `out`, which has the
/// same length and is overwritten whole.
pub(crate) fn apply_delta_into(src: &[u8], out: &mut [u8], channels: u8) {
    assert_eq!(src.len(), out.len());
    match channels {
        0 => out.copy_from_slice(src),
        1 => delta_rows::<1>(src, out),
        2 => delta_rows::<2>(src, out),
        3 => delta_rows::<3>(src, out),
        4 => delta_rows::<4>(src, out),
        _ => delta_columns(src, out, channels as usize),
    }
}

/// Decode sixteen rows of four independent byte streams per iteration.
/// A prefix sum of the deltas in each stream gives the distance from the
/// last byte of the previous group. All additions wrap within byte lanes.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
fn delta_four_wasm(lanes: [&[u8]; 4], out: &mut [u8]) {
    use core::arch::wasm32::{
        i8x16_add, i8x16_shuffle, i8x16_splat, i8x16_sub, v128, v128_load, v128_store,
    };

    #[inline(always)]
    fn decode(mut sum: v128, carry: &mut v128) -> v128 {
        let zero = i8x16_splat(0);
        let shifted = i8x16_shuffle::<15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30>(
            zero, sum,
        );
        sum = i8x16_add(sum, shifted);
        let shifted = i8x16_shuffle::<14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29>(
            zero, sum,
        );
        sum = i8x16_add(sum, shifted);
        let shifted = i8x16_shuffle::<12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27>(
            zero, sum,
        );
        sum = i8x16_add(sum, shifted);
        let shifted = i8x16_shuffle::<8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23>(
            zero, sum,
        );
        sum = i8x16_add(sum, shifted);
        let values = i8x16_sub(*carry, sum);
        *carry = i8x16_shuffle::<15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15>(
            values, values,
        );
        values
    }

    #[inline(always)]
    fn zip(a: v128, b: v128) -> [v128; 2] {
        [
            i8x16_shuffle::<0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23>(a, b),
            i8x16_shuffle::<8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31>(a, b),
        ]
    }

    let mut carry = [i8x16_splat(0); 4];
    let mut streams = lanes.map(|lane| lane.as_chunks::<16>().0.iter());
    for block in out.as_chunks_mut::<64>().0 {
        let [a, b, c, d] = std::array::from_fn(|i| {
            let bytes = streams[i].next().unwrap();
            // SAFETY: each stream iterator yields complete 16-byte arrays.
            let deltas = unsafe { v128_load(bytes.as_ptr().cast()) };
            decode(deltas, &mut carry[i])
        });
        let [ac0, ac1] = zip(a, c);
        let [bd0, bd1] = zip(b, d);
        let [x, y] = zip(ac0, bd0);
        let [z, w] = zip(ac1, bd1);
        for (dst, values) in block.as_chunks_mut::<16>().0.iter_mut().zip([x, y, z, w]) {
            // SAFETY: each output slot has room for one unaligned vector.
            unsafe { v128_store(dst.as_mut_ptr().cast(), values) };
        }
    }
}

/// Decode the rows that come in whole groups of sixteen and return how many
/// that is. Every lane is as long as `rows`.
///
/// A prefix sum of the sixteen deltas in each lane gives the distance from the
/// last byte of the previous group, and the interleaving stores put the lanes
/// of a group in place. All additions wrap within byte lanes.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[target_feature(enable = "neon")]
fn delta_rows_neon<const CHANNELS: usize>(
    lanes: [&[u8]; CHANNELS],
    rows: &mut [[u8; CHANNELS]],
) -> usize {
    use core::arch::aarch64::{
        uint8x16_t, uint8x16x2_t, uint8x16x3_t, uint8x16x4_t, vaddq_u8, vdupq_laneq_u8, vdupq_n_u8,
        vextq_u8, vld1q_u8, vst1q_u8, vst2q_u8, vst3q_u8, vst4q_u8, vsubq_u8,
    };

    const { assert!(CHANNELS >= 1 && CHANNELS <= 4) };
    let zero = vdupq_n_u8(0);
    let mut carry = [zero; CHANNELS];
    let (groups, _) = rows.as_chunks_mut::<16>();
    let streams = lanes.map(|lane| &lane.as_chunks::<16>().0[..groups.len()]);
    for (index, group) in groups.iter_mut().enumerate() {
        let values: [uint8x16_t; CHANNELS] = std::array::from_fn(|channel| {
            let deltas: &[u8; 16] = &streams[channel][index];
            // SAFETY: `deltas` is a reference to sixteen bytes, and the load
            // has no alignment requirement.
            let mut sum = unsafe { vld1q_u8(deltas.as_ptr()) };
            sum = vaddq_u8(sum, vextq_u8::<15>(zero, sum));
            sum = vaddq_u8(sum, vextq_u8::<14>(zero, sum));
            sum = vaddq_u8(sum, vextq_u8::<12>(zero, sum));
            sum = vaddq_u8(sum, vextq_u8::<8>(zero, sum));
            let values = vsubq_u8(carry[channel], sum);
            carry[channel] = vdupq_laneq_u8::<15>(values);
            values
        });
        let dst = group.as_flattened_mut().as_mut_ptr();
        // SAFETY: `dst` points at the `16 * CHANNELS` bytes of `group`, which
        // is borrowed mutably. Each arm stores exactly that many for its value
        // of `CHANNELS`, and the stores have no alignment requirement. The
        // assertion above leaves no other value.
        unsafe {
            match CHANNELS {
                1 => vst1q_u8(dst, values[0]),
                2 => vst2q_u8(dst, uint8x16x2_t(values[0], values[1])),
                3 => vst3q_u8(dst, uint8x16x3_t(values[0], values[1], values[2])),
                _ => vst4q_u8(
                    dst,
                    uint8x16x4_t(values[0], values[1], values[2], values[3]),
                ),
            }
        }
    }
    groups.len() * 16
}

/// Undo a delta with few channels one output row at a time.
///
/// Each byte depends on the one before it in its own channel only, so a row's
/// channels are computed side by side instead of one per pass over `out`.
fn delta_rows<const CHANNELS: usize>(src: &[u8], out: &mut [u8]) {
    let (rows, last_row) = out.as_chunks_mut::<CHANNELS>();
    let mut rest = src;
    let lanes: [&[u8]; CHANNELS] = std::array::from_fn(|channel| {
        let (lane, after) = rest.split_at(rows.len() + usize::from(channel < last_row.len()));
        rest = after;
        lane
    });

    let mut prev = [0u8; CHANNELS];
    let full = lanes.map(|lane| &lane[..rows.len()]);
    #[cfg(not(any(
        all(target_arch = "wasm32", target_feature = "simd128"),
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    let start = 0;
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    let start = {
        // SAFETY: the only requirement is NEON, and this is compiled only where
        // the whole build has it.
        let rows_done = unsafe { delta_rows_neon(full, rows) };
        if rows_done != 0 {
            prev = rows[rows_done - 1];
        }
        rows_done
    };
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    let start = if CHANNELS == 4 && rows.len() >= 16 {
        let rows_done = rows.len() / 16 * 16;
        delta_four_wasm(
            [full[0], full[1], full[2], full[3]],
            rows[..rows_done].as_flattened_mut(),
        );
        prev = rows[rows_done - 1];
        rows_done
    } else {
        0
    };
    for (index, row) in rows.iter_mut().enumerate().skip(start) {
        for (value, lane) in prev.iter_mut().zip(&full) {
            *value = value.wrapping_sub(lane[index]);
        }
        *row = prev;
    }
    for ((byte, value), lane) in last_row.iter_mut().zip(prev).zip(lanes) {
        *byte = value.wrapping_sub(lane[lane.len() - 1]);
    }
}

/// Undo a delta with any number of channels, one channel at a time.
fn delta_columns(src: &[u8], out: &mut [u8], channels: usize) {
    let mut rest = src;
    for channel in 0..channels.min(out.len()) {
        let column = &mut out[channel..];
        // The channels partition `out` by residue class, so the lanes add up to
        // exactly `src.len()`.
        let (lane, after) = rest.split_at(column.len().div_ceil(channels));
        rest = after;
        let mut prev = 0u8;
        for (byte, &delta) in column.iter_mut().step_by(channels).zip(lane) {
            prev = prev.wrapping_sub(delta);
            *byte = prev;
        }
    }
}

/// Apply the E8 filter in-place (x86 CALL instruction fixup).
///
/// Scans for 0xE8 bytes and converts absolute addresses back to relative.
/// `file_offset` is the absolute position in the output stream where this
/// block starts.
pub fn apply_e8(data: &mut [u8], file_offset: u64) {
    apply_e8e9_inner(data, X86FilterOffsetMode::Rar5 { file_offset }, false);
}

/// Apply the E8E9 filter in-place (x86 CALL + JMP instruction fixup).
///
/// Same as E8 but also processes 0xE9 (JMP) instructions.
pub fn apply_e8e9(data: &mut [u8], file_offset: u64) {
    apply_e8e9_inner(data, X86FilterOffsetMode::Rar5 { file_offset }, true);
}

pub(crate) fn apply_rar4_e8(data: &mut [u8], file_offset: u32) {
    apply_e8e9_inner(data, X86FilterOffsetMode::Rar4 { file_offset }, false);
}

pub(crate) fn apply_rar4_e8e9(data: &mut [u8], file_offset: u32) {
    apply_e8e9_inner(data, X86FilterOffsetMode::Rar4 { file_offset }, true);
}

#[derive(Clone, Copy)]
enum X86FilterOffsetMode {
    Rar5 { file_offset: u64 },
    Rar4 { file_offset: u32 },
}

impl X86FilterOffsetMode {
    #[inline]
    fn address_offset(self, address_start: usize) -> u32 {
        const FILE_SIZE: u32 = 0x01_00_00_00;

        match self {
            Self::Rar5 { file_offset } => (address_start as u64 + file_offset) as u32 % FILE_SIZE,
            Self::Rar4 { file_offset } => file_offset.wrapping_add(address_start as u32),
        }
    }
}

/// Shared implementation for E8 and E8E9 filters.
///
/// Uses `memchr`'s portable safe API for candidate search. Any SIMD dispatch
/// happens inside `memchr` behind its runtime CPU feature checks and fallback.
fn apply_e8e9_inner(data: &mut [u8], offset_mode: X86FilterOffsetMode, include_e9: bool) {
    const FILE_SIZE: u32 = 0x01_00_00_00;
    if data.len() < 5 {
        return;
    }

    let last_start = data.len() - 4;
    let mut i = 0usize;
    while i < last_start {
        let rel = if include_e9 {
            memchr2(0xE8, 0xE9, &data[i..last_start])
        } else {
            memchr(0xE8, &data[i..last_start])
        };
        let Some(found) = rel else {
            break;
        };

        i += found;

        let addr = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
        let offset = offset_mode.address_offset(i + 1);

        if addr & 0x8000_0000 != 0 {
            if addr.wrapping_add(offset) & 0x8000_0000 == 0 {
                let bytes = addr.wrapping_add(FILE_SIZE).to_le_bytes();
                data[i + 1..i + 5].copy_from_slice(&bytes);
            }
        } else if addr.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
            let bytes = addr.wrapping_sub(offset).to_le_bytes();
            data[i + 1..i + 5].copy_from_slice(&bytes);
        }

        i += 5;
    }
}

/// Apply the ARM filter in-place (ARM BL instruction fixup).
///
/// Scans for ARM BL instructions at 4-byte aligned positions and converts
/// absolute branch targets back to relative offsets.
pub fn apply_arm(data: &mut [u8], file_offset: u64) {
    // RAR truncates WrittenFileSize to uint and relies on wraparound
    // (unpack50.cpp:477); a checked add would panic in debug builds for outputs
    // crossing 4 GiB.
    let mut position = file_offset as u32;
    // Every word is stored back, changed or not, so the loop vectorises.
    for word in data.as_chunks_mut::<4>().0 {
        let value = u32::from_le_bytes(*word);
        let target = value.wrapping_sub(position / 4) & 0x00FF_FFFF;
        let is_branch = value >> 24 == 0xEB;
        let fixed = if is_branch {
            0xEB00_0000 | target
        } else {
            value
        };
        *word = fixed.to_le_bytes();
        position = position.wrapping_add(4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_delta_single_channel() {
        let mut data = [255u8, 254, 253, 252];
        apply_delta(&mut data, 1);
        // RAR delta uses subtractive accumulation.
        // Encoded bytes [255, 254, 253, 252] decode to [1, 3, 6, 10].
        assert_eq!(data, [1, 3, 6, 10]);
    }

    #[test]
    fn test_apply_delta_multi_channel() {
        // RAR groups each channel contiguously in the encoded stream.
        // Channel 0 encoded deltas [246, 251, 249] -> [10, 15, 22]
        // Channel 1 encoded deltas [236, 253, 255] -> [20, 23, 24]
        let mut data = [246u8, 251, 249, 236, 253, 255];
        apply_delta(&mut data, 2);
        // Interleaved: [10, 20, 15, 23, 22, 24]
        assert_eq!(data, [10, 20, 15, 23, 22, 24]);
    }

    #[test]
    fn test_apply_e8_basic() {
        // Place a 0xE8 at position 0 with an absolute address that should
        // be converted back to relative.
        // RAR uses the current written offset of the 4-byte address field,
        // so file_offset = 0 and position = 0 yields an address offset of 1.
        // Stored absolute addr = 100 (which is >= 0 and < file_size)
        // Expected relative = 100 - 1 = 99
        let file_size = 256; // block_length
        let mut data = vec![0u8; file_size];
        data[0] = 0xE8;
        let addr: i32 = 100;
        let bytes = addr.to_le_bytes();
        data[1] = bytes[0];
        data[2] = bytes[1];
        data[3] = bytes[2];
        data[4] = bytes[3];

        apply_e8(&mut data, 0);

        let result = i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        assert_eq!(result, 99); // 100 - 1
    }

    #[test]
    fn test_apply_e8e9_processes_both() {
        let file_size = 256;
        let mut data = vec![0u8; file_size];

        // E8 at position 0: absolute addr = 50, address offset = 1, relative = 49
        data[0] = 0xE8;
        let addr1: i32 = 50;
        let b1 = addr1.to_le_bytes();
        data[1] = b1[0];
        data[2] = b1[1];
        data[3] = b1[2];
        data[4] = b1[3];

        // E9 at position 10: absolute addr = 80, address offset = 11, relative = 69
        data[10] = 0xE9;
        let addr2: i32 = 80;
        let b2 = addr2.to_le_bytes();
        data[11] = b2[0];
        data[12] = b2[1];
        data[13] = b2[2];
        data[14] = b2[3];

        apply_e8e9(&mut data, 0);

        let r1 = i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        assert_eq!(r1, 49); // 50 - 1

        let r2 = i32::from_le_bytes([data[11], data[12], data[13], data[14]]);
        assert_eq!(r2, 69); // 80 - 11
    }

    fn apply_rar4_e8e9_scalar(data: &mut [u8], file_offset: u32, include_e9: bool) {
        const FILE_SIZE: u32 = 0x01_00_00_00;

        let cmp_byte2 = if include_e9 { 0xE9 } else { 0xE8 };
        let data_size = data.len();
        let mut cur_pos = 0usize;
        while cur_pos + 4 < data_size {
            let cur_byte = data[cur_pos];
            cur_pos += 1;
            if cur_byte == 0xE8 || cur_byte == cmp_byte2 {
                let offset = file_offset.wrapping_add(cur_pos as u32);
                let addr = u32::from_le_bytes([
                    data[cur_pos],
                    data[cur_pos + 1],
                    data[cur_pos + 2],
                    data[cur_pos + 3],
                ]);
                if (addr & 0x8000_0000) != 0 {
                    if ((addr.wrapping_add(offset)) & 0x8000_0000) == 0 {
                        let bytes = addr.wrapping_add(FILE_SIZE).to_le_bytes();
                        data[cur_pos..cur_pos + 4].copy_from_slice(&bytes);
                    }
                } else if ((addr.wrapping_sub(FILE_SIZE)) & 0x8000_0000) != 0 {
                    let bytes = addr.wrapping_sub(offset).to_le_bytes();
                    data[cur_pos..cur_pos + 4].copy_from_slice(&bytes);
                }
                cur_pos += 4;
            }
        }
    }

    fn rar4_dense_candidate_data() -> Vec<u8> {
        let mut data = vec![0x11; 96];
        for (index, pos) in (0..80).step_by(5).enumerate() {
            data[pos] = if index % 2 == 0 { 0xE8 } else { 0xE9 };
            let addr = match index % 4 {
                0 => 0x0000_1234u32,
                1 => 0x00FF_FF00u32,
                2 => 0x8000_0010u32,
                _ => 0xFFFF_FF00u32,
            };
            data[pos + 1..pos + 5].copy_from_slice(&addr.to_le_bytes());
        }
        data
    }

    fn rar4_sparse_candidate_data() -> Vec<u8> {
        let mut data = vec![0x31; 257];
        for (pos, opcode, addr) in [
            (3usize, 0xE8u8, 0x0000_2000u32),
            (64, 0xE9, 0x00FF_FFF0),
            (129, 0xE8, 0xFFFF_FFF0),
            (240, 0xE9, 0x0200_0000),
        ] {
            data[pos] = opcode;
            data[pos + 1..pos + 5].copy_from_slice(&addr.to_le_bytes());
        }
        data
    }

    fn assert_rar4_filter_matches_scalar(mut data: Vec<u8>, file_offset: u32, include_e9: bool) {
        let mut expected = data.clone();
        apply_rar4_e8e9_scalar(&mut expected, file_offset, include_e9);

        if include_e9 {
            apply_rar4_e8e9(&mut data, file_offset);
        } else {
            apply_rar4_e8(&mut data, file_offset);
        }

        assert_eq!(
            data, expected,
            "include_e9={include_e9} file_offset={file_offset:#010x}"
        );
    }

    #[test]
    fn test_rar4_e8_filter_matches_scalar_reference() {
        for file_offset in [0, 0x00FF_FFFC, 0x0100_0000, 0xFFFF_FFF0] {
            assert_rar4_filter_matches_scalar(rar4_dense_candidate_data(), file_offset, false);
            assert_rar4_filter_matches_scalar(rar4_sparse_candidate_data(), file_offset, false);
        }
    }

    #[test]
    fn test_rar4_e8e9_filter_matches_scalar_reference() {
        for file_offset in [0, 0x00FF_FFFC, 0x0100_0000, 0xFFFF_FFF0] {
            assert_rar4_filter_matches_scalar(rar4_dense_candidate_data(), file_offset, true);
            assert_rar4_filter_matches_scalar(rar4_sparse_candidate_data(), file_offset, true);
        }
    }

    #[test]
    fn test_rar4_short_and_no_candidate_filters_match_scalar_reference() {
        for data in [
            Vec::new(),
            vec![0xE8],
            vec![0xE8, 0x01, 0x00],
            vec![0xE9, 0x01, 0x00, 0x00],
            vec![0x22; 64],
        ] {
            for file_offset in [0, 0x0100_0000, 0xFFFF_FFF0] {
                assert_rar4_filter_matches_scalar(data.clone(), file_offset, false);
                assert_rar4_filter_matches_scalar(data.clone(), file_offset, true);
            }
        }
    }

    #[test]
    fn test_apply_arm_basic() {
        // ARM BL at position 0, file_offset = 0
        // cur_pos = (0 + 0) / 4 = 0
        // Stored absolute offset = 0x00_00_10 (16 in instruction units)
        // Relative = 16 - 0 = 16
        let mut data = [0x10u8, 0x00, 0x00, 0xEB];
        apply_arm(&mut data, 0);
        // relative = 0x10 - 0 = 0x10
        assert_eq!(data, [0x10, 0x00, 0x00, 0xEB]);

        // Now with file_offset = 16 (4 instructions in)
        // cur_pos = 16 / 4 = 4
        // relative = 0x10 - 4 = 0x0C
        let mut data2 = [0x10u8, 0x00, 0x00, 0xEB];
        apply_arm(&mut data2, 16);
        assert_eq!(data2, [0x0C, 0x00, 0x00, 0xEB]);
    }

    #[test]
    fn test_filter_no_match() {
        // Buffer with no E8/E9 bytes should pass through unchanged.
        let original = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut data = original;
        apply_e8(&mut data, 0);
        assert_eq!(data, original);

        let mut data2 = original;
        apply_e8e9(&mut data2, 0);
        assert_eq!(data2, original);
    }

    #[test]
    fn test_filter_type_from_code() {
        assert_eq!(FilterType::from_code(0), FilterType::Delta);
        assert_eq!(FilterType::from_code(1), FilterType::E8);
        assert_eq!(FilterType::from_code(2), FilterType::E8E9);
        assert_eq!(FilterType::from_code(3), FilterType::Arm);
        assert_eq!(FilterType::from_code(4), FilterType::Unsupported(4));
        assert_eq!(FilterType::from_code(7), FilterType::Unsupported(7));
        assert!(!FilterType::Unsupported(7).emits_output());
    }

    fn pending(block_start: u64) -> PendingFilter {
        PendingFilter {
            filter_type: FilterType::E8,
            block_start,
            block_length: 4,
            channels: 0,
        }
    }

    #[test]
    fn push_pending_filter_keeps_the_queue_sorted_by_block_start() {
        let mut filters = vec![pending(0), pending(8)];

        // Monotonic arrival: plain append.
        push_pending_filter(&mut filters, pending(12));
        // Out-of-order arrival: inserted at its sorted position.
        push_pending_filter(&mut filters, pending(4));
        // Ties keep insertion order behind the existing equal entry.
        push_pending_filter(&mut filters, pending(8));

        let starts: Vec<u64> = filters.iter().map(|filter| filter.block_start).collect();
        assert_eq!(starts, [0, 4, 8, 8, 12]);
    }

    #[test]
    fn push_pending_filter_inserts_before_a_larger_head() {
        let mut filters = vec![pending(9)];

        push_pending_filter(&mut filters, pending(3));

        let starts: Vec<u64> = filters.iter().map(|filter| filter.block_start).collect();
        assert_eq!(starts, [3, 9]);
    }

    #[test]
    fn test_delta_zero_channels_noop() {
        let mut data = [1u8, 2, 3];
        apply_delta(&mut data, 0);
        assert_eq!(data, [1, 2, 3]);
    }

    #[test]
    fn test_e8_short_buffer() {
        // Buffer too short for any E8 conversion
        let mut data = [0xE8u8, 0x01, 0x00];
        let original = data;
        apply_e8(&mut data, 0);
        assert_eq!(data, original);
    }

    #[test]
    fn test_arm_short_buffer() {
        let mut data = [0x10u8, 0x00, 0xEB];
        let original = data;
        apply_arm(&mut data, 0);
        assert_eq!(data, original);
    }

    fn filter_bytes(state: &mut u64) -> u8 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*state >> 40) as u8
    }

    fn delta_byte_loop(src: &[u8], channels: u8) -> Vec<u8> {
        let mut expected = vec![0u8; src.len()];
        let mut encoded = src.iter();
        for channel in 0..usize::from(channels) {
            let mut prev = 0u8;
            for byte in expected
                .iter_mut()
                .skip(channel)
                .step_by(usize::from(channels))
            {
                prev = prev.wrapping_sub(*encoded.next().unwrap());
                *byte = prev;
            }
        }
        expected
    }

    /// Random lengths at random places in a larger buffer: whatever the
    /// alignment, nothing outside the output changes.
    #[test]
    fn delta_matches_the_byte_loop_at_every_offset() {
        let mut state = 13u64;
        let mut random = |below: usize| {
            let value = usize::from(filter_bytes(&mut state)) << 8;
            (value | usize::from(filter_bytes(&mut state))) % below
        };
        for round in 0..3000 {
            // Short blocks, whole groups give or take a byte, and any length.
            let len = match round % 4 {
                0 => random(40),
                1 => (16 * (1 + random(12)) * (1 + random(4)) + random(3)).saturating_sub(1),
                _ => random(3000),
            };
            let (from, to) = (random(33), random(33));
            let channels = 1 + random(if round % 8 == 0 { 32 } else { 5 }) as u8;
            let source: Vec<u8> = (0..from + len).map(|_| random(256) as u8).collect();
            let encoded = &source[from..];

            let mut out = vec![0xAAu8; to + len + 64];
            apply_delta_into(encoded, &mut out[to..to + len], channels);

            let case = format!("len {len} channels {channels} from {from} to {to}");
            assert!(
                out[to..to + len] == delta_byte_loop(encoded, channels),
                "{case}"
            );
            assert!(out[..to].iter().all(|&byte| byte == 0xAA), "{case}");
            assert!(out[to + len..].iter().all(|&byte| byte == 0xAA), "{case}");
        }
    }

    #[test]
    fn delta_matches_the_byte_loop_for_every_channel_count() {
        let mut state = 7u64;
        for len in (0..70usize).chain(125..=133).chain([255, 256, 1021, 4097]) {
            let src: Vec<u8> = (0..len).map(|_| filter_bytes(&mut state)).collect();
            for channels in 1..=32u8 {
                let expected = delta_byte_loop(&src, channels);
                let mut out = vec![0xAAu8; len];
                apply_delta_into(&src, &mut out, channels);
                assert_eq!(out, expected, "len {len} channels {channels}");
                let mut in_place = src.clone();
                apply_delta(&mut in_place, channels);
                assert_eq!(in_place, expected, "len {len} channels {channels}");
            }
        }
    }

    #[test]
    fn arm_matches_the_byte_loop() {
        let mut state = 11u64;
        for len in (0..40usize).chain([1021, 4096]) {
            let mut data: Vec<u8> = (0..len).map(|_| filter_bytes(&mut state)).collect();
            for word in data.as_chunks_mut::<4>().0.iter_mut().step_by(2) {
                word[3] = 0xEB;
            }
            for file_offset in [0u64, 3, 16, 0xFFFF_FFF0, 0x1_2345_6789] {
                let mut expected = data.clone();
                let mut i = 0;
                while i + 3 < len {
                    if expected[i + 3] == 0xEB {
                        let offset = u32::from(expected[i])
                            | (u32::from(expected[i + 1]) << 8)
                            | (u32::from(expected[i + 2]) << 16);
                        let position = (file_offset as u32).wrapping_add(i as u32) / 4;
                        let relative = offset.wrapping_sub(position);
                        expected[i] = relative as u8;
                        expected[i + 1] = (relative >> 8) as u8;
                        expected[i + 2] = (relative >> 16) as u8;
                    }
                    i += 4;
                }
                let mut out = data.clone();
                apply_arm(&mut out, file_offset);
                assert_eq!(out, expected, "len {len} offset {file_offset}");
            }
        }
    }
}
