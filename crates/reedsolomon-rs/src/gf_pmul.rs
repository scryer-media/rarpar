//! Element-wise GF(2^16) multiply: `dst[i] = a[i] * b[i]`.
//!
//! Sequential recovery-matrix exponents are built by iterated multiplication,
//! avoiding a log/antilog `pow` for every element.
//!
//! On aarch64, each 32-byte block uses `vld2` to split both operands into
//! even/odd byte planes, six PMULLs to form Karatsuba partials, and the packed
//! Barrett reduction shared with input-batch CLMUL. The scalar tail handles
//! arbitrary even lengths. This operation overwrites `dst`; it does not
//! accumulate.
//!
//! Non-NEON targets use the scalar fallback.

use crate::gf;

/// `dst[i] = a[i] * b[i]` over LE u16 words.
///
/// # Panics
///
/// Panics if the slice lengths differ or are odd.
pub fn pmul_region(dst: &mut [u8], a: &[u8], b: &[u8]) {
    assert_eq!(a.len(), dst.len(), "operand lengths must match dst");
    assert_eq!(b.len(), dst.len(), "operand lengths must match dst");
    assert!(dst.len().is_multiple_of(2), "region length must be even");

    if dst.is_empty() {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        // The SHA3 flavor changes only the reduction's internal operations;
        // both paths are byte-identical in output.
        if std::arch::is_aarch64_feature_detected!("sha3") {
            unsafe { pmul_region_neon_sha3(dst, a, b) };
        } else {
            unsafe { pmul_region_neon(dst, a, b) };
        }
        return;
    }

    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    if crate::arm::neon() {
        // SAFETY: NEON was detected; the operands have the destination's
        // length and are shared borrows distinct from it.
        unsafe { pmul_region_arm(dst, a, b) };
        return;
    }

    #[allow(unreachable_code)]
    pmul_region_scalar(dst, a, b);
}

/// [`pmul_region_neon_body`] on 32-bit ARM: whole 32-byte blocks in
/// assembly, then the scalar tail.
///
/// # Safety
/// NEON must be available; the three slices have equal lengths.
#[cfg(all(target_arch = "arm", target_endian = "little"))]
unsafe fn pmul_region_arm(dst: &mut [u8], a: &[u8], b: &[u8]) {
    let blocks = dst.len() / 32;
    // SAFETY: the caller's contract.
    unsafe { crate::arm::gf16_pmul(dst.as_mut_ptr(), a.as_ptr(), b.as_ptr(), blocks) };
    let vec_len = blocks * 32;
    if vec_len < dst.len() {
        pmul_region_scalar(&mut dst[vec_len..], &a[vec_len..], &b[vec_len..]);
    }
}

/// Scalar reference/fallback: one `gf::mul` per word.
fn pmul_region_scalar(dst: &mut [u8], a: &[u8], b: &[u8]) {
    for w in 0..dst.len() / 2 {
        let av = u16::from_le_bytes([a[w * 2], a[w * 2 + 1]]);
        let bv = u16::from_le_bytes([b[w * 2], b[w * 2 + 1]]);
        let bytes = gf::mul(av, bv).to_le_bytes();
        dst[w * 2] = bytes[0];
        dst[w * 2 + 1] = bytes[1];
    }
}

/// Shared NEON element-wise multiply body.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn pmul_region_neon_body<const SHA3: bool>(dst: &mut [u8], a: &[u8], b: &[u8]) {
    use crate::gf_simd::{ClmulPartials, clmul_barrett_reduce};
    use std::arch::aarch64::*;

    let len = dst.len();
    let vec_len = len & !31;

    unsafe {
        let mut offset = 0usize;
        while offset < vec_len {
            let d1 = vld2q_u8(a.as_ptr().add(offset));
            let d2 = vld2q_u8(b.as_ptr().add(offset));
            let a_lo = vreinterpretq_p8_u8(d1.0);
            let a_hi = vreinterpretq_p8_u8(d1.1);
            let b_lo = vreinterpretq_p8_u8(d2.0);
            let b_hi = vreinterpretq_p8_u8(d2.1);
            let a_mid = vreinterpretq_p8_u8(veorq_u8(d1.0, d1.1));
            let b_mid = vreinterpretq_p8_u8(veorq_u8(d2.0, d2.1));

            let partials = ClmulPartials {
                low1: vmull_p8(vget_low_p8(a_lo), vget_low_p8(b_lo)),
                low2: vmull_high_p8(a_lo, b_lo),
                mid1: vmull_p8(vget_low_p8(a_mid), vget_low_p8(b_mid)),
                mid2: vmull_high_p8(a_mid, b_mid),
                high1: vmull_p8(vget_low_p8(a_hi), vget_low_p8(b_hi)),
                high2: vmull_high_p8(a_hi, b_hi),
            };
            let r = clmul_barrett_reduce::<SHA3>(partials);

            let out = uint8x16x2_t(veorq_u8(r[0], r[1]), veorq_u8(r[2], r[3]));
            vst2q_u8(dst.as_mut_ptr().add(offset), out);

            offset += 32;
        }
    }

    if vec_len < len {
        let (da, db) = (&a[vec_len..], &b[vec_len..]);
        pmul_region_scalar(&mut dst[vec_len..], da, db);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn pmul_region_neon(dst: &mut [u8], a: &[u8], b: &[u8]) {
    unsafe { pmul_region_neon_body::<false>(dst, a, b) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn pmul_region_neon_sha3(dst: &mut [u8], a: &[u8], b: &[u8]) {
    unsafe { pmul_region_neon_body::<true>(dst, a, b) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Reference sweep: dispatched path and (on aarch64) both direct kernel
    /// flavors against a per-word `gf::mul` reference, across block-tail
    /// straddles and operand edge patterns.
    #[test]
    fn pmul_region_matches_gf_mul() {
        let mut state = 0x0123_4567_89AB_CDEFu64;
        for &len in &[2usize, 30, 32, 34, 64, 96, 4094, 4096] {
            for pattern in 0..3 {
                let gen_byte = |state: &mut u64, i: usize| -> u8 {
                    match pattern {
                        0 => xorshift(state) as u8,
                        1 => [0x00, 0x01, 0xFF][i % 3], // 0/1/edge words
                        _ => 0xFF,                      // all-ones saturation
                    }
                };
                let a: Vec<u8> = (0..len).map(|i| gen_byte(&mut state, i)).collect();
                let b: Vec<u8> = (0..len).map(|i| gen_byte(&mut state, i + 1)).collect();

                let mut reference = vec![0u8; len];
                pmul_region_scalar(&mut reference, &a, &b);

                let mut dispatched = vec![0u8; len];
                pmul_region(&mut dispatched, &a, &b);
                assert_eq!(dispatched, reference, "dispatched len={len} pat={pattern}");

                #[cfg(target_arch = "aarch64")]
                {
                    let mut plain = vec![0u8; len];
                    unsafe { pmul_region_neon(&mut plain, &a, &b) };
                    assert_eq!(plain, reference, "neon len={len} pat={pattern}");

                    if std::arch::is_aarch64_feature_detected!("sha3") {
                        let mut sha3 = vec![0u8; len];
                        unsafe { pmul_region_neon_sha3(&mut sha3, &a, &b) };
                        assert_eq!(sha3, reference, "sha3 len={len} pat={pattern}");
                    }
                }

                #[cfg(all(target_arch = "arm", target_endian = "little"))]
                {
                    assert!(crate::arm::detected(), "test host reports NEON");
                    let mut direct = vec![0u8; len];
                    unsafe { pmul_region_arm(&mut direct, &a, &b) };
                    assert_eq!(direct, reference, "arm len={len} pat={pattern}");
                }
            }
        }
    }

    /// The identity the matrix fast-fill relies on: c^e == c * c^(e-1),
    /// element-wise across a row.
    #[test]
    fn pmul_iterated_equals_pow() {
        let constants = gf::input_slice_constants(64);
        let base: Vec<u8> = constants.iter().flat_map(|c| c.to_le_bytes()).collect();
        let mut row: Vec<u8> = constants.iter().flat_map(|_| 1u16.to_le_bytes()).collect();

        for exp in 1u32..=40 {
            let prev = row.clone();
            pmul_region(&mut row, &prev, &base);
            let expected: Vec<u8> = constants
                .iter()
                .flat_map(|&c| gf::pow(c, exp).to_le_bytes())
                .collect();
            assert_eq!(row, expected, "exp={exp}");
        }
    }

    /// The 32-bit ARM routine at every alignment of the three regions 0..15,
    /// lengths through two blocks past each boundary, with 0, 1, generator
    /// powers and random words in both operands.
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    #[test]
    fn pmul_region_arm_every_alignment() {
        if !crate::arm::detected() {
            eprintln!("SKIP: this CPU has no NEON");
            return;
        }
        let mut state = 0x5851_F42D_4C95_7F2Du64;
        let words = [0u16, 1, 2, 0x8000, 0xFFFF, gf::pow(2, 15), gf::pow(2, 1000)];
        let place = |data: &[u8], align: usize| {
            let mut buf = vec![0xC3u8; data.len() + 64];
            let at = (16 - buf.as_ptr() as usize % 16) % 16 + align;
            buf[at..at + data.len()].copy_from_slice(data);
            (buf, at)
        };
        let mut cases = Vec::new();
        for len in (0..=160).step_by(2) {
            cases.extend([(len, 0, 0, 0), (len, 1, 2, 3), (len, 15, 15, 15)]);
        }
        for len in [0usize, 2, 30, 32, 34, 62, 64, 66, 96, 130] {
            for da in 0..16 {
                for sa in 0..16 {
                    cases.push((len, da, sa, (sa * 7 + da) % 16));
                }
            }
        }
        for (len, da, aa, ba) in cases {
            let mut word = |i: usize| -> [u8; 2] {
                if i.is_multiple_of(3) {
                    words[(i / 3) % words.len()].to_le_bytes()
                } else {
                    (xorshift(&mut state) as u16).to_le_bytes()
                }
            };
            let a: Vec<u8> = (0..len / 2).flat_map(&mut word).collect();
            let b: Vec<u8> = (0..len / 2).flat_map(&mut word).collect();
            let mut reference = vec![0u8; len];
            pmul_region_scalar(&mut reference, &a, &b);
            let (pa, a_at) = place(&a, aa);
            let (pb, b_at) = place(&b, ba);
            let (mut pd, d_at) = place(&vec![0x5A; len], da);
            unsafe {
                pmul_region_arm(
                    &mut pd[d_at..d_at + len],
                    &pa[a_at..a_at + len],
                    &pb[b_at..b_at + len],
                )
            };
            assert_eq!(
                &pd[d_at..d_at + len],
                &reference[..],
                "len={len} {da}/{aa}/{ba}"
            );
            assert!(
                pd[..d_at]
                    .iter()
                    .chain(&pd[d_at + len..])
                    .all(|&x| x == 0xC3)
            );
        }
    }

    /// NEON against scalar for the element-wise product, 1 MiB regions, one
    /// thread. Run in release with `--ignored --nocapture`.
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    #[test]
    #[ignore = "throughput measurement"]
    fn arm_pmul_throughput_vs_scalar() {
        use crate::gf_simd::arm_tests::{pair, report};
        use std::hint::black_box;
        const LEN: usize = 1 << 20;
        let mut state = 0x7777_1234_ABCD_0001u64;
        let a: Vec<u8> = (0..LEN).map(|_| xorshift(&mut state) as u8).collect();
        let b: Vec<u8> = (0..LEN).map(|_| xorshift(&mut state) as u8).collect();
        let mut dst = vec![0u8; LEN];
        let rates = pair(LEN, |neon| unsafe {
            if neon {
                pmul_region_arm(&mut dst, black_box(&a), &b)
            } else {
                pmul_region_scalar(&mut dst, black_box(&a), &b)
            }
        });
        report("gf16", "pmul_region", rates);
    }
}
