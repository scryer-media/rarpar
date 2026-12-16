//! The HMAC-SHA256 primitive the RAR5 key derivation runs on — and *only* that
//! derivation.
//!
//! # Why the KDF has its own HMAC
//!
//! RAR5's PBKDF2 signs a 32-byte message up to 2^24 times under one key, so the
//! derivation's cost is the per-tag overhead, not the bytes hashed. Two shapes
//! matter:
//!
//! * **Cached ipad/opad.** UnRAR's own form (`crypt5.cpp:22-46,51-76`:
//!   `ICtxOpt`/`RCtxOpt`) absorbs the `key ⊕ 0x36…` and `key ⊕ 0x5c…` blocks
//!   into two SHA-256 states **once**; every tag then resumes from a copy of
//!   those. Per tag that is exactly two SHA-256 compressions — one inner, one
//!   outer — with no allocation and no key re-derivation. That is what
//!   [`KdfHmacKey`] holds.
//! * **No FFI on the per-iteration path.** The compression itself goes through
//!   the `sha2` crate's [`compress256`] on *every* backend, not through the
//!   selected [`crate::crypto::backend`]. `sha2` picks a hardware SHA-256
//!   backend at runtime (ARMv8 `sha256h`/`sha256h2`/`sha256su0`/`sha256su1` on
//!   `aarch64`, SHA-NI on x86), so the compressions are the same instructions
//!   aws-lc would issue — but each iteration is a plain call instead of two
//!   `SHA256_Update` + two `SHA256_Final` crossings into C, and the resumable
//!   state is a bare `[u32; 8]` instead of a 112-byte `SHA256_CTX`. On aarch64
//!   the aws-lc-backed form measured ~62 ns/iter against ~47 ns/iter for the
//!   RustCrypto one; routing only the KDF here removes that gap on every
//!   backend at once. On 32-bit ARM `sha2` has no hardware backend, so where
//!   the CPU has the AArch32 SHA-256 instructions (`AT_HWCAP2` bit 3) the
//!   compression is `sha256_arm.inc` instead; `RARPAR_ARM_SHA=0` pins `sha2`.
//!
//! Nothing else moves: AES, SHA-1, and the non-KDF SHA-256 / HMAC uses stay on
//! whichever backend the target selected. This module is the *sole* HMAC used
//! inside the derivation loop, and its output is plain HMAC-SHA256 (RFC 2104) —
//! proven against the active backend's HMAC over a wide corpus in the tests
//! below.

use sha2::block_api::compress256;
use zeroize::Zeroize;

/// SHA-256 block size in bytes — the HMAC key-padding width (RFC 4868).
const BLOCK: usize = 64;
/// SHA-256 digest size in bytes.
const OUT: usize = 32;

/// SHA-256 initial state (FIPS 180-4 §5.3.3).
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 compression of whole blocks into `state`.
#[inline(always)]
fn compress(state: &mut [u32; 8], blocks: &[[u8; BLOCK]]) {
    #[cfg(unrar_arm_kernel)]
    if arm::sha2() {
        // SAFETY: `sha2` established the SHA-256 instructions.
        unsafe { arm::compress(state, blocks) };
        return;
    }
    compress256(state, blocks);
}

/// A key with its ipad/opad SHA-256 states already absorbed.
///
/// Build it once per derivation ([`KdfHmacKey::new`]) and sign every PBKDF2
/// iteration from it ([`KdfHmacKey::sign`]); signing never mutates it.
pub(crate) struct KdfHmacKey {
    /// State after absorbing `key ⊕ 0x36…` (UnRAR's `ICtxOpt`).
    inner: [u32; 8],
    /// State after absorbing `key ⊕ 0x5c…` (UnRAR's `RCtxOpt`).
    outer: [u32; 8],
}

impl Drop for KdfHmacKey {
    fn drop(&mut self) {
        // Both states are password-derived; wipe them on the way out.
        self.inner.zeroize();
        self.outer.zeroize();
    }
}

/// Absorb one `key ⊕ pad_byte` block from the SHA-256 IV and return the state.
///
/// `key` must be at most [`BLOCK`] bytes; bytes past its end keep the bare pad
/// byte, which is HMAC's zero-padding rule.
fn primed_state(pad_byte: u8, key: &[u8]) -> [u32; 8] {
    debug_assert!(key.len() <= BLOCK);
    let mut pad = [pad_byte; BLOCK];
    for (slot, byte) in pad.iter_mut().zip(key) {
        *slot ^= *byte;
    }
    let mut state = SHA256_IV;
    compress(&mut state, core::slice::from_ref(&pad));
    pad.zeroize();
    state
}

/// Absorb `data` into `state` and apply SHA-256's length padding, where
/// `prefix` bytes have already been absorbed into `state` (the ipad/opad block,
/// or 0 for a bare SHA-256). Returns the digest as big-endian bytes.
///
/// # Hygiene
///
/// This runs up to 2^24 times per derivation and deliberately does **not**
/// `zeroize` its scratch. Per-tag wiping cost more than the hashing did: a
/// volatile 128-byte scrub plus compiler fences on every call measured the whole
/// KDF *slower* than the aws-lc HMAC it replaced. The material worth wiping is
/// the key, and that is wiped once, in [`KdfHmacKey`]'s `Drop`; the caller
/// (`derive_rar5_material`) likewise wipes its own chain values once. This
/// matches the primitive it replaced, whose per-tag `SHA256_CTX` copies and
/// inner digest were also plain stack values.
#[inline]
fn absorb_and_finish(mut state: [u32; 8], prefix: usize, data: &[u8]) -> [u8; OUT] {
    let total_bits = (prefix as u64 + data.len() as u64) * 8;

    let (blocks, rest) = data.as_chunks::<BLOCK>();
    compress(&mut state, blocks);

    // Padding: 0x80, zeros, then the 64-bit big-endian bit length. `block`
    // starts zeroed and only `rest` and the 0x80 are ever written into it, so
    // the zero fill is already correct. The length field fits in this same
    // block when at least 9 bytes are free; otherwise it takes one more. RAR5
    // only ever signs 20- or 32-byte messages, so the single-block arm is the
    // hot one, and only that arm touches one 64-byte buffer.
    let mut block = [0u8; BLOCK];
    block[..rest.len()].copy_from_slice(rest);
    block[rest.len()] = 0x80;
    if rest.len() + 1 + 8 <= BLOCK {
        block[BLOCK - 8..].copy_from_slice(&total_bits.to_be_bytes());
        compress(&mut state, core::slice::from_ref(&block));
    } else {
        compress(&mut state, core::slice::from_ref(&block));
        let mut last = [0u8; BLOCK];
        last[BLOCK - 8..].copy_from_slice(&total_bits.to_be_bytes());
        compress(&mut state, core::slice::from_ref(&last));
    }

    let mut out = [0u8; OUT];
    for (word, chunk) in state.iter().zip(out.as_chunks_mut::<4>().0.iter_mut()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl KdfHmacKey {
    /// Build the key: precompute and retain the ipad/opad states. Called once
    /// per derivation, never inside its loop.
    pub(crate) fn new(secret: &[u8]) -> Self {
        // RFC 2104 / UnRAR `crypt5.cpp:9-18`: over-long keys are replaced by
        // their own digest; shorter ones are zero-padded, which
        // `primed_state` does by XORing only over `secret.len()` bytes.
        if secret.len() > BLOCK {
            let mut hashed = sha256(secret);
            let key = Self {
                inner: primed_state(0x36, &hashed),
                outer: primed_state(0x5C, &hashed),
            };
            hashed.zeroize();
            key
        } else {
            Self {
                inner: primed_state(0x36, secret),
                outer: primed_state(0x5C, secret),
            }
        }
    }

    /// HMAC-SHA256 over `data`. Two SHA-256 compressions for the message sizes
    /// RAR5 signs, and no mutation of `self` — the whole point of the cached
    /// states is that the next iteration resumes from them again.
    #[inline]
    pub(crate) fn sign(&self, data: &[u8]) -> [u8; OUT] {
        let inner_digest = absorb_and_finish(self.inner, BLOCK, data);
        absorb_and_finish(self.outer, BLOCK, &inner_digest)
    }
}

/// SHA-256 over `data`, on the same compression the KDF uses.
///
/// Only reachable from [`KdfHmacKey::new`]'s over-long-key branch (RAR5
/// passwords are capped well under a block, so archives do not take it) — but
/// HMAC is only HMAC if that branch is right, and the tests exercise it.
fn sha256(data: &[u8]) -> [u8; OUT] {
    absorb_and_finish(SHA256_IV, 0, data)
}

/// The AArch32 SHA-256 block loop.
#[cfg(unrar_arm_kernel)]
mod arm {
    /// Whether the routine runs: the CPU has the SHA-256 instructions
    /// (`AT_HWCAP2` bit 3) and `RARPAR_ARM_SHA=0` does not pin `sha2`. Read
    /// once. Other operating systems use `sha2`.
    pub(super) fn sha2() -> bool {
        #[cfg(test)]
        if PORTABLE.get() {
            return false;
        }
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            if crate::crypto::arm_sha_pinned_off() {
                return false;
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                const HWCAP2_SHA2: libc::c_ulong = 1 << 3;
                // SAFETY: `getauxval` only reads the auxiliary vector.
                unsafe { libc::getauxval(libc::AT_HWCAP2) & HWCAP2_SHA2 != 0 }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            false
        })
    }

    #[cfg(test)]
    std::thread_local! {
        /// Keeps the current thread on `sha2`, for side-by-side measurement.
        pub(super) static PORTABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// This thread's calls of [`compress`], so the tests can tell the
        /// routine ran.
        pub(super) static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// # Safety
    ///
    /// The CPU has the SHA-256 instructions.
    #[inline(always)]
    pub(super) unsafe fn compress(state: &mut [u32; 8], blocks: &[[u8; super::BLOCK]]) {
        if blocks.is_empty() {
            return;
        }
        #[cfg(test)]
        CALLS.set(CALLS.get() + 1);
        // SAFETY: the caller's contract; `blocks` holds `blocks.len()` whole
        // blocks and the routine writes only the 32-byte state.
        unsafe { sha256_blocks_arm(state, blocks.as_ptr().cast(), blocks.len(), K.as_ptr()) }
    }

    /// The SHA-256 round constants (FIPS 180-4 section 4.2.2).
    static K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    /// `r0` the state, `r1` the blocks, `r2` the block count (nonzero), `r3`
    /// the constants. NEON registers only outside `d8`-`d15`, no stack.
    #[unsafe(naked)]
    unsafe extern "C" fn sha256_blocks_arm(
        _state: *mut [u32; 8],
        _blocks: *const u8,
        _nblocks: usize,
        _k: *const u32,
    ) {
        core::arch::naked_asm!(include_str!("sha256_arm.inc"), fpu_restore!())
    }

    /// The target's own `.fpu`, restored after the routine selects the
    /// crypto extension.
    #[cfg(unrar_arm_neon_target)]
    macro_rules! fpu_restore {
        () => {
            ".fpu neon"
        };
    }
    #[cfg(not(unrar_arm_neon_target))]
    macro_rules! fpu_restore {
        () => {
            ".fpu vfpv3-d16"
        };
    }
    use fpu_restore;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::backend;

    /// Deterministic xorshift64* PRNG — reproducible, adds no dependency.
    struct XorShift64(u64);

    impl XorShift64 {
        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                let bytes = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
    }

    /// The KDF HMAC must equal the ACTIVE backend's HMAC-SHA256 bit for bit —
    /// otherwise every RAR5 key derived before this existed would stop
    /// decrypting. Covers every key-length regime HMAC treats differently
    /// (short/zero-padded, exactly one block, over-long and therefore hashed
    /// down) crossed with message lengths straddling the SHA-256 block and
    /// padding boundaries, including the 20-byte salt block and 32-byte `U`
    /// RAR5 actually signs, and lengths that force the two-block padding tail.
    #[test]
    fn kdf_hmac_matches_the_active_backend_hmac() {
        let mut rng = XorShift64(0x5EED_0BAD_C0FF_EE11);
        let mut cases = 0usize;

        let key_lens = [
            0usize, 1, 8, 20, 32, 55, 56, 63, 64, 65, 96, 127, 128, 129, 200, 381,
        ];
        let data_lens = [
            0usize, 1, 16, 20, 31, 32, 33, 55, 56, 57, 63, 64, 65, 119, 120, 128, 129, 1000,
        ];

        for key_len in key_lens {
            let mut secret = vec![0u8; key_len];
            rng.fill(&mut secret);
            let kdf_key = KdfHmacKey::new(&secret);
            let backend_key = backend::hmac_sha256_key(&secret);

            for data_len in data_lens {
                let mut data = vec![0u8; data_len];
                rng.fill(&mut data);
                assert_eq!(
                    kdf_key.sign(&data),
                    backend::hmac_sha256(&backend_key, &data),
                    "kdf hmac diverged from the backend: key_len {key_len}, data_len {data_len}"
                );
                cases += 1;
            }

            // The key is reused across every PBKDF2 iteration, so prove a chain
            // of tags from the SAME key still tracks the backend — i.e. the
            // cached states are neither consumed nor mutated by signing.
            let mut u = [0u8; 32];
            rng.fill(&mut u);
            for round in 0..4 {
                let expected = backend::hmac_sha256(&backend_key, &u);
                u = kdf_key.sign(&u);
                assert_eq!(u, expected, "reused-key chain diverged at round {round}");
            }
        }

        assert!(cases >= 200, "expected >= 200 cases, ran {cases}");
    }

    /// The private SHA-256 that only the over-long-key branch reaches must be a
    /// real SHA-256, checked against the active backend's.
    #[test]
    fn kdf_sha256_matches_the_active_backend_sha256() {
        let mut rng = XorShift64(0x1234_5678_9ABC_DEF1);
        for len in [
            0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 4096,
        ] {
            let mut data = vec![0u8; len];
            rng.fill(&mut data);
            assert_eq!(
                sha256(&data),
                backend::sha256(&data),
                "sha256 mismatch at len {len}"
            );
        }
    }

    /// The KDF's SHA-256 on FIPS 180-4 examples and its HMAC on RFC 4231
    /// cases 1, 2, 3, 4, 6 and 7 (6 and 7 hash their 131-byte key down).
    /// Names the compression that ran.
    #[test]
    fn kdf_sha256_and_hmac_match_published_vectors() {
        fn unhex(text: &str) -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
                .collect()
        }
        #[cfg(unrar_arm_kernel)]
        let before = arm::CALLS.get();
        for (message, digest) in [
            (
                &b""[..],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(sha256(message).to_vec(), unhex(digest));
        }
        let long_key = vec![0xaa; 131];
        let cases: [(Vec<u8>, Vec<u8>, &str); 6] = [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                (1..=25).collect(),
                vec![0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                long_key.clone(),
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                long_key,
                b"This is a test using a larger than block-size key and a larger than \
block-size data. The key needs to be hashed before being used by the HMAC algorithm."
                    .to_vec(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (key, data, mac) in cases {
            assert_eq!(KdfHmacKey::new(&key).sign(&data).to_vec(), unhex(mac));
        }
        #[cfg(unrar_arm_kernel)]
        {
            let ran = arm::CALLS.get() > before;
            assert_eq!(ran, arm::sha2());
            eprintln!(
                "kdf sha256 path: {}",
                if ran {
                    "AArch32 SHA-256 instructions"
                } else {
                    "sha2 crate"
                }
            );
        }
    }

    /// The AArch32 routine against `sha2`'s compression from random states
    /// over one to five blocks at every start alignment 0 to 15.
    /// `UNRAR_EXPECT_SHA2` makes a host without the instructions a failure.
    #[cfg(unrar_arm_kernel)]
    #[test]
    fn arm_sha256_matches_sha2() {
        if !arm::sha2() {
            assert!(
                std::env::var_os("UNRAR_EXPECT_SHA2").is_none(),
                "UNRAR_EXPECT_SHA2 is set but the SHA-256 path is off"
            );
            eprintln!(
                "SKIP: SHA-256 instructions not selected (not reported, or RARPAR_ARM_SHA=0)"
            );
            return;
        }
        let before = arm::CALLS.get();
        let mut rng = XorShift64(0x0A32_5A20_0000_0001);
        let mut bytes = vec![0u8; 16 + 5 * BLOCK];
        rng.fill(&mut bytes);
        for nblocks in 1..=5 {
            for offset in 0..16 {
                let (blocks, _) = bytes[offset..offset + nblocks * BLOCK].as_chunks::<BLOCK>();
                let mut seed = [0u8; 32];
                rng.fill(&mut seed);
                let state: [u32; 8] = core::array::from_fn(|i| {
                    u32::from_le_bytes(seed[i * 4..][..4].try_into().unwrap())
                });
                let mut expected = state;
                compress256(&mut expected, blocks);
                let mut got = state;
                // SAFETY: `sha2` reported the instructions.
                unsafe { arm::compress(&mut got, blocks) };
                assert_eq!(got, expected, "{nblocks} blocks at offset {offset}");
            }
        }
        assert!(arm::CALLS.get() > before);
    }

    /// One RAR5 key derivation at the default 2^15 iterations with the
    /// AArch32 routine and with `sha2`, by thread CPU time, alternating
    /// within each of six rounds. Run with `--ignored --nocapture` on a
    /// release build.
    #[cfg(all(unrar_arm_kernel, any(target_os = "linux", target_os = "android")))]
    #[test]
    #[ignore = "benchmark"]
    fn arm_kdf_throughput() {
        const ROUNDS: usize = 6;
        assert!(arm::sha2(), "the routine must be selected");
        let thread_cpu = || {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid out-pointer.
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
            ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
        };
        let salt = [0x5a; 16];
        let derive = || crate::crypto::derive_rar5_material("correct horse", &salt, 15).unwrap();
        let reference = derive().key;
        let mut times = [Vec::with_capacity(ROUNDS), Vec::with_capacity(ROUNDS)];
        for _ in 0..ROUNDS {
            for (portable, samples) in [false, true].into_iter().zip(times.iter_mut()) {
                arm::PORTABLE.set(portable);
                let start = thread_cpu();
                let material = std::hint::black_box(derive());
                samples.push(thread_cpu() - start);
                assert_eq!(material.key, reference);
            }
        }
        arm::PORTABLE.set(false);
        for (name, samples) in ["AArch32 SHA-256", "sha2 crate"]
            .into_iter()
            .zip(times.iter_mut())
        {
            samples.sort_by(f64::total_cmp);
            println!(
                "rar5 kdf 2^15 {name}: best {:.2} median {:.2} ms (cpu)",
                samples[0] * 1e3,
                samples[ROUNDS / 2] * 1e3
            );
        }
    }
}
