//! Differential correctness tests for the multi-way BLAKE2sp kernel.
//!
//! The oracle for every check is `blake2s_simd`: the one-shot
//! `blake2sp::blake2sp` and the streaming `blake2sp::State`. We prove three
//! backends against it over the same corpus:
//!
//! * the portable [`Scalar`](super::simd::Scalar) kernel (arch-independent
//!   proof of the algorithm), via `update_scalar` / `finalize_scalar`;
//! * the compile-time [`Backend`](super::Backend) (NEON here on `aarch64`, or
//!   `simd128` under wasm), via the public `update` / `finalize`.
//!
//! The corpus covers every input length `0..=1088` exhaustively (empty,
//! sub-block, 64-block boundaries, 512-superblock boundaries, and past two
//! superblocks), random lengths up to 4 MiB, and ≥200 randomized streaming
//! chunk splittings. All randomness is a deterministic seeded splitmix64 — no
//! new dependencies, no entropy sources.

use super::Blake2spState;

/// Oracle: `blake2s_simd` one-shot BLAKE2sp.
fn oracle_oneshot(data: &[u8]) -> [u8; 32] {
    *blake2s_simd::blake2sp::blake2sp(data).as_array()
}

/// Oracle: `blake2s_simd` streaming BLAKE2sp over the given chunking.
fn oracle_streaming(chunks: &[&[u8]]) -> [u8; 32] {
    let mut state = blake2s_simd::blake2sp::State::new();
    for chunk in chunks {
        state.update(chunk);
    }
    *state.finalize().as_array()
}

/// Our one-shot via the compile-time SIMD backend (public path).
fn ours_oneshot_simd(data: &[u8]) -> [u8; 32] {
    super::hash(data)
}

/// Our one-shot via the portable scalar kernel.
fn ours_oneshot_scalar(data: &[u8]) -> [u8; 32] {
    let mut state = Blake2spState::new();
    state.update_scalar(data);
    state.finalize_scalar()
}

/// Deterministic splitmix64 PRNG (no external deps, seeded explicitly).
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Uniform-ish integer in `0..bound` (bound > 0).
    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    /// Fill `buf` with pseudo-random bytes.
    fn fill(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i + 8 <= buf.len() {
            buf[i..i + 8].copy_from_slice(&self.next_u64().to_le_bytes());
            i += 8;
        }
        if i < buf.len() {
            let tail = self.next_u64().to_le_bytes();
            let n = buf.len() - i;
            buf[i..].copy_from_slice(&tail[..n]);
        }
    }
}

/// Build a deterministic byte pattern of `len` bytes (distinct per index so
/// transpose/rotation bugs surface).
fn painted(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut rng = SplitMix64::new(0xABCD_1234_5678_9F01 ^ len as u64);
    for (i, b) in v.iter_mut().enumerate() {
        // Mix an index-dependent term with PRNG so both structured boundaries
        // and pseudo-random content are covered.
        *b = (i as u8) ^ (rng.next_u32() as u8);
    }
    v
}

/// Every length `0..=1088`, one-shot, scalar AND SIMD backends vs the oracle.
#[test]
fn exhaustive_lengths_oneshot() {
    let mut scalar_cases = 0usize;
    let mut simd_cases = 0usize;
    for len in 0..=1088usize {
        let data = painted(len);
        let expected = oracle_oneshot(&data);

        let got_scalar = ours_oneshot_scalar(&data);
        assert_eq!(
            got_scalar, expected,
            "scalar one-shot mismatch at len {len}"
        );
        scalar_cases += 1;

        let got_simd = ours_oneshot_simd(&data);
        assert_eq!(got_simd, expected, "SIMD one-shot mismatch at len {len}");
        simd_cases += 1;
    }
    assert_eq!(scalar_cases, 1089);
    assert_eq!(simd_cases, 1089);
}

/// Every length `0..=1088` fed one byte at a time (worst-case buffering path),
/// streaming, both backends vs the oracle streaming with the same split.
#[test]
fn exhaustive_lengths_streaming_one_byte() {
    for len in 0..=1088usize {
        let data = painted(len);
        let single: Vec<&[u8]> = data.chunks(1).collect();
        let expected = oracle_streaming(&single);

        // Scalar streaming, one byte per update.
        let mut s = Blake2spState::new();
        for chunk in &single {
            s.update_scalar(chunk);
        }
        assert_eq!(
            s.finalize_scalar(),
            expected,
            "scalar 1-byte streaming mismatch at len {len}"
        );

        // SIMD streaming, one byte per update.
        let mut h = Blake2spState::new();
        for chunk in &single {
            h.update(chunk);
        }
        assert_eq!(
            h.finalize(),
            expected,
            "SIMD 1-byte streaming mismatch at len {len}"
        );
    }
}

/// Randomized chunk splittings: ≥200 cases across a spread of sizes, comparing
/// our streaming SIMD result against the one-shot oracle.
#[test]
fn randomized_streaming_splits() {
    let mut rng = SplitMix64::new(0x0BAD_F00D_2545_F491);
    // Sizes chosen to straddle block (64) and super-block (512) boundaries and
    // to run well past two super-blocks.
    let sizes = [
        0usize, 1, 7, 63, 64, 65, 127, 128, 200, 448, 449, 511, 512, 513, 640, 1023, 1024, 1025,
        2048, 4096, 5000, 65_536, 131_072, 262_144,
    ];
    let mut cases = 0usize;
    for &size in &sizes {
        let mut data = vec![0u8; size];
        rng.fill(&mut data);
        // Several distinct random splittings per size.
        for _ in 0..10 {
            let mut chunks: Vec<&[u8]> = Vec::new();
            let mut pos = 0;
            while pos < data.len() {
                let remaining = data.len() - pos;
                // Chunk sizes biased small but occasionally large.
                let max = remaining.min(if rng.below(4) == 0 { 1024 } else { 96 });
                let take = if max == 0 { 0 } else { 1 + rng.below(max) };
                chunks.push(&data[pos..pos + take]);
                pos += take;
            }
            if chunks.is_empty() {
                chunks.push(&data[..]);
            }

            let expected = oracle_oneshot(&data);
            let expected_stream = oracle_streaming(&chunks);
            assert_eq!(
                expected, expected_stream,
                "oracle self-consistency (size {size})"
            );

            let mut h = Blake2spState::new();
            for chunk in &chunks {
                h.update(chunk);
            }
            assert_eq!(
                h.finalize(),
                expected,
                "SIMD streaming split mismatch (size {size})"
            );

            let mut s = Blake2spState::new();
            for chunk in &chunks {
                s.update_scalar(chunk);
            }
            assert_eq!(
                s.finalize_scalar(),
                expected,
                "scalar streaming split mismatch (size {size})"
            );

            cases += 1;
        }
    }
    assert!(
        cases >= 200,
        "expected >=200 randomized split cases, got {cases}"
    );
}

/// Random one-shot inputs up to 4 MiB, both backends vs the oracle.
#[test]
fn random_large_oneshot() {
    let mut rng = SplitMix64::new(0xDEAD_BEEF_CAFE_F00D);
    // A spread of sizes including up to 4 MiB.
    let sizes = [
        1_000usize,
        4_095,
        4_096,
        4_097,
        100_000,
        1_048_576,
        1_500_000,
        4 * 1024 * 1024,
    ];
    for &size in &sizes {
        let mut data = vec![0u8; size];
        rng.fill(&mut data);
        let expected = oracle_oneshot(&data);

        assert_eq!(
            ours_oneshot_simd(&data),
            expected,
            "SIMD large one-shot mismatch at size {size}"
        );
        assert_eq!(
            ours_oneshot_scalar(&data),
            expected,
            "scalar large one-shot mismatch at size {size}"
        );
    }
}

/// Idempotent finalize: calling `finalize` twice (and updating in between)
/// matches the oracle, mirroring `blake2s_simd`'s idempotency contract.
#[test]
fn finalize_is_idempotent() {
    let data = painted(1000);
    let (head, tail) = data.split_at(377);

    let mut h = Blake2spState::new();
    h.update(head);
    let mid = h.finalize();
    let mid_again = h.finalize();
    assert_eq!(mid, mid_again, "finalize not idempotent before more input");
    assert_eq!(mid, oracle_oneshot(head), "partial finalize mismatch");

    h.update(tail);
    let full = h.finalize();
    assert_eq!(
        full,
        h.finalize(),
        "finalize not idempotent after more input"
    );
    assert_eq!(full, oracle_oneshot(&data), "full finalize mismatch");
}

/// Known-answer vector from `blake2s_simd`'s own doctest, to catch any drift in
/// the whole pipeline independent of the oracle call.
#[test]
fn known_answer_foo() {
    // From blake2s_simd::blake2sp::blake2sp doc example.
    let expected_hex = "050dc5786037ea72cb9ed9d0324afcab03c97ec02e8c47368fc5dfb4cf49d8c9";
    let got = super::hash(b"foo");
    let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(got_hex, expected_hex);

    let got_scalar = ours_oneshot_scalar(b"foo");
    let got_scalar_hex: String = got_scalar.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(got_scalar_hex, expected_hex);
}

/// The ARMv7 assembly against [`compress4`](super::simd::compress4) over the
/// scalar operations, called directly: 1 to 5 blocks per lane at both
/// strides, every source alignment `0..16`, counters that carry into the high
/// word, and the final-block flags. `UNRAR_EXPECT_NEON` makes a CPU without
/// NEON a failure rather than a skip.
#[cfg(unrar_arm_kernel)]
#[test]
fn arm_kernel_matches_scalar() {
    use super::simd::{Scalar, arm, compress4};
    use super::{Blake2spState, arm_blocks, compress4_final};
    use std::sync::atomic::Ordering;

    if !arm::neon() {
        assert!(
            std::env::var_os("UNRAR_EXPECT_NEON").is_none(),
            "UNRAR_EXPECT_NEON is set but the CPU reports no NEON"
        );
        eprintln!("SKIP: NEON not selected (not reported, or RARPAR_ARM_NEON=0)");
        return;
    }
    let calls = arm::CALLS.load(Ordering::Relaxed);
    let mut rng = SplitMix64::new(0x5eed_a12e);
    let reference =
        |h: &[[u32; 4]; 8], blocks: [&[u8; 64]; 4], count: [u64; 4], f0: [u32; 4], f1: [u32; 4]| {
            let mut out = [[0u32; 4]; 8];
            // SAFETY: the Scalar backend uses no intrinsics.
            unsafe {
                let mut hg = Blake2spState::load_group::<Scalar>(h);
                compress4::<Scalar, true>(&mut hg, &blocks, count, f0, f1);
                Blake2spState::store_group::<Scalar>(&hg, &mut out);
            }
            out
        };
    let counts = [0u64, 64, (1 << 32) - 64, (1 << 32) - 128, u64::MAX - 63];
    for &step in &[256usize, 512] {
        for nblocks in 1..=5usize {
            for offset in 0..16usize {
                for &count in &counts {
                    let len = offset + (nblocks - 1) * step + 4 * 64;
                    let mut buf = vec![0u8; len];
                    rng.fill(&mut buf);
                    let data = &buf[offset..];
                    let mut h = [[0u32; 4]; 8];
                    for row in &mut h {
                        for word in row {
                            *word = rng.next_u32();
                        }
                    }
                    let mut expected = h;
                    for block in 0..nblocks {
                        let base = block * step;
                        let lane = |i: usize| -> &[u8; 64] {
                            data[base + i * 64..base + i * 64 + 64].try_into().unwrap()
                        };
                        let c = count.wrapping_add(64 * (block as u64 + 1));
                        expected = reference(
                            &expected,
                            [lane(0), lane(1), lane(2), lane(3)],
                            [c; 4],
                            [0; 4],
                            [0; 4],
                        );
                    }
                    let mut got = h;
                    // SAFETY: NEON is present; `data` holds the blocks read.
                    unsafe { arm_blocks(&mut got, data.as_ptr(), nblocks, step, count) };
                    assert_eq!(
                        got, expected,
                        "step {step}, {nblocks} blocks, offset {offset}, count {count:#x}"
                    );
                }
            }
        }
    }
    // The final-block path: per-lane counters and flags.
    for offset in 0..16usize {
        let mut buf = vec![0u8; offset + 4 * 64];
        rng.fill(&mut buf);
        let data = &buf[offset..];
        let lane = |i: usize| -> &[u8; 64] { data[i * 64..i * 64 + 64].try_into().unwrap() };
        let blocks = [lane(0), lane(1), lane(2), lane(3)];
        let mut h = [[0u32; 4]; 8];
        for row in &mut h {
            for word in row {
                *word = rng.next_u32();
            }
        }
        let count = [1, (1 << 32) - 1, 1 << 32, rng.next_u64()];
        let f0 = [u32::MAX, 0, u32::MAX, 0];
        let f1 = [u32::MAX, u32::MAX, 0, 0];
        let expected = reference(&h, blocks, count, f0, f1);
        let mut got = [[0u32; 4]; 8];
        // SAFETY: the backend contract of `compress4_final`.
        unsafe { compress4_final::<super::Backend>(&h, &mut got, &blocks, count, f0, f1) };
        assert_eq!(got, expected, "final block, offset {offset}");
    }
    assert!(
        arm::CALLS.load(Ordering::Relaxed) > calls,
        "the assembly did not run"
    );
}

/// On ARMv7 the hash runs the assembly exactly when NEON is selected, and
/// says which path ran.
#[cfg(unrar_arm_kernel)]
#[test]
fn arm_hash_takes_the_selected_path() {
    use super::simd::arm;
    use std::sync::atomic::Ordering;

    let mut data = vec![0u8; 64 * 1024];
    SplitMix64::new(11).fill(&mut data);
    let calls = arm::CALLS.load(Ordering::Relaxed);
    assert_eq!(super::hash(&data), oracle_oneshot(&data));
    let ran = arm::CALLS.load(Ordering::Relaxed) > calls;
    assert_eq!(ran, arm::neon());
    eprintln!(
        "blake2sp arm path: {}",
        if ran {
            "NEON assembly"
        } else {
            "scalar operations"
        }
    );
}

/// Throughput of the whole-tree hash with the ARMv7 assembly, the scalar
/// operations and the `blake2s_simd` crate, over 4 MiB, by thread CPU time,
/// the three alternating within each of six rounds.
#[cfg(all(unrar_arm_kernel, any(target_os = "linux", target_os = "android")))]
#[test]
#[ignore = "benchmark"]
fn arm_kernel_throughput() {
    use std::hint::black_box;
    const ROUNDS: usize = 6;

    assert!(super::simd::arm::neon(), "the kernel must be selected");
    let mut data = vec![0u8; 4 << 20];
    SplitMix64::new(7).fill(&mut data);
    let thread_cpu = || {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid out-pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
    };
    type Route<'a> = &'a dyn Fn(&[u8]) -> [u8; 32];
    let routes: [(&str, Route<'_>); 3] = [
        ("kernel", &|d| super::hash(d)),
        ("scalar ops", &|d| ours_oneshot_scalar(d)),
        ("blake2s_simd", &|d| oracle_oneshot(d)),
    ];
    let mut times = vec![Vec::with_capacity(ROUNDS); routes.len()];
    for _ in 0..ROUNDS {
        for ((_, run), samples) in routes.iter().zip(times.iter_mut()) {
            let start = thread_cpu();
            black_box(run(black_box(&data)));
            samples.push(thread_cpu() - start);
        }
    }
    for ((name, _), samples) in routes.iter().zip(times.iter_mut()) {
        samples.sort_by(f64::total_cmp);
        let rate = |secs: f64| data.len() as f64 / secs / 1e6;
        println!(
            "blake2sp arm {name}: best {:.0} median {:.0} MB/s (cpu)",
            rate(samples[0]),
            rate(samples[ROUNDS / 2])
        );
    }
}
