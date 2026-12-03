//! Randomized stress for FFT decoding through the public codec.
//!
//! Every case encodes random input rows, decodes a random loss pattern from a
//! random selection of recovery rows, and compares each reconstructed row with
//! the bytes the encoder was given. The decoder a case ran is read from the
//! codec diagnostics: the direct matrix performs no additive transform, the
//! full FFT always does, and trivial geometries have no field at all.
//!
//! The CI tests cover both fields; one and two inputs, small, odd and
//! non-power-of-two input counts, 1,024 inputs and a cohort whose maps exceed
//! the matrix retention limit; capacities below and above the input count;
//! block sizes from one byte to past 64 KiB; losses densely around the 24-loss
//! cutoff and up to the whole capacity; surplus recovery rows; one and four
//! workers; and each decoder forced through `ExecutionOptions::fft_decoder`. The `#[ignore]`d variants draw random shapes for as long as
//! `PAR3_STRESS_SECONDS` asks (300 by default).
//!
//! Memory sweeps step the budget from far too small to ample: each step either
//! reconstructs the same bytes or refuses with a resource limit, the charged
//! peak never passes the limit, and the ledger is empty once the codec is
//! dropped. Cancellation sweeps cancel at a random callback on every route and
//! require either a correct result or `Cancelled`, with the same ledger check.
#![allow(clippy::field_reassign_with_default)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use par3_rs::fft::{FftCodec, FftDecoder, FftGeometry, FftInput};
use par3_rs::runtime::{EngineError, ExecutionOptions, MemoryBudget};

/// Deterministic random source; every failure message names its seed.
struct Rng(blake3::OutputReader);

impl Rng {
    fn new(label: &str, seed: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"par3-rs FFT stress ");
        hasher.update(label.as_bytes());
        hasher.update(&seed.to_le_bytes());
        Self(hasher.finalize_xof())
    }
    fn next(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
    fn bytes(&mut self, count: usize) -> Vec<u8> {
        let mut out = vec![0; count];
        self.0.fill(&mut out);
        out
    }
    /// `count` distinct values from `0..domain`, in random order.
    fn sample(&mut self, domain: usize, count: usize) -> Vec<usize> {
        let mut all: Vec<usize> = (0..domain).collect();
        for i in 0..count {
            let other = i + self.below(domain - i);
            all.swap(i, other);
        }
        all.truncate(count);
        all
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Trivial,
    Matrix,
    Full,
}

/// One encoded cohort: its input rows and every recovery row of its capacity.
struct Fixture {
    geometry: FftGeometry,
    block: usize,
    data: Vec<Vec<u8>>,
    parity: Vec<Vec<u8>>,
}

fn options(budget: usize, workers: usize, stripe: usize) -> ExecutionOptions {
    let mut options = ExecutionOptions::default();
    options.memory = MemoryBudget::new(budget);
    options.workers = workers;
    options.stripe_bytes = stripe;
    options
}

fn fixture(inputs: u64, capacity_log2: i8, block: usize, rng: &mut Rng) -> Fixture {
    let geometry = FftGeometry::new(inputs, capacity_log2).unwrap();
    assert!(
        geometry.is_trivial() || block.is_multiple_of(geometry.field_bytes()),
        "fixture block {block} is not field aligned"
    );
    let data: Vec<Vec<u8>> = (0..geometry.inputs()).map(|_| rng.bytes(block)).collect();
    let mut parity = vec![vec![0; block]; geometry.capacity()];
    let codec = FftCodec::new(geometry, options(1 << 30, 1, 64 << 10)).unwrap();
    codec
        .encode(
            block as u64,
            0,
            geometry.capacity(),
            |index, offset, out| {
                let at = offset as usize;
                out.copy_from_slice(&data[index][at..at + out.len()]);
                Ok(())
            },
            |index, offset, bytes| {
                let at = offset as usize;
                parity[index][at..at + bytes.len()].copy_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
    Fixture {
        geometry,
        block,
        data,
        parity,
    }
}

/// What a decode observed besides its result.
struct Decoded {
    route: Route,
    peak: usize,
}

/// Decode `lost` from `recovery` with fresh `options`. A successful decode
/// must have written every byte of every lost row exactly once, in order,
/// and nothing else, and read no lost row and no unsupplied recovery row.
/// `interrupt` runs on every callback with its running count, before the
/// callback's own work; it may cancel. The ledger must be empty once the
/// codec is gone, whatever the outcome.
fn decode(
    fx: &Fixture,
    options: &ExecutionOptions,
    lost: &[usize],
    recovery: &[usize],
    consume: bool,
    interrupt: &(dyn Fn(u64) + Sync),
) -> Result<Decoded, EngineError> {
    let calls = AtomicU64::new(0);
    let tick = || interrupt(calls.fetch_add(1, Ordering::Relaxed));
    let transforms = options.diagnostics.codec().transform_calls;
    let result = (|| {
        let codec = FftCodec::new(fx.geometry, options.clone())?;
        let mut out = vec![Vec::new(); fx.geometry.inputs()];
        let consumed = Mutex::new(vec![0usize; fx.geometry.inputs() + fx.geometry.capacity()]);
        let consumer = |row: FftInput, offset: u64, bytes: &[u8]| {
            tick();
            let (slot, source) = match row {
                FftInput::Original(i) => (i, &fx.data[i]),
                FftInput::Recovery(r) => (fx.geometry.inputs() + r, &fx.parity[r]),
            };
            let at = offset as usize;
            assert_eq!(bytes, &source[at..at + bytes.len()], "consumed {row:?}");
            consumed.lock().unwrap()[slot] += bytes.len();
            Ok(())
        };
        codec.decode_with(
            fx.block as u64,
            lost,
            recovery,
            |row, offset, buffer| {
                tick();
                let source = match row {
                    FftInput::Original(i) => {
                        assert!(!lost.contains(&i), "read lost input {i}");
                        &fx.data[i]
                    }
                    FftInput::Recovery(r) => {
                        assert!(recovery.contains(&r), "read unsupplied recovery {r}");
                        &fx.parity[r]
                    }
                };
                let at = offset as usize;
                buffer.copy_from_slice(&source[at..at + buffer.len()]);
                Ok(())
            },
            consume.then_some(&consumer as &par3_rs::fft::FftConsumer<'_>),
            |index, offset, bytes| {
                tick();
                assert!(lost.contains(&index), "wrote intact input {index}");
                assert_eq!(out[index].len(), offset as usize, "gap in row {index}");
                out[index].extend_from_slice(bytes);
                Ok(())
            },
        )?;
        for &i in lost {
            assert!(out[i] == fx.data[i], "row {i} was not restored");
        }
        if consume {
            for (slot, count) in consumed.into_inner().unwrap().into_iter().enumerate() {
                let supplied = if slot < fx.geometry.inputs() {
                    !lost.contains(&slot)
                } else {
                    recovery.contains(&(slot - fx.geometry.inputs()))
                };
                let expected = if supplied { fx.block } else { 0 };
                assert_eq!(count, expected, "slot {slot} consumed {count} bytes");
            }
        }
        Ok(())
    })();
    let peak = options.memory.peak();
    assert!(
        peak <= options.memory.limit(),
        "peak {peak} passed the {} limit",
        options.memory.limit()
    );
    assert_eq!(options.memory.used(), 0, "the codec left bytes charged");
    assert_eq!(
        options.memory.ledger().current(),
        0,
        "the ledger kept bytes"
    );
    result.map(|()| Decoded {
        route: if fx.geometry.is_trivial() {
            Route::Trivial
        } else if options.diagnostics.codec().transform_calls == transforms {
            Route::Matrix
        } else {
            Route::Full
        },
        peak,
    })
}

fn none(_: u64) {}

/// The decoder each case must take with an ample budget: trivial geometries
/// have one, losses past 24 take the full FFT, and lighter losses take the
/// matrix unless the stripe is a wide GF(2^16) one, where either may run.
fn expected(
    geometry: FftGeometry,
    losses: usize,
    recovery: usize,
    block: usize,
    stripe: usize,
) -> Option<Route> {
    // The selector's estimate of the matrix maps; see `ENGINE.md`.
    let maps = (geometry.inputs() + recovery - losses.min(recovery))
        * losses
        * size_of::<reedsolomon_rs::gf_simd::LinearMap16>();
    if geometry.is_trivial() {
        Some(Route::Trivial)
    } else if losses > 24 {
        Some(Route::Full)
    } else if geometry.field_bytes() == 2 && losses >= 16 && maps > 8 << 20 {
        // A narrow stripe's two capacity banks always fit these budgets.
        (block.min(stripe) <= 64 << 10).then_some(Route::Full)
    } else if geometry.field_bytes() == 1 || block.min(stripe) <= 64 << 10 {
        Some(Route::Matrix)
    } else {
        None
    }
}

/// Loss counts for a cohort that can lose at most `most` rows: dense around
/// the cutoff and at both ends, plus two random counts.
fn loss_counts(most: usize, rng: &mut Rng) -> Vec<usize> {
    let mut counts: Vec<usize> = [1, 2, 15, 16, 23, 24, 25, 26, most.saturating_sub(1), most]
        .into_iter()
        .chain([1 + rng.below(most), 1 + rng.below(most)])
        .filter(|&count| (1..=most).contains(&count))
        .collect();
    counts.sort_unstable();
    counts.dedup();
    counts
}

/// A recovery selection for `losses` losses: the lowest rows, the highest
/// rows, or a random draw, each with up to two surplus rows when the
/// capacity has them.
fn recovery_for(capacity: usize, losses: usize, rng: &mut Rng) -> Vec<usize> {
    let count = losses + rng.below((capacity - losses).min(2) + 1);
    match rng.below(3) {
        0 => (0..count).collect(),
        1 => (capacity - count..capacity).rev().collect(),
        _ => rng.sample(capacity, count),
    }
}

/// Run every loss count of `fx` under each worker count and stripe.
fn sweep_losses(fx: &Fixture, stripes: &[usize], rng: &mut Rng, label: &str) -> usize {
    let g = fx.geometry;
    let most = if g.is_trivial() {
        1
    } else {
        g.inputs().min(g.capacity())
    };
    let mut cases = 0;
    for losses in loss_counts(most, rng) {
        let lost = rng.sample(g.inputs(), losses);
        let recovery = recovery_for(g.capacity(), losses, rng);
        for &workers in &[1, 4] {
            for &stripe in stripes {
                let options = options(256 << 20, workers, stripe);
                let consume = rng.below(2) == 0;
                let decoded = decode(fx, &options, &lost, &recovery, consume, &none)
                    .unwrap_or_else(|error| {
                        panic!(
                            "{label}: {} inputs, capacity {}, block {}, {losses} losses, \
                             w{workers}, stripe {stripe}: {error:?}",
                            g.inputs(),
                            g.capacity(),
                            fx.block
                        )
                    });
                if let Some(route) = expected(g, losses, recovery.len(), fx.block, stripe) {
                    assert_eq!(
                        decoded.route,
                        route,
                        "{label}: {} inputs, capacity {}, {losses} losses, stripe {stripe}",
                        g.inputs(),
                        g.capacity()
                    );
                }
                cases += 1;
            }
        }
        if g.is_trivial() {
            continue;
        }
        // Each forced decoder restores the same bytes at every loss count.
        for (decoder, route) in [
            (FftDecoder::Matrix, Route::Matrix),
            (FftDecoder::Full, Route::Full),
        ] {
            let mut options = options(
                256 << 20,
                1 + 3 * rng.below(2),
                stripes[rng.below(stripes.len())],
            );
            options.fft_decoder = decoder;
            let consume = rng.below(2) == 0;
            let decoded =
                decode(fx, &options, &lost, &recovery, consume, &none).unwrap_or_else(|error| {
                    panic!(
                        "{label}: forced {decoder:?}, {} inputs, capacity {}, block {}, \
                         {losses} losses: {error:?}",
                        g.inputs(),
                        g.capacity(),
                        fx.block
                    )
                });
            assert_eq!(
                decoded.route, route,
                "{label}: forced {decoder:?}, {losses} losses"
            );
            cases += 1;
        }
    }
    cases
}

/// Both fields, every route, and the loss counts around the cutoff, on
/// shapes small enough for CI.
#[test]
fn random_losses_restore_the_encoded_bytes_on_every_route() {
    // (inputs, capacity exponent, block sizes). Each shape stays below a few
    // MiB of input so the whole sweep runs in seconds.
    let shapes: &[(u64, i8, &[usize])] = &[
        // Trivial: one input copied, one recovery row as the XOR of inputs.
        (1, 2, &[1, 17]),
        (6, 0, &[3, 4097]),
        // GF(2^8): two inputs, capacity above the inputs, odd counts, a
        // capacity-wide cohort around the cutoff, a full 256-point domain.
        (2, 1, &[1, 3]),
        (3, 3, &[5, 65537]),
        (37, 5, &[17, 4097]),
        (100, 5, &[1000, 65536]),
        (128, 7, &[65, 1001]),
        (192, 6, &[513, 70001]),
        // GF(2^16): a non-power-of-two cohort, one with capacity under the
        // cutoff, the 1,024-input control shape, capacity 256, and a cohort
        // whose 24-loss maps exceed what the matrix retains.
        (300, 5, &[2, 4098, 65538]),
        (257, 4, &[18]),
        (1024, 7, &[258, 4096]),
        (700, 8, &[66]),
        (3072, 5, &[130]),
    ];
    let mut cases = 0;
    for (shape, &(inputs, log2, blocks)) in shapes.iter().enumerate() {
        for &block in blocks {
            let mut rng = Rng::new("losses", (shape * 1000 + block) as u64);
            let fx = fixture(inputs, log2, block, &mut rng);
            // The default stripe, and a narrow one that splits every block
            // past a few hundred bytes into several stripes.
            let narrow = (block / 3).max(2) / 2 * 2;
            cases += sweep_losses(&fx, &[64 << 10, narrow], &mut rng, "ci");
        }
    }
    assert!(cases > 300, "only {cases} cases ran");
}

/// The wide GF(2^16) rule: with a stripe past 64 KiB, a budget that fits the
/// full FFT's banks but not the matrix's banks plus maps sends 24 losses to
/// the full FFT. The budget sweep must reach both decoders at 24 losses, and
/// every step must either restore the bytes or refuse with a resource limit.
#[test]
fn a_budget_sweep_reaches_both_decoders_on_a_wide_gf16_stripe() {
    let mut rng = Rng::new("wide", 0);
    let fx = fixture(300, 5, 65538, &mut rng);
    let mut routes = Vec::new();
    for losses in [1, 24, 25] {
        let lost = rng.sample(300, losses);
        let recovery = rng.sample(32, losses + 1);
        let mut limit = 64 << 10;
        while limit <= 96 << 20 {
            let options = options(limit, 4, 1 << 20);
            match decode(&fx, &options, &lost, &recovery, true, &none) {
                Ok(decoded) => {
                    if losses > 24 {
                        assert_eq!(decoded.route, Route::Full, "limit {limit}");
                    }
                    routes.push((losses, limit, decoded.route, decoded.peak));
                }
                Err(EngineError::ResourceLimit(_)) => {}
                Err(other) => panic!("{losses} losses, limit {limit}: {other:?}"),
            }
            limit += limit / 8;
        }
    }
    for route in [Route::Matrix, Route::Full] {
        assert!(
            routes
                .iter()
                .any(|&(losses, _, taken, _)| losses == 24 && taken == route),
            "no budget sent 24 losses to {route:?}: {routes:?}"
        );
    }
    // Once a budget admits a decode, every larger one does too.
    for losses in [1, 24, 25] {
        let admitted: Vec<usize> = routes
            .iter()
            .filter(|r| r.0 == losses)
            .map(|r| r.1)
            .collect();
        assert!(!admitted.is_empty(), "{losses} losses never fit");
        let mut limit = admitted[0];
        for &next in &admitted[1..] {
            assert_eq!(
                next,
                limit + limit / 8,
                "{losses} losses: a gap after {limit}"
            );
            limit = next;
        }
    }
}

/// Budgets from far too small to ample on representative shapes of each
/// route: every step restores the bytes or refuses with a resource limit,
/// never another error, and leaves the ledger empty.
#[test]
fn budget_sweeps_restore_or_refuse_on_every_route() {
    let shapes: &[(u64, i8, usize, &[usize])] = &[
        (1, 2, 4097, &[1]),
        (6, 0, 4097, &[1]),
        (128, 7, 4097, &[1, 24, 25, 128]),
        (1024, 7, 258, &[1, 24, 25, 128]),
        (300, 5, 65538, &[2, 24, 32]),
    ];
    for (shape, &(inputs, log2, block, losses)) in shapes.iter().enumerate() {
        let mut rng = Rng::new("budget", shape as u64);
        let fx = fixture(inputs, log2, block, &mut rng);
        let g = fx.geometry;
        for &count in losses {
            let lost = rng.sample(g.inputs(), count);
            let recovery = recovery_for(g.capacity(), count, &mut rng);
            for workers in [1, 4] {
                let mut admitted = 0;
                let mut limit = 4 << 10;
                while limit <= 128 << 20 {
                    let options = options(limit, workers, 64 << 10);
                    match decode(&fx, &options, &lost, &recovery, workers == 4, &none) {
                        Ok(_) => admitted += 1,
                        Err(EngineError::ResourceLimit(_)) => {}
                        Err(other) => panic!(
                            "{inputs}+2^{log2} {count} losses w{workers} limit {limit}: {other:?}"
                        ),
                    }
                    limit += limit / 4;
                }
                assert!(admitted > 0, "{inputs}+2^{log2} {count} losses never fit");
            }
        }
    }
}

/// A single-input set's recovery rows are copies of its one block, so the
/// first supplied row restores it. A consumer still sees every supplied row
/// once, as on the other decoders; without one the copies are not read.
#[test]
fn a_trivial_decode_hands_every_supplied_row_to_its_consumer() {
    let mut rng = Rng::new("trivial consumer", 0);
    let fx = fixture(1, 2, 3 * 1024 + 7, &mut rng);
    for workers in [1, 4] {
        for recovery in [vec![2, 0, 3], vec![1], vec![3, 2, 1, 0]] {
            let options = options(1 << 20, workers, 1024);
            // `decode` asserts each supplied row was consumed block-size bytes.
            let decoded = decode(&fx, &options, &[0], &recovery, true, &none).unwrap();
            assert_eq!(decoded.route, Route::Trivial);
            let reads = Mutex::new(vec![0usize; fx.geometry.capacity()]);
            let codec = FftCodec::new(fx.geometry, options).unwrap();
            let mut out = Vec::new();
            codec
                .decode(
                    fx.block as u64,
                    &[0],
                    &recovery,
                    |row, offset, buffer| {
                        let FftInput::Recovery(r) = row else {
                            panic!("read {row:?}");
                        };
                        reads.lock().unwrap()[r] += buffer.len();
                        let at = offset as usize;
                        buffer.copy_from_slice(&fx.parity[r][at..at + buffer.len()]);
                        Ok(())
                    },
                    |_, _, bytes| {
                        out.extend_from_slice(bytes);
                        Ok(())
                    },
                )
                .unwrap();
            assert!(out == fx.data[0], "{recovery:?} did not restore the block");
            let reads = reads.into_inner().unwrap();
            for (r, count) in reads.into_iter().enumerate() {
                let expected = if r == recovery[0] { fx.block } else { 0 };
                assert_eq!(count, expected, "{recovery:?}: row {r} read {count} bytes");
            }
        }
    }
}

/// Cancel at a random callback of a decode on every route, with and without
/// workers and a consumer. The decode either finishes with the right bytes,
/// because the cancellation came after its last check, or returns
/// `Cancelled`; either way the ledger is empty once the codec is gone.
#[test]
fn cancellation_at_random_callbacks_refunds_every_route() {
    cancellation_rounds(4, 0);
}

fn cancellation_rounds(rounds: u64, offset: u64) {
    // (inputs, capacity exponent, block, losses, stripe, route)
    let shapes = [
        (1u64, 2i8, 4097usize, 1usize, 1024usize, Route::Trivial),
        (6, 0, 4097, 1, 1024, Route::Trivial),
        (128, 7, 4097, 7, 1024, Route::Matrix),
        (128, 7, 4097, 60, 1024, Route::Full),
        (1024, 7, 2050, 24, 1024, Route::Matrix),
        (1024, 7, 2050, 100, 1024, Route::Full),
    ];
    for round in offset..offset + rounds {
        for (shape, &(inputs, log2, block, losses, stripe, route)) in shapes.iter().enumerate() {
            let mut rng = Rng::new("cancel", round * 100 + shape as u64);
            let fx = fixture(inputs, log2, block, &mut rng);
            let lost = rng.sample(fx.geometry.inputs(), losses);
            let recovery = recovery_for(fx.geometry.capacity(), losses, &mut rng);
            for workers in [1, 4] {
                let consume = rng.below(2) == 0;
                // Count the callbacks of an uninterrupted decode first.
                let total = AtomicU64::new(0);
                let counted = options(256 << 20, workers, stripe);
                let decoded = decode(&fx, &counted, &lost, &recovery, consume, &|n| {
                    total.fetch_max(n + 1, Ordering::Relaxed);
                })
                .unwrap();
                assert_eq!(decoded.route, route, "shape {shape}");
                let total = total.into_inner();
                let at = rng.next() % total;
                let options = options(256 << 20, workers, stripe);
                let cancel = options.cancel.clone();
                match decode(&fx, &options, &lost, &recovery, consume, &|n| {
                    if n == at {
                        cancel.cancel();
                    }
                }) {
                    Ok(_) | Err(EngineError::Cancelled) => {}
                    Err(other) => panic!("shape {shape} w{workers} at {at}/{total}: {other:?}"),
                }
            }
        }
    }
}

fn stress_seconds() -> Duration {
    Duration::from_secs(
        std::env::var("PAR3_STRESS_SECONDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(300),
    )
}

/// Random shapes for `PAR3_STRESS_SECONDS`: any field, input count from 1
/// to 4,096 (and occasionally a domain of 65,536), capacity up to 512, any
/// aligned block up to 160 KiB within a 48 MiB fixture, and every loss count
/// the cohort can carry around and away from the cutoff.
#[test]
#[ignore = "long stress; run with --ignored and PAR3_STRESS_SECONDS"]
fn long_random_shapes_restore_the_encoded_bytes() {
    let deadline = Instant::now() + stress_seconds();
    let mut seed = std::env::var("PAR3_STRESS_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1u64);
    let mut cases = 0;
    while Instant::now() < deadline {
        let mut rng = Rng::new("long", seed);
        let (inputs, log2) = loop {
            let log2 = rng.below(10) as i8;
            let inputs = match rng.below(8) {
                0 => 1 + rng.below(4),
                1 => 60_000 + rng.below(1000),
                2..=4 => 1 + rng.below(300),
                _ => 1 + rng.below(4096),
            } as u64;
            if FftGeometry::new(inputs, log2).is_ok() {
                break (inputs, log2);
            }
        };
        let geometry = FftGeometry::new(inputs, log2).unwrap();
        let unit = if geometry.is_trivial() {
            1
        } else {
            geometry.field_bytes()
        };
        let cap = ((48usize << 20) / inputs as usize).clamp(unit, 160 << 10);
        let block = match rng.below(4) {
            0 => unit * (1 + rng.below(8)),
            1 => (64 << 10) + unit * rng.below(3),
            _ => unit * (1 + rng.below(cap / unit)),
        }
        .min(cap / unit * unit)
        .max(unit);
        let fx = fixture(inputs, log2, block, &mut rng);
        let stripe = match rng.below(3) {
            0 => 64 << 10,
            1 => (unit * (1 + rng.below(4096))).max(2),
            _ => 1 << 20,
        };
        cases += sweep_losses(&fx, &[stripe], &mut rng, &format!("seed {seed}"));
        seed += 1;
    }
    eprintln!("long random shapes: {cases} decodes over {} seeds", seed);
}

/// The cancellation sweep for `PAR3_STRESS_SECONDS`.
#[test]
#[ignore = "long stress; run with --ignored and PAR3_STRESS_SECONDS"]
fn long_cancellation_rounds() {
    let deadline = Instant::now() + stress_seconds();
    let mut round = 1000;
    while Instant::now() < deadline {
        cancellation_rounds(1, round);
        round += 1;
    }
    eprintln!("long cancellation: {} rounds", round - 1000);
}
