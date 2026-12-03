//! End-to-end FFT repair stress: create a set with par3-rs, damage regenerated
//! inputs in memory or in temporary files, withhold some recovery volumes,
//! repair, and compare every output with the original bytes.
//!
//! The decoder a repair ran is read from the codec diagnostics, which count
//! additive transforms: the direct matrix performs none, the full FFT always
//! does. A cohort with more than 24 losses must therefore show transforms and
//! a repair whose cohorts all lose 24 or fewer must show none (every stripe
//! here is 64 KiB or narrower and no cohort is wide enough for its maps to
//! exceed 8 MiB, so neither early full-FFT rule applies).
//!
//! Covered: both fields; one cohort and three interleaved cohorts whose
//! damage sends them to different decoders in one repair; 256 KiB blocks
//! under the default 64 KiB stripe, which the matrix reads in groups of
//! adjacent stripes; file tails packed into shared blocks; one and four
//! workers; in-memory sources, temporary files repaired into another
//! directory, and temporary files repaired in place. Budget sweeps step the
//! memory limit from far too small to ample; cancellation sweeps cancel at a
//! random progress event of the repair. Each decoder forced through
//! `ExecutionOptions::fft_decoder` repairs a mixed repair on its own. The `#[ignore]`d variant repeats
//! random damage for `PAR3_STRESS_SECONDS` (300 by default).
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use par3_rs::creation::{
    CreationCodec, CreationOptions, CreationPlan, CreationSource, Deduplication, VolumeLayout,
};
use par3_rs::fft::FftDecoder;
use par3_rs::ingest::{PacketScanner, ScanEvent};
use par3_rs::runtime::{
    EngineError, ExecutionOptions, MemoryBudget, ProgressCallback, ProgressPhase, Stage,
};
use par3_rs::session::{Par3RepairSession, RepairStatus};
use par3_rs::source::{DiskSourceAccess, MemorySourceAccess, SourceAccess, SourceId};
use par3_rs::{InputSetId, ScanLimits};

fn random(label: &str, seed: u64) -> blake3::OutputReader {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"par3-rs FFT session stress ");
    hasher.update(label.as_bytes());
    hasher.update(&seed.to_le_bytes());
    hasher.finalize_xof()
}

fn below(rng: &mut blake3::OutputReader, bound: usize) -> usize {
    let mut bytes = [0; 8];
    rng.fill(&mut bytes);
    (u64::from_le_bytes(bytes) % bound as u64) as usize
}

/// A created set: its files, its carriers (one row of recovery per volume),
/// and what it was created with.
struct Set {
    _tree: common::TempTree,
    id: InputSetId,
    files: Vec<(String, Vec<u8>)>,
    volumes: Vec<PathBuf>,
    index: Vec<PathBuf>,
    block: u64,
    cohorts: u64,
    capacity: u64,
}

/// One large file of `blocks` whole blocks plus an odd tail, and `small`
/// short files whose tails pack into shared blocks.
fn create(label: &str, block: u64, blocks: u64, small: usize, log2: i8, cohorts: u64) -> Set {
    let mut rng = random(label, 0);
    let mut files = Vec::new();
    let mut big = vec![0; (block * blocks + block / 3 + 1) as usize];
    rng.fill(&mut big);
    files.push(("big.bin".to_owned(), big));
    for i in 0..small {
        let mut bytes = vec![0; 1 + below(&mut rng, block as usize / 4)];
        rng.fill(&mut bytes);
        files.push((format!("small/{i}.bin"), bytes));
    }
    let mut access = MemorySourceAccess::default();
    let mut sources = Vec::new();
    for (i, (name, bytes)) in files.iter().enumerate() {
        access.insert(SourceId(i as u64 + 1), 1, bytes.clone().into());
        sources.push(CreationSource {
            name: name.clone(),
            source: SourceId(i as u64 + 1),
        });
    }
    let capacity = 1u64 << log2;
    let mut options = CreationOptions {
        block_size: block,
        recovery_count: capacity * cohorts,
        codec: CreationCodec::Fft {
            capacity_log2: log2,
            interleave: cohorts - 1,
        },
        // Aligned deduplication packs file tails into shared blocks.
        deduplication: Deduplication::Aligned,
        volumes: VolumeLayout::Uniform(cohorts),
        ..CreationOptions::default()
    };
    options.execution.workers = 4;
    let tree = common::TempTree::new(label);
    let plan = CreationPlan::build(Arc::new(access), &sources, options).unwrap();
    let id = plan.input_set_id();
    let carriers = plan.execute(&tree.path().join("set"), tree.path()).unwrap();
    let (volumes, index): (Vec<_>, Vec<_>) = carriers.into_iter().partition(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains(".vol"))
    });
    assert_eq!(volumes.len() as u64, capacity, "one volume per row");
    Set {
        _tree: tree,
        id,
        files,
        volumes,
        index,
        block,
        cohorts,
        capacity,
    }
}

/// Where the damaged inputs live and where the repair writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sources {
    Memory,
    /// Temporary files, repaired into a separate directory.
    Files,
    /// Temporary files, repaired into their own directory.
    InPlace,
}

/// Damage: whole blocks of the large file by index, plus every small file.
struct Damage {
    blocks: Vec<u64>,
    small: bool,
    /// Recovery volumes not offered to the session.
    withheld: Vec<usize>,
}

fn damaged(set: &Set, damage: &Damage) -> Vec<(String, Vec<u8>)> {
    let mut files = set.files.clone();
    for &block in &damage.blocks {
        let at = (block * set.block + 777 % set.block) as usize;
        files[0].1[at] ^= 0x5a;
    }
    if damage.small {
        for (_, bytes) in &mut files[1..] {
            let at = bytes.len() / 2;
            bytes[at] ^= 0x01;
        }
    }
    files
}

/// What one repair attempt observed.
struct Outcome {
    result: Result<(), EngineError>,
    /// Losses per damaged cohort, from the assessment.
    losses: Vec<u64>,
    transforms: u64,
    /// Source read calls the repair itself made, after assessment.
    repair_reads: u64,
}

/// Build a session over the damaged inputs, assess, and repair. A successful
/// repair must reproduce every original byte; any outcome must leave the
/// ledger empty once the session is gone and keep the charged peak within the
/// limit, and an interrupted repair may only install correct files.
fn repair(set: &Set, damage: &Damage, sources: Sources, options: &ExecutionOptions) -> Outcome {
    let files = damaged(set, damage);
    let input = common::TempTree::new("fft-session-input");
    let output_tree = common::TempTree::new("fft-session-output");
    let output: &Path = if sources == Sources::InPlace {
        input.path()
    } else {
        output_tree.path()
    };
    let access: Arc<dyn SourceAccess> = if sources == Sources::Memory {
        let mut access = MemorySourceAccess::default();
        for (i, (_, bytes)) in files.iter().enumerate() {
            access.insert(SourceId(i as u64 + 1), 2, bytes.clone().into());
        }
        Arc::new(access)
    } else {
        let mut access = DiskSourceAccess::with_options(options.clone());
        for (i, (name, bytes)) in files.iter().enumerate() {
            access.insert(SourceId(i as u64 + 1), input.write(name, bytes));
        }
        Arc::new(access)
    };
    let mut losses = Vec::new();
    let transforms = options.diagnostics.codec().transform_calls;
    let mut installed = Vec::new();
    let mut reads = 0;
    let result = (|| {
        let mut session = Par3RepairSession::new(set.id, access, options.clone())?;
        for (i, (name, _)) in files.iter().enumerate() {
            session.bind_file(name, SourceId(i as u64 + 1))?;
        }
        let carriers = set.index.iter().chain(
            set.volumes
                .iter()
                .enumerate()
                .filter(|(i, _)| !damage.withheld.contains(i))
                .map(|(_, path)| path),
        );
        for path in carriers {
            let mut disk = DiskSourceAccess::with_options(options.clone());
            disk.insert(SourceId(99), path.clone());
            let mut scanner = PacketScanner::new(
                Arc::new(disk),
                SourceId(99),
                options.clone(),
                ScanLimits::default(),
            )?;
            loop {
                match scanner.poll()? {
                    ScanEvent::Packet(packet) => {
                        session.merge(packet)?;
                    }
                    ScanEvent::End => break,
                    ScanEvent::NeedData { .. } => panic!("incomplete carrier"),
                }
            }
        }
        let assessment = session.assess()?;
        assert_eq!(
            assessment.status,
            RepairStatus::Ready,
            "damage beyond recovery"
        );
        losses = assessment
            .requirements
            .iter()
            .map(|need| need.lost)
            .collect();
        reads = options.diagnostics.source_io().read_calls;
        match session.repair(output, false) {
            Ok(report) => {
                installed = report.installed.iter().map(|f| f.path.clone()).collect();
                Ok(())
            }
            Err(EngineError::RepairInterrupted {
                installed: done,
                cause,
                ..
            }) => {
                installed = done.iter().map(|f| f.path.clone()).collect();
                Err(*cause)
            }
            Err(error) => Err(error),
        }
    })();
    for path in &installed {
        let name = path.strip_prefix(output).unwrap().to_str().unwrap();
        let original = &set.files.iter().find(|(n, _)| n == name).unwrap().1;
        assert!(
            std::fs::read(path).unwrap() == *original,
            "{name} was installed with the wrong bytes"
        );
    }
    if result.is_ok() {
        for (name, bytes) in &set.files {
            let path = output.join(name);
            // A file the repair did not need to write stays as its input was.
            let written = std::fs::read(&path)
                .unwrap_or_else(|_| files.iter().find(|(n, _)| n == name).unwrap().1.clone());
            assert!(written == *bytes, "{name} differs after repair");
        }
    }
    let limit = options.memory.limit();
    assert!(options.memory.peak() <= limit, "peak passed the limit");
    assert_eq!(options.memory.used(), 0, "the session left bytes charged");
    for (category, entry) in options.memory.ledger().iter() {
        assert_eq!(entry.current, 0, "{} kept bytes", category.name());
    }
    Outcome {
        result,
        losses,
        transforms: options.diagnostics.codec().transform_calls - transforms,
        repair_reads: options.diagnostics.source_io().read_calls - reads,
    }
}

fn options(budget: usize, workers: usize) -> ExecutionOptions {
    let mut options = ExecutionOptions::default();
    options.memory = MemoryBudget::new(budget);
    options.workers = workers;
    options
}

/// A successful repair took the decoders its cohorts' losses call for.
fn check_route(outcome: &Outcome, label: &str) {
    outcome
        .result
        .as_ref()
        .unwrap_or_else(|e| panic!("{label}: {e:?}"));
    let heavy = outcome.losses.iter().any(|&lost| lost > 24);
    assert_eq!(
        outcome.transforms > 0,
        heavy,
        "{label}: losses {:?}, {} transforms",
        outcome.losses,
        outcome.transforms
    );
}

/// `count` distinct blocks of the large file, `stride` apart from `first`.
fn blocks(first: u64, stride: u64, count: u64) -> Vec<u64> {
    (0..count).map(|i| first + i * stride).collect()
}

/// One cohort in each field at losses around the cutoff and at the whole
/// capacity, with recovery volumes withheld where the capacity has spare
/// rows, through every kind of source and with one and four workers.
#[test]
fn single_cohort_repairs_restore_every_byte_around_the_cutoff() {
    for (label, block, count, log2) in [("gf8", 4096u64, 120u64, 5i8), ("gf16", 2048, 330, 6)] {
        let set = create(label, block, count, 3, log2, 1);
        for (case, &losses) in [1u64, 23, 24, 25, 26, set.capacity - 1].iter().enumerate() {
            let spare = (set.capacity - losses) as usize;
            let damage = Damage {
                blocks: blocks(case as u64, 3, losses),
                small: false,
                withheld: (0..spare.min(3))
                    .map(|i| i * 5 % set.volumes.len())
                    .collect(),
            };
            for (workers, sources) in [
                (1, Sources::Memory),
                (4, Sources::Memory),
                (4, Sources::Files),
                (1, Sources::InPlace),
            ] {
                let outcome = repair(&set, &damage, sources, &options(256 << 20, workers));
                assert_eq!(outcome.losses, [losses], "{label}");
                check_route(
                    &outcome,
                    &format!("{label} {losses} w{workers} {sources:?}"),
                );
            }
        }
        // Up to the whole capacity, with the shared blocks holding the small
        // files' tails among the losses. The tails fill one or two blocks.
        let damage = Damage {
            blocks: blocks(0, 2, set.capacity - 2),
            small: true,
            withheld: Vec::new(),
        };
        let outcome = repair(&set, &damage, Sources::Memory, &options(256 << 20, 4));
        assert!(
            outcome.losses[0] >= set.capacity - 1 && outcome.losses[0] <= set.capacity,
            "{label}: {:?}",
            outcome.losses
        );
        check_route(&outcome, &format!("{label} capacity"));
    }
}

/// Three interleaved cohorts damaged so that one runs the full FFT and the
/// others the matrix, in one repair.
#[test]
fn interleaved_cohorts_take_their_own_decoders_in_one_repair() {
    let set = create("cohorts", 4096, 240, 2, 5, 3);
    // Every third block lands in one cohort.
    let mut heavy = blocks(0, 3, 27);
    heavy.extend(blocks(1, 3, 5));
    heavy.extend(blocks(2, 3, 24));
    for workers in [1, 4] {
        let damage = Damage {
            blocks: heavy.clone(),
            small: false,
            withheld: vec![3, 7],
        };
        let outcome = repair(&set, &damage, Sources::Memory, &options(256 << 20, workers));
        let mut losses = outcome.losses.clone();
        losses.sort_unstable();
        assert_eq!(losses, [5, 24, 27]);
        check_route(&outcome, &format!("mixed cohorts w{workers}"));
        // Only matrix cohorts.
        let damage = Damage {
            blocks: blocks(0, 1, 30),
            small: true,
            withheld: Vec::new(),
        };
        let outcome = repair(&set, &damage, Sources::Files, &options(256 << 20, workers));
        assert!(outcome.losses.iter().all(|&lost| lost <= 24));
        check_route(&outcome, &format!("light cohorts w{workers}"));
    }
}

/// A forced decoder repairs every cohort of a mixed repair: the matrix on
/// a 27-loss cohort, full FFT on 5-loss ones. `repair` checks every byte.
#[test]
fn a_forced_decoder_repairs_every_cohort() {
    let set = create("forced", 4096, 240, 2, 5, 3);
    let mut heavy = blocks(0, 3, 27);
    heavy.extend(blocks(1, 3, 5));
    heavy.extend(blocks(2, 3, 24));
    for (decoder, transforms) in [(FftDecoder::Matrix, false), (FftDecoder::Full, true)] {
        for workers in [1, 4] {
            let damage = Damage {
                blocks: heavy.clone(),
                small: false,
                withheld: vec![3, 7],
            };
            let mut options = options(256 << 20, workers);
            options.fft_decoder = decoder;
            let outcome = repair(&set, &damage, Sources::Files, &options);
            assert!(
                outcome.result.is_ok(),
                "{decoder:?} w{workers}: {:?}",
                outcome.result
            );
            assert_eq!(
                outcome.transforms > 0,
                transforms,
                "{decoder:?} w{workers} took the other decoder"
            );
        }
    }
}

/// Blocks four stripes wide: the matrix reads a group of adjacent stripes
/// in one call where the repair adapter allows it, so it must read fewer
/// times than one call per stripe of every input it needs.
#[test]
fn grouped_reads_restore_every_byte_with_fewer_calls() {
    let block = 256 << 10;
    let set = create("grouped", block, 40, 2, 4, 1);
    for losses in [1u64, 4, 16] {
        for workers in [1, 4] {
            let damage = Damage {
                blocks: blocks(3, 2, losses),
                small: false,
                withheld: Vec::new(),
            };
            let options = options(256 << 20, workers);
            let outcome = repair(&set, &damage, Sources::Memory, &options);
            check_route(&outcome, &format!("grouped {losses} w{workers}"));
            // One call per stripe would take at least this many: every
            // whole block of the large file, or the recovery row standing in
            // for it, in four stripes each.
            let stripes = block / options.stripe_bytes as u64;
            let calls = outcome.repair_reads;
            eprintln!("grouped {losses} losses w{workers}: {calls} repair reads");
            assert!(
                calls < 40 * stripes,
                "{losses} losses w{workers}: {calls} reads for 40 rows of {stripes} stripes"
            );
        }
    }
}

/// Budgets from far too small to ample, at 24 and 25 losses in each field:
/// every step repairs every byte or refuses with a resource limit, and the
/// ledger is empty afterwards. At 24 losses the ample budgets run the matrix.
#[test]
fn session_budget_sweeps_repair_or_refuse() {
    // Successful 24-loss repairs by decoder: [matrix, full FFT].
    let mut light_budget_routes = [0; 2];
    for (label, block, count, log2) in [
        ("budget8", 4096u64, 100u64, 5i8),
        ("budget16", 2048, 300, 5),
    ] {
        let set = create(label, block, count, 2, log2, 1);
        for losses in [24u64, 25] {
            let damage = Damage {
                blocks: blocks(1, 3, losses),
                small: false,
                withheld: Vec::new(),
            };
            for workers in [1, 4] {
                let mut admitted = 0;
                let mut limit = 64 << 10;
                while limit <= 64 << 20 {
                    let outcome = repair(&set, &damage, Sources::Memory, &options(limit, workers));
                    match outcome.result {
                        Ok(()) => {
                            admitted += 1;
                            // A budget that refuses the matrix sends a light
                            // cohort to the full FFT, so only heavy damage
                            // has one decoder here.
                            if losses > 24 {
                                check_route(&outcome, &format!("{label} {losses} at {limit}"));
                            } else {
                                light_budget_routes[usize::from(outcome.transforms > 0)] += 1;
                            }
                        }
                        Err(EngineError::ResourceLimit(_)) => {}
                        Err(other) => panic!("{label} {losses} w{workers} at {limit}: {other:?}"),
                    }
                    limit += limit / 4;
                }
                assert!(admitted > 0, "{label} {losses} w{workers} never fit");
            }
        }
    }
    eprintln!("24-loss repairs by budget, [matrix, full FFT]: {light_budget_routes:?}");
    assert!(light_budget_routes[0] > 0, "no budget ran the matrix");
}

/// Cancel at a random progress event once the repair has begun, on the
/// matrix route, the full FFT and the grouped reads. The repair either
/// finishes with every byte right or stops with `Cancelled`, installing only
/// correct files, and a fresh session then repairs the same inputs.
#[test]
fn cancelling_a_repair_at_random_events_refunds_and_installs_nothing_wrong() {
    session_cancellation_rounds(3, 0);
}

fn session_cancellation_rounds(rounds: u64, offset: u64) {
    let sets = [
        (create("cancel8", 4096, 90, 2, 5, 1), 7u64),
        (create("cancel16", 2048, 300, 2, 6, 1), 40),
        (create("cancel-grouped", 256 << 10, 24, 1, 4, 1), 3),
    ];
    for round in offset..offset + rounds {
        for (set, losses) in &sets {
            let mut rng = random("cancel", round);
            let damage = Damage {
                blocks: blocks(below(&mut rng, 3) as u64, 2, *losses),
                small: below(&mut rng, 2) == 0,
                withheld: Vec::new(),
            };
            for (workers, sources) in [(1, Sources::Memory), (4, Sources::Files)] {
                let events = AtomicU64::new(0);
                let counted = Arc::new(AtomicBool::new(false));
                let mut plain = options(256 << 20, workers);
                let (seen, flag) = (Arc::new(events), counted.clone());
                let tally = seen.clone();
                plain.progress = Some(ProgressCallback::new(move |event| {
                    if event.stage == Stage::Repair && event.phase == ProgressPhase::Begin {
                        flag.store(true, Ordering::Relaxed);
                    }
                    if flag.load(Ordering::Relaxed) {
                        tally.fetch_add(1, Ordering::Relaxed);
                    }
                }));
                check_route(
                    &repair(set, &damage, sources, &plain),
                    &format!("cancel baseline {losses}"),
                );
                let total = seen.load(Ordering::Relaxed);
                assert!(total > 2, "only {total} progress events");
                let at = 1 + below(&mut rng, total as usize - 1) as u64;
                let mut options = options(256 << 20, workers);
                let cancel = options.cancel.clone();
                let armed = Arc::new(AtomicBool::new(false));
                let count = Arc::new(AtomicU64::new(0));
                options.progress = Some(ProgressCallback::new(move |event| {
                    if event.stage == Stage::Repair && event.phase == ProgressPhase::Begin {
                        armed.store(true, Ordering::Relaxed);
                    }
                    if armed.load(Ordering::Relaxed)
                        && count.fetch_add(1, Ordering::Relaxed) + 1 == at
                    {
                        cancel.cancel();
                    }
                }));
                let outcome = repair(set, &damage, sources, &options);
                match &outcome.result {
                    Ok(()) | Err(EngineError::Cancelled) => {}
                    Err(other) => panic!("{losses} losses at event {at}/{total}: {other:?}"),
                }
                // The same damage still repairs afterwards.
                check_route(
                    &repair(set, &damage, sources, &options_plain(workers)),
                    "after cancellation",
                );
            }
        }
    }
}

fn options_plain(workers: usize) -> ExecutionOptions {
    options(256 << 20, workers)
}

fn stress_seconds() -> Duration {
    Duration::from_secs(
        std::env::var("PAR3_STRESS_SECONDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(300),
    )
}

/// Random damage, sources, workers and withheld volumes against a few sets,
/// plus random cancellation rounds, for `PAR3_STRESS_SECONDS`.
#[test]
#[ignore = "long stress; run with --ignored and PAR3_STRESS_SECONDS"]
fn long_random_session_repairs() {
    let deadline = Instant::now() + stress_seconds();
    let sets = [
        create("long8", 4096, 200, 4, 6, 1),
        create("long16", 2048, 1000, 4, 7, 1),
        create("long-cohorts", 4096, 300, 3, 5, 3),
        create("long-grouped", 256 << 10, 48, 2, 5, 1),
    ];
    let mut round = 0u64;
    let mut repairs = 0;
    while Instant::now() < deadline {
        let mut rng = random("long", round);
        let set = &sets[below(&mut rng, sets.len())];
        let blocks_in_big = set.files[0].1.len() as u64 / set.block;
        // Per cohort, losses plus withheld rows stay within the capacity.
        let withheld: Vec<usize> = (0..below(&mut rng, 4))
            .map(|_| below(&mut rng, set.volumes.len()))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        // Two rows stay free for the blocks holding the small files.
        let room = set.capacity - withheld.len() as u64 - 2;
        let per_cohort = 1 + below(&mut rng, room as usize) as u64;
        let total = (per_cohort * set.cohorts).min(blocks_in_big);
        let mut chosen = std::collections::BTreeSet::new();
        while (chosen.len() as u64) < total {
            chosen.insert(below(&mut rng, blocks_in_big as usize) as u64);
        }
        // Keep every cohort within its room.
        let mut per = vec![0u64; set.cohorts as usize];
        let blocks: Vec<u64> = chosen
            .into_iter()
            .filter(|&b| {
                let slot = &mut per[(b % set.cohorts) as usize];
                *slot += 1;
                *slot <= room
            })
            .collect();
        let damage = Damage {
            blocks,
            small: below(&mut rng, 3) == 0,
            withheld,
        };
        let sources = [Sources::Memory, Sources::Files, Sources::InPlace][below(&mut rng, 3)];
        let workers = [1, 2, 4, 8][below(&mut rng, 4)];
        let outcome = repair(set, &damage, sources, &options_plain(workers));
        check_route(&outcome, &format!("long round {round}"));
        repairs += 1;
        if round % 10 == 9 {
            session_cancellation_rounds(1, 1000 + round);
        }
        round += 1;
    }
    eprintln!("long session stress: {repairs} repairs over {round} rounds");
}
