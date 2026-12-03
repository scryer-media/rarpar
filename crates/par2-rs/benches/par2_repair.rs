#[allow(dead_code)]
#[path = "../tests/support/benchmark_support.rs"]
mod benchmark_support;

use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::time::{Duration, Instant};

use benchmark_support::{crate_bench_scenarios, select_scenarios, stage_scenario};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use md5::{Digest, Md5};
use par2_rs::{
    DiskFileAccess, FactorDst, FileDescription, FileId, Par2FileSet, Par2RepairStatus,
    Par2Repairer, Par2RepairerOptions, RecoverySetId, SliceChecksum, SliceChecksumState,
    mul_acc_multi_region, mul_acc_region, verify_slices,
};
use tempfile::tempdir;

fn bench_filter() -> Vec<String> {
    std::env::var("RARPAR_PAR2_BENCH_SCENARIOS")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn benchmark_scenarios() -> Vec<benchmark_support::Scenario> {
    select_scenarios(crate_bench_scenarios(), &bench_filter())
}

/// Surface the crate's own `tracing` output when `RUST_LOG` is set.
///
/// A GPU-vs-CPU workflow A/B is meaningless unless you can prove which tier ran:
/// `repair.rs` logs "repairing with streamed chunk path" (the only mode that can
/// reach the GPU arm) and "gpu gf16 tier engaged for streaming repair" with the
/// backend and device. Without a subscriber those events go nowhere, and a run
/// that silently fell back to the CPU is indistinguishable from one that never
/// tried. Silent unless `RUST_LOG` is set, so ordinary bench runs stay clean.
fn init_tracing() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("RUST_LOG").is_some() {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_writer(std::io::stderr)
                .try_init();
        }
    });
}

/// Repair memory budget override, in bytes, from `RARPAR_PAR2_BENCH_MEMORY_LIMIT`.
///
/// Exists to make GPU-vs-CPU workflow A/Bs honest. `select_repair_execution_mode`
/// takes the in-memory path when the estimate fits the budget, and the GPU arm
/// is only reachable from `execute_repair_streaming` — so an unpinned A/B can
/// silently compare streaming+GPU against in-memory+CPU (confounding I/O shape
/// with compute tier), or skip the GPU entirely and read as "no benefit".
/// Pinning a small budget forces BOTH arms down the same streaming path.
fn bench_memory_limit() -> Option<usize> {
    std::env::var("RARPAR_PAR2_BENCH_MEMORY_LIMIT")
        .ok()
        .and_then(|value| value.trim().parse().ok())
}

fn repairer_options(
    staged: &benchmark_support::StagedScenario,
    repair: bool,
) -> Par2RepairerOptions {
    let mut options = Par2RepairerOptions::new(
        staged.temp.path().to_path_buf(),
        vec![staged.main_par2.clone()],
    );
    options.recovery_paths = staged.recovery_par2.clone();
    options.repair = repair;
    if let Some(limit) = bench_memory_limit() {
        options.memory_limit = Some(limit);
    }
    options
}

fn synthetic_par2_file(filename: &str, data: &[u8], slice_size: u64) -> (Par2FileSet, FileId) {
    let hash_full = par2_rs::checksum::md5(data);
    let hash_16k = par2_rs::checksum::md5(&data[..data.len().min(16 * 1024)]);
    let mut file_id_bytes = [0u8; 16];
    file_id_bytes[..8].copy_from_slice(&slice_size.to_le_bytes());
    file_id_bytes[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    file_id_bytes[12..].copy_from_slice(&0xA5A5_5A5Au32.to_le_bytes());
    let file_id = FileId::from_bytes(file_id_bytes);

    let checksums = data
        .chunks(slice_size as usize)
        .map(|chunk| {
            let mut state = SliceChecksumState::new();
            state.update(chunk);
            let pad_to = (chunk.len() as u64 != slice_size).then_some(slice_size);
            let (crc32, md5) = state.finalize(pad_to);
            SliceChecksum { crc32, md5 }
        })
        .collect::<Vec<_>>();

    let mut files = std::collections::HashMap::new();
    files.insert(
        file_id,
        FileDescription {
            file_id,
            hash_full,
            hash_16k,
            length: data.len() as u64,
            par2_name: filename.to_string(),
            filename: filename.to_string(),
        },
    );

    let mut slice_checksums = std::collections::HashMap::new();
    slice_checksums.insert(file_id, checksums);

    (
        Par2FileSet {
            recovery_set_id: RecoverySetId::from_bytes([0x42; 16]),
            slice_size,
            recovery_file_ids: vec![file_id],
            non_recovery_file_ids: Vec::new(),
            files,
            slice_checksums,
            recovery_slices: BTreeMap::new(),
            creator: None,
            unicode_names: Default::default(),
            extension: Default::default(),
        },
        file_id,
    )
}

fn bench_verify_plan(c: &mut Criterion) {
    let mut group = c.benchmark_group("repairer_verify_plan");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(30));

    for scenario in benchmark_scenarios() {
        group.bench_with_input(
            BenchmarkId::from_parameter(scenario.name),
            &scenario,
            |b, scenario| {
                b.iter_custom(|iters| {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        let staged = stage_scenario(scenario);
                        let repairer = Par2Repairer::new(repairer_options(&staged, false));
                        let started = Instant::now();
                        let outcome = repairer.verify_or_repair().expect("verify_or_repair");
                        total += started.elapsed();
                        assert_eq!(
                            outcome.status,
                            Par2RepairStatus::RepairPossible,
                            "{} expected a repairable verify-plan outcome",
                            scenario.name
                        );
                    }
                    total
                });
            },
        );
    }

    group.finish();
}

fn bench_repair_workflow(c: &mut Criterion) {
    init_tracing();
    let mut group = c.benchmark_group("repairer_repair_workflow");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(60));

    for scenario in benchmark_scenarios() {
        group.bench_with_input(
            BenchmarkId::from_parameter(scenario.name),
            &scenario,
            |b, scenario| {
                b.iter_custom(|iters| {
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        let staged = stage_scenario(scenario);
                        let repairer = Par2Repairer::new(repairer_options(&staged, true));
                        let started = Instant::now();
                        let outcome = repairer.verify_or_repair().expect("verify_or_repair");
                        total += started.elapsed();
                        assert_eq!(
                            outcome.status,
                            Par2RepairStatus::Repaired,
                            "{} expected a repaired workflow outcome",
                            scenario.name
                        );
                    }
                    total
                });
            },
        );
    }

    group.finish();
}

fn bench_verify_slices_batched_io(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_slices_batched_md5");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(20));

    for slice_size in [64 * 1024u64, 1024 * 1024u64] {
        let data = (0..(16 * 1024 * 1024))
            .map(|index| (index as u8).wrapping_mul(19).wrapping_add(5))
            .collect::<Vec<_>>();
        let filename = format!("verify-{slice_size}.bin");
        let (set, file_id) = synthetic_par2_file(&filename, &data, slice_size);
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join(&filename), &data).expect("write benchmark data");
        let access = DiskFileAccess::new(dir.path().to_path_buf(), &set);

        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{slice_size}_byte_slices")),
            &slice_size,
            |b, _| {
                b.iter(|| {
                    let result =
                        verify_slices(black_box(&set), black_box(&file_id), black_box(&access))
                            .expect("verify_slices");
                    black_box(result);
                });
            },
        );
    }

    group.finish();
}

/// The shape a *selective* verification pass presents: one intact file, read
/// back on its own.
///
/// Per-file rayon has no second file to spread across here, so whatever this
/// costs is what one core does. The three arms decompose it:
///
/// - `strict_full_md5` — the default `verify_selected_file_ids` pipeline, whose
///   whole-file MD5 is one message and therefore one inherently serial chain
///   that never reaches the multi-buffer engine in `md5_simd`;
/// - `slice_proof_multi_buffer` — the same read proved from per-slice IFSC
///   checksums, which is multiple independent MD5 messages and does ride that
///   engine;
/// - `read_only_floor` — the same bytes off disk and nothing else, so the gap
///   between the two above can be read against what I/O alone costs.
fn bench_single_file_verify_shape(c: &mut Criterion) {
    let mut group = c.benchmark_group("single_file_verify_shape");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(20));

    let slice_size = 1024 * 1024u64;
    let data = (0..(128 * 1024 * 1024))
        .map(|index| (index as u8).wrapping_mul(19).wrapping_add(5))
        .collect::<Vec<_>>();
    let filename = "single-file-verify.bin".to_string();
    let (set, file_id) = synthetic_par2_file(&filename, &data, slice_size);
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join(&filename);
    fs::write(&path, &data).expect("write benchmark data");
    let access = DiskFileAccess::new(dir.path().to_path_buf(), &set);
    let ids = [file_id];

    group.bench_function("strict_full_md5", |b| {
        b.iter(|| {
            let result = par2_rs::verify_selected_file_ids(
                black_box(&set),
                black_box(&access),
                black_box(&ids),
            );
            black_box(result);
        });
    });

    let mut fast = par2_rs::VerifyOptions::default();
    fast.fast_verify = true;
    group.bench_function("slice_proof_multi_buffer", |b| {
        b.iter(|| {
            let result = par2_rs::verify::verify_selected_file_ids_parallel_with_options(
                black_box(&set),
                black_box(&access),
                black_box(&ids),
                black_box(&fast),
            );
            black_box(result);
        });
    });

    group.bench_function("read_only_floor", |b| {
        b.iter(|| {
            let bytes = fs::read(black_box(&path)).expect("read benchmark data");
            black_box(bytes.len());
        });
    });

    group.finish();
}

/// What per-slice evidence is worth: a verification whose cost tracks the
/// unproven fraction of a file rather than the file's size.
///
/// One 4096-slice file is verified four ways — nothing proven, half proven,
/// 99% proven, and everything proven. The claim the arms exist to check is
/// that the curve is roughly linear in the unproven fraction and flat in the
/// file size: `evidence_1pct_unproven` should land near
/// `evidence_none_proven` divided by a hundred, and `evidence_all_proven`
/// should be a fixed cost with no read in it at all. The proven slices are
/// spread across the file rather than kept contiguous, so the measurement
/// includes the seeks a realistic evidence mask forces and not just one long
/// sequential read of the tail.
fn bench_verify_with_slice_evidence(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_slice_evidence");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(20));

    let slice_size = 32 * 1024u64;
    let slice_count = 4096usize;
    let data = (0..(slice_count * slice_size as usize))
        .map(|index| (index as u8).wrapping_mul(19).wrapping_add(5))
        .collect::<Vec<_>>();
    let filename = "evidence-verify.bin".to_string();
    let (set, file_id) = synthetic_par2_file(&filename, &data, slice_size);
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join(&filename), &data).expect("write benchmark data");
    let access = DiskFileAccess::new(dir.path().to_path_buf(), &set);
    let ids = [file_id];

    // `stride == 0` proves nothing; otherwise every slice is proven except
    // every `stride`-th one, so the unproven slices stay spread out.
    let mask = |stride: usize| -> Vec<bool> {
        (0..slice_count)
            .map(|index| stride == 0 || !index.is_multiple_of(stride))
            .collect()
    };

    for (label, proven) in [
        ("evidence_none_proven", None),
        ("evidence_50pct_unproven", Some(mask(2))),
        ("evidence_1pct_unproven", Some(mask(100))),
        ("evidence_all_proven", Some(vec![true; slice_count])),
    ] {
        let mut options = par2_rs::VerifyOptions::default();
        if let Some(proven) = proven {
            options.proven_slices = std::collections::HashMap::from([(file_id, proven)]);
        }
        group.bench_function(label, |b| {
            b.iter(|| {
                let result = par2_rs::verify_selected_file_ids_with_options(
                    black_box(&set),
                    black_box(&access),
                    black_box(&ids),
                    black_box(&options),
                );
                black_box(result);
            });
        });
    }

    group.finish();
}

fn bench_gf_kernel(c: &mut Criterion) {
    let mut group = c.benchmark_group("gf_kernel");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(30));

    let mut src = vec![0u8; 65_536];
    let mut dst = vec![0u8; 65_536];
    for (index, byte) in src.iter_mut().enumerate() {
        *byte = (index % 251) as u8 | 1;
    }

    group.bench_function("mul_acc_region_64kb", |b| {
        b.iter(|| {
            mul_acc_region(0x1234, &src, &mut dst);
        });
    });

    let factors: Vec<u16> = (1..=450).collect();
    let mut dsts: Vec<Vec<u8>> = (0..450).map(|_| vec![0u8; 65_536]).collect();
    group.bench_function("mul_acc_multi_region_64kb_x450", |b| {
        b.iter(|| {
            let mut pairs: Vec<FactorDst<'_>> = factors
                .iter()
                .zip(dsts.iter_mut())
                .map(|(&factor, dst)| FactorDst {
                    factor,
                    dst: dst.as_mut_slice(),
                })
                .collect();
            mul_acc_multi_region(&mut pairs, &src);
        });
    });

    // ≤2 non-trivial factors stays under the aarch64 CLMUL threshold (>2), so
    // this pins the VTBL shuffle multi-region kernel — the matrix rank-1
    // update shape for tiny batches.
    let rank1_factors = [0x1234u16, 0xBEEF];
    let mut rank1_dsts: Vec<Vec<u8>> = (0..rank1_factors.len())
        .map(|_| vec![0u8; 65_536])
        .collect();
    group.bench_function("mul_acc_multi_region_64kb_x2", |b| {
        b.iter(|| {
            let mut pairs: Vec<FactorDst<'_>> = rank1_factors
                .iter()
                .zip(rank1_dsts.iter_mut())
                .map(|(&factor, dst)| FactorDst {
                    factor,
                    dst: dst.as_mut_slice(),
                })
                .collect();
            mul_acc_multi_region(&mut pairs, &src);
        });
    });

    // Exercises the aarch64 >3-input CLMUL selection (RARPAR_GF16_CLMUL_BATCH=0
    // pins the VTBL shuffle path for an A/B without a rebuild).
    let batch_srcs: Vec<Vec<u8>> = (0..8)
        .map(|salt: usize| {
            (0..65_536)
                .map(|i| ((i * 31 + salt * 97 + 5) % 253) as u8 | 1)
                .collect()
        })
        .collect();
    let batch_factors: Vec<u16> = (0..8).map(|i| 0x1021 + i * 0x0777).collect();
    group.bench_function("mul_acc_input_batch_64kb_x8src", |b| {
        b.iter(|| {
            let srcs: Vec<par2_rs::gf_simd::FactorSrc<'_>> = batch_factors
                .iter()
                .zip(batch_srcs.iter())
                .map(|(&factor, src)| par2_rs::gf_simd::FactorSrc {
                    factor,
                    src: src.as_slice(),
                })
                .collect();
            par2_rs::gf_simd::mul_acc_input_batch(&mut dst, &srcs);
        });
    });

    group.finish();
}

fn bench_md5_hotloop(c: &mut Criterion) {
    let mut group = c.benchmark_group("par2_md5_hotloop");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(20));

    let data: Vec<u8> = (0..(8 * 1024 * 1024))
        .map(|index| (index as u8).wrapping_mul(17).wrapping_add(3))
        .collect();

    group.bench_function("native_backend", |b| {
        b.iter(|| {
            black_box(par2_rs::checksum::md5(black_box(&data)));
        });
    });

    group.bench_function("rustcrypto_fallback", |b| {
        b.iter(|| {
            let mut hasher = Md5::new();
            hasher.update(black_box(&data));
            let digest: [u8; 16] = hasher.finalize().into();
            black_box(digest);
        });
    });

    group.finish();
}

/// A/B the rank-1 vs rank-k tiled repair-matrix solve at large sizes with a
/// many-slice shape (avail = 2n), the shape that most stresses the elimination.
/// Both paths run the identical Vandermonde construction, so the delta is the
/// elimination strategy. Toggled via the explicit `use_tiled` A/B hook, not the
/// `RARPAR_MATRIX_TILED` env gate, so the comparison is deterministic.
fn bench_matrix_solve(c: &mut Criterion) {
    use par2_rs::matrix::build_repair_matrix_ab;

    let mut group = c.benchmark_group("matrix_solve");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(10));

    for &n in &[512usize, 1024, 2048] {
        let avail = 2 * n;
        let total = n + avail;
        let constants = par2_rs::gf::input_slice_constants(total);
        let missing: Vec<usize> = (0..n).collect();
        let available: Vec<usize> = (n..total).collect();
        let exponents: Vec<u32> = (0..n as u32).collect();

        for (label, use_tiled) in [("rank1", false), ("tiled", true)] {
            group.bench_with_input(BenchmarkId::new(label, n), &use_tiled, |b, &use_tiled| {
                b.iter(|| {
                    let out = build_repair_matrix_ab(
                        black_box(&available),
                        black_box(&missing),
                        black_box(&exponents),
                        black_box(&constants),
                        use_tiled,
                    )
                    .expect("solve");
                    black_box(out);
                });
            });
        }
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_verify_plan,
    bench_repair_workflow,
    bench_verify_slices_batched_io,
    bench_single_file_verify_shape,
    bench_verify_with_slice_evidence,
    bench_gf_kernel,
    bench_md5_hotloop,
    bench_matrix_solve
);
criterion_main!(benches);
