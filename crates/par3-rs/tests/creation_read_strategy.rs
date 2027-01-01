//! Creation's hash pass under every read strategy: the same set, byte for
//! byte, with no more opens, stats or reads than the sequential reader.
mod common;

use par3_rs::creation::{CreationCodec, CreationOptions, CreationPlan, CreationSource};
use par3_rs::runtime::{ExecutionOptions, IoSnapshot, ReadStrategy};
use par3_rs::source::{DiskSourceAccess, SourceAccess, SourceId, SourceSnapshot};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Whether this target gives readahead advice.
const ADVISES: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// The slice size the headline benches use.
const BLOCK: u64 = 716_800;

/// Counts the snapshots (stats) a disk provider takes, forwarding all else.
struct Counted {
    disk: DiskSourceAccess,
    stats: AtomicU64,
}

impl SourceAccess for Counted {
    fn pin(
        &self,
        source: SourceId,
        options: &ExecutionOptions,
    ) -> std::io::Result<Option<Arc<dyn SourceAccess>>> {
        self.disk.pin(source, options)
    }
    fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
        self.stats.fetch_add(1, Ordering::Relaxed);
        self.disk.snapshot(source)
    }
    fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        self.disk.read_at(source, offset, out)
    }
    fn next_available(
        &self,
        source: SourceId,
        offset: u64,
    ) -> std::io::Result<Option<std::ops::Range<u64>>> {
        self.stats.fetch_add(1, Ordering::Relaxed);
        self.disk.next_available(source, offset)
    }
    fn open_sequential(
        &self,
        source: SourceId,
    ) -> std::io::Result<Option<Box<dyn std::io::Read + Send>>> {
        self.disk.open_sequential(source)
    }
    fn positioned_reads(&self, source: SourceId) -> bool {
        self.disk.positioned_reads(source)
    }
    fn advise(&self, source: SourceId, offset: u64, len: u64) -> std::io::Result<bool> {
        self.disk.advise(source, offset, len)
    }
    fn open_file(&self, source: SourceId) -> std::io::Result<Option<par3_rs::source::SourceFile>> {
        self.disk.open_file(source)
    }
    fn mount_kind(&self, source: SourceId) -> par3_rs::mount::MountKind {
        self.disk.mount_kind(source)
    }
}

/// What one creation did: its carriers, and the opens, stats, source I/O and
/// advice of the hash pass alone and of the whole run.
struct Run {
    carriers: Vec<Vec<u8>>,
    planned: (u64, u64, IoSnapshot, u64),
    total: (u64, u64, IoSnapshot, u64),
}

fn create(
    tree: &common::TempTree,
    files: &[(&str, std::path::PathBuf)],
    strategy: ReadStrategy,
    handles: usize,
    resident: bool,
    label: &str,
) -> Run {
    let mut options = CreationOptions {
        block_size: BLOCK,
        recovery_count: 6,
        ..CreationOptions::default()
    };
    options.execution.workers = 4;
    options.execution.read_strategy = strategy;
    options.execution.open_handles = handles;
    if !resident {
        // Too small to keep the sources, so execution reads them again.
        options.execution.retained_bytes = 1 << 20;
    }
    let execution = options.execution.clone();
    let mut disk = DiskSourceAccess::with_options(execution.clone());
    let mut sources = Vec::new();
    for (index, (name, path)) in files.iter().enumerate() {
        disk.insert(SourceId(index as u64 + 1), path.clone());
        sources.push(CreationSource {
            name: (*name).into(),
            source: SourceId(index as u64 + 1),
        });
    }
    let access = Arc::new(Counted {
        disk,
        stats: AtomicU64::new(0),
    });
    let ops = || {
        (
            execution.diagnostics.file_opens(),
            access.stats.load(Ordering::Relaxed),
            execution.diagnostics.source_io(),
            execution.diagnostics.source_advice(),
        )
    };
    let plan = CreationPlan::build(access.clone(), &sources, options).unwrap();
    let planned = ops();
    let out = tree.path().join(label);
    std::fs::create_dir_all(&out).unwrap();
    let paths = plan.execute(&out.join("set"), &out).unwrap();
    let total = ops();
    Run {
        carriers: paths
            .iter()
            .map(|path| std::fs::read(path).unwrap())
            .collect(),
        planned,
        total,
    }
}

/// Every shape writes the sequential reader's set byte for byte, with the
/// same reads at the same offsets and sizes, no more opens or stats, and
/// readahead advice once per sequential read under Prefetch where the target
/// gives it. With cached read handles off every shape is the sequential
/// reader, op for op.
#[test]
fn every_shape_creates_the_same_set_with_no_more_opens_stats_or_reads() {
    let tree = common::TempTree::new("creation-read-strategy");
    // An inline tail (under 40 bytes), a described tail, and a file below
    // the parallel size that the serial walk reads.
    let shapes = [
        ("a.bin", 30 * BLOCK + 17),
        ("b.bin", (9 << 20) + 4321),
        ("c.bin", (3 << 20) + 5),
    ];
    let files: Vec<_> = shapes
        .iter()
        .enumerate()
        .map(|(seed, (name, len))| {
            let bytes: Vec<u8> = (0..*len as usize)
                .map(|i| (i * (131 + seed) + i / 977) as u8)
                .collect();
            (*name, tree.write(name, &bytes))
        })
        .collect();
    let windows: u64 = shapes
        .iter()
        .filter(|(_, len)| *len >= 8 << 20)
        .map(|(_, len)| len.div_ceil(1 << 20))
        .sum();
    // Execution that reads the sources again holds more handles than three,
    // so caching off is measured with resident sources only.
    for (resident, handles) in [(true, 32), (true, 3), (false, 32)] {
        let case = format!("resident {resident} handles {handles}");
        let serial = create(
            &tree,
            &files,
            ReadStrategy::Sequential,
            handles,
            resident,
            &format!("seq-{resident}-{handles}"),
        );
        assert_eq!(serial.total.3, 0, "{case}");
        for (index, strategy) in [
            ReadStrategy::positioned(),
            ReadStrategy::Positioned { readers: 2 },
            ReadStrategy::prefetch(),
            ReadStrategy::Prefetch {
                readers: 3,
                ahead: 3 << 20,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let label = format!("{case} {strategy:?}");
            let found = create(
                &tree,
                &files,
                strategy,
                handles,
                resident,
                &format!("{index}-{resident}-{handles}"),
            );
            assert!(found.carriers == serial.carriers, "{label}: bytes differ");
            for (phase, ops, expected) in [
                ("plan", &found.planned, &serial.planned),
                ("total", &found.total, &serial.total),
            ] {
                assert_eq!(ops.2, expected.2, "{label} {phase}: reads");
                assert!(ops.1 <= expected.1, "{label} {phase}: stats");
                assert!(ops.0 <= expected.0, "{label} {phase}: opens");
            }
            let cached = handles == 32;
            let prefetch = matches!(strategy, ReadStrategy::Prefetch { .. });
            if !cached || (prefetch && !ADVISES) {
                assert_eq!(found.total.0, serial.total.0, "{label}");
                assert_eq!(found.total.1, serial.total.1, "{label}");
            }
            let advice = if cached && prefetch && ADVISES {
                windows
            } else {
                0
            };
            assert_eq!(found.total.3, advice, "{label}: advice");
            eprintln!(
                "{label}: opens {} stats {} reads {} advice {}; sequential opens {} stats {} reads {}",
                found.total.0,
                found.total.1,
                found.total.2.read_calls,
                found.total.3,
                serial.total.0,
                serial.total.1,
                serial.total.2.read_calls,
            );
        }
    }
}

/// A stripe narrower than a file's inline tail still creates the set: the
/// serial walk takes the tail across several reads. Every shape writes the
/// same bytes.
#[test]
fn an_inline_tail_wider_than_the_stripe_is_read_across_windows() {
    let tree = common::TempTree::new("creation-narrow-stripe");
    let mut found = Vec::new();
    for (index, strategy) in [
        ReadStrategy::Sequential,
        ReadStrategy::positioned(),
        ReadStrategy::prefetch(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut sets = Vec::new();
        for (name, len) in [("tail.bin", 31usize), ("blocks.bin", 3 * 1024 + 31)] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let path = tree.write(&format!("{index}-{name}"), &bytes);
            let mut options = CreationOptions {
                block_size: 1024,
                // A file of only an inline tail has no blocks to recover.
                recovery_count: u64::from(len >= 1024),
                codec: CreationCodec::Cauchy,
                ..CreationOptions::default()
            };
            options.execution.stripe_bytes = 16;
            options.execution.read_strategy = strategy;
            let mut disk = DiskSourceAccess::with_options(options.execution.clone());
            disk.insert(SourceId(1), path);
            let sources = [CreationSource {
                name: name.into(),
                source: SourceId(1),
            }];
            let plan = CreationPlan::build(Arc::new(disk), &sources, options)
                .unwrap_or_else(|error| panic!("{strategy:?} {name}: {error}"));
            let out = tree.path().join(format!("{index}-{name}-out"));
            std::fs::create_dir_all(&out).unwrap();
            let paths = plan.execute(&out.join("set"), &out).unwrap();
            sets.push(
                paths
                    .iter()
                    .map(|path| std::fs::read(path).unwrap())
                    .collect::<Vec<_>>(),
            );
        }
        found.push(sets);
    }
    assert!(found.iter().all(|sets| *sets == found[0]));
}

/// Under a positioned shape, the bookkeeping of a buffer's reads (one entry
/// per stripe) is charged to the memory budget; a budget with room for the
/// hash pass's buffers but not for that bookkeeping reads sequentially and
/// writes the same set.
#[test]
fn a_narrow_stripe_charges_its_read_bookkeeping_or_reads_sequentially() {
    let tree = common::TempTree::new("creation-read-bookkeeping");
    let len = (9usize << 20) + 4321;
    let bytes: Vec<u8> = (0..len).map(|i| (i * 131 + i / 977) as u8).collect();
    let path = tree.write("data.bin", &bytes);
    let run = |strategy: ReadStrategy, limit: usize, label: &str| {
        let mut options = CreationOptions {
            block_size: 64 << 10,
            recovery_count: 2,
            codec: CreationCodec::Cauchy,
            ..CreationOptions::default()
        };
        options.execution.workers = 4;
        options.execution.stripe_bytes = 16;
        options.execution.read_strategy = strategy;
        options.execution.memory = par3_rs::runtime::MemoryBudget::new(limit);
        let budget = options.execution.memory.clone();
        let mut disk = DiskSourceAccess::with_options(options.execution.clone());
        disk.insert(SourceId(1), path.clone());
        let sources = [CreationSource {
            name: "data.bin".into(),
            source: SourceId(1),
        }];
        let plan = CreationPlan::build(Arc::new(disk), &sources, options)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        let scratch = budget
            .ledger()
            .category(par3_rs::runtime::MemoryCategory::SourceScratch)
            .peak;
        let out = tree.path().join(label);
        std::fs::create_dir_all(&out).unwrap();
        let carriers: Vec<Vec<u8>> = plan
            .execute(&out.join("set"), &out)
            .unwrap()
            .iter()
            .map(|path| std::fs::read(path).unwrap())
            .collect();
        (carriers, scratch)
    };
    let positioned = ReadStrategy::Positioned { readers: 2 };
    let (serial, _) = run(ReadStrategy::Sequential, 1 << 30, "sequential");
    // Two 8 MiB buffers and, for 16-byte reads, more than 24 MiB of entries.
    let (ample, scratch) = run(positioned, 1 << 30, "ample");
    assert!(ample == serial, "ample: bytes differ");
    assert!(scratch >= 40 << 20, "ample: scratch peak {scratch}");
    // Room for the buffers, not for the entries.
    let (tight, scratch) = run(positioned, 32 << 20, "tight");
    assert!(tight == serial, "tight: bytes differ");
    assert!(scratch < 24 << 20, "tight: scratch peak {scratch}");
}

/// Sources registered already open, or by what opens them, give the set their
/// paths give, byte for byte.
#[test]
fn sources_without_paths_create_the_same_set() {
    let tree = common::TempTree::new("creation-open-sources");
    let files: Vec<std::path::PathBuf> = [3_000_017u32, 30, 800_001]
        .iter()
        .enumerate()
        .map(|(index, len)| {
            let bytes: Vec<u8> = (0..*len)
                .map(|at| (at.wrapping_mul(2_654_435_761) >> 13) as u8 ^ index as u8)
                .collect();
            tree.write(&format!("in/{index}.bin"), &bytes)
        })
        .collect();
    type Register = fn(&mut DiskSourceAccess, SourceId, &std::path::Path);
    let registrations: [(&str, Register); 3] = [
        ("path", |access, id, path| access.insert(id, path.into())),
        ("file", |access, id, path| {
            access
                .insert_file(id, std::fs::File::open(path).unwrap())
                .unwrap()
        }),
        ("opener", |access, id, path| {
            let path = path.to_owned();
            access.insert_opener(id, move || std::fs::File::open(&path));
        }),
    ];
    let sets = registrations.map(|(label, register)| {
        let mut options = CreationOptions {
            block_size: BLOCK,
            recovery_count: 2,
            ..CreationOptions::default()
        };
        // Execution reads the sources again.
        options.execution.retained_bytes = 1 << 20;
        let mut access = DiskSourceAccess::with_options(options.execution.clone());
        let mut sources = Vec::new();
        for (index, path) in files.iter().enumerate() {
            let id = SourceId(index as u64 + 1);
            register(&mut access, id, path);
            sources.push(CreationSource {
                name: format!("{index}.bin"),
                source: id,
            });
        }
        let out = tree.path().join(label);
        std::fs::create_dir_all(&out).unwrap();
        let plan = CreationPlan::build(Arc::new(access), &sources, options).unwrap();
        plan.execute(&out.join("set"), &out)
            .unwrap()
            .iter()
            .map(|path| std::fs::read(path).unwrap())
            .collect::<Vec<_>>()
    });
    assert!(!sets[0].is_empty());
    assert!(sets[0] == sets[1], "sources registered open");
    assert!(sets[0] == sets[2], "sources registered by what opens them");
}
