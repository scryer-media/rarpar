//! Cancellation, progress and memory controls a caller outside the crate
//! drives through `CreationOptions::execution` alone.
mod common;

use par3_rs::creation::{
    CreationCodec, CreationOptions, CreationPlan, CreationShape, CreationSource, Deduplication,
    VolumeLayout, minimum_creation_memory,
};
use par3_rs::runtime::{
    CancellationToken, EngineError, ExecutionOptions, MemoryBudget, MemoryCategory,
    ProgressCallback, ProgressEvent, ProgressPhase, Stage,
};
use par3_rs::source::{MemorySourceAccess, SourceId};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Three sources: whole blocks with a described tail, an inline tail of
/// under 40 bytes, and a repeat of the first so deduplication has work.
fn sources() -> (Arc<MemorySourceAccess>, Vec<CreationSource>, u64) {
    let mut access = MemorySourceAccess::default();
    let mut sources = Vec::new();
    let mut total = 0;
    for (index, length) in [(0u64, 40_000u64), (1, 9_000 + 17), (2, 40_000)] {
        let bytes: Vec<u8> = (0..length)
            .map(|i| ((i % 40_000) * 131 + (i % 40_000) / 977) as u8)
            .collect();
        access.insert(SourceId(index), 1, bytes.into());
        sources.push(CreationSource {
            name: format!("{index}.bin"),
            source: SourceId(index),
        });
        total += length;
    }
    (Arc::new(access), sources, total)
}

/// Every progress event, in order, behind a callback that may act on it.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<ProgressEvent>>>);

impl Events {
    fn callback(&self, act: impl Fn(&ProgressEvent) + Send + Sync + 'static) -> ProgressCallback {
        let events = self.0.clone();
        ProgressCallback::new(move |event| {
            events.lock().unwrap().push(event);
            act(&event);
        })
    }

    /// The scopes of `stage`, each as its events' `completed` values in order.
    fn scopes(&self, stage: Stage) -> Vec<Vec<(ProgressPhase, u64)>> {
        let events = self.0.lock().unwrap();
        let mut scopes: Vec<(u64, Vec<(ProgressPhase, u64)>)> = Vec::new();
        for event in events.iter().filter(|event| event.stage == stage) {
            match scopes.iter_mut().find(|(id, _)| *id == event.operation) {
                Some((_, scope)) => scope.push((event.phase, event.completed)),
                None => scopes.push((event.operation, vec![(event.phase, event.completed)])),
            }
        }
        scopes.into_iter().map(|(_, scope)| scope).collect()
    }
}

/// A scope runs Begin, Advance..., End, never goes back, and returns its end.
fn monotonic_end(scope: &[(ProgressPhase, u64)]) -> u64 {
    assert_eq!(scope.first().map(|e| e.0), Some(ProgressPhase::Begin));
    assert_eq!(scope.last().map(|e| e.0), Some(ProgressPhase::End));
    assert!(
        scope.windows(2).all(|pair| pair[0].1 <= pair[1].1),
        "{scope:?}"
    );
    scope.last().unwrap().1
}

fn options(
    codec: CreationCodec,
    events: &Events,
    act: impl Fn(&ProgressEvent) + Send + Sync + 'static,
) -> CreationOptions {
    let mut execution = ExecutionOptions::for_creation();
    execution.workers = 2;
    execution.progress = Some(events.callback(act));
    CreationOptions {
        block_size: 4096,
        codec,
        recovery_count: 64,
        volumes: VolumeLayout::Uniform(64),
        execution,
        ..CreationOptions::default()
    }
}

/// Every file now in `directory`, by name.
fn listing(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// An output folder and a separate scratch folder inside one tree.
fn folders(tree: &common::TempTree) -> (PathBuf, PathBuf) {
    let (out, scratch) = (tree.path().join("out"), tree.path().join("scratch"));
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&scratch).unwrap();
    (out, scratch)
}

#[test]
fn a_build_counts_every_source_byte_once_into_one_scope() {
    for deduplication in [
        Deduplication::None,
        Deduplication::Aligned,
        Deduplication::Sliding,
    ] {
        let (access, sources, total) = sources();
        let events = Events::default();
        let mut options = options(CreationCodec::Cauchy, &events, |_| {});
        options.deduplication = deduplication;
        let plan = CreationPlan::build(access, &sources, options).unwrap();
        let scopes = events.scopes(Stage::Create);
        assert_eq!(scopes.len(), 1, "{deduplication:?}");
        assert_eq!(monotonic_end(&scopes[0]), total, "{deduplication:?}");
        assert_eq!(plan.requirements().source_bytes, total);
    }
}

#[test]
fn execution_counts_recovery_and_written_bytes_to_the_planned_totals() {
    for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
        let (access, sources, _) = sources();
        let events = Events::default();
        let plan = CreationPlan::build(access, &sources, options(codec, &events, |_| {})).unwrap();
        let tree = common::TempTree::new("progress-totals");
        let (out, scratch) = folders(&tree);
        let paths = plan.execute(&out.join("set"), &scratch).unwrap();
        let requirements = plan.requirements();
        let encoded: u64 = events
            .scopes(Stage::Encode)
            .iter()
            .map(|scope| monotonic_end(scope))
            .sum();
        assert_eq!(encoded, requirements.scratch_bytes, "{codec:?}");
        let carriers = events.scopes(Stage::Carrier);
        assert_eq!(carriers.len(), 1, "{codec:?}");
        let written: u64 = requirements.output_sizes.iter().sum();
        assert_eq!(monotonic_end(&carriers[0]), written, "{codec:?}");
        for (path, size) in paths.iter().zip(&requirements.output_sizes) {
            assert_eq!(std::fs::metadata(path).unwrap().len(), *size, "{codec:?}");
        }
        // The build's scope and then execution's, which counts installs.
        let creates = events.scopes(Stage::Create);
        assert_eq!(creates.len(), 2, "{codec:?}");
        assert_eq!(monotonic_end(&creates[1]), paths.len() as u64, "{codec:?}");
        assert!(listing(&scratch).is_empty(), "{codec:?}");
    }
}

/// A cancel arriving while one carrier's resident recovery rows are being
/// written stops within a packet and a buffer of it, and leaves nothing.
#[test]
fn a_cancel_while_writing_resident_rows_stops_within_a_packet() {
    let (access, sources, _) = sources();
    let probe = CreationPlan::build(
        access.clone(),
        &sources,
        options(CreationCodec::Cauchy, &Events::default(), |_| {}),
    )
    .unwrap();
    let sizes = probe.requirements().output_sizes.clone();
    drop(probe);
    // Index, then one carrier of every row.
    assert_eq!(sizes.len(), 2);
    let cancel = CancellationToken::default();
    let at_cancel = Arc::new(Mutex::new(None));
    let events = Events::default();
    let mut options = {
        let (cancel, at_cancel, index) = (cancel.clone(), at_cancel.clone(), sizes[0]);
        options(CreationCodec::Cauchy, &events, move |event| {
            let mut at = at_cancel.lock().unwrap();
            if event.stage == Stage::Carrier
                && event.phase == ProgressPhase::Advance
                && event.completed > index
                && at.is_none()
            {
                *at = Some(event.completed);
                cancel.cancel();
            }
        })
    };
    options.execution.cancel = cancel;
    let plan = CreationPlan::build(access, &sources, options).unwrap();
    let tree = common::TempTree::new("cancel-writing");
    let (out, scratch) = folders(&tree);
    let result = plan.execute(&out.join("set"), &scratch);
    assert!(matches!(result, Err(EngineError::Cancelled)), "{result:?}");
    let at = at_cancel.lock().unwrap().expect("cancelled while writing");
    let carriers = events.scopes(Stage::Carrier);
    let end = monotonic_end(&carriers[0]);
    // One more packet, and the buffer its writer flushes on the way out.
    let packet = 4096 + 88;
    assert!(
        end <= at + packet + (64 << 10),
        "{end} after a cancel at {at}"
    );
    assert!(end < sizes[0] + sizes[1]);
    assert!(listing(&out).is_empty(), "{:?}", listing(&out));
    assert!(listing(&scratch).is_empty());
}

/// A cancel during the encode of spooled rows, or once every output is
/// staged, returns `Cancelled` and leaves no output, temporary or spool.
#[test]
fn a_cancel_before_installing_leaves_nothing_behind() {
    for (stage, phase, memory) in [
        (Stage::Encode, ProgressPhase::Advance, Some(400 << 10)),
        (Stage::Carrier, ProgressPhase::End, None),
    ] {
        let (access, sources, _) = sources();
        let cancel = CancellationToken::default();
        let events = Events::default();
        let mut options = {
            let cancel = cancel.clone();
            options(CreationCodec::Cauchy, &events, move |event| {
                if event.stage == stage && event.phase == phase {
                    cancel.cancel();
                }
            })
        };
        options.execution.cancel = cancel;
        if let Some(memory) = memory {
            options.execution.memory = MemoryBudget::new(memory);
        }
        let diagnostics = options.execution.diagnostics.clone();
        let plan = CreationPlan::build(access, &sources, options).unwrap();
        let tree = common::TempTree::new("cancel-staged");
        let (out, scratch) = folders(&tree);
        let result = plan.execute(&out.join("set"), &scratch);
        assert!(
            matches!(result, Err(EngineError::Cancelled)),
            "{stage:?}: {result:?}"
        );
        assert!(listing(&out).is_empty(), "{stage:?}: {:?}", listing(&out));
        assert!(
            listing(&scratch).is_empty(),
            "{stage:?}: {:?}",
            listing(&scratch)
        );
        assert!(events.scopes(Stage::Create)[1].iter().all(|e| e.1 == 0));
        if memory.is_some() {
            // The rows went to a scratch file, which the cancel removed.
            let staging = diagnostics
                .memory()
                .unwrap()
                .category(MemoryCategory::OutputStaging)
                .peak;
            assert!(staging < plan.requirements().scratch_bytes, "{staging}");
        }
    }
}

/// A cancel after the first output is installed is not honoured: every
/// output is installed, byte for byte what an uncancelled run writes.
#[test]
fn a_cancel_after_the_first_install_completes_the_set() {
    let run = |cancel_after_first: bool| {
        let (access, sources, _) = sources();
        let cancel = CancellationToken::default();
        let events = Events::default();
        let mut options = {
            let cancel = cancel.clone();
            options(CreationCodec::FftAuto, &events, move |event| {
                if cancel_after_first
                    && event.stage == Stage::Create
                    && event.phase == ProgressPhase::Advance
                    && event.completed == 1
                {
                    cancel.cancel();
                }
            })
        };
        options.volumes = VolumeLayout::Variable;
        options.execution.cancel = cancel.clone();
        let plan = CreationPlan::build(access, &sources, options).unwrap();
        let tree = common::TempTree::new("cancel-published");
        let (out, scratch) = folders(&tree);
        let paths = plan.execute(&out.join("set"), &scratch).unwrap();
        assert!(paths.len() > 2);
        assert_eq!(cancel.check().is_err(), cancel_after_first);
        assert_eq!(listing(&out).len(), paths.len());
        paths
            .iter()
            .map(|path| std::fs::read(path).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(run(true), run(false));
}

/// Contents and names for the engine and the simple entry alike: a repeat
/// for deduplication, a source in a folder, and an inline tail.
const NAMED: [(&str, u64, u64); 4] = [
    ("a.bin", 90_000, 1),
    ("sub/b.bin", 33_333, 2),
    ("sub/c.bin", 90_000, 1),
    ("t.txt", 10, 3),
];

fn named_bytes(length: u64, seed: u64) -> Vec<u8> {
    (0..length)
        .map(|i| (i * 131 + i / 977 + seed * 7) as u8)
        .collect()
}

fn named_sources() -> (Arc<MemorySourceAccess>, Vec<CreationSource>) {
    let mut access = MemorySourceAccess::default();
    let mut sources = Vec::new();
    for (index, (name, length, seed)) in NAMED.iter().enumerate() {
        access.insert(
            SourceId(index as u64),
            1,
            named_bytes(*length, *seed).into(),
        );
        sources.push(CreationSource {
            name: (*name).to_owned(),
            source: SourceId(index as u64),
        });
    }
    (Arc::new(access), sources)
}

/// The engine, given directories, describes them as the simple entry does:
/// the same set id, the same Directory packets, and a set whose listed
/// empty folders a caller can recreate from what it reads.
#[test]
fn listed_directories_are_described_as_the_simple_entry_describes_them() {
    let tree = common::TempTree::new("listed-directories");
    let base = tree.path().join("base");
    for (name, length, seed) in NAMED {
        let path = base.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, named_bytes(length, seed)).unwrap();
    }
    let listed = ["empty", "deep/er/est", "sub/inner"];
    let files: Vec<PathBuf> = NAMED.iter().map(|(name, ..)| PathBuf::from(name)).collect();
    let extra: Vec<PathBuf> = listed.iter().map(PathBuf::from).collect();
    let simple = par3_rs::create::create(
        &par3_rs::create::InputSpec::new(&base, &files).with_directories(&extra),
        &tree.path().join("simple.par3"),
        &par3_rs::create::CreateOptions::default()
            .with_block_size(4096)
            .with_recovery(par3_rs::create::RecoveryAmount::Blocks(4)),
    )
    .unwrap();
    let read = |paths: &[PathBuf], id| {
        let packets = paths
            .iter()
            .flat_map(|path| common::packets_of(&std::fs::read(path).unwrap()))
            .collect();
        par3_rs::Par3Set::from_packets_for(packets, id).unwrap()
    };
    let simple_set = read(&simple.files_written, simple.set_id);

    let (access, sources) = named_sources();
    let options = CreationOptions {
        block_size: 4096,
        codec: CreationCodec::Cauchy,
        recovery_count: 4,
        ..CreationOptions::default()
    };
    let directories: Vec<String> = listed.iter().map(|name| (*name).to_owned()).collect();
    let plan = CreationPlan::build_with_directories(access, &sources, &directories, options, None)
        .unwrap();
    let (out, scratch) = folders(&tree);
    let paths = plan.execute(&out.join("engine"), &scratch).unwrap();
    let ids: Vec<_> =
        par3_rs::Par3Set::from_packets(common::packets_of(&std::fs::read(&paths[0]).unwrap()))
            .unwrap()
            .iter()
            .map(par3_rs::Par3Set::input_set_id)
            .collect();
    assert_eq!(ids, [simple.set_id]);
    let engine_set = read(&paths, simple.set_id);
    let described = |set: &par3_rs::Par3Set| {
        set.directories()
            .iter()
            .map(|directory| (directory.path().to_owned(), directory.packet_hash()))
            .collect::<Vec<_>>()
    };
    assert_eq!(described(&engine_set), described(&simple_set));
    let names: Vec<&str> = engine_set.directories().iter().map(|d| d.path()).collect();
    for name in [
        "empty",
        "deep",
        "deep/er",
        "deep/er/est",
        "sub",
        "sub/inner",
    ] {
        assert!(names.contains(&name), "{name} in {names:?}");
    }
    assert!(
        par3_rs::verify_set(&engine_set, &base)
            .unwrap()
            .is_complete()
    );
    // A caller rebuilding the tree elsewhere recreates every listed folder.
    let rebuilt = tree.path().join("rebuilt");
    std::fs::create_dir_all(&rebuilt).unwrap();
    for directory in engine_set.directories() {
        par3_rs::session_repair::create_directory(&rebuilt, directory.path()).unwrap();
    }
    assert!(rebuilt.join("deep/er/est").is_dir() && rebuilt.join("empty").is_dir());
    // A listed name that is also a source, or lies beneath one, is refused.
    for clash in ["t.txt", "t.txt/below"] {
        let (access, sources) = named_sources();
        let refused = CreationPlan::build_with_directories(
            access,
            &sources,
            &[clash.to_owned()],
            CreationOptions::default(),
            None,
        );
        assert!(
            matches!(refused, Err(EngineError::InvalidState(_))),
            "{clash}"
        );
    }
}

/// A plan builds and executes under a budget of exactly its stated minimum,
/// writing the same bytes as an unconstrained run, and not under one byte
/// less; the figure from the counts alone is never below it.
#[test]
fn a_plan_runs_in_its_stated_minimum_and_the_counts_bound_it() {
    let cases = [
        // (codec, block, recovery, deduplication, data, layout, workers, listed)
        (
            CreationCodec::Cauchy,
            4096,
            8,
            Deduplication::None,
            false,
            VolumeLayout::Variable,
            1,
            false,
        ),
        (
            CreationCodec::Cauchy,
            4096,
            16,
            Deduplication::Aligned,
            true,
            VolumeLayout::Uniform(4),
            4,
            true,
        ),
        (
            CreationCodec::Cauchy,
            64,
            300,
            Deduplication::None,
            false,
            VolumeLayout::Variable,
            4,
            false,
        ),
        (
            CreationCodec::FftAuto,
            4096,
            8,
            Deduplication::None,
            false,
            VolumeLayout::Variable,
            4,
            false,
        ),
        (
            CreationCodec::FftAuto,
            4096,
            1,
            Deduplication::None,
            false,
            VolumeLayout::Variable,
            2,
            false,
        ),
        (
            CreationCodec::FftAuto,
            4096,
            0,
            Deduplication::None,
            true,
            VolumeLayout::Variable,
            2,
            false,
        ),
        (
            CreationCodec::FftAuto,
            8192,
            12,
            Deduplication::Sliding,
            true,
            VolumeLayout::SizeLimited(64 << 10),
            2,
            true,
        ),
        (
            CreationCodec::FftAuto,
            64,
            300,
            Deduplication::Aligned,
            false,
            VolumeLayout::Variable,
            4,
            false,
        ),
    ];
    for (codec, block_size, recovery_count, deduplication, store_data, volumes, workers, listed) in
        cases
    {
        let label = format!(
            "{codec:?} {block_size} {recovery_count} {deduplication:?} {store_data} {volumes:?} {workers}"
        );
        let options = || {
            let mut execution = ExecutionOptions::for_creation();
            execution.workers = workers;
            CreationOptions {
                block_size,
                codec,
                recovery_count,
                deduplication,
                store_data,
                volumes,
                execution,
                ..CreationOptions::default()
            }
        };
        let directories: Vec<String> = if listed {
            vec!["empty".to_owned(), "sub/inner".to_owned()]
        } else {
            Vec::new()
        };
        let tree = common::TempTree::new("stated-minimum");
        let folder = |name: &str| {
            let path = tree.path().join(name);
            std::fs::create_dir_all(&path).unwrap();
            path
        };
        let (out1, out2, scratch1, scratch2) =
            (folder("o1"), folder("o2"), folder("s1"), folder("s2"));
        let (access, sources) = named_sources();
        let free =
            CreationPlan::build_with_directories(access, &sources, &directories, options(), None)
                .unwrap();
        let minimum = free
            .memory_requirements(&out2.join("set"), &scratch2)
            .unwrap()
            .minimum_bytes;
        let shape = CreationShape::new(
            NAMED.len() as u64,
            NAMED
                .iter()
                .map(|(_, length, _)| length.div_ceil(block_size))
                .sum(),
            NAMED
                .iter()
                .map(|(name, ..)| name.len() as u64)
                .sum::<u64>()
                + directories
                    .iter()
                    .map(|name| name.len() as u64)
                    .sum::<u64>(),
        )
        .with_directories(if listed { 3 } else { 1 });
        let counted =
            minimum_creation_memory(&options(), shape, &out2.join("set"), &scratch2).unwrap();
        assert!(counted >= minimum, "{label}: {counted} < {minimum}");
        let mut tight = options();
        tight.execution.memory = MemoryBudget::new(minimum);
        let (access, sources) = named_sources();
        let plan =
            CreationPlan::build_with_directories(access, &sources, &directories, tight, None)
                .unwrap_or_else(|error| panic!("{label}: build under {minimum}: {error:?}"));
        let written = plan
            .execute(&out2.join("set"), &scratch2)
            .unwrap_or_else(|error| panic!("{label}: execute under {minimum}: {error:?}"));
        let expected = free.execute(&out1.join("set"), &scratch1).unwrap();
        assert_eq!(written.len(), expected.len(), "{label}");
        for (one, other) in written.iter().zip(&expected) {
            assert_eq!(
                std::fs::read(one).unwrap(),
                std::fs::read(other).unwrap(),
                "{label}"
            );
        }
        assert!(listing(&scratch2).is_empty(), "{label}");
        // And it is the least: one byte fewer and a reservation the run
        // cannot do without is refused.
        let mut below = options();
        below.execution.memory = MemoryBudget::new(minimum - 1);
        let (access, sources) = named_sources();
        let (out3, scratch3) = (folder("o3"), folder("s3"));
        let under =
            CreationPlan::build_with_directories(access, &sources, &directories, below, None)
                .and_then(|plan| plan.execute(&out3.join("set"), &scratch3));
        assert!(
            matches!(under, Err(EngineError::ResourceLimit(_))),
            "{label}: {under:?}"
        );
        assert!(
            listing(&out3).is_empty() && listing(&scratch3).is_empty(),
            "{label}"
        );
    }
}

/// Carriers are staged beside their destinations and the recovery spool in
/// the scratch folder; an error while installing leaves neither behind.
#[test]
fn an_error_while_installing_leaves_no_temporary() {
    let (access, sources, _) = sources();
    let tree = common::TempTree::new("install-error");
    let (out, scratch) = folders(&tree);
    let probe = CreationPlan::build(
        access.clone(),
        &sources,
        options(CreationCodec::Cauchy, &Events::default(), |_| {}),
    )
    .unwrap();
    let last = probe.output_paths(&out.join("set")).last().unwrap();
    drop(probe);
    let seen = Arc::new(Mutex::new((Vec::new(), Vec::new())));
    let events = Events::default();
    let mut options = {
        let (seen, out, scratch, last) = (seen.clone(), out.clone(), scratch.clone(), last.clone());
        options(CreationCodec::Cauchy, &events, move |event| {
            if event.stage == Stage::Carrier && event.phase == ProgressPhase::End {
                // Every carrier is staged; the spool is still open.
                *seen.lock().unwrap() = (listing(&out), listing(&scratch));
                std::fs::write(&last, b"in the way").unwrap();
            }
        })
    };
    // Rows spooled to a scratch file.
    options.execution.memory = MemoryBudget::new(400 << 10);
    let plan = CreationPlan::build(access, &sources, options).unwrap();
    let result = plan.execute(&out.join("set"), &scratch);
    assert!(
        matches!(result, Err(EngineError::OutputInterrupted { .. })),
        "{result:?}"
    );
    let (staged, spooled) = seen.lock().unwrap().clone();
    let temporary = |name: &String| name.starts_with(".par3-repair-") && name.ends_with(".tmp");
    assert_eq!(
        staged.iter().filter(|name| temporary(name)).count(),
        2,
        "{staged:?}"
    );
    assert_eq!(spooled.len(), 1, "{spooled:?}");
    assert!(spooled.iter().all(temporary));
    assert!(
        listing(&out).iter().all(|name| !temporary(name)),
        "{:?}",
        listing(&out)
    );
    assert!(listing(&scratch).is_empty());
}

/// The length of every file now in `directory`, added up.
fn folder_bytes(directory: &Path) -> u64 {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap())
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len())
        .sum()
}

/// Spooled recovery rows are given back carrier by carrier: the spool and
/// the staged outputs together reach `peak_disk_bytes` and never pass it,
/// the spool alone reaches `scratch_bytes`, and the peak is below the two
/// added up.
#[test]
fn a_spooled_set_holds_exactly_its_stated_disk_peak() {
    for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
        let (access, sources, _) = sources();
        let tree = common::TempTree::new("disk-peak");
        let (out, scratch) = folders(&tree);
        let stem = out.join("set");
        let layout = |options: &mut CreationOptions| options.volumes = VolumeLayout::Uniform(8);
        let mut free = options(codec, &Events::default(), |_| {});
        layout(&mut free);
        let minimum = CreationPlan::build(access.clone(), &sources, free)
            .unwrap()
            .memory_requirements(&stem, &scratch)
            .unwrap()
            .minimum_bytes;
        let seen = Arc::new(Mutex::new((0u64, 0u64)));
        let (folders_seen, at) = (seen.clone(), (out.clone(), scratch.clone()));
        let mut options = options(codec, &Events::default(), move |event| {
            if event.stage == Stage::Carrier {
                let (outputs, spool) = (folder_bytes(&at.0), folder_bytes(&at.1));
                let mut seen = folders_seen.lock().unwrap();
                seen.0 = seen.0.max(outputs + spool);
                seen.1 = seen.1.max(spool);
            }
        });
        layout(&mut options);
        options.execution.memory = MemoryBudget::new(minimum);
        let plan = CreationPlan::build(access, &sources, options).unwrap();
        let requirements = plan.requirements().clone();
        assert!(requirements.output_sizes.len() > 3, "{codec:?}");
        plan.execute(&stem, &scratch).unwrap();
        let (most, spool) = *seen.lock().unwrap();
        assert_eq!(
            spool, requirements.scratch_bytes,
            "{codec:?}: the rows were spooled"
        );
        assert_eq!(most, plan.peak_disk_bytes(), "{codec:?}");
        let outputs: u64 = requirements.output_sizes.iter().sum();
        assert!(most < outputs + requirements.scratch_bytes, "{codec:?}");
        assert_eq!(folder_bytes(&out), outputs, "{codec:?}");
        assert!(listing(&scratch).is_empty(), "{codec:?}");
    }
}
