//! Creation from what a caller holds and into where it wants the set: every
//! input kind and every output writes the bytes `build` and `execute` do.
mod common;

use par3_rs::creation::{
    CarrierSink, CreationCodec, CreationInput, CreationOptions, CreationOutput, CreationPlan,
    CreationScratch, CreationSource, Deduplication, ForwardUnsupported, LocalFiles, OutputFile,
    ReadAt, VolumeLayout,
};
use par3_rs::runtime::{EngineError, EngineResult, MemoryBudget, Stage};
use par3_rs::source::{DiskSourceAccess, SourceId};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

type Set = Vec<(String, Vec<u8>)>;

fn pattern(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(131) ^ (i >> 8).wrapping_mul(29 + seed) ^ seed) as u8)
        .collect()
}

/// Source lists by shape, for blocks of 4096 bytes.
fn shapes() -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let sized = |lengths: &[usize]| {
        lengths
            .iter()
            .enumerate()
            .map(|(seed, &len)| pattern(seed, len))
            .collect::<Vec<_>>()
    };
    vec![
        ("one block exactly", sized(&[4096])),
        ("under one block", sized(&[1000])),
        ("inline tail", sized(&[4096 + 17])),
        ("partial last block", sized(&[4096 * 5 + 3000])),
        (
            "packed tails and an empty file",
            sized(&[4096 * 3 + 900, 0, 700, 4096 * 2 + 1100, 4096, 41, 39]),
        ),
        (
            "many files",
            (0..40)
                .map(|n| pattern(n, 500 + (n * 977) % 9000))
                .collect(),
        ),
    ]
}

struct Files {
    tree: common::TempTree,
    names: Vec<String>,
    paths: Vec<PathBuf>,
    bytes: Vec<Vec<u8>>,
}

impl Files {
    fn new(label: &str, bytes: Vec<Vec<u8>>) -> Self {
        let tree = common::TempTree::new(label);
        let names: Vec<String> = (0..bytes.len()).map(|n| format!("{n:03}.bin")).collect();
        let paths = names
            .iter()
            .zip(&bytes)
            .map(|(name, bytes)| tree.write(&format!("in/{name}"), bytes))
            .collect();
        Self {
            tree,
            names,
            paths,
            bytes,
        }
    }

    /// An existing folder of its own under the tree.
    fn folder(&self, name: &str) -> PathBuf {
        let path = self.tree.path().join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn inputs(&self, make: impl Fn(usize, &str) -> CreationInput) -> Vec<CreationInput> {
        self.names
            .iter()
            .enumerate()
            .map(|(index, name)| make(index, name))
            .collect()
    }

    fn by_path(&self) -> Vec<CreationInput> {
        self.inputs(|index, name| CreationInput::path(name, &self.paths[index]))
    }

    fn forward(&self, index: usize, name: &str) -> CreationInput {
        let bytes = self.bytes[index].clone();
        CreationInput::forward(name, bytes.len() as u64, io::Cursor::new(bytes))
    }

    /// The plan and set the provider form writes.
    fn reference(&self, options: CreationOptions, percent: Option<u32>) -> (CreationPlan, Set) {
        let mut access = DiskSourceAccess::with_options(options.execution.clone());
        let mut sources = Vec::new();
        for (index, path) in self.paths.iter().enumerate() {
            let source = SourceId(index as u64);
            access.insert(source, path.clone());
            sources.push(CreationSource {
                name: self.names[index].clone(),
                source,
            });
        }
        let plan = CreationPlan::build_with_directories(
            Arc::new(access),
            &sources,
            &["empty".to_owned()],
            options,
            percent,
        )
        .unwrap();
        let out = self.folder("reference");
        let paths = plan.execute(&out.join("set"), self.tree.path()).unwrap();
        let set = read_set(&paths);
        std::fs::remove_dir_all(&out).unwrap();
        (plan, set)
    }
}

fn read_set(paths: &[PathBuf]) -> Set {
    paths
        .iter()
        .map(|path| {
            (
                path.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect()
}

fn entries(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn options(codec: CreationCodec, recovery_count: u64) -> CreationOptions {
    CreationOptions {
        block_size: 4096,
        codec,
        recovery_count,
        ..CreationOptions::default()
    }
}

/// Where a [`Recorder`] fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Create,
    Write,
    Finish,
    Commit,
}

/// An output in memory that holds the engine to the contract it states: one
/// file at a time, offsets ascending without a gap, the declared length.
#[derive(Default)]
struct Recorder {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    open: Arc<AtomicBool>,
    created: AtomicUsize,
    commits: AtomicUsize,
    aborts: AtomicUsize,
    fault: Option<Fault>,
    /// Called at every write.
    on_write: Option<Arc<dyn Fn() + Send + Sync>>,
}

struct RecordedFile {
    name: String,
    len: u64,
    bytes: Mutex<Vec<u8>>,
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    open: Arc<AtomicBool>,
    fault: Option<Fault>,
    failed: AtomicBool,
    on_write: Option<Arc<dyn Fn() + Send + Sync>>,
}

fn injected() -> EngineError {
    EngineError::Unsupported("injected fault")
}

fn is_injected(error: &EngineError) -> bool {
    matches!(error, EngineError::Unsupported("injected fault"))
}

impl CreationOutput for Recorder {
    fn create(&self, name: &str, len: u64) -> EngineResult<Box<dyn OutputFile>> {
        // The second file, so there is a finished one to give up.
        let faulty = self.created.fetch_add(1, Ordering::Relaxed) == 1;
        let fault = self.fault.filter(|_| faulty);
        if fault == Some(Fault::Create) {
            return Err(injected());
        }
        assert!(!self.open.swap(true, Ordering::Relaxed), "two files open");
        Ok(Box::new(RecordedFile {
            name: name.to_owned(),
            len,
            bytes: Mutex::default(),
            files: Arc::clone(&self.files),
            open: Arc::clone(&self.open),
            fault,
            failed: AtomicBool::new(false),
            on_write: self.on_write.clone(),
        }))
    }

    fn commit(&self) -> EngineResult<()> {
        assert!(!self.open.load(Ordering::Relaxed), "committed a file open");
        self.commits.fetch_add(1, Ordering::Relaxed);
        if self.fault == Some(Fault::Commit) {
            return Err(EngineError::OutputsCommitted {
                cause: Box::new(injected()),
            });
        }
        Ok(())
    }

    fn abort(&self) {
        assert!(!self.open.load(Ordering::Relaxed), "aborted a file open");
        self.aborts.fetch_add(1, Ordering::Relaxed);
    }
}

impl OutputFile for RecordedFile {
    fn write_at(&self, offset: u64, data: &[u8]) -> EngineResult<()> {
        assert!(
            !self.failed.load(Ordering::Relaxed),
            "written after a failure"
        );
        if let Some(act) = &self.on_write {
            act();
        }
        if self.fault == Some(Fault::Write) {
            self.failed.store(true, Ordering::Relaxed);
            return Err(injected());
        }
        let mut bytes = self.bytes.lock().unwrap();
        assert_eq!(offset, bytes.len() as u64);
        bytes.extend_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> EngineResult<()> {
        if self.fault == Some(Fault::Finish) {
            return Err(injected());
        }
        let bytes = std::mem::take(&mut *self.bytes.lock().unwrap());
        assert_eq!(bytes.len() as u64, self.len);
        let previous = self.files.lock().unwrap().insert(self.name.clone(), bytes);
        assert!(previous.is_none());
        Ok(())
    }
}

impl Drop for RecordedFile {
    fn drop(&mut self) {
        self.open.store(false, Ordering::Relaxed);
    }
}

impl Recorder {
    fn set(&self, names: &[String]) -> Set {
        let files = self.files.lock().unwrap();
        assert_eq!(files.len(), names.len());
        names
            .iter()
            .map(|name| (name.clone(), files[name].clone()))
            .collect()
    }

    fn counts(&self) -> (usize, usize, usize) {
        (
            self.created.load(Ordering::Relaxed),
            self.commits.load(Ordering::Relaxed),
            self.aborts.load(Ordering::Relaxed),
        )
    }
}

/// A sink holding what it is given, failing on its second carrier if asked.
#[derive(Default)]
struct Sink {
    done: Set,
    current: Option<(String, u64, Vec<u8>)>,
    fault: Option<Fault>,
    failed: bool,
}

impl Sink {
    fn fault(&mut self, at: Fault) -> EngineResult<()> {
        assert!(!self.failed, "used after a failure");
        if self.fault == Some(at) && self.done.len() == 1 {
            self.failed = true;
            return Err(injected());
        }
        Ok(())
    }
}

impl CarrierSink for Sink {
    fn begin(&mut self, name: &str, len: u64) -> EngineResult<()> {
        assert!(self.current.is_none());
        self.fault(Fault::Create)?;
        self.current = Some((name.to_owned(), len, Vec::new()));
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> EngineResult<()> {
        self.fault(Fault::Write)?;
        self.current.as_mut().unwrap().2.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(&mut self) -> EngineResult<()> {
        self.fault(Fault::Finish)?;
        let (name, len, bytes) = self.current.take().unwrap();
        assert_eq!(bytes.len() as u64, len);
        self.done.push((name, bytes));
        Ok(())
    }
}

/// Every output and scratch writes `expected` from `plan`.
fn assert_every_output(label: &str, files: &Files, plan: &CreationPlan, expected: &Set) {
    let spool = files.folder("spool");
    let names = plan.output_names("set");
    let expected_names: Vec<&String> = expected.iter().map(|(name, _)| name).collect();
    assert_eq!(names.iter().collect::<Vec<_>>(), expected_names, "{label}");

    let out = files.folder("execute");
    let paths = plan.execute(&out.join("set"), &spool).unwrap();
    assert!(read_set(&paths) == *expected, "{label}: execute");
    std::fs::remove_dir_all(&out).unwrap();

    for scratch in [CreationScratch::Directory(&spool), CreationScratch::Memory] {
        let label = format!("{label}: {scratch:?}");
        let out = files.folder("local");
        let written = plan
            .execute_to("set", &LocalFiles::new(&out), scratch)
            .unwrap();
        assert_eq!(written, names, "{label}");
        let paths: Vec<_> = names.iter().map(|name| out.join(name)).collect();
        assert!(read_set(&paths) == *expected, "{label}: local files");
        assert_eq!(entries(&out).len(), names.len(), "{label}");
        std::fs::remove_dir_all(&out).unwrap();

        let output = Recorder::default();
        plan.execute_to("set", &output, scratch).unwrap();
        assert!(output.set(&names) == *expected, "{label}: output");
        assert_eq!(output.counts(), (names.len(), 1, 0), "{label}");

        let mut sink = Sink::default();
        plan.write_carriers("set", &mut sink, scratch).unwrap();
        assert!(sink.done == *expected, "{label}: sink");
    }
    assert!(entries(&spool).is_empty(), "{label}");
}

/// Paths, positioned readers, streams and mixtures write the provider form's
/// set, through every output and scratch, for each codec and source shape.
#[test]
fn every_input_and_output_writes_the_same_set() {
    let codecs = [
        (CreationCodec::Cauchy, 7, None),
        (CreationCodec::FftAuto, 7, None),
        (CreationCodec::FftAuto, 0, None),
        (
            CreationCodec::Fft {
                capacity_log2: 2,
                interleave: 2,
            },
            9,
            None,
        ),
        (CreationCodec::FftAuto, 0, Some(40)),
    ];
    for (shape, bytes) in shapes() {
        let files = Files::new("tiers", bytes);
        for (codec, recovery, percent) in codecs {
            let label = format!("{shape}, {codec:?}, {recovery}, {percent:?}");
            let options = || options(codec, recovery);
            let (reference, expected) = files.reference(options(), percent);
            let inputs = [
                files.by_path(),
                files.inputs(|index, name| {
                    CreationInput::positioned(name, files.bytes[index].clone())
                }),
                files.inputs(|index, name| match index % 3 {
                    0 => CreationInput::path(name, &files.paths[index]),
                    1 => CreationInput::positioned(
                        name,
                        std::fs::File::open(&files.paths[index]).unwrap(),
                    ),
                    _ => {
                        // Bytes past the declared length are not protected.
                        let mut longer = files.bytes[index].clone();
                        longer.extend_from_slice(b"past the end");
                        let len = files.bytes[index].len() as u64;
                        CreationInput::positioned_with_len(name, len, longer)
                    }
                }),
                files.inputs(|index, name| files.forward(index, name)),
                files.inputs(|index, name| match index % 3 {
                    0 => files.forward(index, name),
                    1 => CreationInput::positioned(name, files.bytes[index].clone()),
                    _ => CreationInput::path(name, &files.paths[index]),
                }),
            ];
            for (kind, inputs) in inputs.into_iter().enumerate() {
                let label = format!("{label}, inputs {kind}");
                let plan = CreationPlan::from_inputs_with_directories(
                    inputs,
                    &["empty".to_owned()],
                    options(),
                    percent,
                )
                .unwrap();
                assert_eq!(
                    plan.requirements().output_sizes,
                    reference.requirements().output_sizes,
                    "{label}"
                );
                assert_every_output(&label, &files, &plan, &expected);
            }
        }
    }
}

/// Deduplication and stored data, which read positioned input again, and
/// `from_inputs`, which is the directory form without its extras.
#[test]
fn positioned_input_takes_every_option() {
    let mut bytes = vec![pattern(0, 4096 * 6 + 200), pattern(1, 4096 * 3)];
    bytes.push(bytes[0].clone());
    let files = Files::new("tiers-options", bytes);
    for (deduplication, volumes) in [
        (Deduplication::None, VolumeLayout::Variable),
        (Deduplication::Aligned, VolumeLayout::Uniform(3)),
        (Deduplication::Sliding, VolumeLayout::SizeLimited(32 << 10)),
    ] {
        for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
            let options = || CreationOptions {
                deduplication,
                store_data: true,
                volumes,
                ..options(codec, 5)
            };
            let by_path = CreationPlan::from_inputs(files.by_path(), options()).unwrap();
            let out = files.folder("by-path");
            let expected = read_set(
                &by_path
                    .execute(&out.join("set"), files.tree.path())
                    .unwrap(),
            );
            std::fs::remove_dir_all(&out).unwrap();
            let plan = CreationPlan::from_inputs(
                files.inputs(|index, name| {
                    CreationInput::positioned(name, files.bytes[index].clone())
                }),
                options(),
            )
            .unwrap();
            let label = format!("{deduplication:?} {codec:?}");
            assert_every_output(&label, &files, &plan, &expected);
        }
    }
}

/// Gives an uneven few bytes at a time, and an interruption before each read
/// that gives any.
struct Stuttering {
    bytes: Vec<u8>,
    most: usize,
    calls: AtomicUsize,
}

impl ReadAt for Stuttering {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        if call.is_multiple_of(2) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let take = out.len().min(1 + call % self.most);
        self.bytes.read_at(offset, &mut out[..take])
    }

    fn size(&self) -> io::Result<u64> {
        self.bytes.size()
    }
}

#[test]
fn short_and_interrupted_reads_are_continued() {
    let files = Files::new(
        "tiers-short",
        vec![pattern(0, 4096 * 2 + 700), pattern(1, 900)],
    );
    for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
        let (_, expected) = {
            let plan = CreationPlan::from_inputs(files.by_path(), options(codec, 3)).unwrap();
            let output = Recorder::default();
            let names = plan
                .execute_to("set", &output, CreationScratch::Memory)
                .unwrap();
            (names.len(), output.set(&names))
        };
        for most in [1, 613] {
            let plan = CreationPlan::from_inputs(
                files.inputs(|index, name| {
                    CreationInput::positioned(
                        name,
                        Stuttering {
                            bytes: files.bytes[index].clone(),
                            most,
                            calls: AtomicUsize::new(0),
                        },
                    )
                }),
                options(codec, 3),
            )
            .unwrap();
            let output = Recorder::default();
            let names = plan
                .execute_to("set", &output, CreationScratch::Memory)
                .unwrap();
            assert!(output.set(&names) == expected, "{codec:?} {most}");
        }
    }
}

/// Bytes whose size and version a test sets, and which can act on a read.
#[derive(Clone)]
struct Mutable {
    bytes: Arc<Vec<u8>>,
    size: Arc<AtomicU64>,
    version: Arc<AtomicU64>,
    /// Reads left before the version moves; `u64::MAX` never gets there.
    reads_left: Arc<AtomicU64>,
}

impl Mutable {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            size: Arc::new(AtomicU64::new(bytes.len() as u64)),
            bytes: Arc::new(bytes),
            version: Arc::default(),
            reads_left: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }
}

impl ReadAt for Mutable {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        if self.reads_left.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes.read_at(offset, out)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.size.load(Ordering::Relaxed))
    }

    fn version(&self) -> io::Result<u64> {
        Ok(self.version.load(Ordering::Relaxed))
    }
}

/// A plan over one mutable source given with its length, and one that is
/// whatever the reader holds.
fn mutable_plan(source: &Mutable, declared: bool) -> EngineResult<CreationPlan> {
    let input = if declared {
        CreationInput::positioned_with_len("a", source.bytes.len() as u64, source.clone())
    } else {
        CreationInput::positioned("a", source.clone())
    };
    let mut options = options(CreationCodec::Cauchy, 3);
    // Too little to keep the sources from the hash pass, so the encode reads.
    options.execution.memory = MemoryBudget::new(8 << 20);
    CreationPlan::from_inputs(vec![input], options)
}

#[test]
fn a_source_that_changes_is_refused() {
    let bytes = pattern(3, 16 << 20);
    let changed = |error: &EngineError| matches!(error, EngineError::SourceChanged(SourceId(0)));
    for declared in [false, true] {
        // Between the plan and the execution: nothing is created.
        for shrink in [false, true] {
            let source = Mutable::new(bytes.clone());
            let plan = mutable_plan(&source, declared).unwrap();
            if shrink {
                source.size.fetch_sub(1, Ordering::Relaxed);
            } else {
                source.version.fetch_add(1, Ordering::Relaxed);
            }
            let output = Recorder::default();
            let error = plan
                .execute_to("set", &output, CreationScratch::Memory)
                .unwrap_err();
            assert!(changed(&error), "{error:?}");
            assert_eq!(output.counts(), (0, 0, 0));
        }
        // While the plan reads.
        let source = Mutable::new(bytes.clone());
        source.reads_left.store(2, Ordering::Relaxed);
        let error = mutable_plan(&source, declared).err().unwrap();
        assert!(changed(&error), "{error:?}");
        // While the execution reads: whatever was created is given up.
        let source = Mutable::new(bytes.clone());
        let plan = mutable_plan(&source, declared).unwrap();
        source.reads_left.store(2, Ordering::Relaxed);
        let output = Recorder::default();
        let error = plan
            .execute_to("set", &output, CreationScratch::Memory)
            .unwrap_err();
        assert!(changed(&error), "{error:?}");
        let (created, commits, aborts) = output.counts();
        assert_eq!((commits, aborts), (0, usize::from(created > 0)));
    }
}

/// A change after the last read, as the outputs are written, is caught
/// before the commit; a sink that has every carrier is told it has no set.
#[test]
fn a_source_that_changes_while_outputs_are_written_is_refused() {
    let source = Mutable::new(pattern(4, 50_000));
    let plan = mutable_plan(&source, true).unwrap();
    let version = Arc::clone(&source.version);
    let output = Recorder {
        on_write: Some(Arc::new(move || {
            version.fetch_add(1, Ordering::Relaxed);
        })),
        ..Recorder::default()
    };
    let error = plan
        .execute_to("set", &output, CreationScratch::Memory)
        .unwrap_err();
    assert!(
        matches!(error, EngineError::SourceChanged(SourceId(0))),
        "{error:?}"
    );
    assert_eq!(output.counts(), (plan.output_names("set").len(), 0, 1));

    struct Changing(Arc<AtomicU64>);
    impl CarrierSink for Changing {
        fn begin(&mut self, _: &str, _: u64) -> EngineResult<()> {
            Ok(())
        }
        fn write(&mut self, _: &[u8]) -> EngineResult<()> {
            Ok(())
        }
        fn finish(&mut self) -> EngineResult<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let plan = mutable_plan(&source, true).unwrap();
    let error = plan
        .write_carriers(
            "set",
            &mut Changing(Arc::clone(&source.version)),
            CreationScratch::Memory,
        )
        .unwrap_err();
    assert!(
        matches!(error, EngineError::SourceChanged(SourceId(0))),
        "{error:?}"
    );
}

/// A declared length past what the reader holds is refused; bytes the reader
/// gains past it are no change.
#[test]
fn a_declared_length_bounds_what_is_protected() {
    let input = CreationInput::positioned_with_len("a", 101, vec![0u8; 100]);
    let error = CreationPlan::from_inputs(
        vec![CreationInput::positioned("b", vec![1u8; 5]), input],
        options(CreationCodec::Cauchy, 1),
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            error,
            EngineError::Unavailable {
                source_id: SourceId(1),
                offset: 100
            }
        ),
        "{error:?}"
    );

    let source = Mutable::new(pattern(5, 9000));
    let plan = mutable_plan(&source, true).unwrap();
    source.size.fetch_add(10, Ordering::Relaxed);
    plan.execute_to("set", &Recorder::default(), CreationScratch::Memory)
        .unwrap();
}

/// A forward reader that counts what is asked of it.
struct Untouched(Arc<AtomicUsize>);

impl Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }
}

#[test]
fn a_forward_input_is_refused_unread() {
    let reads = Arc::new(AtomicUsize::new(0));
    let refuse = |change: &dyn Fn(&mut CreationOptions)| {
        let mut options = options(CreationCodec::FftAuto, 1);
        change(&mut options);
        CreationPlan::from_inputs(
            vec![
                CreationInput::positioned("a", vec![0u8; 10]),
                CreationInput::forward("b", 9000, Untouched(Arc::clone(&reads))),
            ],
            options,
        )
        .err()
        .unwrap()
    };
    for deduplication in [Deduplication::Aligned, Deduplication::Sliding] {
        let error = refuse(&|options| options.deduplication = deduplication);
        assert!(
            matches!(
                error,
                EngineError::ForwardSourceUnsupported(ForwardUnsupported::Deduplication)
            ),
            "{error:?}"
        );
    }
    let error = refuse(&|options| options.store_data = true);
    assert!(
        matches!(
            error,
            EngineError::ForwardSourceUnsupported(ForwardUnsupported::StoredData)
        ),
        "{error:?}"
    );
    // What cannot be made is refused as it is for a file, and as early.
    let error = refuse(&|options| options.block_size = 0);
    assert!(matches!(error, EngineError::InvalidState(_)), "{error:?}");
    let error = refuse(&|options| {
        options.codec = CreationCodec::Cauchy;
        options.first_recovery = u64::MAX;
    });
    assert!(matches!(error, EngineError::InvalidState(_)), "{error:?}");
    let error = refuse(&|options| {
        options.recovery_count = 4096;
        options.execution.memory = MemoryBudget::new(4 << 20);
    });
    assert!(matches!(error, EngineError::ResourceLimit(_)), "{error:?}");
    assert_eq!(reads.load(Ordering::Relaxed), 0);
}

#[test]
fn an_input_describes_itself() {
    let path = CreationInput::path("a", "/nowhere/a");
    let positioned = CreationInput::positioned("b", vec![0u8; 7]);
    let forward = CreationInput::forward("c", 9, io::empty());
    assert_eq!(
        [&path, &positioned, &forward].map(|input| (input.name(), input.is_forward())),
        [("a", false), ("b", false), ("c", true)]
    );
    assert_eq!(
        format!("{path:?} {positioned:?} {forward:?}"),
        "CreationInput { name: \"a\", tier: \"path\", len: None } \
         CreationInput { name: \"b\", tier: \"positioned\", len: Some(7) } \
         CreationInput { name: \"c\", tier: \"forward\", len: Some(9) }"
    );
}

/// Lets a large read through only once two have been in flight together.
struct Gate {
    bytes: Vec<u8>,
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

impl ReadAt for Gate {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut state = self.state.lock().unwrap();
        state.0 += 1;
        if state.0 == 2 {
            state.1 = true;
            self.changed.notify_all();
        }
        while !state.1 {
            state = self.changed.wait(state).unwrap();
        }
        state.0 -= 1;
        drop(state);
        self.bytes.read_at(offset, out)
    }

    fn size(&self) -> io::Result<u64> {
        self.bytes.size()
    }
}

/// A positioned reader is read from several workers at once, as a file is.
#[test]
fn positioned_reads_overlap() {
    let gate = Arc::new(Gate {
        bytes: pattern(6, 32 << 20),
        state: Mutex::default(),
        changed: Condvar::new(),
    });
    let mut options = options(CreationCodec::Cauchy, 1);
    options.block_size = 1 << 20;
    options.execution.workers = 4;
    options.execution.memory = MemoryBudget::new(256 << 20);
    CreationPlan::from_inputs(
        vec![CreationInput::positioned("a", Arc::clone(&gate))],
        options,
    )
    .unwrap();
    assert!(gate.state.lock().unwrap().1);
}

/// An output that fails before the commit is aborted once and never
/// committed; one whose commit fails is left to clean up after itself.
#[test]
fn a_failed_output_is_aborted_once() {
    for codec in [CreationCodec::Cauchy, CreationCodec::FftAuto] {
        for fault in [Fault::Create, Fault::Write, Fault::Finish, Fault::Commit] {
            let plan = CreationPlan::from_inputs(
                vec![CreationInput::positioned("a", pattern(7, 300_000))],
                options(codec, 12),
            )
            .unwrap();
            let output = Recorder {
                fault: Some(fault),
                ..Recorder::default()
            };
            let error = plan
                .execute_to("set", &output, CreationScratch::Memory)
                .unwrap_err();
            let label = format!("{codec:?} {fault:?}: {error:?}");
            if fault == Fault::Commit {
                assert!(
                    matches!(&error, EngineError::OutputsCommitted { cause } if is_injected(cause)),
                    "{label}"
                );
                let total = plan.output_names("set").len();
                assert_eq!(output.counts(), (total, 1, 0), "{label}");
            } else {
                assert!(is_injected(&error), "{label}");
                assert_eq!(output.counts(), (2, 0, 1), "{label}");
                let mut sink = Sink {
                    fault: Some(fault),
                    ..Sink::default()
                };
                let error = plan
                    .write_carriers("set", &mut sink, CreationScratch::Memory)
                    .unwrap_err();
                assert!(is_injected(&error), "{label}");
            }
            // The plan is unspent: the next execution writes a whole set.
            let output = Recorder::default();
            plan.execute_to("set", &output, CreationScratch::Memory)
                .unwrap();
        }
    }
}

/// An interrupted write is a failure like any other: neither an output nor a
/// sink is asked again for the bytes it refused.
#[test]
fn an_interrupted_write_is_not_repeated() {
    #[derive(Clone, Default)]
    struct Interrupted(Arc<AtomicUsize>);
    impl Interrupted {
        fn refuse(&self) -> EngineResult<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(io::Error::from(io::ErrorKind::Interrupted).into())
        }
    }
    impl CreationOutput for Interrupted {
        fn create(&self, _: &str, _: u64) -> EngineResult<Box<dyn OutputFile>> {
            Ok(Box::new(self.clone()))
        }
    }
    impl OutputFile for Interrupted {
        fn write_at(&self, _: u64, _: &[u8]) -> EngineResult<()> {
            self.refuse()
        }
        fn finish(self: Box<Self>) -> EngineResult<()> {
            Ok(())
        }
    }
    impl CarrierSink for Interrupted {
        fn begin(&mut self, _: &str, _: u64) -> EngineResult<()> {
            Ok(())
        }
        fn write(&mut self, _: &[u8]) -> EngineResult<()> {
            self.refuse()
        }
        fn finish(&mut self) -> EngineResult<()> {
            Ok(())
        }
    }
    let plan = CreationPlan::from_inputs(
        vec![CreationInput::positioned("a", pattern(8, 60_000))],
        options(CreationCodec::Cauchy, 3),
    )
    .unwrap();
    let output = Interrupted::default();
    let error = plan
        .execute_to("set", &output, CreationScratch::Memory)
        .unwrap_err();
    assert!(matches!(error, EngineError::Io(_)), "{error:?}");
    assert_eq!(output.0.load(Ordering::Relaxed), 1);
    let mut sink = Interrupted::default();
    let error = plan
        .write_carriers("set", &mut sink, CreationScratch::Memory)
        .unwrap_err();
    assert!(matches!(error, EngineError::Io(_)), "{error:?}");
    assert_eq!(sink.0.load(Ordering::Relaxed), 1);
}

/// A cancel as the outputs are written, and one before anything is encoded.
#[test]
fn a_cancelled_execution_is_aborted() {
    let options = options(CreationCodec::Cauchy, 6);
    let cancel = options.execution.cancel.clone();
    let plan = CreationPlan::from_inputs(
        vec![CreationInput::positioned("a", pattern(8, 60_000))],
        options,
    )
    .unwrap();
    let token = cancel.clone();
    let output = Recorder {
        on_write: Some(Arc::new(move || token.cancel())),
        ..Recorder::default()
    };
    let error = plan
        .execute_to("set", &output, CreationScratch::Memory)
        .unwrap_err();
    assert!(matches!(error, EngineError::Cancelled), "{error:?}");
    let (created, commits, aborts) = output.counts();
    assert_eq!((created, commits, aborts), (1, 0, 1));

    let output = Recorder::default();
    let error = plan
        .execute_to("set", &output, CreationScratch::Memory)
        .unwrap_err();
    assert!(matches!(error, EngineError::Cancelled), "{error:?}");
    assert_eq!(output.counts(), (0, 0, 0));
}

/// Local files never replace one that exists, whenever it appeared, and a
/// failed execution leaves nothing of its own behind.
#[test]
fn local_files_never_overwrite() {
    let files = Files::new("tiers-local", vec![pattern(9, 60_000)]);
    let plan =
        CreationPlan::from_inputs(files.by_path(), options(CreationCodec::Cauchy, 6)).unwrap();
    let names = plan.output_names("set");
    let exists = |error: &EngineError| matches!(error, EngineError::Io(error) if error.kind() == io::ErrorKind::AlreadyExists);

    let out = files.folder("existing");
    std::fs::write(out.join(&names[1]), b"mine").unwrap();
    let local = LocalFiles::new(&out);
    let error = plan
        .execute_to("set", &local, CreationScratch::Memory)
        .unwrap_err();
    assert!(exists(&error), "{error:?}");
    assert_eq!(entries(&out), [names[1].clone()]);
    assert_eq!(std::fs::read(out.join(&names[1])).unwrap(), b"mine");
    // The same value writes the next set.
    std::fs::remove_file(out.join(&names[1])).unwrap();
    plan.execute_to("set", &local, CreationScratch::Memory)
        .unwrap();
    assert_eq!(entries(&out).len(), names.len());

    // One that appears after its output was staged: nothing already linked is
    // taken back, and the error lists it.
    let out = files.folder("raced");
    let local = LocalFiles::new(&out);
    for name in &names[..3] {
        let file = local.create(name, 1).unwrap();
        file.write_at(0, b"x").unwrap();
        file.finish().unwrap();
    }
    std::fs::write(out.join(&names[1]), b"mine").unwrap();
    let error = local.commit().unwrap_err();
    assert!(
        matches!(&error, EngineError::OutputInterrupted { installed, cause }
            if *installed == [out.join(&names[0])] && exists(cause)),
        "{error:?}"
    );
    assert_eq!(entries(&out).len(), 2);
    assert_eq!(std::fs::read(out.join(&names[1])).unwrap(), b"mine");
}

/// Rows that fit no folder and too small a budget are refused before
/// anything is encoded or created; the stated minimum is the exact limit
/// that runs, and writes the same bytes.
#[test]
fn memory_scratch_runs_in_its_stated_minimum() {
    let files = Files::new(
        "tiers-minimum",
        vec![pattern(1, 40_000), pattern(2, 9017), pattern(3, 40_000)],
    );
    for (codec, block_size, recovery_count, store_data, workers) in [
        (CreationCodec::Cauchy, 4096, 8, false, 1),
        (CreationCodec::Cauchy, 4096, 16, true, 4),
        (CreationCodec::Cauchy, 64, 300, false, 4),
        (CreationCodec::Cauchy, 256 << 10, 5, false, 2),
        (CreationCodec::FftAuto, 4096, 8, false, 4),
        (CreationCodec::FftAuto, 4096, 1, false, 2),
        (CreationCodec::FftAuto, 4096, 0, true, 2),
        (CreationCodec::FftAuto, 64, 300, false, 4),
        (CreationCodec::FftAuto, 256 << 10, 9, false, 2),
        (CreationCodec::FftAuto, 64 << 10, 40, true, 2),
    ] {
        let label = format!("{codec:?} {block_size} {recovery_count} {store_data} {workers}");
        let plan = |limit: Option<usize>| {
            let mut options = CreationOptions {
                block_size,
                codec,
                recovery_count,
                store_data,
                ..CreationOptions::default()
            };
            options.execution.workers = workers;
            if let Some(limit) = limit {
                options.execution.memory = MemoryBudget::new(limit);
            }
            let memory = options.execution.memory.clone();
            CreationPlan::from_inputs(files.by_path(), options).map(|plan| (plan, memory))
        };
        let (free, memory) = plan(None).unwrap();
        let stated = free
            .memory_requirements_to("set", CreationScratch::Memory)
            .unwrap();
        let output = Recorder::default();
        let names = free
            .execute_to("set", &output, CreationScratch::Memory)
            .unwrap();
        let expected = output.set(&names);
        assert!(memory.peak() <= stated.peak_bytes, "{label}");
        assert!(
            stated.minimum_bytes as u64 > free.requirements().scratch_bytes,
            "{label}"
        );

        let (least, memory) = plan(Some(stated.minimum_bytes)).expect(&label);
        let output = Recorder::default();
        least
            .execute_to("set", &output, CreationScratch::Memory)
            .unwrap_or_else(|error| panic!("{label}: {error:?}"));
        assert!(output.set(&names) == expected, "{label}");
        assert!(memory.peak() <= stated.minimum_bytes, "{label}");

        let output = Recorder::default();
        let error = plan(Some(stated.minimum_bytes - 1))
            .and_then(|(plan, _)| plan.execute_to("set", &output, CreationScratch::Memory))
            .expect_err(&label);
        assert!(
            matches!(error, EngineError::ResourceLimit(_)),
            "{label}: {error:?}"
        );
        // Without rows to refuse, the shortfall is met where it is: a packet
        // being written.
        let (created, commits, aborts) = output.counts();
        assert_eq!((commits, aborts), (0, usize::from(created > 0)), "{label}");
        assert!(created == 0 || recovery_count == 0, "{label}");
    }
}

/// The Create stage counts the outputs once they are committed, and the
/// Carrier stage every byte of them.
#[test]
fn execute_to_reports_the_outputs() {
    use par3_rs::runtime::{ProgressCallback, ProgressPhase};
    let ends = Arc::new(Mutex::new(Vec::new()));
    let mut options = options(CreationCodec::FftAuto, 6);
    let seen = Arc::clone(&ends);
    options.execution.progress = Some(ProgressCallback::new(move |event| {
        if event.phase == ProgressPhase::End {
            seen.lock().unwrap().push((event.stage, event.completed));
        }
    }));
    let plan = CreationPlan::from_inputs(
        vec![CreationInput::positioned("a", pattern(8, 60_000))],
        options,
    )
    .unwrap();
    let sizes = plan.requirements().output_sizes.clone();
    let end = |stage: Stage| {
        let ends = ends.lock().unwrap();
        ends.iter().rev().find(|end| end.0 == stage).unwrap().1
    };
    plan.execute_to("set", &Recorder::default(), CreationScratch::Memory)
        .unwrap();
    assert_eq!(end(Stage::Create), sizes.len() as u64);
    assert_eq!(end(Stage::Carrier), sizes.iter().sum::<u64>());
    ends.lock().unwrap().clear();
    plan.write_carriers("set", &mut Sink::default(), CreationScratch::Memory)
        .unwrap();
    assert_eq!(end(Stage::Create), sizes.len() as u64);
}
