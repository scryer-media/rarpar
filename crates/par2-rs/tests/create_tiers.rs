//! A set is the same set wherever its sources come from and wherever it goes:
//! local paths, readers that can be read at any offset or only once, local
//! files, a caller's destination, or packets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use par2_rs::{
    BlockSizing, CancellationToken, CreationBackend, CreationInput, CreationOutput,
    ForwardSourceError, LocalFiles, OutputFile, PacketKind, Par2CreateOutcome, Par2CreatePlan,
    Par2Creator, Par2CreatorOptions, Par2Error, Par2PacketSink, ReadAt, RecoveryAmount, Result,
    StreamCreateOutcome, StripePolicy,
};
use tempfile::tempdir;

type Files = Vec<(&'static str, Vec<u8>)>;

/// Deterministic pseudo-random payload.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// An empty file, one inside the identity prefix, whole and partial last
/// slices, and a directory in a name.
fn many() -> Files {
    vec![
        ("empty.bin", Vec::new()),
        ("tiny.bin", noise(1, 5)),
        ("slice.bin", noise(2, 4_096)),
        ("prefix.bin", noise(3, 16_384)),
        ("dir/deep.bin", noise(4, 40_001)),
        ("large.bin", noise(5, 70_000)),
    ]
}

struct Shape {
    files: Files,
    slice_size: u64,
    recovery: u32,
}

fn shapes() -> Vec<Shape> {
    let shape = |files, slice_size, recovery| Shape {
        files,
        slice_size,
        recovery,
    };
    vec![
        shape(vec![("one.bin", noise(9, 300_001))], 4_096, 7),
        shape(vec![("short.bin", noise(8, 3))], 4, 1),
        shape(many(), 4_096, 9),
        shape(many(), 65_536, 20),
        shape(many(), 4_096, 0),
    ]
}

fn options(slice_size: u64, recovery: u32, output: impl Into<PathBuf>) -> Par2CreatorOptions {
    let mut options = Par2CreatorOptions::with_output(output.into(), None, Vec::new());
    options.block_sizing = BlockSizing::Bytes(slice_size);
    options.recovery_amount = RecoveryAmount::Count(recovery);
    options
}

fn lay_out(directory: &Path, files: &Files) -> Vec<PathBuf> {
    files
        .iter()
        .map(|(name, bytes)| {
            let path = directory.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        })
        .collect()
}

/// The files of a set by name, and the pin of its index.
#[derive(Debug, Default, PartialEq, Eq)]
struct Set {
    files: BTreeMap<String, Vec<u8>>,
    pin: Option<String>,
}

impl Set {
    fn packets(&self) -> BTreeSet<Vec<u8>> {
        self.files.values().flat_map(|file| split(file)).collect()
    }
}

/// Split packets on their own length fields.
fn split(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    let mut at = 0;
    while at < stream.len() {
        let length = u64::from_le_bytes(stream[at + 8..at + 16].try_into().unwrap()) as usize;
        packets.push(stream[at..at + length].to_vec());
        at += length;
    }
    assert_eq!(at, stream.len(), "packets tile the stream");
    packets
}

fn read_all(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).unwrap())
        })
        .collect()
}

fn run_create(creator: &Par2Creator, blake3: bool) -> Result<(Par2CreateOutcome, Option<String>)> {
    let plan = creator.plan()?;
    if blake3 {
        #[cfg(feature = "blake3")]
        return creator
            .create_blake3(&plan)
            .map(|(outcome, pin)| (outcome, Some(pin.to_hex())));
    }
    creator.create(&plan).map(|outcome| (outcome, None))
}

fn run_create_to(
    creator: &Par2Creator,
    output: &dyn CreationOutput,
    blake3: bool,
) -> Result<(Par2CreateOutcome, Option<String>)> {
    let plan = creator.plan()?;
    if blake3 {
        #[cfg(feature = "blake3")]
        return creator
            .create_blake3_to(&plan, output)
            .map(|(outcome, pin)| (outcome, Some(pin.to_hex())));
    }
    creator
        .create_to(&plan, output)
        .map(|outcome| (outcome, None))
}

fn run_packets(
    creator: &Par2Creator,
    plan: &Par2CreatePlan,
    sink: &mut Collect,
    blake3: bool,
) -> Result<StreamCreateOutcome> {
    if blake3 {
        #[cfg(feature = "blake3")]
        return creator.create_blake3_packets(plan, sink);
    }
    creator.create_packets(plan, sink)
}

/// The set the path constructors write.
fn from_paths(shape: &Shape, blake3: bool) -> Set {
    let sources = tempdir().unwrap();
    let out = tempdir().unwrap();
    let mut options = options(
        shape.slice_size,
        shape.recovery,
        out.path().join("set.par2"),
    );
    options.inputs = lay_out(sources.path(), &shape.files);
    options.base_path = Some(sources.path().to_path_buf());
    let (_, pin) = run_create(&Par2Creator::new(options), blake3).unwrap();
    Set {
        files: read_all(out.path()),
        pin,
    }
}

/// Whether to run with the index: it needs recovery rows.
fn index_choices(shape: &Shape) -> &'static [bool] {
    if cfg!(feature = "blake3") && shape.recovery > 0 {
        &[false, true]
    } else {
        &[false]
    }
}

/// How a test's sources can be read.
#[derive(Clone, Copy, Debug)]
enum Tier {
    Path,
    File,
    Memory,
    /// Every read is cut short, and every other one interrupted.
    Awkward,
    Forward,
    ForwardByte,
    ForwardUneven,
    Mixed,
}

const TIERS: [Tier; 8] = [
    Tier::Path,
    Tier::File,
    Tier::Memory,
    Tier::Awkward,
    Tier::Forward,
    Tier::ForwardByte,
    Tier::ForwardUneven,
    Tier::Mixed,
];

fn inputs(tier: Tier, files: &Files, directory: &Path) -> Vec<CreationInput> {
    let paths = lay_out(directory, files);
    files
        .iter()
        .zip(paths)
        .enumerate()
        .map(|(index, ((name, bytes), path))| {
            let len = bytes.len() as u64;
            let tier = match (tier, index % 3) {
                (Tier::Mixed, 0) => Tier::Path,
                (Tier::Mixed, 1) => Tier::Forward,
                (Tier::Mixed, _) => Tier::Awkward,
                (tier, _) => tier,
            };
            let pieces = |sizes: &'static [usize]| {
                CreationInput::forward(*name, len, Pieces::new(bytes.clone(), sizes))
            };
            match tier {
                Tier::Path => CreationInput::path(*name, path),
                Tier::File => CreationInput::positioned(*name, File::open(path).unwrap()),
                Tier::Memory | Tier::Mixed => CreationInput::positioned(*name, bytes.clone()),
                Tier::Awkward => {
                    let mut longer = bytes.clone();
                    longer.extend_from_slice(b"not protected");
                    CreationInput::positioned_with_len(*name, len, Awkward::new(longer))
                }
                Tier::Forward => CreationInput::forward(*name, len, File::open(path).unwrap()),
                Tier::ForwardByte => pieces(&[1]),
                Tier::ForwardUneven => pieces(&[3, 0, 8_191, 1, 0, 0, 977]),
            }
        })
        .collect()
}

/// A reader that delivers at most the next size of a cycle, and is
/// interrupted where that is zero.
struct Pieces {
    bytes: Vec<u8>,
    at: usize,
    sizes: &'static [usize],
    turn: usize,
    delivered: Arc<AtomicUsize>,
}

impl Pieces {
    fn new(bytes: Vec<u8>, sizes: &'static [usize]) -> Self {
        Self {
            bytes,
            at: 0,
            sizes,
            turn: 0,
            delivered: Arc::default(),
        }
    }

    fn whole(bytes: Vec<u8>) -> Self {
        Self::new(bytes, &[usize::MAX])
    }
}

impl Read for Pieces {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let size = self.sizes[self.turn % self.sizes.len()];
        self.turn += 1;
        if size == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let count = size.min(out.len()).min(self.bytes.len() - self.at);
        out[..count].copy_from_slice(&self.bytes[self.at..self.at + count]);
        self.at += count;
        self.delivered.fetch_add(count, Ordering::Relaxed);
        Ok(count)
    }
}

struct Awkward {
    bytes: Vec<u8>,
    turn: AtomicUsize,
}

impl Awkward {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            turn: AtomicUsize::new(0),
        }
    }
}

impl ReadAt for Awkward {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        if self.turn.fetch_add(1, Ordering::Relaxed) % 2 == 1 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let short = out.len().min(3_001);
        self.bytes.read_at(offset, &mut out[..short])
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }
}

/// Where a [`Memory`] destination fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Create,
    Write,
    Finish,
    Commit,
}

/// A destination in memory that records how it was used.
#[derive(Clone, Default)]
struct Memory(Arc<MemoryState>);

#[derive(Default)]
struct MemoryState {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    fault: Option<Fault>,
    /// Cancelled at the first write.
    cancel: Option<CancellationToken>,
    created: AtomicUsize,
    open: AtomicUsize,
    finished: AtomicUsize,
    commits: AtomicUsize,
    aborts: AtomicUsize,
}

impl Memory {
    fn failing(fault: Fault) -> Self {
        Self(Arc::new(MemoryState {
            fault: Some(fault),
            ..MemoryState::default()
        }))
    }

    fn fail(&self, fault: Fault) -> Result<()> {
        if self.0.fault == Some(fault) {
            return Err(refused());
        }
        Ok(())
    }

    fn count(&self, counter: impl Fn(&MemoryState) -> &AtomicUsize) -> usize {
        counter(&self.0).load(Ordering::Relaxed)
    }

    fn assert_untouched(&self) {
        assert_eq!(self.count(|state| &state.created), 0);
        assert_eq!(self.count(|state| &state.commits), 0);
        assert_eq!(self.count(|state| &state.aborts), 0);
    }

    fn assert_aborted(&self) {
        assert_eq!(self.count(|state| &state.commits), 0);
        assert_eq!(self.count(|state| &state.aborts), 1);
        assert_eq!(self.count(|state| &state.open), 0);
    }
}

fn refused() -> Par2Error {
    Par2Error::Io(io::ErrorKind::StorageFull.into())
}

fn is_refused(error: &Par2Error) -> bool {
    matches!(error, Par2Error::Io(error) if error.kind() == io::ErrorKind::StorageFull)
}

struct MemoryFile {
    name: String,
    output: Memory,
}

impl CreationOutput for Memory {
    fn create(&self, name: &str, len: u64) -> Result<Box<dyn OutputFile>> {
        let index = self.0.created.fetch_add(1, Ordering::Relaxed);
        if index == 1 {
            self.fail(Fault::Create)?;
        }
        let blank = vec![0xA5; len as usize];
        assert!(
            self.0
                .files
                .lock()
                .unwrap()
                .insert(name.to_string(), blank)
                .is_none(),
            "{name} created twice"
        );
        self.0.open.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(MemoryFile {
            name: name.to_string(),
            output: self.clone(),
        }))
    }

    fn commit(&self) -> Result<()> {
        assert_eq!(self.count(|state| &state.open), 0);
        assert_eq!(
            self.count(|state| &state.finished),
            self.count(|state| &state.created)
        );
        self.0.commits.fetch_add(1, Ordering::Relaxed);
        self.fail(Fault::Commit)
    }

    fn abort(&self) {
        assert_eq!(self.count(|state| &state.open), 0, "files still open");
        self.0.aborts.fetch_add(1, Ordering::Relaxed);
    }
}

impl OutputFile for MemoryFile {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.output.fail(Fault::Write)?;
        if let Some(cancel) = &self.output.0.cancel {
            cancel.cancel();
        }
        let mut files = self.output.0.files.lock().unwrap();
        files.get_mut(&self.name).unwrap()[offset as usize..][..data.len()].copy_from_slice(data);
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<()> {
        self.output.fail(Fault::Finish)?;
        self.output.0.finished.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for MemoryFile {
    fn drop(&mut self) {
        self.output.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Keeps the packets, and does `at_first` when the first one arrives.
#[derive(Default)]
struct Collect {
    packets: Vec<(PacketKind, Vec<u8>)>,
    at_first: Option<Box<dyn FnOnce() -> Result<()>>>,
}

impl Par2PacketSink for Collect {
    fn packet(&mut self, kind: PacketKind, parts: &[&[u8]]) -> Result<()> {
        self.packets.push((kind, parts.concat()));
        self.at_first.take().map_or(Ok(()), |act| act())
    }
}

/// The kinds in order, and recovery exponents ascending.
fn check_order(packets: &[(PacketKind, Vec<u8>)]) {
    let rank = |(kind, packet): &(PacketKind, Vec<u8>)| match kind {
        PacketKind::Main => (0, 0),
        PacketKind::FileDescription => (1, 0),
        PacketKind::SliceChecksums => (2, 0),
        PacketKind::Creator => (3, 0),
        PacketKind::Recovery => (4, u32::from_le_bytes(packet[64..68].try_into().unwrap())),
        PacketKind::Blake3Index => (5, 0),
        other => panic!("a packet of an unknown kind {other:?}"),
    };
    assert!(packets.is_sorted_by_key(rank));
}

#[test]
fn every_source_writes_the_same_local_files() {
    for shape in shapes() {
        for &blake3 in index_choices(&shape) {
            let expected = from_paths(&shape, blake3);
            for tier in TIERS {
                let sources = tempdir().unwrap();
                let out = tempdir().unwrap();
                let creator = Par2Creator::with_inputs(
                    options(
                        shape.slice_size,
                        shape.recovery,
                        out.path().join("set.par2"),
                    ),
                    inputs(tier, &shape.files, sources.path()),
                );
                let (outcome, pin) = run_create(&creator, blake3).unwrap();
                let files = read_all(out.path());
                assert_eq!(
                    outcome.bytes_written,
                    files.values().map(|file| file.len() as u64).sum::<u64>()
                );
                assert!(Set { files, pin } == expected, "{tier:?}");
            }
        }
    }
}

#[test]
fn every_source_writes_the_same_files_to_a_destination() {
    for shape in shapes() {
        for &blake3 in index_choices(&shape) {
            let expected = from_paths(&shape, blake3);
            for tier in TIERS {
                for local in [false, true] {
                    let sources = tempdir().unwrap();
                    let out = tempdir().unwrap();
                    let creator = Par2Creator::with_inputs(
                        options(shape.slice_size, shape.recovery, "set.par2"),
                        inputs(tier, &shape.files, sources.path()),
                    )
                    .with_named_outputs();
                    let memory = Memory::default();
                    let directory = LocalFiles::new(out.path());
                    let output: &dyn CreationOutput = if local { &directory } else { &memory };
                    let (outcome, pin) = run_create_to(&creator, output, blake3).unwrap();
                    let files = if local {
                        read_all(out.path())
                    } else {
                        assert_eq!(memory.count(|state| &state.commits), 1);
                        assert_eq!(memory.count(|state| &state.aborts), 0);
                        std::mem::take(&mut *memory.0.files.lock().unwrap())
                    };
                    assert_eq!(outcome.main_path, Path::new("set.par2"));
                    let named: BTreeSet<_> = outcome
                        .output_paths
                        .iter()
                        .map(|path| path.to_str().unwrap().to_string())
                        .collect();
                    assert_eq!(named, files.keys().cloned().collect());
                    assert!(Set { files, pin } == expected, "{tier:?} local: {local}");
                }
            }
        }
    }
}

#[test]
fn every_source_hands_over_the_same_packets() {
    for shape in shapes() {
        for &blake3 in index_choices(&shape) {
            let expected = from_paths(&shape, blake3);
            for tier in TIERS {
                for stripe in [StripePolicy::CacheSized, StripePolicy::SinglePass] {
                    let sources = tempdir().unwrap();
                    let mut options = options(shape.slice_size, shape.recovery, "set.par2");
                    options.stripe = stripe;
                    let creator = Par2Creator::with_inputs(
                        options,
                        inputs(tier, &shape.files, sources.path()),
                    )
                    .with_named_outputs();
                    let plan = creator.plan().unwrap();
                    let mut sink = Collect::default();
                    let outcome = run_packets(&creator, &plan, &mut sink, blake3).unwrap();
                    assert_eq!(outcome.recovery_set_id, plan.recovery_set_id);
                    let empty: Vec<usize> = (0..shape.files.len())
                        .filter(|&index| shape.files[index].1.is_empty())
                        .collect();
                    assert_eq!(outcome.skipped_empty, empty);
                    #[cfg(feature = "blake3")]
                    assert_eq!(outcome.blake3_pin.map(|pin| pin.to_hex()), expected.pin);
                    check_order(&sink.packets);
                    let count = sink.packets.len();
                    let packets: BTreeSet<_> =
                        sink.packets.into_iter().map(|(_, packet)| packet).collect();
                    assert_eq!(packets.len(), count, "a packet was handed over twice");
                    assert!(packets == expected.packets(), "{tier:?} {stripe:?}");
                }
            }
        }
    }
}

#[test]
fn a_path_creator_creates_to_named_outputs() {
    let shape = &shapes()[2];
    let expected = from_paths(shape, false);
    let sources = tempdir().unwrap();
    let mut options = options(shape.slice_size, shape.recovery, "set");
    options.inputs = lay_out(sources.path(), &shape.files);
    options.base_path = Some(sources.path().to_path_buf());
    let creator = Par2Creator::new(options).with_named_outputs();
    let memory = Memory::default();
    run_create_to(&creator, &memory, false).unwrap();
    assert!(*memory.0.files.lock().unwrap() == expected.files);
}

/// Sources that can be read again, in stripes smaller than a slice, still
/// reach a destination and a sink whole.
#[test]
fn a_small_memory_limit_changes_no_byte() {
    let shape = Shape {
        files: vec![
            ("one.bin", noise(21, 3 << 20)),
            ("two.bin", noise(22, 999_999)),
        ],
        slice_size: 256 << 10,
        recovery: 6,
    };
    let expected = from_paths(&shape, false);
    let creator = |limit| {
        let mut options = options(shape.slice_size, shape.recovery, "set.par2");
        options.memory_limit = Some(limit);
        let inputs = shape
            .files
            .iter()
            .map(|(name, bytes)| CreationInput::positioned(*name, bytes.clone()))
            .collect();
        Par2Creator::with_inputs(options, inputs).with_named_outputs()
    };
    let memory = Memory::default();
    run_create_to(&creator(1 << 20), &memory, false).unwrap();
    assert!(*memory.0.files.lock().unwrap() == expected.files);

    // The rows alone are 1.5 MiB.
    let creator = creator(3 << 20);
    let mut sink = Collect::default();
    creator
        .create_packets(&creator.plan().unwrap(), &mut sink)
        .unwrap();
    let packets: BTreeSet<_> = sink.packets.into_iter().map(|(_, packet)| packet).collect();
    assert!(packets == expected.packets());
}

/// Plan and create `bytes` declared to be `len` long, from a forward reader.
fn forward_failure(len: u64, bytes: Vec<u8>, packets: bool) -> Par2Error {
    let delivered = bytes.len();
    let reader = Pieces::new(bytes, &[5_000]);
    let count = Arc::clone(&reader.delivered);
    let creator = Par2Creator::with_inputs(
        options(4_096, 3, "set.par2"),
        vec![
            CreationInput::positioned("other.bin", noise(1, 10_000)),
            CreationInput::forward("forward.bin", len, reader),
        ],
    )
    .with_named_outputs();
    let error = match creator.plan() {
        Err(error) => error,
        Ok(plan) if packets => {
            let mut sink = Collect::default();
            let error = creator.create_packets(&plan, &mut sink).unwrap_err();
            assert!(sink.packets.is_empty());
            error
        }
        Ok(plan) => {
            let memory = Memory::default();
            let error = creator.create_to(&plan, &memory).unwrap_err();
            memory.assert_aborted();
            error
        }
    };
    let read = count.load(Ordering::Relaxed);
    assert!(read <= delivered.min(len as usize + 1), "read {read}");
    error
}

#[test]
fn a_forward_reader_that_ends_early_is_refused() {
    const LEN: u64 = 40_000;
    for packets in [false, true] {
        for end in [0, 100, 16_383, 16_384, 16_385, 20_000, LEN - 1] {
            let error = forward_failure(LEN, noise(3, end as usize), packets);
            assert!(
                matches!(
                    error.forward_source(),
                    Some(ForwardSourceError::EndedEarly { name, declared: LEN, read })
                        if name == "forward.bin" && *read == end
                ),
                "{end}: {error:?}"
            );
        }
    }
}

#[test]
fn a_forward_reader_that_runs_long_is_refused() {
    for packets in [false, true] {
        for len in [0, 10, 4_096, 16_384, 16_385, 40_000] {
            for more in [1, 50_000] {
                let error = forward_failure(len, noise(3, len as usize + more), packets);
                assert!(
                    matches!(
                        error.forward_source(),
                        Some(ForwardSourceError::RanLong { name, declared })
                            if name == "forward.bin" && *declared == len
                    ),
                    "{len}: {error:?}"
                );
            }
        }
    }
}

#[test]
fn a_forward_reader_is_read_once() {
    let bytes = noise(6, 100_000);
    let reader = Pieces::whole(bytes.clone());
    let delivered = Arc::clone(&reader.delivered);
    let creator = Par2Creator::with_inputs(
        options(4_096, 3, "set.par2"),
        vec![CreationInput::forward("once.bin", 100_000, reader)],
    )
    .with_named_outputs();
    let plan = creator.plan().unwrap();
    assert_eq!(delivered.load(Ordering::Relaxed), 16_384);
    assert_eq!(creator.plan().unwrap(), plan);
    creator.create_to(&plan, &Memory::default()).unwrap();
    assert_eq!(delivered.load(Ordering::Relaxed), bytes.len());

    for creator in [creator.clone(), creator] {
        let memory = Memory::default();
        let error = creator.create_to(&plan, &memory).unwrap_err();
        assert!(
            matches!(
                error.forward_source(),
                Some(ForwardSourceError::Spent { name }) if name == "once.bin"
            ),
            "{error:?}"
        );
        memory.assert_untouched();
    }
    assert_eq!(delivered.load(Ordering::Relaxed), bytes.len());
}

#[test]
fn a_failing_forward_reader_keeps_its_error() {
    struct Failing(usize);
    impl Read for Failing {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let count = out.len().min(self.0);
            if count == 0 {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            self.0 -= count;
            out[..count].fill(7);
            Ok(count)
        }
    }
    for left in [100, 30_000] {
        let creator = Par2Creator::with_inputs(
            options(4_096, 3, "set.par2"),
            vec![CreationInput::forward("socket", 50_000, Failing(left))],
        )
        .with_named_outputs();
        let error = creator
            .plan()
            .and_then(|plan| creator.create_to(&plan, &Memory::default()))
            .unwrap_err();
        assert!(
            matches!(&error, Par2Error::Io(error) if error.kind() == io::ErrorKind::ConnectionReset),
            "{error:?}"
        );
        assert!(error.forward_source().is_none());
    }
}

/// A forward input, its reader's count, and the options of a set it is
/// encoded in with 64 recovery slices of 64 KiB.
fn counted_forward() -> (Vec<CreationInput>, Arc<AtomicUsize>, Par2CreatorOptions) {
    let reader = Pieces::whole(noise(4, 1 << 20));
    let delivered = Arc::clone(&reader.delivered);
    (
        vec![CreationInput::forward("dump.bin", 1 << 20, reader)],
        delivered,
        options(65_536, 64, "set.par2"),
    )
}

#[test]
fn planning_refuses_a_forward_set_that_does_not_fit_one_pass() {
    // Smaller than the rows, and smaller than the prefix.
    for limit in [2 << 20, 8 << 10] {
        let (inputs, delivered, mut options) = counted_forward();
        options.memory_limit = Some(limit);
        let creator = Par2Creator::with_inputs(options, inputs).with_named_outputs();
        let error = creator.plan().unwrap_err();
        assert!(
            matches!(error, Par2Error::ResourceLimitExceeded { .. }),
            "{error:?}"
        );
        assert!(delivered.load(Ordering::Relaxed) <= 16_384);
    }
}

/// The override pins a stripe for every creation of the process, so it is set
/// for a process of its own.
#[test]
fn planning_refuses_a_forward_set_under_a_smaller_stripe_override() {
    const CHILD: &str = "PAR2_RS_TEST_STRIPE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "planning_refuses_a_forward_set_under_a_smaller_stripe_override",
            ])
            .env(CHILD, "1")
            .env("RARPAR_PAR2_CREATE_STRIPE_MIB", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let reader = Pieces::whole(noise(4, 5 << 20));
    let delivered = Arc::clone(&reader.delivered);
    let creator = Par2Creator::with_inputs(
        options(4 << 20, 64, "set.par2"),
        vec![CreationInput::forward("dump.bin", 5 << 20, reader)],
    )
    .with_named_outputs();
    let error = creator.plan().unwrap_err();
    assert!(
        matches!(error, Par2Error::ResourceLimitExceeded { .. }),
        "{error:?}"
    );
    assert!(delivered.load(Ordering::Relaxed) <= 16_384);
}

#[test]
fn planning_refuses_a_forward_set_on_the_metal_backend() {
    let (inputs, delivered, mut options) = counted_forward();
    options.backend = CreationBackend::Metal;
    let error = Par2Creator::with_inputs(options, inputs)
        .plan()
        .unwrap_err();
    assert!(
        matches!(error, Par2Error::InvalidCreationOptions { .. }),
        "{error:?}"
    );
    assert_eq!(delivered.load(Ordering::Relaxed), 0);
}

#[test]
fn packets_that_do_not_fit_in_memory_are_refused_unread() {
    let source = Watched::new(noise(4, 1 << 20));
    let mut options = options(65_536, 64, "set.par2");
    options.memory_limit = Some(4 << 20);
    let creator = Par2Creator::with_inputs(
        options,
        vec![CreationInput::positioned("dump.bin", source.clone())],
    )
    .with_named_outputs();
    let plan = creator.plan().unwrap();
    let planned = source.reads.load(Ordering::Relaxed);
    let mut sink = Collect::default();
    let error = creator.create_packets(&plan, &mut sink).unwrap_err();
    assert!(
        matches!(error, Par2Error::ResourceLimitExceeded { .. }),
        "{error:?}"
    );
    assert!(sink.packets.is_empty());
    assert_eq!(source.reads.load(Ordering::Relaxed), planned);
}

fn is_invalid<T>(result: Result<T>) -> bool {
    matches!(result, Err(Par2Error::InvalidCreationOptions { .. }))
}

#[test]
fn a_creator_creates_only_where_its_outputs_are_named_for() {
    let out = tempdir().unwrap();
    let input = || vec![CreationInput::positioned("a.bin", noise(1, 9_000))];
    let local = Par2Creator::with_inputs(options(4_096, 2, out.path().join("set")), input());
    let named =
        Par2Creator::with_inputs(options(4_096, 2, "set.par2"), input()).with_named_outputs();
    let memory = Memory::default();
    let mut sink = Collect::default();

    let plan = local.plan().unwrap();
    assert!(is_invalid(local.create_to(&plan, &memory)));
    assert!(is_invalid(local.create_packets(&plan, &mut sink)));
    // A plan of the other kind is not this creator's plan either.
    assert!(is_invalid(named.create_to(&plan, &memory)));
    assert!(is_invalid(named.create_packets(&plan, &mut sink)));

    let plan = named.plan().unwrap();
    assert!(is_invalid(named.create(&plan)));
    assert!(is_invalid(local.create(&plan)));

    #[cfg(feature = "blake3")]
    {
        assert!(is_invalid(named.create_blake3(&plan)));
        let plan = local.plan().unwrap();
        assert!(is_invalid(local.create_blake3_to(&plan, &memory)));
        assert!(is_invalid(local.create_blake3_packets(&plan, &mut sink)));
    }
    memory.assert_untouched();
    assert!(sink.packets.is_empty());
    assert!(read_all(out.path()).is_empty());
}

#[test]
fn a_dry_run_writes_nothing() {
    let mut options = options(4_096, 2, "set.par2");
    options.dry_run = true;
    let creator = Par2Creator::with_inputs(
        options,
        vec![CreationInput::positioned("a.bin", noise(1, 9_000))],
    )
    .with_named_outputs();
    let plan = creator.plan().unwrap();
    let memory = Memory::default();
    let mut sink = Collect::default();
    assert!(creator.create_to(&plan, &memory).unwrap().dry_run);
    creator.create_packets(&plan, &mut sink).unwrap();
    memory.assert_untouched();
    assert!(sink.packets.is_empty());
}

#[test]
fn inputs_are_given_in_one_place() {
    let input = || vec![CreationInput::positioned("a.bin", noise(1, 9_000))];
    let mut with_paths = options(4_096, 2, "set.par2");
    with_paths.inputs = vec!["a.bin".into()];
    assert!(is_invalid(
        Par2Creator::with_inputs(with_paths, input()).plan()
    ));
    let mut with_base = options(4_096, 2, "set.par2");
    with_base.base_path = Some(".".into());
    assert!(is_invalid(
        Par2Creator::with_inputs(with_base, input()).plan()
    ));
}

#[test]
fn a_named_output_has_no_directory() {
    for output in ["dir/set.par2", "../set.par2", "/set.par2", ".."] {
        let creator = Par2Creator::with_inputs(
            options(4_096, 2, output),
            vec![CreationInput::positioned("a.bin", noise(1, 9_000))],
        )
        .with_named_outputs();
        assert!(
            matches!(creator.plan(), Err(Par2Error::UnsafeCreationOutput { .. })),
            "{output}"
        );
    }
}

#[test]
fn a_positioned_reader_shorter_than_declared_is_refused() {
    let creator = Par2Creator::with_inputs(
        options(4_096, 2, "set.par2"),
        vec![CreationInput::positioned_with_len(
            "a.bin",
            9_001,
            noise(1, 9_000),
        )],
    )
    .with_named_outputs();
    assert!(matches!(
        creator.plan(),
        Err(Par2Error::UnsafeCreationSource { .. })
    ));
}

/// Bytes with a version, which moves by itself at the read `change_at`.
#[derive(Clone)]
struct Watched {
    bytes: Arc<Mutex<Vec<u8>>>,
    version: Arc<AtomicU64>,
    reads: Arc<AtomicUsize>,
    change_at_next_read: Arc<AtomicBool>,
}

impl Watched {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Arc::new(Mutex::new(bytes)),
            version: Arc::default(),
            reads: Arc::default(),
            change_at_next_read: Arc::default(),
        }
    }
}

impl ReadAt for Watched {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.change_at_next_read.swap(false, Ordering::Relaxed) {
            self.version.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes.lock().unwrap().read_at(offset, out)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.bytes.lock().unwrap().len() as u64)
    }

    fn version(&self) -> io::Result<u64> {
        Ok(self.version.load(Ordering::Relaxed))
    }
}

#[test]
fn a_source_that_changes_while_it_is_encoded_is_refused() {
    for recovery in [0, 3] {
        for stripe in [StripePolicy::CacheSized, StripePolicy::SinglePass] {
            for packets in [false, true] {
                let source = Watched::new(noise(1, 100_000));
                let mut options = options(4_096, recovery, "set.par2");
                options.stripe = stripe;
                let creator = Par2Creator::with_inputs(
                    options,
                    vec![CreationInput::positioned("a.bin", source.clone())],
                )
                .with_named_outputs();
                let plan = creator.plan().unwrap();
                source.change_at_next_read.store(true, Ordering::Relaxed);
                let error = if packets {
                    let mut sink = Collect::default();
                    let error = creator.create_packets(&plan, &mut sink).unwrap_err();
                    assert!(sink.packets.is_empty());
                    error
                } else {
                    let memory = Memory::default();
                    let error = creator.create_to(&plan, &memory).unwrap_err();
                    assert_eq!(memory.count(|state| &state.commits), 0);
                    error
                };
                assert!(
                    matches!(error, Par2Error::CreationSourceChanged { .. }),
                    "{error:?}"
                );
            }
        }
    }
}

#[test]
fn a_source_that_changed_since_planning_needs_a_new_plan() {
    let source = Watched::new(noise(1, 100_000));
    let creator = Par2Creator::with_inputs(
        options(4_096, 3, "set.par2"),
        vec![CreationInput::positioned("a.bin", source.clone())],
    )
    .with_named_outputs();
    let plan = creator.plan().unwrap();
    source.bytes.lock().unwrap().push(1);
    source.version.fetch_add(1, Ordering::Relaxed);
    let memory = Memory::default();
    assert!(is_invalid(creator.create_to(&plan, &memory)));
    memory.assert_untouched();
    creator
        .create_to(&creator.plan().unwrap(), &memory)
        .unwrap();
}

/// Lets nobody through until two callers are inside, once armed.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<usize>, Condvar, AtomicBool)>);

impl Gate {
    fn pass(&self) {
        let (inside, arrived, armed) = &*self.0;
        if !armed.load(Ordering::Relaxed) {
            return;
        }
        let mut inside = inside.lock().unwrap();
        *inside += 1;
        arrived.notify_all();
        drop(arrived.wait_while(inside, |inside| *inside < 2).unwrap());
    }

    fn arm(&self) {
        self.0.2.store(true, Ordering::Relaxed);
    }
}

struct Gated(Vec<u8>, Gate);

impl ReadAt for Gated {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        self.1.pass();
        self.0.read_at(offset, out)
    }

    fn size(&self) -> io::Result<u64> {
        self.0.size()
    }
}

/// Positioned readers are read side by side: neither read returns before the
/// other has begun.
#[test]
fn positioned_readers_are_read_at_the_same_time() {
    if std::thread::available_parallelism().is_ok_and(|threads| threads.get() < 2) {
        return;
    }
    let gate = Gate::default();
    let creator = Par2Creator::with_inputs(
        options(4_096, 0, "set.par2"),
        (0..4u64)
            .map(|index| {
                let reader = Gated(noise(index, 100_000), gate.clone());
                CreationInput::positioned(format!("{index}.bin"), reader)
            })
            .collect(),
    )
    .with_named_outputs();
    let plan = creator.plan().unwrap();
    gate.arm();
    creator.create_to(&plan, &Memory::default()).unwrap();
}

/// A creator of two forward files and three recovery slices.
fn small(cancellation: &CancellationToken) -> Par2Creator {
    let mut options = options(4_096, 3, "set.par2");
    options.cancellation = cancellation.clone();
    Par2Creator::with_inputs(
        options,
        vec![
            CreationInput::forward("a.bin", 50_000, Pieces::whole(noise(1, 50_000))),
            CreationInput::forward("b.bin", 9_000, Pieces::whole(noise(2, 9_000))),
        ],
    )
    .with_named_outputs()
}

#[test]
fn a_failing_destination_is_aborted_once() {
    for fault in [Fault::Create, Fault::Write, Fault::Finish] {
        let memory = Memory::failing(fault);
        let error = run_create_to(&small(&CancellationToken::new()), &memory, false).unwrap_err();
        assert!(is_refused(&error), "{fault:?}: {error:?}");
        memory.assert_aborted();
    }
}

#[test]
fn a_failed_commit_is_not_aborted() {
    let memory = Memory::failing(Fault::Commit);
    let error = run_create_to(&small(&CancellationToken::new()), &memory, false).unwrap_err();
    assert!(is_refused(&error), "{error:?}");
    assert_eq!(memory.count(|state| &state.commits), 1);
    assert_eq!(memory.count(|state| &state.aborts), 0);
}

#[test]
fn a_cancelled_creation_aborts_its_destination() {
    let cancellation = CancellationToken::new();
    let memory = Memory(Arc::new(MemoryState {
        cancel: Some(cancellation.clone()),
        ..MemoryState::default()
    }));
    let error = run_create_to(&small(&cancellation), &memory, false).unwrap_err();
    assert!(matches!(error, Par2Error::Cancelled), "{error:?}");
    memory.assert_aborted();
}

#[test]
fn a_sink_is_handed_nothing_after_it_fails_or_a_cancel() {
    let cancellation = CancellationToken::new();
    let creator = small(&cancellation);
    let mut sink = Collect {
        at_first: Some(Box::new(|| Err(refused()))),
        ..Collect::default()
    };
    let error = creator
        .create_packets(&creator.plan().unwrap(), &mut sink)
        .unwrap_err();
    assert!(is_refused(&error), "{error:?}");
    assert_eq!(sink.packets.len(), 1);

    let creator = small(&cancellation);
    let mut sink = Collect {
        at_first: Some(Box::new(move || {
            cancellation.cancel();
            Ok(())
        })),
        ..Collect::default()
    };
    let error = creator
        .create_packets(&creator.plan().unwrap(), &mut sink)
        .unwrap_err();
    assert!(matches!(error, Par2Error::Cancelled), "{error:?}");
    assert_eq!(sink.packets.len(), 1);
}

#[test]
fn local_files_replace_only_what_they_may() {
    let out = tempdir().unwrap();
    let occupied = out.path().join("set.par2");
    fs::write(&occupied, b"mine").unwrap();
    let creator = || small(&CancellationToken::new());

    let error = run_create_to(&creator(), &LocalFiles::new(out.path()), false).unwrap_err();
    assert!(
        matches!(error, Par2Error::CreationOutputExists { .. }),
        "{error:?}"
    );
    assert_eq!(
        read_all(out.path()),
        BTreeMap::from([("set.par2".to_string(), b"mine".to_vec())])
    );

    let output = LocalFiles::new(out.path()).overwrite(true);
    let (outcome, _) = run_create_to(&creator(), &output, false).unwrap();
    let files = read_all(out.path());
    assert_eq!(files.len(), outcome.output_paths.len());
    assert_ne!(files["set.par2"], b"mine");
    // It serves another creation once one is done.
    run_create_to(&creator(), &output, false).unwrap();
    assert!(read_all(out.path()) == files);

    for name in ["dir/a.par2", "../a.par2", "", ".."] {
        assert!(
            matches!(
                output.create(name, 1),
                Err(Par2Error::UnsafeCreationOutput { .. })
            ),
            "{name}"
        );
    }
}

/// An output that would replace a local input is refused, as for inputs given
/// as paths.
#[test]
fn an_output_over_a_path_input_is_refused() {
    let directory = tempdir().unwrap();
    let source = directory.path().join("set.par2");
    fs::write(&source, noise(1, 9_000)).unwrap();
    let mut options = options(4_096, 2, &source);
    options.overwrite = true;
    let creator = Par2Creator::with_inputs(options, vec![CreationInput::path("data.bin", &source)]);
    assert!(matches!(
        creator.plan(),
        Err(Par2Error::UnsafeCreationOutput { .. })
    ));
    assert_eq!(fs::read(&source).unwrap(), noise(1, 9_000));
}

#[test]
fn a_written_range_can_be_written_again() {
    let out = tempdir().unwrap();
    let output = LocalFiles::new(out.path());
    let file = output.create("set.par2", 4_096).unwrap();
    file.write_at(0, &[1; 4_096]).unwrap();
    std::thread::scope(|scope| {
        for part in 0..4u8 {
            let file = &file;
            scope.spawn(move || {
                file.write_at(u64::from(part) * 1_024, &[part; 1_024])
                    .unwrap();
            });
        }
    });
    file.finish().unwrap();
    assert!(!out.path().join("set.par2").exists());
    output.commit().unwrap();
    let written = fs::read(out.path().join("set.par2")).unwrap();
    assert!((0..4u8).all(|part| written[usize::from(part) * 1_024..][..1_024] == [part; 1_024]));

    // An aborted or unfinished transaction leaves nothing behind.
    let file = output.create("other.par2", 10).unwrap();
    assert!(matches!(
        file.finish(),
        Err(Par2Error::CreationValidation { .. })
    ));
    output.abort();
    assert_eq!(read_all(out.path()).len(), 1);
}
