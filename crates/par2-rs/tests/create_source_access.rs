//! Creation through a caller's source access writes the set the path
//! constructors write, and refuses what they refuse.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use par2_rs::{
    BlockSizing, CancellationToken, CreationSourceAccess, CreationSourceId, CreationSourceSnapshot,
    NamedCreationSource, Par2CreateOutcome, Par2Creator, Par2CreatorOptions, Par2Error,
    RecoveryAmount,
};
use tempfile::{TempDir, tempdir};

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

/// Which of the optional readers the access offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Offer {
    Positional,
    Forward,
    Opened,
}

struct Source {
    bytes: Vec<u8>,
    generation: u128,
}

#[derive(Default)]
struct Counts {
    positional: AtomicUsize,
    forward: AtomicUsize,
    opened: AtomicUsize,
}

/// Sources held in memory. Every positional read is cut short, so creation has
/// to continue it.
#[derive(Clone)]
struct MemoryAccess {
    sources: Arc<Mutex<BTreeMap<CreationSourceId, Source>>>,
    offer: Offer,
    counts: Arc<Counts>,
}

impl MemoryAccess {
    fn new(files: &[(&str, Vec<u8>)], offer: Offer) -> Self {
        let sources = files
            .iter()
            .enumerate()
            .map(|(index, (_, bytes))| {
                let source = Source {
                    bytes: bytes.clone(),
                    generation: 1,
                };
                (id(index), source)
            })
            .collect();
        Self {
            sources: Arc::new(Mutex::new(sources)),
            offer,
            counts: Arc::default(),
        }
    }

    fn change(&self, index: usize, change: impl FnOnce(&mut Source)) {
        change(self.sources.lock().unwrap().get_mut(&id(index)).unwrap());
    }
}

/// Ids that are not input indexes, so nothing can mistake one for the other.
fn id(index: usize) -> CreationSourceId {
    CreationSourceId(900 - index as u64 * 7)
}

impl CreationSourceAccess for MemoryAccess {
    fn snapshot(&self, source: CreationSourceId) -> io::Result<Option<CreationSourceSnapshot>> {
        let sources = self.sources.lock().unwrap();
        Ok(sources.get(&source).map(|source| CreationSourceSnapshot {
            len: source.bytes.len() as u64,
            modified: None,
            generation: source.generation,
        }))
    }

    fn read_at(&self, source: CreationSourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        self.counts.positional.fetch_add(1, Ordering::Relaxed);
        let sources = self.sources.lock().unwrap();
        let bytes = &sources.get(&source).ok_or(io::ErrorKind::NotFound)?.bytes;
        let rest = &bytes[bytes.len().min(offset as usize)..];
        let take = rest.len().min(out.len()).min(3_001);
        out[..take].copy_from_slice(&rest[..take]);
        Ok(take)
    }

    fn open(&self, _source: CreationSourceId) -> io::Result<Option<Box<dyn CreationSourceAccess>>> {
        if self.offer != Offer::Opened {
            return Ok(None);
        }
        self.counts.opened.fetch_add(1, Ordering::Relaxed);
        Ok(Some(Box::new(self.clone())))
    }

    fn open_sequential(
        &self,
        source: CreationSourceId,
    ) -> io::Result<Option<Box<dyn Read + Send>>> {
        if self.offer != Offer::Forward {
            return Ok(None);
        }
        self.counts.forward.fetch_add(1, Ordering::Relaxed);
        let bytes = self.sources.lock().unwrap()[&source].bytes.clone();
        Ok(Some(Box::new(Cursor::new(bytes))))
    }
}

fn named(files: &[(&str, Vec<u8>)]) -> Vec<NamedCreationSource> {
    files
        .iter()
        .enumerate()
        .map(|(index, (name, _))| NamedCreationSource {
            id: id(index),
            name: (*name).to_string(),
        })
        .collect()
}

fn lay_out(directory: &Path, files: &[(&str, Vec<u8>)]) -> Vec<PathBuf> {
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

struct Shape {
    slice_size: u64,
    recovery: u32,
    memory_limit: Option<usize>,
}

impl Shape {
    /// Options with no sources, writing `set.par2` below `directory`.
    fn options(&self, directory: &Path) -> Par2CreatorOptions {
        let mut options =
            Par2CreatorOptions::with_output(directory.join("set.par2"), None, Vec::new());
        options.block_sizing = BlockSizing::Bytes(self.slice_size);
        options.recovery_amount = RecoveryAmount::Count(self.recovery);
        options.memory_limit = self.memory_limit;
        options
    }
}

fn produced(outcome: &Par2CreateOutcome) -> Vec<(String, Vec<u8>)> {
    outcome
        .output_paths
        .iter()
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read(path).unwrap())
        })
        .collect()
}

/// Runs a creator to its outputs.
type Create = fn(&Par2Creator) -> Vec<(String, Vec<u8>)>;

fn standard(creator: &Par2Creator) -> Vec<(String, Vec<u8>)> {
    produced(&creator.create(&creator.plan().unwrap()).unwrap())
}

#[cfg(feature = "blake3")]
fn blake3(creator: &Par2Creator) -> Vec<(String, Vec<u8>)> {
    let plan = creator.plan().unwrap();
    assert!(creator.blake3_index_supported(&plan));
    let (outcome, pin) = creator.create_blake3(&plan).unwrap();
    let mut outputs = produced(&outcome);
    outputs.push(("pin".to_string(), pin.to_hex().into_bytes()));
    outputs
}

/// Creates `files` from paths and through every kind of access, and compares
/// all outputs. Returns the counts of the access with a forward reader.
fn assert_same_set(files: &[(&str, Vec<u8>)], shape: &Shape, create: Create) -> Arc<Counts> {
    let root = tempdir().unwrap();
    let base = root.path().join("sources");
    let inputs = lay_out(&base, files);
    let output = |name: &str| {
        let directory = root.path().join(name);
        fs::create_dir(&directory).unwrap();
        directory
    };

    let mut options = shape.options(&output("paths"));
    options.base_path = Some(base);
    options.inputs = inputs;
    let expected = create(&Par2Creator::new(options));
    assert!(expected.len() > 1, "the set must have recovery volumes");

    let mut forward = None;
    for offer in [Offer::Positional, Offer::Opened, Offer::Forward] {
        let access = MemoryAccess::new(files, offer);
        let counts = Arc::clone(&access.counts);
        let creator = Par2Creator::with_source_access(
            shape.options(&output(&format!("{offer:?}"))),
            Arc::new(access),
            named(files),
        );
        let actual = create(&creator);
        assert_eq!(
            actual.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            expected.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        );
        for ((name, actual), (_, expected)) in actual.iter().zip(&expected) {
            assert!(actual == expected, "{offer:?}: {name} differs");
        }
        match offer {
            Offer::Positional => assert!(counts.positional.load(Ordering::Relaxed) > 0),
            Offer::Opened => assert!(counts.opened.load(Ordering::Relaxed) >= files.len()),
            Offer::Forward => forward = Some(counts),
        }
    }
    forward.unwrap()
}

/// Files with a short last slice, one below the 16 KiB identity read, and one
/// in a folder.
fn mixed_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a.bin", noise(1, 70_000)),
        ("b.bin", noise(2, 40_003)),
        ("sub/c.bin", noise(3, 900)),
    ]
}

/// One pass over every file in order: the encoder's own reads give the hashes.
const SINGLE_PASS: Shape = Shape {
    slice_size: 4_096,
    recovery: 5,
    memory_limit: None,
};

/// Several stripes per slice, so the hashes come from a read of their own.
const STRIPED: Shape = Shape {
    slice_size: 4_096,
    recovery: 5,
    memory_limit: Some(16 * 1024),
};

#[test]
fn a_single_pass_set_is_byte_identical_and_uses_the_forward_reader() {
    let files = mixed_files();
    let counts = assert_same_set(&files, &SINGLE_PASS, standard);
    assert!(counts.forward.load(Ordering::Relaxed) >= files.len());
    // Only the identity read of each file is positional.
    assert!(counts.positional.load(Ordering::Relaxed) <= files.len() * 6);
}

#[test]
fn a_striped_set_is_byte_identical() {
    let files = mixed_files();
    let counts = assert_same_set(&files, &STRIPED, standard);
    assert!(counts.forward.load(Ordering::Relaxed) >= files.len());
}

#[test]
fn a_single_file_set_is_byte_identical() {
    let files = [("only.bin", noise(4, 123_457))];
    assert_same_set(&files, &SINGLE_PASS, standard);
    assert_same_set(&files, &STRIPED, standard);
}

#[test]
fn a_set_with_many_recovery_slices_is_byte_identical() {
    let files = [
        ("a.bin", noise(5, 300 * 8_192)),
        ("b.bin", noise(6, 300 * 8_192 + 77)),
    ];
    for memory_limit in [None, Some(4 * 1024 * 1024)] {
        let shape = Shape {
            slice_size: 8_192,
            recovery: 256,
            memory_limit,
        };
        assert_same_set(&files, &shape, standard);
    }
}

#[cfg(feature = "blake3")]
#[test]
fn a_set_with_the_blake3_index_is_byte_identical() {
    let files = mixed_files();
    assert_same_set(&files, &SINGLE_PASS, blake3);
    assert_same_set(&files, &STRIPED, blake3);
}

fn access_creator(
    files: &[(&str, Vec<u8>)],
    shape: &Shape,
    offer: Offer,
) -> (TempDir, MemoryAccess, Par2Creator) {
    let output = tempdir().unwrap();
    let access = MemoryAccess::new(files, offer);
    let creator = Par2Creator::with_source_access(
        shape.options(output.path()),
        Arc::new(access.clone()),
        named(files),
    );
    (output, access, creator)
}

fn assert_nothing_written(directory: &Path) {
    let left = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// An access whose first source loses its last bytes at a chosen moment: once
/// `after` snapshots of it were taken, `read_at` ends early while the snapshot
/// still tells the old length.
struct Shrinking {
    inner: MemoryAccess,
    after: usize,
    snapshots: AtomicUsize,
}

impl CreationSourceAccess for Shrinking {
    fn snapshot(&self, source: CreationSourceId) -> io::Result<Option<CreationSourceSnapshot>> {
        if source == id(0) {
            self.snapshots.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.snapshot(source)
    }

    fn read_at(&self, source: CreationSourceId, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read_at(source, offset, out)?;
        if source != id(0) || self.snapshots.load(Ordering::Relaxed) <= self.after {
            return Ok(read);
        }
        let len = self.inner.snapshot(source)?.unwrap().len - 10;
        Ok(read.min(len.saturating_sub(offset) as usize))
    }
}

#[test]
fn a_source_that_ends_before_its_snapshot_length_is_refused() {
    let files = mixed_files();
    for shape in [&SINGLE_PASS, &STRIPED] {
        let output = tempdir().unwrap();
        // The identity scan takes three snapshots: resolving the lengths,
        // resolving the sources, and before the identity read. Every later
        // whole-file read then ends early.
        let access = Shrinking {
            inner: MemoryAccess::new(&files, Offer::Positional),
            after: 3,
            snapshots: AtomicUsize::new(0),
        };
        let creator = Par2Creator::with_source_access(
            shape.options(output.path()),
            Arc::new(access),
            named(&files),
        );
        let plan = creator.plan().unwrap();
        let error = creator.create(&plan).unwrap_err();
        assert!(
            matches!(&error, Par2Error::CreationSourceChanged { path } if path == "a.bin"),
            "{error:?}"
        );
        assert_nothing_written(output.path());
    }
}

/// A source changed once the encode has begun, on the path API and through an
/// access, gives the same typed error.
#[test]
fn a_length_change_during_the_encode_is_refused_as_on_paths() {
    let files = mixed_files();
    let root = tempdir().unwrap();
    let base = root.path().join("sources");
    let inputs = lay_out(&base, &files);
    let first = inputs[0].clone();
    let path_output = tempdir().unwrap();
    let mut options = SINGLE_PASS.options(path_output.path());
    options.base_path = Some(base);
    options.inputs = inputs;
    let paths = Par2Creator::new(change_on_encode(options, move || {
        fs::write(&first, noise(1, 70_010)).unwrap();
    }));

    let access_output = tempdir().unwrap();
    let access = MemoryAccess::new(&files, Offer::Forward);
    let changed = access.clone();
    let options = change_on_encode(SINGLE_PASS.options(access_output.path()), move || {
        changed.change(0, |source| source.bytes = noise(1, 70_010));
    });
    let access = Par2Creator::with_source_access(options, Arc::new(access), named(&files));

    for (creator, output) in [(paths, &path_output), (access, &access_output)] {
        let plan = creator.plan().unwrap();
        let error = creator.create(&plan).unwrap_err();
        assert!(
            matches!(error, Par2Error::CreationSourceChanged { .. }),
            "{error:?}"
        );
        assert_nothing_written(output.path());
    }
}

/// Calls `change` at the first report of the recovery encode.
fn change_on_encode(
    mut options: Par2CreatorOptions,
    change: impl FnOnce() + Send + 'static,
) -> Par2CreatorOptions {
    let change = Mutex::new(Some(change));
    options.progress = Some(Arc::new(move |update| {
        if update.phase == par2_rs::ProgressPhase::RecoveryEncode
            && let Some(change) = change.lock().unwrap().take()
        {
            change();
        }
    }));
    options
}

#[test]
fn a_new_generation_of_the_same_length_is_refused() {
    let files = mixed_files();
    let output = tempdir().unwrap();
    let access = MemoryAccess::new(&files, Offer::Opened);
    let changed = access.clone();
    let options = change_on_encode(SINGLE_PASS.options(output.path()), move || {
        changed.change(1, |source| source.generation += 1);
    });
    let creator = Par2Creator::with_source_access(options, Arc::new(access), named(&files));
    let error = creator.create(&creator.plan().unwrap()).unwrap_err();
    assert!(
        matches!(&error, Par2Error::CreationSourceChanged { path } if path == "b.bin"),
        "{error:?}"
    );
    assert_nothing_written(output.path());
}

#[test]
fn cancellation_leaves_no_outputs() {
    let files = mixed_files();
    let output = tempdir().unwrap();
    let access = MemoryAccess::new(&files, Offer::Positional);
    let cancellation = CancellationToken::new();
    let mut options = SINGLE_PASS.options(output.path());
    options.cancellation = cancellation.clone();
    let options = change_on_encode(options, move || cancellation.cancel());
    let creator = Par2Creator::with_source_access(options, Arc::new(access), named(&files));
    let plan = creator.plan().unwrap();
    assert!(matches!(creator.create(&plan), Err(Par2Error::Cancelled)));
    assert!(matches!(creator.plan(), Err(Par2Error::Cancelled)));
    assert_nothing_written(output.path());
}

#[test]
fn a_plan_names_its_sources_and_the_empty_ones_it_skips() {
    let files = [
        ("a.bin", noise(7, 5_000)),
        ("sub/empty.bin", Vec::new()),
        ("sub/b.bin", noise(8, 6_000)),
    ];
    let (_output, _access, creator) = access_creator(&files, &SINGLE_PASS, Offer::Positional);
    let plan = creator.plan().unwrap();
    let mut names = plan
        .sources
        .iter()
        .map(|source| (source.par2_name.as_str(), source.path.as_path()))
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            ("a.bin", Path::new("a.bin")),
            ("sub/b.bin", Path::new("sub/b.bin"))
        ]
    );
    assert_eq!(plan.skipped_empty, [PathBuf::from("sub/empty.bin")]);
    assert_eq!(
        creator.source_names().unwrap(),
        ["a.bin", "sub/empty.bin", "sub/b.bin"]
    );
}

#[test]
fn unusable_sources_and_options_are_refused_at_planning() {
    let files = mixed_files();
    let (_output, access, creator) = access_creator(&files, &SINGLE_PASS, Offer::Positional);
    access.sources.lock().unwrap().remove(&id(1));
    assert!(matches!(
        creator.plan(),
        Err(Par2Error::UnsafeCreationSource { path, .. }) if path == "b.bin"
    ));

    let escaping = [("../a.bin", noise(9, 100))];
    let (_output, _access, creator) = access_creator(&escaping, &SINGLE_PASS, Offer::Positional);
    assert!(matches!(
        creator.plan(),
        Err(Par2Error::UnsafeCreationSource { .. })
    ));

    let (_output, _access, creator) = access_creator(&[], &SINGLE_PASS, Offer::Positional);
    assert!(matches!(
        creator.plan(),
        Err(Par2Error::InvalidCreationOptions { .. })
    ));

    let output = tempdir().unwrap();
    let mut with_input = SINGLE_PASS.options(output.path());
    with_input.inputs = vec![PathBuf::from("a.bin")];
    let mut with_base = SINGLE_PASS.options(output.path());
    with_base.base_path = Some(output.path().to_path_buf());
    for options in [with_input, with_base] {
        let access = MemoryAccess::new(&files, Offer::Positional);
        let creator = Par2Creator::with_source_access(options, Arc::new(access), named(&files));
        assert!(matches!(
            creator.plan(),
            Err(Par2Error::InvalidCreationOptions { .. })
        ));
    }
}
