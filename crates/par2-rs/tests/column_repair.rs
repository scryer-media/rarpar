//! Column repair against sets made by the streaming creator from seeded
//! bytes. Damage is produced by zeroing or flipping bytes of the files after
//! creation; no packet is assembled or edited by hand.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Cursor};
use std::ops::Range;

use par2_rs::verify::{FileAccess, FileRangeReader};
use par2_rs::{
    DamageMap, FileId, PacketKind, Par2Error, Par2FileSet, Par2PacketSink, Par2StreamCreator,
    RepairOptions, StreamCreatorOptions, StreamFile, column_repair_need, execute_column_repair,
    gf_inv, gf_mul, gf_pow, input_slice_constants, plan_column_repair,
};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

struct Collect(Vec<u8>);

impl Par2PacketSink for Collect {
    fn packet(&mut self, _kind: PacketKind, parts: &[&[u8]]) -> par2_rs::Result<()> {
        for part in parts {
            self.0.extend_from_slice(part);
        }
        Ok(())
    }
}

struct Fixture {
    set: Par2FileSet,
    /// File contents by id, as created.
    originals: BTreeMap<FileId, Vec<u8>>,
    /// Ids in the order the sizes were given.
    ids: Vec<FileId>,
}

/// A set of files of `sizes` bytes with recovery blocks at `exponents`, one
/// streamed creation per run of consecutive exponents.
fn fixture(sizes: &[usize], slice: u64, exponents: &[u32], seed: u64) -> Fixture {
    let mut rng = Rng(seed);
    let data: Vec<Vec<u8>> = sizes.iter().map(|&len| rng.bytes(len)).collect();
    let declared: Vec<StreamFile> = data
        .iter()
        .enumerate()
        .map(|(index, bytes)| StreamFile {
            par2_name: format!("file{index:02}.bin"),
            length: bytes.len() as u64,
            prefix_md5: Some(par2_rs::checksum::md5(&bytes[..bytes.len().min(16 * 1024)])),
        })
        .collect();
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &exponent in exponents {
        match runs.last_mut() {
            Some((first, count)) if *first + *count == exponent => *count += 1,
            _ => runs.push((exponent, 1)),
        }
    }
    let mut volumes = Vec::new();
    for (first, count) in runs {
        let mut options = StreamCreatorOptions::new(slice, declared.clone(), count);
        options.first_exponent = first;
        let mut creator = Par2StreamCreator::new(options).unwrap();
        for (index, bytes) in data.iter().enumerate() {
            creator.begin_file(index).unwrap();
            creator.update(bytes).unwrap();
            creator.end_file().unwrap();
        }
        let mut sink = Collect(Vec::new());
        creator.finish(&mut sink).unwrap();
        volumes.push(sink.0);
    }
    let refs: Vec<&[u8]> = volumes.iter().map(Vec::as_slice).collect();
    let set = Par2FileSet::from_files(&refs).unwrap();
    let by_name: HashMap<String, FileId> = set
        .recovery_file_ids
        .iter()
        .map(|id| (set.file_description(id).unwrap().filename.clone(), *id))
        .collect();
    let ids: Vec<FileId> = (0..sizes.len())
        .map(|index| by_name[&format!("file{index:02}.bin")])
        .collect();
    let originals = ids.iter().copied().zip(data).collect();
    assert_eq!(
        set.recovery_slices.keys().copied().collect::<Vec<_>>(),
        exponents
    );
    Fixture {
        set,
        originals,
        ids,
    }
}

/// In-memory files that count every call, create files on write, and can
/// offer range readers.
struct Access {
    files: BTreeMap<FileId, Vec<u8>>,
    ranged: bool,
    reads: RefCell<HashMap<(FileId, u64), u32>>,
    read_calls: Cell<u32>,
    writes: Vec<(FileId, u64, usize)>,
}

impl Access {
    fn new(files: BTreeMap<FileId, Vec<u8>>) -> Self {
        Self {
            files,
            ranged: false,
            reads: RefCell::default(),
            read_calls: Cell::new(0),
            writes: Vec::new(),
        }
    }
}

impl FileAccess for Access {
    fn read_file_range(&self, file_id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let mut out = vec![0u8; len as usize];
        let got = self.read_file_range_into(file_id, offset, &mut out)?;
        out.truncate(got);
        Ok(out)
    }

    fn read_file_range_into(
        &self,
        file_id: &FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        self.read_calls.set(self.read_calls.get() + 1);
        *self
            .reads
            .borrow_mut()
            .entry((*file_id, offset))
            .or_default() += 1;
        let data = self
            .files
            .get(file_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing"))?;
        let start = (offset as usize).min(data.len());
        let end = (start + dst.len()).min(data.len());
        dst[..end - start].copy_from_slice(&data[start..end]);
        Ok(end - start)
    }

    fn open_range_reader(&self, file_id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        if !self.ranged {
            return Ok(None);
        }
        match self.files.get(file_id) {
            Some(data) => Ok(Some(Box::new(Cursor::new(data.clone())))),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
        }
    }

    fn file_exists(&self, file_id: &FileId) -> bool {
        self.files.contains_key(file_id)
    }

    fn file_length(&self, file_id: &FileId) -> Option<u64> {
        self.files.get(file_id).map(|d| d.len() as u64)
    }

    fn read_file(&self, file_id: &FileId) -> io::Result<Vec<u8>> {
        self.files
            .get(file_id)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing"))
    }

    fn write_file_range(&mut self, file_id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        self.writes.push((*file_id, offset, data.len()));
        let file = self.files.entry(*file_id).or_default();
        let end = offset as usize + data.len();
        if file.len() < end {
            file.resize(end, 0);
        }
        file[offset as usize..end].copy_from_slice(data);
        Ok(())
    }
}

fn zero(files: &mut BTreeMap<FileId, Vec<u8>>, id: FileId, range: Range<u64>) {
    files.get_mut(&id).unwrap()[range.start as usize..range.end as usize].fill(0);
}

fn flip(files: &mut BTreeMap<FileId, Vec<u8>>, id: FileId, range: Range<u64>) {
    for byte in &mut files.get_mut(&id).unwrap()[range.start as usize..range.end as usize] {
        *byte ^= 0xa5;
    }
}

fn options(limit: Option<usize>) -> RepairOptions {
    RepairOptions {
        memory_limit: limit,
        ..RepairOptions::default()
    }
}

/// Plan and execute, returning the access afterwards.
fn repair(
    fx: &Fixture,
    files: BTreeMap<FileId, Vec<u8>>,
    damage: &DamageMap,
) -> (Access, par2_rs::ColumnRepairOutcome) {
    let plan = plan_column_repair(&fx.set, damage, None).unwrap();
    let mut access = Access::new(files);
    let outcome = execute_column_repair(&plan, &fx.set, &mut access, &options(None)).unwrap();
    (access, outcome)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn scattered_ranges_need_fewer_blocks_than_damaged_slices() {
    let slice = 4096u64;
    let fx = fixture(&[64 * 4096], slice, &[0, 1, 2], 1);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    // Twenty slices, each damaged at its own 160-byte window; windows of
    // neighbouring slices overlap pairwise, so no column has more than two.
    for k in 0..20u64 {
        let at = k * 3 * slice + (k * 100) % 3800;
        flip(&mut files, id, at..at + 160);
        damage.add_range(id, at..at + 160);
    }
    let need = column_repair_need(&fx.set, &damage).unwrap();
    assert_eq!(need.damaged_slices, 20);
    assert!(need.recovery_blocks <= 3, "{need:?}");
    assert!(need.damaged_slices > fx.set.recovery_slices.len() as u32);

    let (access, outcome) = repair(&fx, files, &damage);
    assert_eq!(access.files, fx.originals);
    assert_eq!(outcome.slices_rebuilt, 20);
    assert_eq!(outcome.writes, 20, "one write per damaged range");
    assert_eq!(outcome.source_slices_read, 64);
    assert_eq!(outcome.damaged_slices_reread, 0);
    assert!(
        access.reads.borrow().values().all(|&n| n == 1),
        "a slice was read twice"
    );
}

#[test]
fn ranges_straddling_slices_and_odd_edges_write_once() {
    let slice = 1024u64;
    let fx = fixture(&[10 * 1024 + 333], slice, &[0, 1], 2);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    // Odd start and end, across the boundary between slices 3 and 4.
    flip(&mut files, id, 3 * 1024 + 1001..4 * 1024 + 37);
    damage.add_range(id, 3 * 1024 + 1001..4 * 1024 + 37);
    // One odd byte.
    flip(&mut files, id, 7 * 1024 + 511..7 * 1024 + 512);
    damage.add_range(id, 7 * 1024 + 511..7 * 1024 + 512);
    let need = column_repair_need(&fx.set, &damage).unwrap();
    assert_eq!(need.damaged_slices, 3);
    assert_eq!(need.recovery_blocks, 1);
    // 1000..1024 of slice 3 and 0..38 of slice 4, then 510..512 of slice 7.
    assert_eq!(need.rebuilt_bytes, 24 + 38 + 2);

    let (access, outcome) = repair(&fx, files, &damage);
    assert_eq!(access.files, fx.originals);
    assert_eq!(outcome.writes, 2);
    assert_eq!(
        access.writes,
        vec![(id, 3 * 1024 + 1000, 24 + 38), (id, 7 * 1024 + 510, 2)]
    );
}

#[test]
fn short_last_slice_with_damage_at_the_end() {
    let slice = 2048u64;
    let len = 5 * 2048 + 777;
    let fx = fixture(&[len], slice, &[0, 1], 3);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    let tail = len as u64 - 101..len as u64;
    zero(&mut files, id, tail.clone());
    damage.add_range(id, tail.start..tail.end + 4096);
    flip(&mut files, id, 600..700);
    damage.add_range(id, 600..700);
    let (access, _) = repair(&fx, files, &damage);
    assert_eq!(access.files, fx.originals);
    // The last write ends at the file's end, not past it.
    let last = access.writes.last().unwrap();
    assert_eq!(last.1 + last.2 as u64, len as u64);
}

#[test]
fn missing_file_with_ranges_and_whole_slices_across_files() {
    let slice = 1024u64;
    let fx = fixture(
        &[8 * 1024, 2 * 1024 - 10, 6 * 1024 + 5],
        slice,
        &[0, 1, 2, 3],
        4,
    );
    let (a, b, c) = (fx.ids[0], fx.ids[1], fx.ids[2]);
    let mut files = fx.originals.clone();
    files.remove(&b);
    let mut damage = DamageMap::new();
    damage.add_missing_file(b);
    flip(&mut files, a, 100..300);
    damage.add_range(a, 100..300);
    flip(&mut files, c, 5000..5004);
    damage.add_slice(c, 4);
    flip(&mut files, c, 2 * 1024 + 600..2 * 1024 + 900);
    damage.add_range(c, 2 * 1024 + 600..2 * 1024 + 900);
    let need = column_repair_need(&fx.set, &damage).unwrap();
    // File b's two slices and c's slice 4 erase every column of theirs; the
    // ranges add one more where they fall.
    assert_eq!(need.recovery_blocks, 4);
    assert_eq!(need.damaged_slices, 2 + 1 + 1 + 1);

    let (access, outcome) = repair(&fx, files, &damage);
    assert_eq!(access.files, fx.originals);
    // Neither b nor c's slice 4 was read as a source.
    assert_eq!(outcome.source_slices_read, 8 + 7 - 1);
    assert!(!access.reads.borrow().keys().any(|(id, _)| *id == b));
}

#[test]
fn exact_need_repairs_and_one_short_is_refused() {
    let slice = 512u64;
    let fx = fixture(&[16 * 512], slice, &[0, 1], 5);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    for k in 0..6u64 {
        // Columns 100..140 of six slices.
        let at = k * 2 * slice + 100;
        flip(&mut files, id, at..at + 40);
        damage.add_range(id, at..at + 40);
    }
    let need = column_repair_need(&fx.set, &damage).unwrap();
    assert_eq!(need.recovery_blocks, 6);
    match plan_column_repair(&fx.set, &damage, None) {
        Err(Par2Error::InsufficientRecoveryData {
            needed,
            available,
            deficit,
        }) => assert_eq!((needed, available, deficit), (6, 2, 4)),
        other => panic!("{other:?}"),
    }

    // Two slices overlapping at a column: exactly two blocks.
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    for (k, col) in [(1u64, 100u64), (9, 150), (12, 400)] {
        let at = k * slice + col;
        flip(&mut files, id, at..at + 100);
        damage.add_range(id, at..at + 100);
    }
    let need = column_repair_need(&fx.set, &damage).unwrap();
    assert_eq!((need.recovery_blocks, need.damaged_slices), (2, 3));
    let (access, _) = repair(&fx, files, &damage);
    assert_eq!(access.files, fx.originals);

    // One short.
    let short = fixture(&[16 * 512], slice, &[0], 5);
    match plan_column_repair(&short.set, &damage, None) {
        Err(Par2Error::InsufficientRecoveryData {
            needed,
            available,
            deficit,
        }) => assert_eq!((needed, available, deficit), (2, 1, 1)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn non_contiguous_high_exponents() {
    let slice = 1024u64;
    let fx = fixture(&[20 * 1024], slice, &[3, 900, 40_000, 65_000], 6);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    for k in [0u64, 5, 10, 19] {
        let at = k * slice + 200 + k * 10;
        flip(&mut files, id, at..at + 300);
        damage.add_range(id, at..at + 300);
    }
    let plan = plan_column_repair(&fx.set, &damage, None).unwrap();
    assert_eq!(plan.need().recovery_blocks, 4);
    assert_eq!(plan.recovery_exponents(), &[3, 900, 40_000, 65_000]);
    let mut access = Access::new(files);
    access.ranged = true;
    execute_column_repair(&plan, &fx.set, &mut access, &options(None)).unwrap();
    assert_eq!(access.files, fx.originals);
}

fn expect_uncovered(
    fx: &Fixture,
    files: BTreeMap<FileId, Vec<u8>>,
    damage: &DamageMap,
) -> Vec<(FileId, u32)> {
    let plan = plan_column_repair(&fx.set, damage, None).unwrap();
    let mut access = Access::new(files.clone());
    match execute_column_repair(&plan, &fx.set, &mut access, &options(None)) {
        Err(Par2Error::DamageNotCovered { slices }) => {
            assert!(access.writes.is_empty(), "wrote after a failed check");
            assert_eq!(access.files, files, "files changed");
            slices
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn under_reported_and_shifted_ranges_are_refused_unchanged() {
    let slice = 2048u64;
    let fx = fixture(&[12 * 2048], slice, &[0, 1, 2], 7);
    let id = fx.ids[0];

    // Slice 2 damaged at 100..200 and 500..510, only 100..200 reported;
    // slice 6 damaged and reported at 480..520. Rebuilding slice 6 reads
    // slice 2's unreported damage.
    let mut files = fx.originals.clone();
    flip(&mut files, id, 2 * slice + 100..2 * slice + 200);
    flip(&mut files, id, 2 * slice + 500..2 * slice + 510);
    flip(&mut files, id, 6 * slice + 480..6 * slice + 520);
    let mut damage = DamageMap::new();
    damage.add_range(id, 2 * slice + 100..2 * slice + 200);
    damage.add_range(id, 6 * slice + 480..6 * slice + 520);
    let failed = expect_uncovered(&fx, files, &damage);
    assert!(failed.contains(&(id, 6)), "{failed:?}");

    // Damage at 1000..1100 of slices 3 and 8, reported 64 bytes late.
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    for k in [3u64, 8] {
        flip(&mut files, id, k * slice + 1000..k * slice + 1100);
        damage.add_range(id, k * slice + 1064..k * slice + 1164);
    }
    let failed = expect_uncovered(&fx, files, &damage);
    assert_eq!(failed, vec![(id, 3), (id, 8)]);

    // A source that is shorter than described, outside the reported damage.
    let mut files = fx.originals.clone();
    files.get_mut(&id).unwrap().truncate(11 * 2048 + 10);
    flip(&mut files, id, 100..110);
    let mut damage = DamageMap::new();
    damage.add_range(id, 100..110);
    let failed = expect_uncovered(&fx, files, &damage);
    assert!(failed.contains(&(id, 11)), "{failed:?}");
}

#[test]
fn memory_limit_shrinks_the_batch_and_rereads_for_checks() {
    let slice = 16 * 1024u64;
    let fx = fixture(&[48 * 16 * 1024], slice, &[0, 1, 2], 8);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    for k in 0..24u64 {
        // Slices k, k + 8 and k + 16 share columns: three blocks.
        let at = k * 2 * slice + (k % 8) * 2000;
        flip(&mut files, id, at..at + 2000);
        damage.add_range(id, at..at + 2000);
    }
    let plan = plan_column_repair(&fx.set, &damage, None).unwrap();
    let roomy = plan.memory_bytes(None).unwrap() as usize;
    // The smallest limit, to 1/64 of the roomy shape, the repair still fits.
    let mut limit = roomy;
    while plan.memory_bytes(Some(limit - roomy / 64)).is_some() {
        limit -= roomy / 64;
    }
    let run = |limit: usize| {
        let mut access = Access::new(files.clone());
        let outcome =
            execute_column_repair(&plan, &fx.set, &mut access, &options(Some(limit))).unwrap();
        assert_eq!(access.files, fx.originals);
        assert!(outcome.planned_memory_bytes <= limit as u64);
        outcome
    };
    let wide = run(roomy);
    let tight = run(limit);
    assert_eq!(wide.damaged_slices_reread, 0);
    assert_eq!(tight.damaged_slices_reread, 24);
    assert!(
        tight.batch_sources < wide.batch_sources,
        "{tight:?} {wide:?}"
    );

    // A limit below the rebuilt bytes is refused at planning.
    match plan_column_repair(&fx.set, &damage, Some(1024)) {
        Err(Par2Error::ResourceLimitExceeded { .. }) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn one_and_many_threads_agree() {
    let slice = 8 * 1024u64;
    let fx = fixture(&[40 * 8 * 1024 + 99, 9 * 8 * 1024], slice, &[0, 1, 2, 3], 9);
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    let mut rng = Rng(99);
    for _ in 0..40 {
        let file = fx.ids[(rng.next_u64() % 2) as usize];
        let len = files[&file].len() as u64;
        let at = rng.next_u64() % (len - 600);
        let span = 1 + rng.next_u64() % 500;
        flip(&mut files, file, at..at + span);
        damage.add_range(file, at..at + span);
    }
    let need = column_repair_need(&fx.set, &damage).unwrap();
    assert!(need.recovery_blocks <= 4, "{need:?}");
    let run = |threads: usize| {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        pool.install(|| {
            let (access, outcome) = repair(&fx, files.clone(), &damage);
            (access.files, access.writes, outcome.bytes_written)
        })
    };
    let one = run(1);
    let many = run(8);
    assert_eq!(one.0, fx.originals);
    assert_eq!(one, many);
}

/// Two slices whose input constants differ by a factor of order 257: rows
/// whose exponents differ by a multiple of 257 cannot tell them apart.
fn order_257_pair(count: usize) -> (usize, usize) {
    let constants = input_slice_constants(count);
    for i in 0..count {
        for j in i + 1..count {
            if gf_pow(gf_mul(constants[i], gf_inv(constants[j])), 257) == 1 {
                return (i, j);
            }
        }
    }
    panic!("no pair among {count} slices");
}

#[test]
fn singular_row_choice_falls_back_to_another_held_block() {
    let slice = 64u64;
    let count = 200usize;
    let (i, j) = order_257_pair(count);
    let fx = fixture(&[count * 64], slice, &[0, 257, 300], 10);
    let id = fx.ids[0];
    let mut files = fx.originals.clone();
    let mut damage = DamageMap::new();
    for k in [i as u64, j as u64] {
        zero(&mut files, id, k * slice + 10..k * slice + 30);
        damage.add_range(id, k * slice + 10..k * slice + 30);
    }
    let plan = plan_column_repair(&fx.set, &damage, None).unwrap();
    assert_eq!(plan.singular_retries(), 1);
    assert_eq!(plan.recovery_exponents(), &[0, 300]);
    let mut access = Access::new(files);
    execute_column_repair(&plan, &fx.set, &mut access, &options(None)).unwrap();
    assert_eq!(access.files, fx.originals);
}

#[test]
fn no_invertible_row_choice_is_a_clean_error() {
    let slice = 64u64;
    let count = 200usize;
    let (i, j) = order_257_pair(count);
    for exponents in [&[0u32, 257, 514][..], &[0, 65_535]] {
        let fx = fixture(&[count * 64], slice, exponents, 11);
        let id = fx.ids[0];
        let mut damage = DamageMap::new();
        for k in [i as u64, j as u64] {
            damage.add_range(id, k * slice..k * slice + 2);
        }
        match plan_column_repair(&fx.set, &damage, None) {
            Err(Par2Error::ReedSolomonError { reason }) => {
                assert!(reason.contains("no choice"), "{reason}")
            }
            other => panic!("{exponents:?}: {other:?}"),
        }
    }
}

#[test]
fn rejects_foreign_files_and_nothing_to_do() {
    let fx = fixture(&[4096], 1024, &[0], 12);
    let mut damage = DamageMap::new();
    assert!(damage.is_empty());
    assert!(matches!(
        plan_column_repair(&fx.set, &damage, None),
        Err(Par2Error::ReedSolomonError { .. })
    ));
    damage.add_range(FileId::from_bytes([7; 16]), 0..10);
    assert!(matches!(
        column_repair_need(&fx.set, &damage),
        Err(Par2Error::InsufficientCriticalData { .. })
    ));
    // Ranges past the end and out-of-range slices name nothing.
    let mut damage = DamageMap::new();
    damage
        .add_range(fx.ids[0], 5000..6000)
        .add_slice(fx.ids[0], 9);
    assert_eq!(
        column_repair_need(&fx.set, &damage).unwrap().damaged_slices,
        0
    );
}
