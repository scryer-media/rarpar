//! Tests of the path-free index ([`Blake3IndexBuilder`], [`Blake3Index`])
//! against the path-based verifier, on sets made by the crate's creator.

use std::collections::BTreeMap;
use std::fs;
use std::io;

use crate::{
    BlockSizing, FileId, MemoryFileAccess, Par2Creator, Par2CreatorOptions, RecoveryAmount,
    VerifyOptions,
};

use super::*;

const PIECES: [usize; 6] = [1, 63, 64, 65, 4096, 700_000];

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|index| (index ^ seed).wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect()
}

struct Made {
    set: Par2FileSet,
    pin: Blake3Pin,
    paths: Vec<PathBuf>,
    files: Vec<(FileId, Vec<u8>)>,
    directory: tempfile::TempDir,
}

/// A set with the extension, made by the crate's own creator: one file with
/// a short last slice, one of exactly two slices and one shorter than a
/// slice (or only the first, for `single`).
fn make(slice: usize, single: bool) -> Made {
    let mut files = vec![
        ("tail.bin", bytes(3 * slice + 1234, 7)),
        ("whole.bin", bytes(2 * slice, 11)),
        ("short.bin", bytes(slice / 2 + 3, 13)),
    ];
    if single {
        files.truncate(1);
    }
    make_files(slice, files)
}

/// A set with the extension over `files`, made by the crate's own creator.
fn make_files(slice: usize, files: Vec<(&str, Vec<u8>)>) -> Made {
    let directory = tempfile::tempdir().unwrap();
    let sources = files
        .iter()
        .map(|(name, data)| {
            let path = directory.path().join(name);
            fs::write(&path, data).unwrap();
            path
        })
        .collect();
    let mut options = Par2CreatorOptions::with_output(
        directory.path().join("set.par2"),
        Some(directory.path().to_path_buf()),
        sources,
    );
    options.block_sizing = BlockSizing::Bytes(slice as u64);
    options.recovery_amount = RecoveryAmount::Count(3);
    let creator = Par2Creator::new(options);
    let (outcome, pin) = creator.create_blake3(&creator.plan().unwrap()).unwrap();
    let set = Par2FileSet::from_paths(&outcome.output_paths).unwrap();
    let files = files
        .into_iter()
        .map(|(name, data)| {
            let id = set
                .files
                .values()
                .find(|desc| desc.filename == name)
                .unwrap()
                .file_id;
            (id, data)
        })
        .collect();
    Made {
        set,
        pin,
        paths: outcome.output_paths,
        files,
        directory,
    }
}

/// Every packet of every parity file, in file order, as the bytes a
/// streaming caller meets.
fn packets(paths: &[PathBuf]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    for path in paths {
        let file = fs::read(path).unwrap();
        let mut offset = 0;
        while offset < file.len() {
            let header = PacketHeader::parse(&file[offset..], offset as u64).unwrap();
            let end = offset + header.length as usize;
            packets.push(file[offset..end].to_vec());
            offset = end;
        }
    }
    packets
}

fn is_extension(packet: &[u8]) -> bool {
    packet[48..64] == PACKET_TYPE
}

fn build(made: &Made, pin: Option<Blake3Pin>) -> Result<Blake3Index> {
    let mut builder = match pin {
        Some(pin) => Blake3IndexBuilder::pinned(made.set.recovery_set_id, pin),
        None => Blake3IndexBuilder::new(made.set.recovery_set_id),
    };
    for packet in packets(&made.paths) {
        builder.offer_packet(&packet)?;
    }
    builder.finish(&made.set)
}

fn feed(check: &mut Blake3FileCheck<'_>, data: &[u8], piece: usize) {
    let mut seen = 0;
    for chunk in data.chunks(piece) {
        let completed = check.update(chunk);
        assert_eq!(check.slice_verdicts().len(), seen + completed);
        seen += completed;
    }
}

#[test]
fn index_from_packets_agrees_with_the_path_verifier() {
    for (slice, single) in [
        (4096, false),
        (768_000, false),
        (1024 * 1024, false),
        (4096, true),
    ] {
        let made = make(slice, single);
        let verifier = Blake3Verifier::open(&made.paths, &made.set, made.pin).unwrap();
        for pin in [None, Some(made.pin)] {
            let index = build(&made, pin).unwrap();
            assert_eq!(
                index.recovery_exponents().collect::<Vec<_>>(),
                verifier.index().recovery_exponents().collect::<Vec<_>>()
            );
            for (id, data) in &made.files {
                assert_eq!(index.file_hashes(id), verifier.file_hashes(id));
                assert_eq!(index.file_digests(id), verifier.file_digests(id));
                assert!(
                    verifier
                        .verify_file(id, made.directory.path(), &VerifyOptions::default())
                        .unwrap()
                );
                for (number, bytes) in data.chunks(slice).enumerate() {
                    assert!(index.slice_matches(id, number, bytes));
                }
                for piece in PIECES {
                    let mut check = index.file_check(id).unwrap();
                    feed(&mut check, data, piece);
                    let verdict = check.finish();
                    let slices = data.len().div_ceil(slice);
                    assert_eq!(verdict.valid_slices, vec![true; slices], "slice {slice}");
                    assert!(
                        verdict.prefix_matches && verdict.full_matches,
                        "slice {slice}"
                    );
                }
            }
        }
    }
}

#[test]
fn file_check_finds_a_flipped_byte_in_each_slice() {
    for slice in [4096, 768_000] {
        let made = make(slice, false);
        let index = build(&made, None).unwrap();
        let (id, clean) = &made.files[0];
        for damaged in 0..clean.len().div_ceil(slice) {
            let mut data = clean.clone();
            let at = (damaged * slice + 5).min(data.len() - 1);
            data[at] ^= 0x10;
            let expected: Vec<bool> = data
                .chunks(slice)
                .enumerate()
                .map(|(number, bytes)| index.slice_matches(id, number, bytes))
                .collect();
            assert_eq!(expected.iter().filter(|valid| !**valid).count(), 1);
            for piece in [1, 65, 700_000] {
                let mut check = index.file_check(id).unwrap();
                feed(&mut check, &data, piece);
                let verdict = check.finish();
                assert_eq!(
                    verdict.valid_slices, expected,
                    "slice {slice} piece {piece}"
                );
                assert!(!verdict.full_matches);
                assert_eq!(verdict.prefix_matches, at >= 16 * 1024);
            }
        }
        // A short or long feed fails the file.
        let mut check = index.file_check(id).unwrap();
        check.update(&clean[..clean.len() - 1]);
        let short = check.finish();
        assert!(!short.full_matches && !short.valid_slices[3]);
        let mut check = index.file_check(id).unwrap();
        check.update(clean);
        check.update(&[0]);
        let long = check.finish();
        assert!(!long.full_matches && long.valid_slices.iter().all(|&valid| valid));
    }
}

/// Recovery payloads and the index digests, by exponent.
fn recovery_payloads(made: &Made) -> BTreeMap<u32, Vec<u8>> {
    packets(&made.paths)
        .into_iter()
        .filter(|packet| packet[48..64] == *TYPE_RECOVERY)
        .map(|packet| {
            let exponent = u32::from_le_bytes(packet[HEADER..HEADER + 4].try_into().unwrap());
            (exponent, packet[HEADER + 4..].to_vec())
        })
        .collect()
}

#[test]
fn recovery_check_streams_and_rejects_a_flipped_byte() {
    let made = make(4096, false);
    let index = build(&made, None).unwrap();
    let payloads = recovery_payloads(&made);
    assert_eq!(payloads.len(), 3);
    for (&exponent, payload) in &payloads {
        assert!(index.recovery_packet_hash(exponent).is_some());
        for piece in PIECES {
            let mut check = index.recovery_check(exponent).unwrap();
            for chunk in payload.chunks(piece) {
                check.update(chunk);
            }
            assert!(check.matches(), "exponent {exponent} piece {piece}");
        }
        let mut damaged = payload.clone();
        damaged[payload.len() / 2] ^= 1;
        let mut check = index.recovery_check(exponent).unwrap();
        check.update(&damaged);
        assert!(!check.matches());
        let mut check = index.recovery_check(exponent).unwrap();
        check.update(&payload[1..]);
        assert!(!check.matches(), "a short payload fails");
    }
    assert!(index.recovery_check(1000).is_none());
}

#[test]
fn builder_applies_the_copy_rules() {
    let made = make(4096, false);
    let all = packets(&made.paths);
    let extensions: Vec<_> = all.iter().filter(|packet| is_extension(packet)).collect();
    assert!(
        extensions.len() > 1,
        "every parity file carries the extension"
    );
    let critical: Vec<_> = all
        .iter()
        .filter(|packet| {
            matches!(
                PacketHeader::parse(packet, 0).unwrap().packet_type,
                PacketType::Main | PacketType::FileDescription | PacketType::InputFileSliceChecksum
            )
        })
        .collect();

    // A flipped byte in a copy fails its MD5; another copy replaces it.
    let mut damaged = extensions[0].clone();
    damaged[HEADER + 40] ^= 1;
    let mut builder = Blake3IndexBuilder::new(made.set.recovery_set_id);
    assert_eq!(
        builder.offer_packet(&damaged).unwrap(),
        PacketOffer::Damaged
    );
    for packet in &critical {
        let offer = builder.offer_packet(packet).unwrap();
        assert!(matches!(
            offer,
            PacketOffer::Critical | PacketOffer::Duplicate
        ));
    }
    assert!(!builder.has_extension());
    assert_eq!(
        builder.offer_packet(extensions[1]).unwrap(),
        PacketOffer::Extension
    );
    assert_eq!(
        builder.offer_packet(extensions[0]).unwrap(),
        PacketOffer::Duplicate
    );
    assert!(builder.finish(&made.set).is_ok());

    // Only damaged copies: no index.
    let mut builder = Blake3IndexBuilder::new(made.set.recovery_set_id);
    builder.offer_packet(&damaged).unwrap();
    for packet in &critical {
        builder.offer_packet(packet).unwrap();
    }
    assert!(builder.finish(&made.set).is_err());

    // Every copy of one critical packet missing: authentication fails.
    let mut builder = Blake3IndexBuilder::new(made.set.recovery_set_id);
    builder.offer_packet(extensions[0]).unwrap();
    for packet in critical.iter().filter(|packet| **packet != critical[0]) {
        builder.offer_packet(packet).unwrap();
    }
    assert!(builder.finish(&made.set).is_err());

    // A pin of other bytes rejects every copy.
    let wrong = Blake3Pin(blake3::hash(b"another set"));
    let mut builder = Blake3IndexBuilder::pinned(made.set.recovery_set_id, wrong);
    assert_eq!(
        builder.offer_packet(extensions[0]).unwrap(),
        PacketOffer::Unpinned
    );
    for packet in &critical {
        builder.offer_packet(packet).unwrap();
    }
    assert!(builder.finish(&made.set).is_err());

    // Recovery packets are ignored, and so is another set's packet.
    let mut builder = Blake3IndexBuilder::new(RecoverySetId::from_bytes([9; 16]));
    assert_eq!(
        builder.offer_packet(extensions[0]).unwrap(),
        PacketOffer::Ignored
    );
    let recovery = all
        .iter()
        .find(|packet| packet[48..64] == *TYPE_RECOVERY)
        .unwrap();
    let mut builder = Blake3IndexBuilder::new(made.set.recovery_set_id);
    assert_eq!(
        builder.offer_packet(recovery).unwrap(),
        PacketOffer::Ignored
    );
}

/// Serves source files from memory and recovery payloads by exponent.
struct Rows {
    files: MemoryFileAccess,
    rows: BTreeMap<u32, Vec<u8>>,
}

impl FileAccess for Rows {
    fn read_file_range(&self, id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        self.files.read_file_range(id, offset, len)
    }

    fn file_exists(&self, id: &FileId) -> bool {
        self.files.file_exists(id)
    }

    fn file_length(&self, id: &FileId) -> Option<u64> {
        self.files.file_length(id)
    }

    fn read_file(&self, id: &FileId) -> io::Result<Vec<u8>> {
        self.files.read_file(id)
    }

    fn write_file_range(&mut self, id: &FileId, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.files.write_file_range(id, offset, bytes)
    }

    fn read_recovery_range_into(
        &self,
        exponent: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> io::Result<()> {
        let row = self.rows.get(&exponent).ok_or(io::ErrorKind::NotFound)?;
        let start = offset as usize;
        dst.copy_from_slice(&row[start..start + dst.len()]);
        Ok(())
    }
}

#[test]
fn rows_selected_through_file_access_repair_the_set() {
    let made = make(4096, false);
    let index = build(&made, None).unwrap();
    let mut rows = recovery_payloads(&made);
    // The first row is damaged; the next two verify.
    let first = *rows.keys().next().unwrap();
    rows.get_mut(&first).unwrap()[7] ^= 1;
    let mut access = Rows {
        files: MemoryFileAccess::new(),
        rows,
    };
    let (id, clean) = &made.files[0];
    let mut damaged = clean.clone();
    damaged[4096 + 3] ^= 1;
    damaged[3 * 4096 + 3] ^= 1;
    for (other, data) in &made.files {
        let data = if other == id { &damaged } else { data };
        access.files.add_file(*other, data.clone());
    }
    let mut set = made.set.clone();
    set.recovery_slices = access
        .rows
        .keys()
        .map(|&exponent| {
            let data = RecoverySliceData::provided(4096);
            (exponent, RecoverySlice { exponent, data })
        })
        .collect();
    let mut verification = crate::verify_all(&set, &access);
    assert_eq!(verification.total_missing_blocks, 2);
    let rejected = index
        .select_repair_rows_from(&access, &mut set, &mut verification)
        .unwrap();
    assert_eq!(rejected, 1);
    assert_eq!(set.recovery_slices.len(), 2);
    assert!(!set.recovery_slices.contains_key(&first));
    let plan = crate::plan_repair(&set, &verification).unwrap();
    crate::execute_repair(&plan, &set, &mut access).unwrap();
    let repaired = access.files.read_file(id).unwrap();
    let mut check = index.file_check(id).unwrap();
    feed(&mut check, &repaired, 65);
    assert!(check.finish().full_matches);
}

/// Missing zero-based slices of [`singular_set`].
const SINGULAR_MISSING: [usize; 3] = [2, 48, 237];

/// One file of 238 slices of 1024 bytes with five recovery rows,
/// exponents 0 to 4. With slices 2, 48 and 237 missing, rows 0, 1 and 3 give
/// a singular matrix and rows 0, 1 and 4 do not.
fn singular_set() -> Made {
    let directory = tempfile::tempdir().unwrap();
    let data = bytes(238 * 1024 - 100, 17);
    let path = directory.path().join("data.bin");
    fs::write(&path, &data).unwrap();
    let mut options = Par2CreatorOptions::with_output(
        directory.path().join("set.par2"),
        Some(directory.path().to_path_buf()),
        vec![path],
    );
    options.block_sizing = BlockSizing::Bytes(1024);
    options.recovery_amount = RecoveryAmount::Count(5);
    let creator = Par2Creator::new(options);
    let (outcome, pin) = creator.create_blake3(&creator.plan().unwrap()).unwrap();
    let set = Par2FileSet::from_paths(&outcome.output_paths).unwrap();
    assert_eq!(
        set.recovery_slices.keys().copied().collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
    let id = set.recovery_file_ids[0];
    Made {
        set,
        pin,
        paths: outcome.output_paths,
        files: vec![(id, data)],
        directory,
    }
}

fn damage_missing_slices(data: &[u8]) -> Vec<u8> {
    let mut damaged = data.to_vec();
    for slice in SINGULAR_MISSING {
        damaged[slice * 1024 + 5] ^= 1;
    }
    damaged
}

#[test]
fn singular_selection_is_singular_by_the_crate_matrix() {
    let constants = crate::gf::input_slice_constants(238);
    let available: Vec<usize> = (0..238)
        .filter(|slice| !SINGULAR_MISSING.contains(slice))
        .collect();
    let build = |rows: &[u32]| {
        crate::matrix::build_repair_matrix_with_bad_row(
            &available,
            &SINGULAR_MISSING,
            rows,
            &constants,
        )
    };
    assert!(build(&[0, 1, 3]).is_err());
    assert!(build(&[0, 1, 4]).is_ok());
}

/// Selection through `FileAccess` accepts rows 0, 1 and 3 when row 2 is
/// damaged; planning authenticates row 4 and repairs.
#[test]
fn planning_through_file_access_replaces_a_singular_selection() {
    let made = singular_set();
    let index = build(&made, None).unwrap();
    let mut rows = recovery_payloads(&made);
    rows.get_mut(&2).unwrap()[9] ^= 1;
    let mut access = Rows {
        files: MemoryFileAccess::new(),
        rows,
    };
    let (id, clean) = &made.files[0];
    access.files.add_file(*id, damage_missing_slices(clean));
    let provided = |access: &Rows| {
        access
            .rows
            .keys()
            .map(|&exponent| {
                let data = RecoverySliceData::provided(1024);
                (exponent, RecoverySlice { exponent, data })
            })
            .collect()
    };

    // Selection alone leaves the planner a singular selection.
    let mut set = made.set.clone();
    set.recovery_slices = provided(&access);
    let mut verification = crate::verify_all(&set, &access);
    assert_eq!(verification.total_missing_blocks, 3);
    index
        .select_repair_rows_from(&access, &mut set, &mut verification)
        .unwrap();
    assert_eq!(
        set.recovery_slices.keys().copied().collect::<Vec<_>>(),
        [0, 1, 3]
    );
    assert!(crate::plan_repair(&set, &verification).is_err());

    let mut set = made.set.clone();
    set.recovery_slices = provided(&access);
    let mut verification = crate::verify_all(&set, &access);
    let (plan, rejected) = index
        .plan_repair_from(&access, &mut set, &mut verification)
        .unwrap();
    assert_eq!(rejected, 1);
    assert_eq!(plan.recovery_exponents, [0, 1, 4]);
    crate::execute_repair(&plan, &set, &mut access).unwrap();
    assert_eq!(&access.files.read_file(id).unwrap(), clean);
}

/// The path-based verifier selects rows 0, 1 and 3 when row 2 is damaged on
/// disk; planning from the accepted rows authenticates row 4 and repairs.
#[test]
fn planning_from_verified_rows_replaces_a_singular_selection() {
    let made = singular_set();
    let directory = made.directory.path();
    let (id, clean) = &made.files[0];
    fs::write(directory.join("data.bin"), damage_missing_slices(clean)).unwrap();
    let mut damaged_row = false;
    for path in &made.paths {
        let mut file = fs::read(path).unwrap();
        let mut offset = 0;
        while offset < file.len() {
            let header = PacketHeader::parse(&file[offset..], offset as u64).unwrap();
            let body = offset + HEADER;
            if file[offset + 48..offset + 64] == *TYPE_RECOVERY
                && file[body..body + 4] == 2u32.to_le_bytes()
            {
                file[body + 4 + 9] ^= 1;
                damaged_row = true;
            }
            offset += header.length as usize;
        }
        fs::write(path, file).unwrap();
    }
    assert!(damaged_row);

    let mut set = made.set.clone();
    let verifier = Blake3Verifier::open_unpinned(&made.paths, &set).unwrap();
    let mut verification = verifier
        .verify_directory(&set, directory, &VerifyOptions::default())
        .unwrap();
    assert_eq!(verification.total_missing_blocks, 3);
    let (mut rows, rejected) = verifier
        .select_repair_rows(&mut set, &mut verification)
        .unwrap();
    assert_eq!(rejected, 1);
    assert_eq!(
        set.recovery_slices.keys().copied().collect::<Vec<_>>(),
        [0, 1, 3]
    );
    assert!(crate::plan_repair(&set, &verification).is_err());
    let (plan, rejected) = rows.plan_repair(&mut set, &mut verification).unwrap();
    assert_eq!(rejected, 0);
    assert_eq!(plan.recovery_exponents, [0, 1, 4]);
    assert_eq!(rows.len(), 4);
    let mut disk = crate::DiskFileAccess::new(directory.to_path_buf(), &set);
    crate::execute_repair(&plan, &set, &mut rows.access(&mut disk)).unwrap();
    assert_eq!(&fs::read(directory.join("data.bin")).unwrap(), clean);
    let _ = id;
}

/// Pool hashing gives the one-thread verdicts for pieces just under, at and
/// over the split floors of pools of one, two and four threads, for slices
/// smaller and larger than a piece, in the tree layout and outside it,
/// intact and damaged. The check takes bytes in order only.
#[test]
fn pool_hashing_gives_the_one_thread_verdicts_around_the_floors() {
    let floor = crate::POOL_HASH_BYTES;
    let pools: Vec<_> = [1, 2, 4]
        .into_iter()
        .map(|threads| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
        })
        .collect();
    // 64 KiB: many whole tree-layout slices per piece. 65,600 bytes: many
    // whole slices outside the tree layout. Two floors and 1000 bytes:
    // pieces fall inside a slice and split it.
    for slice in [64 << 10, 65_600, 2 * floor + 1000] {
        let made = make_files(slice, vec![("data.bin", bytes(4 * floor + 4321, 7))]);
        let index = build(&made, Some(made.pin)).unwrap();
        let (id, intact) = &made.files[0];
        let mut damaged = intact.clone();
        damaged[slice + 3] ^= 0x10;
        for (case, data) in [("intact", intact), ("damaged", &damaged)] {
            for piece in [
                floor - 1,
                floor,
                floor + 1,
                2 * floor - 1,
                2 * floor,
                2 * floor + 1,
                4 * floor,
            ] {
                let mut serial = index.file_check(id).unwrap();
                assert!(!serial.pool_hashing());
                feed(&mut serial, data, piece);
                let expected = serial.finish();
                assert_eq!(expected.full_matches, case == "intact", "{slice} {case}");
                for pool in &pools {
                    let found = pool.install(|| {
                        let mut check = index.file_check(id).unwrap();
                        check.set_pool_hashing(true);
                        assert!(check.pool_hashing());
                        feed(&mut check, data, piece);
                        check.finish()
                    });
                    assert_eq!(
                        found,
                        expected,
                        "slice {slice} {case} piece {piece} on {}",
                        pool.current_num_threads()
                    );
                }
            }
        }
    }
}
