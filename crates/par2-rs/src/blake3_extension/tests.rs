use std::fs;
use std::io;
use std::path::Path;

use crate::{
    BlockSizing, DiskFileAccess, FileAccess, FileId, FileStatus, FileVerification,
    MemoryFileAccess, Par2CreateOutcome, Par2Creator, Par2CreatorOptions, RecoveryAmount,
    VerifyOptions, execute_repair, plan_repair, verify_all_with_options,
};

use super::*;

fn create(directory: &Path) -> (Par2CreateOutcome, Blake3Pin, Vec<u8>) {
    let data: Vec<u8> = (0..8435u32)
        .map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect();
    let source = directory.join("source.bin");
    fs::write(&source, &data).unwrap();
    let (outcome, pin) = create_set(directory, vec![source], 8192, 8);
    (outcome, pin, data)
}

fn create_set(
    directory: &Path,
    sources: Vec<PathBuf>,
    slice_size: u64,
    recovery_count: u32,
) -> (Par2CreateOutcome, Blake3Pin) {
    let mut options = Par2CreatorOptions::with_output(
        directory.join("set.par2"),
        Some(directory.to_path_buf()),
        sources,
    );
    options.block_sizing = BlockSizing::Bytes(slice_size);
    options.recovery_amount = RecoveryAmount::Count(recovery_count);
    let creator = Par2Creator::new(options);
    creator.create_blake3(&creator.plan().unwrap()).unwrap()
}

fn packet_offset(file: &[u8], kind: PacketType) -> Option<(usize, PacketHeader)> {
    let mut offset = 0;
    while offset < file.len() {
        let header = PacketHeader::parse(&file[offset..offset + HEADER], offset as u64).unwrap();
        if header.packet_type == kind {
            return Some((offset, header));
        }
        offset += header.length as usize;
    }
    None
}

/// `set` without the index it was loaded with, so that opening a verifier
/// authenticates the extension copies in the parity files as they are now.
fn without_loaded_index(mut set: Par2FileSet) -> Par2FileSet {
    set.extension = Default::default();
    set
}

fn rewrite_md5(packet: &mut [u8]) {
    let hash = md5(&packet[32..]);
    packet[16..32].copy_from_slice(&hash);
}

#[derive(Default)]
struct ShortReads(MemoryFileAccess);

impl FileAccess for ShortReads {
    fn read_file_range(&self, id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        self.0.read_file_range(id, offset, len.min(64 * 1024))
    }

    fn file_exists(&self, id: &FileId) -> bool {
        self.0.file_exists(id)
    }

    fn file_length(&self, id: &FileId) -> Option<u64> {
        self.0.file_length(id)
    }

    fn read_file(&self, id: &FileId) -> io::Result<Vec<u8>> {
        self.0.read_file(id)
    }

    fn write_file_range(&mut self, id: &FileId, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.0.write_file_range(id, offset, bytes)
    }
}

#[test]
fn embedded_verification_and_repair_work_with_short_range_reads_across_files() {
    let directory = tempfile::tempdir().unwrap();
    let slice_size = 1024 * 1024 + 4;
    let sources = [("first.bin", 257, 13u32), ("second.bin", 129, 41)].map(|(name, tail, seed)| {
        let bytes: Vec<u8> = (0..slice_size + tail)
            .map(|index| {
                (index as u32 ^ seed)
                    .wrapping_mul(2_654_435_761)
                    .to_le_bytes()[1]
            })
            .collect();
        let path = directory.path().join(name);
        fs::write(&path, &bytes).unwrap();
        (name, path, bytes)
    });
    let (outcome, _) = create_set(
        directory.path(),
        sources.iter().map(|(_, path, _)| path.clone()).collect(),
        slice_size,
        2,
    );
    let mut set = Par2FileSet::from_paths(&outcome.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&outcome.output_paths, &set).unwrap();
    let options = VerifyOptions::default();
    assert!(
        !verifier
            .verify_directory(&set, directory.path(), &options)
            .unwrap()
            .needs_repair()
    );
    let mut access = ShortReads::default();
    let ids = sources.each_ref().map(|(name, _, bytes)| {
        let id = set
            .files
            .values()
            .find(|desc| &desc.filename == name)
            .unwrap()
            .file_id;
        let (full, prefix) = verifier.file_hashes(&id).unwrap();
        assert!(
            verifier
                .verify_file(&id, directory.path(), &options)
                .unwrap()
        );
        // 1 MiB + 4 is outside the tree layout: the full digest covers the
        // slice digests.
        assert_eq!(full, expected_full(bytes, slice_size));
        assert_eq!(full, list_digest(&expected_slices(bytes, slice_size)));
        assert_eq!(&prefix, blake3::hash(&bytes[..16384]).as_bytes());
        access.0.add_file(id, bytes.clone());
        id
    });
    assert!(
        !verifier
            .verify(&set, &access, &options)
            .unwrap()
            .needs_repair()
    );

    let mut damage = sources[1].2.clone();
    damage[slice_size as usize - 1] ^= 0x80;
    access.0.add_file(ids[1], damage);
    let mut verdict = verifier.verify(&set, &access, &options).unwrap();
    assert_eq!(verdict.total_missing_blocks, 1);
    assert_eq!(verifier.prepare_repair(&mut set, &mut verdict).unwrap(), 0);
    assert_eq!(set.recovery_block_count(), 1);
    assert!(matches!(
        set.recovery_slices[&0].data,
        RecoverySliceData::InMemory(_)
    ));

    let plan = plan_repair(&set, &verdict).unwrap();
    execute_repair(&plan, &set, &mut access.0).unwrap();
    assert_eq!(access.read_file(&ids[1]).unwrap(), sources[1].2);
    assert!(
        !verifier
            .verify(&set, &access, &options)
            .unwrap()
            .needs_repair()
    );
}

#[test]
fn create_writes_layout_file_and_slice_digests() {
    let cases: &[(u64, &[usize])] = &[
        (1024, &[1000, 1024, 5 * 1024 + 5, 20_000]),
        (4096, &[4096, 4 * 4096, 4 * 4096 + 1, 7 * 4096 - 3]),
        (65536, &[65536 * 3 + 777, 16384, 65536 * 8]),
        (
            2 << 20,
            &[(2 << 20) * 2 + 700_000, (2 << 20) + 5, 1_500_000],
        ),
        // Outside the tree layout.
        (1000, &[999, 1000, 20_001]),
        (3_000_000, &[3_000_000 * 2 + 5, 20_000]),
    ];
    for &(slice_size, lengths) in cases {
        let directory = tempfile::tempdir().unwrap();
        let files: Vec<_> = lengths
            .iter()
            .enumerate()
            .map(|(index, &len)| {
                let bytes: Vec<u8> = (0..len as u32)
                    .map(|value| {
                        (value ^ index as u32)
                            .wrapping_mul(2_654_435_761)
                            .to_le_bytes()[2]
                    })
                    .collect();
                let path = directory.path().join(format!("f{index}.bin"));
                fs::write(&path, &bytes).unwrap();
                (path, bytes)
            })
            .collect();
        let (outcome, _) = create_set(
            directory.path(),
            files.iter().map(|(path, _)| path.clone()).collect(),
            slice_size,
            3,
        );
        let set = Par2FileSet::from_paths(&outcome.output_paths).unwrap();
        let verifier = Blake3Verifier::open_unpinned(&outcome.output_paths, &set).unwrap();
        let options = VerifyOptions::default();
        for (path, bytes) in &files {
            let name = path.file_name().unwrap().to_str().unwrap();
            let id = set
                .files
                .values()
                .find(|desc| desc.filename == name)
                .unwrap()
                .file_id;
            let (full, prefix) = verifier.file_hashes(&id).unwrap();
            assert_eq!(
                full,
                expected_full(bytes, slice_size),
                "{slice_size} {name}"
            );
            assert!(
                verifier
                    .verify_file(&id, directory.path(), &options)
                    .unwrap()
            );
            let head = &bytes[..bytes.len().min(16384)];
            assert_eq!(
                &prefix,
                blake3::hash(head).as_bytes(),
                "{slice_size} {name}"
            );
            let expected = expected_slices(bytes, slice_size);
            assert_eq!(
                verifier.file_digests(&id).unwrap(),
                expected,
                "{slice_size} {name}"
            );
        }
        // Placement settles misnamed files by their full digests.
        for (index, (path, _)) in files.iter().enumerate() {
            fs::rename(path, directory.path().join(format!("moved{index}"))).unwrap();
        }
        let plan = verifier
            .scan_placement(&set, directory.path(), &options)
            .unwrap();
        assert_eq!(plan.renames.len(), files.len(), "{slice_size}");
        for (index, (path, _)) in files.iter().enumerate() {
            fs::rename(directory.path().join(format!("moved{index}")), path).unwrap();
        }
        assert!(
            !verifier
                .verify_directory(&set, directory.path(), &options)
                .unwrap()
                .needs_repair()
        );
        // One damaged byte in each file's last slice flags exactly that slice,
        // on the positioned reader and through `FileAccess`.
        let mut access = MemoryFileAccess::default();
        for (path, bytes) in &files {
            let mut damaged = bytes.clone();
            *damaged.last_mut().unwrap() ^= 1;
            fs::write(path, &damaged).unwrap();
            let name = path.file_name().unwrap().to_str().unwrap();
            let id = set
                .files
                .values()
                .find(|d| d.filename == name)
                .unwrap()
                .file_id;
            access.add_file(id, damaged);
        }
        for verdict in [
            verifier
                .verify_directory(&set, directory.path(), &options)
                .unwrap(),
            verifier.verify(&set, &access, &options).unwrap(),
        ] {
            for file in &verdict.files {
                let last = file.valid_slices.len() - 1;
                for (index, &valid) in file.valid_slices.iter().enumerate() {
                    assert_eq!(valid, index != last, "{slice_size} {}", file.filename);
                }
            }
        }
    }
}

/// What the extension stores for each slice of `bytes`.
fn expected_slices(bytes: &[u8], slice_size: u64) -> Vec<Digest> {
    bytes
        .chunks(slice_size as usize)
        .enumerate()
        .map(|(index, slice)| {
            if tree_layout(slice_size) {
                slice_value(
                    bytes.len() as u64,
                    slice_size,
                    index as u64 * slice_size,
                    slice,
                )
            } else {
                *blake3::hash(slice).as_bytes()
            }
        })
        .collect()
}

/// What the extension stores as the full-file digest of `bytes`.
fn expected_full(bytes: &[u8], slice_size: u64) -> Digest {
    if bytes.is_empty() || tree_layout(slice_size) {
        *blake3::hash(bytes).as_bytes()
    } else {
        list_digest(&expected_slices(bytes, slice_size))
    }
}

#[test]
fn capture_accepts_whole_and_split_slice_feeds_alike() {
    for slice_size in [4u64 << 20, 3_000_004] {
        capture_feeds_alike(slice_size);
    }
}

fn capture_feeds_alike(slice_size: u64) {
    use crate::create::CreateByteObserver;

    let directory = tempfile::tempdir().unwrap();
    let lengths = [
        slice_size as usize * 2 + 1_234_567,
        9_000,
        slice_size as usize,
    ];
    let files: Vec<_> = lengths
        .iter()
        .enumerate()
        .map(|(index, &len)| {
            let bytes: Vec<u8> = (0..len as u32)
                .map(|value| {
                    (value ^ index as u32)
                        .wrapping_mul(2_654_435_761)
                        .to_le_bytes()[3]
                })
                .collect();
            let path = directory.path().join(format!("f{index}.bin"));
            fs::write(&path, &bytes).unwrap();
            (path, bytes)
        })
        .collect();
    let mut options = Par2CreatorOptions::with_output(
        directory.path().join("set.par2"),
        Some(directory.path().to_path_buf()),
        files.iter().map(|(path, _)| path.clone()).collect(),
    );
    options.block_sizing = BlockSizing::Bytes(slice_size);
    options.recovery_amount = RecoveryAmount::Count(0);
    let plan = Par2Creator::new(options).plan().unwrap();
    let mut packets = Vec::new();
    for piece in [usize::MAX, 1 << 20, 5000] {
        let capture = Capture::new(&plan).unwrap();
        capture.begin_attempt().unwrap();
        let mut index = 0;
        for source in &plan.sources {
            let (_, bytes) = files
                .iter()
                .find(|(path, _)| path.file_name().unwrap().to_str() == Some(&source.par2_name))
                .unwrap();
            for slice in bytes.chunks(slice_size as usize) {
                let mut offset = 0;
                for part in slice.chunks(piece.min(slice.len())) {
                    capture.source_bytes(index, offset, part).unwrap();
                    offset += part.len();
                }
                index += 1;
            }
        }
        packets.push(capture.finish_attempt(&mut std::iter::empty()).unwrap());
    }
    assert_eq!(packets[0], packets[1]);
    assert_eq!(packets[0], packets[2]);
    let decoded = Index::decode(&packets[0]).unwrap();
    let mut slices = decoded.slices.iter();
    for (source, digests) in plan.sources.iter().zip(&decoded.files) {
        let (_, bytes) = files
            .iter()
            .find(|(path, _)| path.file_name().unwrap().to_str() == Some(&source.par2_name))
            .unwrap();
        assert_eq!(digests.full, expected_full(bytes, slice_size));
        assert_eq!(
            &digests.prefix,
            blake3::hash(&bytes[..bytes.len().min(16384)]).as_bytes()
        );
        for expected in expected_slices(bytes, slice_size) {
            assert_eq!(slices.next().unwrap(), &expected);
        }
    }
}

#[test]
fn pinned_create_verifies_and_repairs_with_only_verified_rows() {
    let directory = tempfile::tempdir().unwrap();
    let (made, pin, source) = create(directory.path());
    assert_eq!(pin.to_string().parse::<Blake3Pin>().unwrap(), pin);
    let mut set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let source_path = directory.path().join("source.bin");
    let strict = VerifyOptions {
        fast_verify: false,
        ..VerifyOptions::default()
    };
    let mut access = DiskFileAccess::new(directory.path().to_path_buf(), &set);
    assert!(!verify_all_with_options(&set, &access, &strict).needs_repair());
    let verifier = Blake3Verifier::open(&made.output_paths, &set, pin).unwrap();
    assert_eq!(verifier.pin(), pin);
    assert_eq!(
        Blake3Verifier::open_unpinned(&made.output_paths, &set)
            .unwrap()
            .pin(),
        pin
    );
    let digest = *blake3::hash(&source).as_bytes();
    assert_eq!(
        verifier.file_hashes(&set.recovery_file_ids[0]),
        Some((digest, digest))
    );
    // Full verification uses the index as well: every slice, the full-file
    // digest and the 16 KiB digest.
    assert!(
        !verifier
            .verify_directory(&set, directory.path(), &strict)
            .unwrap()
            .needs_repair()
    );
    assert!(
        !verifier
            .verify_directory(&set, directory.path(), &VerifyOptions::default())
            .unwrap()
            .needs_repair()
    );
    let embedded = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    assert!(
        !embedded
            .verify(&set, &access, &VerifyOptions::default())
            .unwrap()
            .needs_repair()
    );

    let mut bad_source = source.clone();
    bad_source[8301] ^= 0x80;
    fs::write(&source_path, bad_source).unwrap();
    let first = &made.volume_paths[0];
    let mut recovery = fs::read(first).unwrap();
    let (at, _) = packet_offset(&recovery, PacketType::RecoverySlice).unwrap();
    assert_eq!(&recovery[at + HEADER..at + HEADER + 4], &0u32.to_le_bytes());
    recovery[at + HEADER + 4 + 70] ^= 0x80;
    fs::write(first, recovery).unwrap();

    let verifier = Blake3Verifier::open(&made.output_paths, &set, pin).unwrap();
    let mut verdict = verifier
        .verify_directory(&set, directory.path(), &VerifyOptions::default())
        .unwrap();
    assert_eq!(verdict.total_missing_blocks, 1);
    let embedded = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let mut embedded_verdict = embedded
        .verify_directory(&set, directory.path(), &VerifyOptions::default())
        .unwrap();
    assert_eq!(embedded_verdict.total_missing_blocks, 1);
    assert_eq!(
        embedded
            .prepare_repair(&mut set, &mut embedded_verdict)
            .unwrap(),
        1
    );
    assert_eq!(verifier.prepare_repair(&mut set, &mut verdict).unwrap(), 1);
    assert_eq!(
        set.recovery_slices.keys().copied().collect::<Vec<_>>(),
        vec![1]
    );
    let plan = plan_repair(&set, &verdict).unwrap();
    execute_repair(&plan, &set, &mut access).unwrap();
    assert_eq!(fs::read(source_path).unwrap(), source);
    assert!(!verify_all_with_options(&set, &access, &strict).needs_repair());
}

#[test]
fn batched_scan_retries_duplicates_and_counts_only_verified_exponents() {
    let directory = tempfile::tempdir().unwrap();
    let (made, _, _) = create(directory.path());
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let backup = directory.path().join("backup.par2");
    fs::copy(&made.volume_paths[0], &backup).unwrap();
    let mut paths = made.output_paths.clone();
    paths.push(backup);
    let mut expected = Vec::new();
    let clean = Blake3Verifier::open_unpinned(&paths, &set).unwrap();
    clean
        .visit_verified_rows(4, |exponent, bytes| {
            expected.push((exponent, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
    drop(clean);
    for path in &made.volume_paths[..2] {
        let mut bytes = fs::read(path).unwrap();
        let (at, _) = packet_offset(&bytes, PacketType::RecoverySlice).unwrap();
        bytes[at + HEADER + 4] ^= 1;
        fs::write(path, bytes).unwrap();
    }
    let verifier = Blake3Verifier::open_unpinned(&paths, &set).unwrap();
    let mut received = Vec::new();
    let rejected = verifier
        .visit_verified_rows(3, |exponent, bytes| {
            received.push((exponent, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
    expected.remove(1);
    assert_eq!(received, expected);
    assert_eq!(rejected, 2);
}

#[test]
fn bad_or_conflicting_pins_and_changed_standard_metadata_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let (made, pin, _) = create(directory.path());
    let set = without_loaded_index(Par2FileSet::from_paths(&made.output_paths).unwrap());
    let originals: Vec<_> = made
        .output_paths
        .iter()
        .map(|path| fs::read(path).unwrap())
        .collect();
    let original = originals[0].clone();
    let (ext, _) = packet_offset(&original, PacketType::Unknown(PACKET_TYPE)).unwrap();
    let restore = || {
        for (path, bytes) in made.output_paths.iter().zip(&originals) {
            fs::write(path, bytes).unwrap();
        }
    };
    // Apply `edit` to the index copy, the last packet, of every output.
    let edit_every_copy = |edit: &dyn Fn(&mut [u8])| {
        for (path, bytes) in made.output_paths.iter().zip(&originals) {
            let mut bytes = bytes.clone();
            let (at, _) = packet_offset(&bytes, PacketType::Unknown(PACKET_TYPE)).unwrap();
            edit(&mut bytes[at..]);
            fs::write(path, bytes).unwrap();
        }
    };

    let wrong = Blake3Pin(blake3::hash(b"unrelated"));
    assert!(Blake3Verifier::open(&made.output_paths, &set, wrong).is_err());
    // The index file's copy alone may be cut off or damaged.
    fs::write(&made.main_path, &original[..ext]).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_ok());
    let mut bad_md5 = original.clone();
    bad_md5[ext + HEADER] ^= 1;
    fs::write(&made.main_path, bad_md5).unwrap();
    assert!(Blake3Verifier::open_unpinned(&made.output_paths, &set).is_ok());
    // With every copy damaged there is no extension.
    edit_every_copy(&|packet| packet[HEADER] ^= 1);
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_err());
    assert!(Blake3Verifier::open_unpinned(&made.output_paths, &set).is_err());

    // Isolate the whole-file check: all source slice digests still match.
    edit_every_copy(&|packet| {
        packet[HEADER + INDEX_HEADER] ^= 1;
        rewrite_md5(packet);
    });
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let options = VerifyOptions::default();
    let verdict = verifier
        .verify_directory(&set, directory.path(), &options)
        .unwrap();
    assert!(!verdict.needs_repair());
    assert!(
        !verifier
            .verify_file(&set.recovery_file_ids[0], directory.path(), &options)
            .unwrap()
    );
    assert!(
        !verifier
            .verify_repaired_file(&verdict.files[0], directory.path(), &options)
            .unwrap()
            .matches
    );
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_err());
    restore();

    // Two valid copies that differ conflict, unless a pin picks one.
    let mut conflicting = original.clone();
    let mut second = original[ext..].to_vec();
    second[HEADER] ^= 1;
    rewrite_md5(&mut second);
    conflicting.extend_from_slice(&second);
    fs::write(&made.main_path, conflicting).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_ok());
    assert!(Blake3Verifier::open_unpinned(&made.output_paths, &set).is_err());
    restore();

    // A copy that passes its MD5 but does not parse is damage: the clean
    // copies in the other volumes still authenticate the set.
    let mut invalid = original.clone();
    let (at, header) = packet_offset(&invalid, PacketType::FileDescription).unwrap();
    invalid[at + HEADER + 16] ^= 1;
    rewrite_md5(&mut invalid[at..at + header.length as usize]);
    fs::write(&made.main_path, invalid).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_ok());

    // A valid metadata packet that the extension does not cover is not.
    let mut changed = original.clone();
    let (at, header) = packet_offset(&changed, PacketType::InputFileSliceChecksum).unwrap();
    changed[at + HEADER + 16] ^= 1;
    rewrite_md5(&mut changed[at..at + header.length as usize]);
    fs::write(&made.main_path, changed).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_err());
    assert!(Blake3Verifier::open_unpinned(&made.output_paths, &set).is_err());
}

#[test]
fn every_output_carries_one_identical_index_after_the_standard_bytes() {
    let experimental = tempfile::tempdir().unwrap();
    let standard = tempfile::tempdir().unwrap();
    let (made, pin, data) = create(experimental.path());
    fs::write(standard.path().join("source.bin"), &data).unwrap();
    let mut options = Par2CreatorOptions::with_output(
        standard.path().join("set.par2"),
        Some(standard.path().to_path_buf()),
        vec![standard.path().join("source.bin")],
    );
    options.block_sizing = BlockSizing::Bytes(8192);
    options.recovery_amount = RecoveryAmount::Count(8);
    let creator = Par2Creator::new(options);
    let plain = creator.create(&creator.plan().unwrap()).unwrap();
    assert_eq!(plain.output_paths.len(), made.output_paths.len());
    assert!(made.output_paths.len() > 2);
    let mut index = None;
    for (with, without) in made.output_paths.iter().zip(&plain.output_paths) {
        let with = fs::read(with).unwrap();
        let without = fs::read(without).unwrap();
        // The standard bytes are unchanged and the index follows them.
        assert_eq!(&with[..without.len()], without.as_slice());
        let copy = &with[without.len()..];
        let header = PacketHeader::parse(&copy[..HEADER], 0).unwrap();
        assert_eq!(header.packet_type, PacketType::Unknown(PACKET_TYPE));
        assert_eq!(header.length as usize, copy.len());
        assert_eq!(blake3::hash(copy), pin.0);
        assert!(packet_offset(&without, PacketType::Unknown(PACKET_TYPE)).is_none());
        assert!(index.get_or_insert_with(|| copy.to_vec()) == copy);
    }

    // The standard scan notes the copies it validates anyway.
    let scan_of = |paths: &[PathBuf]| {
        let mut scan = crate::par2_set::Par2FileSetScanner::metadata_only(Default::default());
        for path in paths {
            scan.scan_path(path).unwrap();
        }
        let id = scan.recovery_set_id().unwrap();
        scan.saw_packet_type(id, Blake3Verifier::PACKET_TYPE)
    };
    assert_eq!(scan_of(&plain.output_paths), None);
    assert_eq!(scan_of(&made.output_paths[..1]), Some(true));
    let mut damaged = fs::read(&made.main_path).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    fs::write(&made.main_path, damaged).unwrap();
    assert_eq!(scan_of(&made.output_paths[..1]), Some(false));
    assert_eq!(scan_of(&made.output_paths), Some(true));
}

#[test]
fn pinned_open_skips_a_damaged_or_foreign_copy_for_a_matching_one() {
    let directory = tempfile::tempdir().unwrap();
    let (made, pin, _) = create(directory.path());
    let set = without_loaded_index(Par2FileSet::from_paths(&made.output_paths).unwrap());
    let original = fs::read(&made.main_path).unwrap();
    let (ext, _) = packet_offset(&original, PacketType::Unknown(PACKET_TYPE)).unwrap();
    // Leave the index file and one volume, so exactly one other copy remains.
    let paths = vec![made.main_path.clone(), made.volume_paths[0].clone()];
    let mut damaged = original.clone();
    damaged[ext + HEADER + 3] ^= 1;
    fs::write(&made.main_path, &damaged).unwrap();
    assert!(Blake3Verifier::open(&paths, &set, pin).is_ok());
    rewrite_md5(&mut damaged[ext..]);
    fs::write(&made.main_path, &damaged).unwrap();
    assert!(Blake3Verifier::open(&paths, &set, pin).is_ok());
    assert!(Blake3Verifier::open_unpinned(&paths, &set).is_err());
    assert!(Blake3Verifier::open(&paths[..1], &set, pin).is_err());
    // A copy is found even when the index file is not given at all.
    assert!(Blake3Verifier::open(&paths[1..], &set, pin).is_ok());
}

#[cfg(unix)]
#[test]
fn pinned_verification_reports_source_symlinks_missing_without_reading_them() {
    let directory = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let (made, pin, source) = create(directory.path());
    let dest = outside.path().join("source.bin");
    let path = directory.path().join("source.bin");
    fs::write(&dest, source).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(dest, path).unwrap();
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open(&made.output_paths, &set, pin).unwrap();
    let verdict = verifier
        .verify_directory(&set, directory.path(), &VerifyOptions::default())
        .unwrap();
    assert!(matches!(verdict.files[0].status, FileStatus::Missing));
    assert_eq!(verdict.total_missing_blocks, 2);
}

/// Each listed parity file damage, applied alone to a set whose source has
/// one damaged slice: the extension still opens, verifies and repairs.
#[test]
fn damaged_parity_files_keep_the_blake3_path() {
    let other = tempfile::tempdir().unwrap();
    let (foreign, _, _) = {
        let data = vec![0x5a; 9000];
        let source = other.path().join("source.bin");
        fs::write(&source, &data).unwrap();
        let (outcome, pin) = create_set(other.path(), vec![source], 4096, 2);
        (outcome, pin, data)
    };
    let foreign_packet = {
        let bytes = fs::read(&foreign.main_path).unwrap();
        let (at, header) = packet_offset(&bytes, PacketType::Main).unwrap();
        bytes[at..at + header.length as usize].to_vec()
    };
    type Damage = fn(&Par2CreateOutcome, &[u8]);
    let damages: [(&str, Damage); 8] = [
        ("garbage before the index packets", |made, _| {
            let mut bytes = b"not a packet at all".to_vec();
            bytes.extend(fs::read(&made.main_path).unwrap());
            fs::write(&made.main_path, bytes).unwrap();
        }),
        ("recovery volume truncated mid-packet", |made, _| {
            let path = &made.volume_paths[1];
            let bytes = fs::read(path).unwrap();
            let (at, _) = packet_offset(&bytes, PacketType::RecoverySlice).unwrap();
            fs::write(path, &bytes[..at + 200]).unwrap();
        }),
        ("volume tail shorter than a header", |made, _| {
            let path = &made.volume_paths[0];
            let mut bytes = fs::read(path).unwrap();
            bytes.extend_from_slice(b"PAR2\0PKT tail");
            fs::write(path, bytes).unwrap();
        }),
        ("packet of another recovery set", |made, foreign| {
            let path = &made.volume_paths[0];
            let mut bytes = fs::read(path).unwrap();
            bytes.extend_from_slice(foreign);
            fs::write(path, bytes).unwrap();
        }),
        ("one damaged copy of a critical packet", |made, _| {
            let path = &made.volume_paths[0];
            let mut bytes = fs::read(path).unwrap();
            let (at, _) = packet_offset(&bytes, PacketType::FileDescription).unwrap();
            bytes[at + HEADER + 20] ^= 1;
            fs::write(path, bytes).unwrap();
        }),
        ("recovery header differing from the index", |made, _| {
            let path = &made.volume_paths[0];
            let mut bytes = fs::read(path).unwrap();
            let (at, _) = packet_offset(&bytes, PacketType::RecoverySlice).unwrap();
            bytes[at + 16] ^= 1;
            fs::write(path, bytes).unwrap();
        }),
        ("bad length field in a recovery header", |made, _| {
            let path = &made.volume_paths[0];
            let mut bytes = fs::read(path).unwrap();
            let (at, _) = packet_offset(&bytes, PacketType::RecoverySlice).unwrap();
            bytes[at + 8] ^= 4;
            fs::write(path, bytes).unwrap();
        }),
        ("parity file replaced by a directory", |made, _| {
            let path = &made.volume_paths[1];
            fs::remove_file(path).unwrap();
            fs::create_dir(path).unwrap();
        }),
    ];
    for (name, damage) in damages {
        let directory = tempfile::tempdir().unwrap();
        let (made, pin, source) = create(directory.path());
        let source_path = directory.path().join("source.bin");
        let mut bad = source.clone();
        bad[100] ^= 1;
        fs::write(&source_path, bad).unwrap();
        let mut set = Par2FileSet::from_paths(&made.output_paths).unwrap();
        damage(&made, &foreign_packet);

        assert!(
            Blake3Verifier::open(&made.output_paths, &set, pin).is_ok(),
            "{name}"
        );
        let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let mut verdict = verifier
            .verify_directory(&set, directory.path(), &VerifyOptions::default())
            .unwrap();
        assert_eq!(verdict.total_missing_blocks, 1, "{name}");
        let (rows, _) = verifier.select_repair_rows(&mut set, &mut verdict).unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        let mut disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
        let plan = plan_repair(&set, &verdict).unwrap();
        execute_repair(&plan, &set, &mut rows.access(&mut disk)).unwrap();
        assert_eq!(fs::read(&source_path).unwrap(), source, "{name}");
        assert!(
            verifier
                .verify_file(
                    &set.recovery_file_ids[0],
                    directory.path(),
                    &VerifyOptions::default()
                )
                .unwrap(),
            "{name}"
        );
    }
}

#[test]
fn repair_selection_verifies_only_the_rows_it_needs_and_skips_bad_copies() {
    let directory = tempfile::tempdir().unwrap();
    let (made, _, source) = create(directory.path());
    let source_path = directory.path().join("source.bin");
    let mut bad = source.clone();
    bad[8301] ^= 1;
    fs::write(&source_path, bad).unwrap();
    // Exponent 0 fails its digest, so the next row is taken instead.
    let first = &made.volume_paths[0];
    let mut recovery = fs::read(first).unwrap();
    let (at, _) = packet_offset(&recovery, PacketType::RecoverySlice).unwrap();
    recovery[at + HEADER + 4 + 9] ^= 1;
    fs::write(first, recovery).unwrap();

    let mut set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let mut verdict = verifier
        .verify_directory(&set, directory.path(), &VerifyOptions::default())
        .unwrap();
    let (rows, rejected) = verifier.select_repair_rows(&mut set, &mut verdict).unwrap();
    assert_eq!(rejected, 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(set.recovery_slices.keys().copied().collect::<Vec<_>>(), [1]);
    assert!(matches!(
        set.recovery_slices[&1].data,
        RecoverySliceData::Provided { .. }
    ));
    assert_eq!(verdict.recovery_blocks_available, 1);
    let mut out = vec![0; 16];
    assert!(rows.read_recovery_range_into(0, 0, &mut out).is_err());
    assert!(rows.read_recovery_range_into(1, 8190, &mut out).is_err());

    let mut disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
    let plan = plan_repair(&set, &verdict).unwrap();
    execute_repair(&plan, &set, &mut rows.access(&mut disk)).unwrap();
    assert_eq!(fs::read(&source_path).unwrap(), source);
}

#[test]
fn repaired_file_check_reads_only_rewritten_slices() {
    // A tree-layout slice size and one outside it; five whole slices and a
    // shorter last one.
    for slice_size in [65536u64, 65540] {
        let length = slice_size as usize * 5 + 1234;
        let directory = tempfile::tempdir().unwrap();
        let source: Vec<u8> = (0..length as u32)
            .map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes()[3])
            .collect();
        let source_path = directory.path().join("source.bin");
        fs::write(&source_path, &source).unwrap();
        let (made, _) = create_set(directory.path(), vec![source_path.clone()], slice_size, 8);
        let options = VerifyOptions::default();

        // Repairs `damaged` and returns the verification that planned it.
        let repair = |damaged: &[u8]| {
            fs::write(&source_path, damaged).unwrap();
            let mut set = Par2FileSet::from_paths(&made.output_paths).unwrap();
            let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
            let mut verdict = verifier
                .verify_directory(&set, directory.path(), &options)
                .unwrap();
            let (rows, _) = verifier.select_repair_rows(&mut set, &mut verdict).unwrap();
            let mut disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
            let plan = plan_repair(&set, &verdict).unwrap();
            execute_repair(&plan, &set, &mut rows.access(&mut disk)).unwrap();
            drop(disk);
            assert_eq!(fs::read(&source_path).unwrap(), source, "{slice_size}");
            verdict.files.remove(0)
        };
        let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
        let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
        let check = |verified: &FileVerification| {
            verifier
                .verify_repaired_file(verified, directory.path(), &options)
                .unwrap()
        };

        // One damaged slice: only that slice is read.
        let mut damaged = source.clone();
        damaged[slice_size as usize * 2 + 7] ^= 1;
        let verified = repair(&damaged);
        assert_eq!(
            verified.valid_slices,
            [true, true, false, true, true, true],
            "{slice_size}"
        );
        let passed = check(&verified);
        assert!(passed.matches, "{slice_size}");
        assert_eq!(passed.bytes_read, slice_size, "{slice_size}");

        // Wrong bytes in the rewritten slice fail.
        let mut wrong = source.clone();
        wrong[slice_size as usize * 2 + 100] ^= 1;
        fs::write(&source_path, &wrong).unwrap();
        assert!(!check(&verified).matches, "{slice_size}");
        // A slice the check does not read is not checked.
        let mut untouched = source.clone();
        untouched[3] ^= 1;
        fs::write(&source_path, &untouched).unwrap();
        assert!(check(&verified).matches, "{slice_size}");
        // A file of another length fails without reading.
        fs::write(&source_path, &source[..length - 1]).unwrap();
        let short = check(&verified);
        assert!(!short.matches, "{slice_size}");
        assert_eq!(short.bytes_read, 0, "{slice_size}");

        // A truncated file: the missing tail slices are read.
        let verified = repair(&source[..slice_size as usize * 4]);
        let passed = check(&verified);
        assert!(passed.matches, "{slice_size}");
        assert_eq!(passed.bytes_read, slice_size + 1234, "{slice_size}");

        // A missing file is read in full.
        fs::remove_file(&source_path).unwrap();
        let mut set = Par2FileSet::from_paths(&made.output_paths).unwrap();
        let mut verdict = verifier
            .verify_directory(&set, directory.path(), &options)
            .unwrap();
        assert_eq!(verdict.files[0].valid_slices, [false; 6], "{slice_size}");
        let (rows, _) = verifier.select_repair_rows(&mut set, &mut verdict).unwrap();
        let mut disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
        let plan = plan_repair(&set, &verdict).unwrap();
        execute_repair(&plan, &set, &mut rows.access(&mut disk)).unwrap();
        drop(disk);
        let passed = check(&verdict.files[0]);
        assert!(passed.matches, "{slice_size}");
        assert_eq!(passed.bytes_read, length as u64, "{slice_size}");
        let mut wrong = source.clone();
        wrong[length - 1] ^= 1;
        fs::write(&source_path, &wrong).unwrap();
        assert!(!check(&verdict.files[0]).matches, "{slice_size}");
    }
}

#[test]
fn oversized_and_unreadable_sources_are_damage_not_errors() {
    let directory = tempfile::tempdir().unwrap();
    let (made, _, source) = create(directory.path());
    let source_path = directory.path().join("source.bin");
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let options = VerifyOptions::default();

    // Every described slice intact, extra bytes after them.
    let mut grown = source.clone();
    grown.extend_from_slice(&[0xEE; 100]);
    fs::write(&source_path, &grown).unwrap();
    let verdict = verifier
        .verify_directory(&set, directory.path(), &options)
        .unwrap();
    assert!(matches!(verdict.files[0].status, FileStatus::Damaged(0)));
    assert_eq!(verdict.files[0].valid_slices, [true, true]);
    assert!(verdict.needs_repair());

    // With a damaged slice too, repair rewrites that slice in place; the
    // extra bytes fail the whole-file check until they are truncated.
    grown[5] ^= 1;
    fs::write(&source_path, &grown).unwrap();
    let mut set = set;
    let mut verdict = verifier
        .verify_directory(&set, directory.path(), &options)
        .unwrap();
    assert!(matches!(verdict.files[0].status, FileStatus::Damaged(1)));
    let (rows, _) = verifier.select_repair_rows(&mut set, &mut verdict).unwrap();
    let mut disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
    let plan = plan_repair(&set, &verdict).unwrap();
    execute_repair(&plan, &set, &mut rows.access(&mut disk)).unwrap();
    drop(disk);
    let id = set.recovery_file_ids[0];
    assert!(
        !verifier
            .verify_file(&id, directory.path(), &options)
            .unwrap()
    );
    let check = verifier
        .verify_repaired_file(&verdict.files[0], directory.path(), &options)
        .unwrap();
    assert!(!check.matches);
    assert_eq!(check.bytes_read, 0);
    fs::OpenOptions::new()
        .write(true)
        .open(&source_path)
        .unwrap()
        .set_len(source.len() as u64)
        .unwrap();
    assert_eq!(fs::read(&source_path).unwrap(), source);
    assert!(
        verifier
            .verify_file(&id, directory.path(), &options)
            .unwrap()
    );
    let check = verifier
        .verify_repaired_file(&verdict.files[0], directory.path(), &options)
        .unwrap();
    assert!(check.matches);
    assert_eq!(check.bytes_read, 8192);

    // Through an accessor: an unknown length and a short read are damage.
    struct Odd(Vec<u8>, Option<u64>);
    impl FileAccess for Odd {
        fn read_file_range(&self, _: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
            let start = (offset as usize).min(self.0.len());
            let end = (start + len as usize).min(self.0.len());
            Ok(self.0[start..end].to_vec())
        }
        fn file_exists(&self, _: &FileId) -> bool {
            true
        }
        fn file_length(&self, _: &FileId) -> Option<u64> {
            self.1
        }
        fn read_file(&self, _: &FileId) -> io::Result<Vec<u8>> {
            Ok(self.0.clone())
        }
        fn write_file_range(&mut self, _: &FileId, _: u64, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
    }
    let unknown = verifier
        .verify(&set, &Odd(source.clone(), None), &options)
        .unwrap();
    assert!(matches!(unknown.files[0].status, FileStatus::Damaged(2)));
    // Claims the full length but holds less: the tail slice reads short.
    let short = verifier
        .verify(&set, &Odd(source[..8300].to_vec(), Some(8435)), &options)
        .unwrap();
    assert_eq!(short.files[0].valid_slices, [true, false]);
    let longer = verifier
        .verify(
            &set,
            &Odd([source.as_slice(), &[0xEE; 100]].concat(), Some(8535)),
            &options,
        )
        .unwrap();
    assert!(matches!(longer.files[0].status, FileStatus::Damaged(0)));
}

#[test]
fn placement_scan_finds_renamed_sources_by_blake3() {
    let directory = tempfile::tempdir().unwrap();
    let sources =
        [("first.bin", 20_000usize, 3u32), ("second.bin", 9_000, 7)].map(|(name, len, seed)| {
            let bytes: Vec<u8> = (0..len)
                .map(|index| {
                    (index as u32 ^ seed)
                        .wrapping_mul(2_654_435_761)
                        .to_le_bytes()[2]
                })
                .collect();
            let path = directory.path().join(name);
            fs::write(&path, &bytes).unwrap();
            (name, path, bytes)
        });
    let (made, _) = create_set(
        directory.path(),
        sources.iter().map(|(_, path, _)| path.clone()).collect(),
        4096,
        4,
    );
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let options = VerifyOptions::default();
    // Obfuscate the first file's name. A damaged copy of the second file
    // under another name matches nothing, so the second file is missing.
    fs::rename(&sources[0].1, directory.path().join("a1b2c3")).unwrap();
    let mut damaged = sources[1].2.clone();
    damaged[8_500] ^= 1;
    fs::remove_file(&sources[1].1).unwrap();
    fs::write(directory.path().join("zz.tmp"), &damaged).unwrap();
    // Same length and prefix as the first file, different content: not a match.
    let mut decoy = sources[0].2.clone();
    decoy[19_000] ^= 1;
    fs::write(directory.path().join("decoy"), decoy).unwrap();

    let plan = verifier
        .scan_placement(&set, directory.path(), &options)
        .unwrap();
    assert!(plan.conflicts.is_empty());
    assert_eq!(plan.renames.len(), 1);
    assert_eq!(plan.renames[0].current_name, "a1b2c3");
    assert_eq!(plan.unresolved.len(), 1);
    let verdict = verifier
        .verify_placement(&set, directory.path(), &plan, &options)
        .unwrap();
    let status = |name: &str| {
        &verdict
            .files
            .iter()
            .find(|file| file.filename == name)
            .unwrap()
            .status
    };
    assert!(matches!(status("first.bin"), FileStatus::Complete));
    assert!(matches!(status("second.bin"), FileStatus::Missing));

    // Two confirmed copies of one description are a conflict.
    fs::copy(
        directory.path().join("a1b2c3"),
        directory.path().join("copy"),
    )
    .unwrap();
    let plan = verifier
        .scan_placement(&set, directory.path(), &options)
        .unwrap();
    assert_eq!(plan.conflicts.len(), 1);
}

/// Candidates past the held limit are reopened by name for confirmation and
/// settle exactly as held ones do.
#[test]
fn placement_reopens_candidates_past_the_held_limit() {
    let directory = tempfile::tempdir().unwrap();
    let bytes: Vec<u8> = (0..20_000u32)
        .map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect();
    let source = directory.path().join("first.bin");
    fs::write(&source, &bytes).unwrap();
    let (made, _) = create_set(directory.path(), vec![source.clone()], 4096, 2);
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let options = VerifyOptions::default();
    fs::rename(&source, directory.path().join("a1b2c3")).unwrap();
    // Same length and prefix, different content: candidates that match
    // nothing once confirmed.
    for index in 0..12 {
        let mut decoy = bytes.clone();
        decoy[19_000] ^= 1 + index as u8;
        fs::write(directory.path().join(format!("decoy{index}")), decoy).unwrap();
    }
    for max_held in [0, 5, usize::MAX] {
        let plan = verifier
            .scan_placement_holding(&set, directory.path(), &options, max_held)
            .unwrap();
        assert!(plan.conflicts.is_empty(), "{max_held}");
        assert_eq!(plan.renames.len(), 1, "{max_held}");
        assert_eq!(plan.renames[0].current_name, "a1b2c3", "{max_held}");
    }
}

fn written_packets(outcome: &Par2CreateOutcome) -> u64 {
    let mut packets = 0;
    for path in &outcome.output_paths {
        let file = fs::read(path).unwrap();
        let mut offset = 0;
        while offset < file.len() {
            let header =
                PacketHeader::parse(&file[offset..offset + HEADER], offset as u64).unwrap();
            offset += header.length as usize;
            packets += 1;
        }
    }
    packets
}

/// The packet count taken from the plan is the number the writer lays out.
#[test]
fn planned_packet_count_matches_the_written_set() {
    for (files, slice_size, rows, volumes) in [
        (1, 8192, 8, None),
        (3, 1024, 5, Some(5)),
        (2, 4096, 37, Some(3)),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let sources = (0..files)
            .map(|index| {
                let path = directory.path().join(format!("source{index}.bin"));
                fs::write(&path, vec![index as u8 + 1; 9000 + index * 777]).unwrap();
                path
            })
            .collect();
        let mut options = Par2CreatorOptions::with_output(
            directory.path().join("set.par2"),
            Some(directory.path().to_path_buf()),
            sources,
        );
        options.block_sizing = BlockSizing::Bytes(slice_size);
        options.recovery_amount = RecoveryAmount::Count(rows);
        if volumes.is_some() {
            options.volume_scheme = crate::VolumeScheme::Uniform;
            options.volume_count = volumes;
        }
        let creator = Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        assert!(creator.blake3_index_supported(&plan));
        let (outcome, _) = creator.create_blake3(&plan).unwrap();
        assert_eq!(
            crate::create::blake3_output_packets(&plan),
            written_packets(&outcome),
            "{files} files, {rows} rows, {volumes:?} volumes"
        );
    }
}

/// A layout whose outputs would pass a million packets is reported as not
/// covered, and refused before any output exists, so a caller embedding the
/// index by default falls back to a standard set.
#[test]
fn a_layout_past_the_packet_limit_is_not_covered() {
    let directory = tempfile::tempdir().unwrap();
    let sources = (0..500)
        .map(|index| {
            let path = directory.path().join(format!("source{index:04}.bin"));
            fs::write(&path, [index as u8; 3]).unwrap();
            path
        })
        .collect();
    let mut options = Par2CreatorOptions::with_output(
        directory.path().join("set.par2"),
        Some(directory.path().to_path_buf()),
        sources,
    );
    options.block_sizing = BlockSizing::Bytes(4);
    options.recovery_amount = RecoveryAmount::Count(1023);
    // One recovery block per volume: 1023 volumes, each repeating the
    // 1001 critical packets.
    options.volume_scheme = crate::VolumeScheme::Limited;
    let creator = Par2Creator::new(options);
    let plan = creator.plan().unwrap();
    assert_eq!(plan.volumes.len(), 1023);
    assert!(crate::create::blake3_output_packets(&plan) > MAX_PACKETS as u64);
    // The packet count is the only limit this layout passes.
    assert!(super::capture::Capture::new(&plan).is_ok());
    assert!(!creator.blake3_index_supported(&plan));
    assert!(matches!(
        creator.create_blake3(&plan),
        Err(Par2Error::ResourceLimitExceeded { .. })
    ));
    assert!(!directory.path().join("set.par2").exists());
}

/// The stream hashes its recovery rows across the current pool; every row's
/// digest is still the BLAKE3 of its prefix and payload, and the packet is
/// the one a one-thread pool produces, for odd row and file lengths.
#[test]
fn stream_rows_hashed_across_the_pool_match_one_at_a_time() {
    let set_id = RecoverySetId::from_bytes([7; 16]);
    for (slice_size, len) in [
        (1024u64, 0usize),
        (1024, 1),
        (1024, 1025),
        (768_000, 1_536_017),
    ] {
        let data: Vec<u8> = (0..len).map(|i| (i ^ (i >> 5)) as u8).collect();
        let rows: Vec<(u32, [u8; 16], Vec<u8>)> = (0..9u32)
            .map(|exponent| {
                let payload = (0..slice_size as usize)
                    .map(|i| (i as u32 ^ exponent) as u8)
                    .collect();
                (exponent * 3, [exponent as u8; 16], payload)
            })
            .collect();
        let packet = |threads: usize| {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            pool.install(|| {
                let mut stream = Blake3IndexStream::new(slice_size).unwrap();
                for piece in data.chunks(1023) {
                    stream.update(piece);
                }
                let critical: [&[u8]; 1] = [b"critical"];
                stream
                    .finish(
                        set_id,
                        critical,
                        rows.iter()
                            .map(|(e, md5, payload)| (*e, *md5, payload.as_slice())),
                    )
                    .unwrap()
            })
        };
        let (wide, pin) = packet(4);
        assert_eq!(
            (wide.clone(), pin),
            packet(1),
            "slice {slice_size}, len {len}"
        );
        assert_eq!(pin.as_bytes(), blake3::hash(&wide).as_bytes());
        let index = Index::decode(&wide).unwrap();
        for (exponent, md5, payload) in &rows {
            let mut expected = blake3::Hasher::new();
            expected.update(&recovery_prefix(set_id, *exponent));
            expected.update(payload);
            assert_eq!(
                index.rows[exponent],
                (*md5, *expected.finalize().as_bytes())
            );
        }
    }
}

/// A ten-slice source and its set, with the verifier's digest for each slice
/// in `wrong` replaced in memory, as an index written wrong would hold it.
fn set_with_wrong_digests(
    directory: &Path,
    wrong: &[usize],
) -> (Par2FileSet, Blake3Verifier, PathBuf, Vec<u8>) {
    let bytes: Vec<u8> = (0..40_960u32)
        .map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes()[2])
        .collect();
    let source = directory.join("data.bin");
    fs::write(&source, &bytes).unwrap();
    let (made, _) = create_set(directory, vec![source.clone()], 4096, 4);
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let mut verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    // The verifier shares the set's loaded index; change only its copy.
    let core = std::sync::Arc::make_mut(&mut verifier.core);
    for &slice in wrong {
        core.index.slices[slice] = [0x5a; 32];
    }
    (set, verifier, source, bytes)
}

fn zero_slices(path: &Path, bytes: &[u8], slices: impl IntoIterator<Item = usize>) {
    let mut damaged = bytes.to_vec();
    for slice in slices {
        damaged[slice * 4096..(slice + 1) * 4096].fill(0);
    }
    fs::write(path, damaged).unwrap();
}

#[test]
fn a_wrong_index_digest_is_reported_as_a_disagreement() {
    let directory = tempfile::tempdir().unwrap();
    let (set, verifier, _, _) = set_with_wrong_digests(directory.path(), &[6]);
    let options = VerifyOptions::default();
    let disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
    for result in [
        verifier.verify_directory(&set, directory.path(), &options),
        verifier.verify(&set, &disk, &options),
    ] {
        match result {
            Err(Par2Error::Blake3IndexDisagreement {
                filename, slice, ..
            }) => {
                assert_eq!(filename, "data.bin");
                assert_eq!(slice, 6);
            }
            other => panic!("expected a disagreement, got {other:?}"),
        }
    }
}

#[test]
fn slices_that_fail_both_checks_stay_damaged() {
    let directory = tempfile::tempdir().unwrap();
    let (set, verifier, source, bytes) = set_with_wrong_digests(directory.path(), &[]);
    zero_slices(&source, &bytes, [1, 7]);
    let options = VerifyOptions::default();
    let disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
    for verdict in [
        verifier
            .verify_directory(&set, directory.path(), &options)
            .unwrap(),
        verifier.verify(&set, &disk, &options).unwrap(),
    ] {
        assert!(matches!(verdict.files[0].status, FileStatus::Damaged(2)));
        assert!(!verdict.files[0].valid_slices[1]);
        assert!(!verdict.files[0].valid_slices[7]);
    }
}

#[test]
fn cross_checking_stops_after_four_confirmed_damaged_slices() {
    let options = VerifyOptions::default();
    // Three truly damaged slices leave the sample open: the wrong digest of
    // slice 8 is caught.
    let directory = tempfile::tempdir().unwrap();
    let (set, verifier, source, bytes) = set_with_wrong_digests(directory.path(), &[8]);
    zero_slices(&source, &bytes, 0..3);
    assert!(matches!(
        verifier.verify_directory(&set, directory.path(), &options),
        Err(Par2Error::Blake3IndexDisagreement { slice: 8, .. })
    ));
    // Four confirm the index and close it: slice 8 is reported as the index
    // says.
    zero_slices(&source, &bytes, 0..4);
    let verdict = verifier
        .verify_directory(&set, directory.path(), &options)
        .unwrap();
    assert!(matches!(verdict.files[0].status, FileStatus::Damaged(5)));
}

fn full_verification() -> VerifyOptions {
    VerifyOptions {
        fast_verify: false,
        ..VerifyOptions::default()
    }
}

/// Full verification also checks that each file's full-file and 16 KiB
/// digests agree with its slice digests and bytes; the default check does not
/// read them.
#[test]
fn full_verification_rejects_file_digests_that_contradict_the_slices() {
    for (digest, name) in [(0, "full-file"), (1, "first-16-KiB")] {
        let directory = tempfile::tempdir().unwrap();
        let (set, mut verifier, _, _) = set_with_wrong_digests(directory.path(), &[]);
        let core = std::sync::Arc::get_mut(&mut verifier.core).unwrap();
        if digest == 0 {
            core.index.files[0].full = [0x5a; 32];
        } else {
            core.index.files[0].prefix = [0x5a; 32];
        }
        let disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
        let default = VerifyOptions::default();
        assert!(
            !verifier
                .verify_directory(&set, directory.path(), &default)
                .unwrap()
                .needs_repair()
        );
        assert!(
            !verifier
                .verify(&set, &disk, &default)
                .unwrap()
                .needs_repair()
        );
        let full = full_verification();
        for result in [
            verifier.verify_directory(&set, directory.path(), &full),
            verifier.verify(&set, &disk, &full),
        ] {
            match result {
                Err(Par2Error::Blake3IndexInconsistent {
                    filename,
                    digest: found,
                    ..
                }) => {
                    assert_eq!(filename, "data.bin");
                    assert_eq!(found, name);
                }
                other => panic!("expected an inconsistent {name} digest, got {other:?}"),
            }
        }
    }
}

/// Full verification with the index finds exactly the damage the default
/// check finds: a flipped byte, a truncated file and an over-long one.
#[test]
fn full_verification_with_the_index_finds_the_damage_the_default_finds() {
    type Damage = fn(&mut Vec<u8>);
    let damages: [(&str, Damage); 4] = [
        ("clean", |_| {}),
        ("flipped byte", |bytes| bytes[5 * 4096 + 17] ^= 0x01),
        ("truncated", |bytes| bytes.truncate(37_000)),
        ("over-long", |bytes| bytes.extend_from_slice(&[7; 100])),
    ];
    for (name, damage) in damages {
        let directory = tempfile::tempdir().unwrap();
        let (set, verifier, source, bytes) = set_with_wrong_digests(directory.path(), &[]);
        let mut damaged = bytes.clone();
        damage(&mut damaged);
        fs::write(&source, &damaged).unwrap();
        let disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
        let default = verifier
            .verify_directory(&set, directory.path(), &VerifyOptions::default())
            .unwrap();
        let full = full_verification();
        let standard = verify_all_with_options(&set, &disk, &full);
        for verdict in [
            verifier
                .verify_directory(&set, directory.path(), &full)
                .unwrap(),
            verifier.verify(&set, &disk, &full).unwrap(),
        ] {
            assert_eq!(verdict.needs_repair(), name != "clean", "{name}");
            assert_eq!(verdict.needs_repair(), standard.needs_repair(), "{name}");
            assert_eq!(
                verdict.files[0].valid_slices, default.files[0].valid_slices,
                "{name}"
            );
            assert_eq!(
                format!("{:?}", verdict.files[0].status),
                format!("{:?}", default.files[0].status),
                "{name}"
            );
            assert_eq!(
                verdict.total_missing_blocks, standard.total_missing_blocks,
                "{name}"
            );
        }
    }
}

/// An empty file has no slices and an empty 16 KiB prefix; full
/// verification accepts it beside a file that has slices.
#[test]
fn full_verification_handles_an_empty_file() {
    let directory = tempfile::tempdir().unwrap();
    let empty = directory.path().join("empty.bin");
    fs::write(&empty, b"").unwrap();
    let data = directory.path().join("data.bin");
    fs::write(&data, vec![0x42; 9000]).unwrap();
    let (made, _) = create_set(directory.path(), vec![empty.clone(), data], 4096, 2);
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let full = full_verification();
    assert!(
        !verifier
            .verify_directory(&set, directory.path(), &full)
            .unwrap()
            .needs_repair()
    );
}

/// Every recovery block of a set created with the index has a digest in
/// it, and visiting every row rejects the one whose payload has a flipped
/// byte while accepting the rest.
#[test]
fn visiting_every_row_rejects_a_flipped_recovery_payload_byte() {
    let directory = tempfile::tempdir().unwrap();
    let (made, _, _) = create(directory.path());
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    assert!(verifier.uncovered_recovery_exponents().is_empty());
    let mut clean = Vec::new();
    assert_eq!(
        verifier
            .visit_verified_rows(usize::MAX, |exponent, _| {
                clean.push(exponent);
                Ok(())
            })
            .unwrap(),
        0
    );
    assert_eq!(clean, (0..8).collect::<Vec<_>>());

    let volume = &made.volume_paths[0];
    let mut bytes = fs::read(volume).unwrap();
    let (at, header) = packet_offset(&bytes, PacketType::RecoverySlice).unwrap();
    let exponent = u32::from_le_bytes(bytes[at + HEADER..at + HEADER + 4].try_into().unwrap());
    bytes[at + header.length as usize - 1] ^= 0x10;
    fs::write(volume, bytes).unwrap();

    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    assert!(verifier.uncovered_recovery_exponents().is_empty());
    let mut accepted = Vec::new();
    let rejected = verifier
        .visit_verified_rows(usize::MAX, |exponent, _| {
            accepted.push(exponent);
            Ok(())
        })
        .unwrap();
    assert_eq!(rejected, 1);
    let expected: Vec<u32> = (0..8).filter(|&row| row != exponent).collect();
    assert_eq!(accepted, expected);
}

/// Rows over the in-memory bound are refused to a caller that takes their
/// bytes, and visited by exponent for one that does not, with the same
/// accepted rows and rejected count.
#[test]
fn row_exponents_are_visited_past_the_in_memory_bound() {
    let directory = tempfile::tempdir().unwrap();
    let (made, _, _) = create(directory.path());
    let volume = &made.volume_paths[0];
    let mut bytes = fs::read(volume).unwrap();
    let (at, header) = packet_offset(&bytes, PacketType::RecoverySlice).unwrap();
    let flipped = u32::from_le_bytes(bytes[at + HEADER..at + HEADER + 4].try_into().unwrap());
    bytes[at + header.length as usize - 1] ^= 0x10;
    fs::write(volume, bytes).unwrap();
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
    let mut whole = Vec::new();
    let whole_rejected = verifier
        .visit_verified_rows(usize::MAX, |exponent, _| {
            whole.push(exponent);
            Ok(())
        })
        .unwrap();
    assert_eq!(whole_rejected, 1);
    assert!(!whole.contains(&flipped));

    TEST_REPAIR_BYTES.with(|cell| cell.set(Some(set.slice_size - 1)));
    let refused = verifier.visit_verified_rows(usize::MAX, |_, _| Ok(()));
    let mut exponents = Vec::new();
    let rejected = verifier.visit_verified_row_exponents(usize::MAX, |exponent| {
        exponents.push(exponent);
        Ok(())
    });
    let mut first = Vec::new();
    let first_rejected = verifier.visit_verified_row_exponents(2, |exponent| {
        first.push(exponent);
        Ok(())
    });
    TEST_REPAIR_BYTES.with(|cell| cell.set(None));
    assert!(refused.is_err());
    assert_eq!(rejected.unwrap(), whole_rejected);
    assert_eq!(exponents, whole);
    first_rejected.unwrap();
    assert_eq!(first, whole[..2]);
}

/// Each rebuilt slice is checked against its BLAKE3 slice digest as the
/// repair writes it, for a damaged file and a deleted one, in the tree layout
/// and outside it. A file whose damage was all rebuilt then passes
/// `verify_rebuilt_file` without a read, and a wrong digest fails the repair.
#[test]
fn repair_checks_rebuilt_slices_against_their_blake3_digests() {
    use crate::repair::{RepairOptions, build_write_targets, execute_repair_checked};

    for slice_size in [65536u64, 65540] {
        let length = slice_size as usize * 5 + 1234;
        let directory = tempfile::tempdir().unwrap();
        let source: Vec<u8> = (0..length as u32)
            .map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes()[2])
            .collect();
        let source_path = directory.path().join("source.bin");
        fs::write(&source_path, &source).unwrap();
        let (made, _) = create_set(directory.path(), vec![source_path.clone()], slice_size, 8);
        let options = VerifyOptions::default();

        for deleted in [false, true] {
            for corrupt_digest in [false, true] {
                let label = format!("{slice_size} deleted={deleted} corrupt={corrupt_digest}");
                if deleted {
                    let _ = fs::remove_file(&source_path);
                } else {
                    let mut damaged = source.clone();
                    damaged[slice_size as usize + 9] ^= 1;
                    damaged[length - 2] ^= 1;
                    fs::write(&source_path, damaged).unwrap();
                }
                let mut set = Par2FileSet::from_paths(&made.output_paths).unwrap();
                let verifier = Blake3Verifier::open_unpinned(&made.output_paths, &set).unwrap();
                let mut verdict = verifier
                    .verify_directory(&set, directory.path(), &options)
                    .unwrap();
                let (rows, _) = verifier.select_repair_rows(&mut set, &mut verdict).unwrap();
                let mut disk = DiskFileAccess::new(directory.path().to_path_buf(), &set);
                let plan = plan_repair(&set, &verdict).unwrap();
                let repair_options = RepairOptions {
                    rebuilt_check: crate::RebuiltCheckMode::Standard,
                    ..RepairOptions::default()
                };
                if corrupt_digest {
                    let targets = build_write_targets(&plan, &set).unwrap();
                    let mut expected = rebuilt_slice_expectations(verifier.index(), &set, &targets);
                    // With the index, every rebuilt slice is checked by BLAKE3
                    // alone: no slice gets an MD5/CRC32 lane.
                    let checker = crate::rebuilt_check::RebuiltSliceChecker::new(
                        &targets,
                        &set,
                        Some(&expected),
                        1 << 30,
                    );
                    assert_eq!(
                        checker.slots_by_check(),
                        (plan.missing_slices.len(), 0),
                        "{label}"
                    );
                    drop(checker);
                    // One rebuilt slice's index digest made wrong in memory.
                    let (&(wrong_file, wrong_slice), entry) =
                        expected.slices.iter_mut().next().unwrap();
                    entry.digest[0] ^= 1;
                    let failure = execute_repair_checked(
                        &plan,
                        &set,
                        &mut rows.access(&mut disk),
                        &repair_options,
                        Some(&expected),
                    )
                    .unwrap()
                    .unwrap_err();
                    assert_eq!(failure.check, crate::RebuiltSliceCheck::Blake3, "{label}");
                    assert_eq!(failure.slice, wrong_slice, "{label}");
                    assert!(
                        matches!(
                            failure.clone().into_error(),
                            Par2Error::RebuiltSliceCheckFailed {
                                check: crate::RebuiltSliceCheck::Blake3,
                                slice,
                                ..
                            } if slice == wrong_slice
                        ),
                        "{label}"
                    );

                    // Both the index and the IFSC entry wrong: the standard
                    // rerun of the same plan fails too.
                    let mut both_wrong = set.clone();
                    both_wrong.slice_checksums.get_mut(&wrong_file).unwrap()
                        [wrong_slice as usize]
                        .md5[0] ^= 1;
                    let error = crate::execute_repair_with_options(
                        &plan,
                        &both_wrong,
                        &mut rows.access(&mut disk),
                        &repair_options,
                    )
                    .unwrap_err();
                    assert!(
                        matches!(
                            error,
                            Par2Error::RebuiltSliceCheckFailed {
                                check: crate::RebuiltSliceCheck::Md5,
                                slice,
                                ..
                            } if slice == wrong_slice
                        ),
                        "{label}: {error}"
                    );

                    // The index alone wrong: the same plan repeated with the
                    // standard check succeeds and rebuilds the file exactly.
                    crate::execute_repair_with_options(
                        &plan,
                        &set,
                        &mut rows.access(&mut disk),
                        &repair_options,
                    )
                    .unwrap();
                    drop(disk);
                    assert_eq!(fs::read(&source_path).unwrap(), source, "{label}");
                    continue;
                }
                let indexed = RepairOptions {
                    rebuilt_check: crate::RebuiltCheckMode::Blake3(verifier.index().clone()),
                    ..RepairOptions::default()
                };
                crate::execute_repair_with_options(
                    &plan,
                    &set,
                    &mut rows.access(&mut disk),
                    &indexed,
                )
                .unwrap();
                drop(disk);
                assert_eq!(fs::read(&source_path).unwrap(), source, "{label}");
                let check = verifier
                    .verify_rebuilt_file(&verdict.files[0], directory.path())
                    .unwrap();
                assert!(check.matches, "{label}");
                assert_eq!(check.bytes_read, 0, "{label}");
                // A file of another length fails without a read.
                fs::write(&source_path, &source[..length - 1]).unwrap();
                assert!(
                    !verifier
                        .verify_rebuilt_file(&verdict.files[0], directory.path())
                        .unwrap()
                        .matches,
                    "{label}"
                );
                fs::write(&source_path, &source).unwrap();
            }
        }
    }
}

#[test]
fn stream_digest_matches_the_reference_hash_and_stops_at_the_length() {
    let data: Vec<u8> = (0..(3 << 20) + 17)
        .map(|i: u32| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    for len in [0usize, 1, 1024, 1025, 1 << 20, (1 << 20) + 1, data.len()] {
        let digest = verify::stream_digest(&mut &data[..], len as u64).unwrap();
        assert_eq!(
            digest,
            *blake3::hash(&data[..len]).as_bytes(),
            "length {len}"
        );
    }
    // A reader shorter than the stated length hashes what it holds.
    let digest = verify::stream_digest(&mut &data[..], data.len() as u64 + 99).unwrap();
    assert_eq!(digest, *blake3::hash(&data).as_bytes());
}
