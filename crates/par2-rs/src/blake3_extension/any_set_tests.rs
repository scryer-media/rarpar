//! Sets the index describes whatever their slice size, file names and file
//! count, and a set within the first version's limits written byte for byte
//! as before.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{BlockSizing, Par2Creator, Par2CreatorOptions, RecoveryAmount, VerifyOptions};

use super::*;

fn seeded(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|value| (value ^ seed).wrapping_mul(2_654_435_761).to_le_bytes()[2])
        .collect()
}

/// Create a set over `files` (`(relative name, bytes)`) under `directory`
/// with the index, and return its pin and output paths.
fn create_with_index(
    directory: &Path,
    files: &[(&str, Vec<u8>)],
    slice_size: u64,
    recovery_count: u32,
) -> (Blake3Pin, Vec<PathBuf>) {
    let sources = files
        .iter()
        .map(|(name, bytes)| {
            let path = directory.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        })
        .collect();
    let mut options = Par2CreatorOptions::with_output(
        directory.join("set.par2"),
        Some(directory.to_path_buf()),
        sources,
    );
    options.block_sizing = BlockSizing::Bytes(slice_size);
    options.recovery_amount = RecoveryAmount::Count(recovery_count);
    let creator = Par2Creator::new(options);
    let plan = creator.plan().unwrap();
    assert!(creator.blake3_index_supported(&plan));
    let (outcome, pin) = creator.create_blake3(&plan).unwrap();
    (pin, outcome.output_paths)
}

/// A set with flat names, slices of at most 16 MiB and few files is written
/// exactly as before: its pin, the BLAKE3 of the whole index packet, is the
/// one recorded from the earlier creation path.
#[test]
fn a_set_within_the_first_limits_keeps_its_bytes() {
    for (slice_size, expected) in [
        (
            4096u64,
            "d5aaa6c97a7714dcaa32a625d8b8bc26046944958998217bc76037f4d4070f80",
        ),
        (
            3000,
            "d7f14f24cb751d4248c0ce61514f6466c6712354aadc5bd218afe3cc16e907ee",
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let files = [
            ("a.bin", seeded(10_000, 1)),
            ("b.bin", seeded(4096, 2)),
            ("c.bin", seeded(17, 3)),
        ];
        let (pin, _) = create_with_index(directory.path(), &files, slice_size, 3);
        assert_eq!(pin.to_hex(), expected, "slice size {slice_size}");
    }
    let set_id = RecoverySetId::from_bytes([9; 16]);
    let mut stream = Blake3IndexStream::new(4096).unwrap();
    let data = seeded(9000, 4);
    for piece in data.chunks(777) {
        stream.update(piece);
    }
    let rows: Vec<(u32, [u8; 16], Vec<u8>)> = (0..2u32)
        .map(|exponent| (exponent, [exponent as u8; 16], seeded(4096, exponent + 10)))
        .collect();
    let critical: [&[u8]; 1] = [b"critical"];
    let (_, pin) = stream
        .finish(
            set_id,
            critical,
            rows.iter()
                .map(|(e, md5, data)| (*e, *md5, data.as_slice())),
        )
        .unwrap();
    assert_eq!(
        pin.to_hex(),
        "36e7c9b950307234c1bb2d492bfd89dcd0fc275ebaff9418d97651b9a37640a6"
    );
}

/// Open the set at `paths` through the verifier and the builder, verify
/// every file in `directory` both ways, and return the verifier.
fn open_both_ways(
    paths: &[PathBuf],
    pin: Blake3Pin,
    directory: &Path,
    files: usize,
) -> Par2FileSet {
    let set = Par2FileSet::from_paths(paths).unwrap();
    assert_eq!(set.recovery_file_ids.len(), files);
    let verifier = Blake3Verifier::open(paths, &set, pin).unwrap();
    let result = verifier
        .verify_directory(&set, directory, &VerifyOptions::default())
        .unwrap();
    assert!(!result.needs_repair(), "{result:?}");
    let mut builder = Blake3IndexBuilder::pinned(set.recovery_set_id, pin);
    for path in paths {
        let file = fs::read(path).unwrap();
        let mut offset = 0;
        while offset < file.len() {
            let header = PacketHeader::parse(&file[offset..], offset as u64).unwrap();
            let end = offset + header.length as usize;
            builder.offer_packet(&file[offset..end]).unwrap();
            offset = end;
        }
    }
    let index = builder.finish(&set).unwrap();
    for id in &set.recovery_file_ids {
        assert_eq!(index.file_hashes(id), verifier.file_hashes(id));
        assert_eq!(index.file_digests(id), verifier.file_digests(id));
        assert!(
            verifier
                .verify_file(id, directory, &VerifyOptions::default())
                .unwrap()
        );
    }
    set
}

/// Slices larger than 16 MiB, in the tree layout and outside it: the set
/// verifies through the verifier and the builder, a damaged slice is found
/// without holding it whole, and recovery rows are checked in pieces.
#[test]
fn a_set_with_slices_over_16_mib() {
    const MIB: usize = 1024 * 1024;
    for (slice, len) in [(32 * MIB, 40 * MIB + 5), (20 * MIB, 20 * MIB + 3)] {
        let directory = tempfile::tempdir().unwrap();
        let data = seeded(len, 5);
        let files = [("big.bin", data.clone())];
        let (pin, paths) = create_with_index(directory.path(), &files, slice as u64, 2);
        let mut set = open_both_ways(&paths, pin, directory.path(), 1);
        let id = set.recovery_file_ids[0];

        let mut damaged = data;
        damaged[slice + 1] ^= 1;
        fs::write(directory.path().join("big.bin"), &damaged).unwrap();
        let verifier = Blake3Verifier::open(&paths, &set, pin).unwrap();
        let mut result = verifier
            .verify_directory(&set, directory.path(), &VerifyOptions::default())
            .unwrap();
        assert_eq!(result.total_missing_blocks, 1, "slice {slice}");
        assert!(
            !verifier
                .verify_file(&id, directory.path(), &VerifyOptions::default())
                .unwrap()
        );
        let mut check = verifier.index().file_check(&id).unwrap();
        check.update(&damaged);
        assert_eq!(check.finish().valid_slices, vec![true, false]);

        let (recovery, rejected) = verifier.select_repair_rows(&mut set, &mut result).unwrap();
        assert_eq!((recovery.len(), rejected), (1, 0));
        assert!(
            matches!(
                result.repairable,
                crate::verify::Repairability::Repairable { .. }
            ),
            "{:?}",
            result.repairable
        );
    }
}

/// Names in subfolders are described, verified and loaded as they are.
#[test]
fn a_set_with_names_in_subfolders() {
    let directory = tempfile::tempdir().unwrap();
    let files = [
        ("top.bin", seeded(5000, 1)),
        ("disc 1/track.bin", seeded(9000, 2)),
        ("disc 1/extras/notes.txt", seeded(300, 3)),
        ("disc 2/track.bin", seeded(4096, 4)),
    ];
    let (pin, paths) = create_with_index(directory.path(), &files, 4096, 2);
    let set = open_both_ways(&paths, pin, directory.path(), files.len());
    let mut names: Vec<_> = set
        .files
        .values()
        .map(|desc| desc.filename.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "disc 1/extras/notes.txt",
            "disc 1/track.bin",
            "disc 2/track.bin",
            "top.bin"
        ]
    );
}

/// More than 1,024 source files.
#[test]
fn a_set_with_more_than_1024_files() {
    let directory = tempfile::tempdir().unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..1100u32)
        .map(|n| (format!("f{n:04}.bin"), seeded(100 + n as usize, n)))
        .collect();
    let files: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|(name, data)| (name.as_str(), data.clone()))
        .collect();
    let (pin, paths) = create_with_index(directory.path(), &files, 1024, 2);
    open_both_ways(&paths, pin, directory.path(), files.len());
}

/// A set name that would leave the directory resolves where standard
/// verification resolves it, inside the directory, or is refused as it
/// refuses it; the file outside is never read.
#[test]
fn a_hostile_name_stays_inside_the_directory() {
    let base = tempfile::tempdir().unwrap();
    let inside = base.path().join("set");
    fs::create_dir(&inside).unwrap();
    for name in [
        "../x",
        "a/../../x",
        "/etc/x",
        "\\\\server\\share\\x",
        "C:\\x",
        "C:/x",
        "..\\x",
        "..",
        "/",
    ] {
        let standard = crate::path::translate_par2_name_to_relative(name).and_then(|relative| {
            crate::path::translate_par2_name_to_local_path(&relative, &inside)
        });
        let ours = crate::path::translate_par2_name_to_relative(name)
            .and_then(|relative| verify::source_path(&inside, &relative));
        match (standard, ours) {
            (Ok(standard), Ok(ours)) => {
                assert_eq!(standard, ours, "{name}");
                assert!(ours.starts_with(&inside), "{name}: {ours:?}");
                assert!(
                    !ours
                        .components()
                        .any(|part| matches!(part, std::path::Component::ParentDir)),
                    "{name}: {ours:?}"
                );
            }
            (Err(_), Err(_)) => {}
            (standard, ours) => panic!("{name}: standard {standard:?}, index {ours:?}"),
        }
    }

    // End to end: a packet naming "../x" is read as "%2E%2E/x", the name
    // parsing gives it, so a set with that name reads the file inside the
    // directory, not the file beside it.
    let name = crate::path::translate_par2_name_to_relative("../x").unwrap();
    assert_eq!(name, "%2E%2E/x");
    assert_eq!(
        crate::path::translate_par2_name_to_relative(&name).unwrap(),
        name
    );
    let data = seeded(5000, 9);
    let (pin, paths) = create_with_index(&inside, &[(name.as_str(), data.clone())], 4096, 1);
    let set = Par2FileSet::from_paths(&paths).unwrap();
    let id = set.recovery_file_ids[0];
    assert_eq!(set.files[&id].filename, name);
    let verifier = Blake3Verifier::open(&paths, &set, pin).unwrap();
    let translated = inside.join(&name);
    fs::rename(&translated, base.path().join("x")).unwrap();
    let result = verifier
        .verify_directory(&set, &inside, &VerifyOptions::default())
        .unwrap();
    assert_eq!(result.total_missing_blocks, 2);
    assert!(
        verifier
            .verify_file(&id, &inside, &VerifyOptions::default())
            .is_err()
    );
    fs::write(&translated, &data).unwrap();
    let result = verifier
        .verify_directory(&set, &inside, &VerifyOptions::default())
        .unwrap();
    assert!(!result.needs_repair());
    assert!(
        verifier
            .verify_file(&id, &inside, &VerifyOptions::default())
            .unwrap()
    );
}

/// Each output of a set created with the index is longer, by exactly the
/// packet length, than the same output created without it.
#[test]
fn every_output_grows_by_the_index_packet() {
    for (slice_size, recovery) in [(4096u64, 1u32), (3000, 6), (1024, 13)] {
        let files = [
            ("a.bin", seeded(10_000, 1)),
            ("b.bin", seeded(4096, 2)),
            ("sub/c.bin", seeded(17, 3)),
        ];
        let with = tempfile::tempdir().unwrap();
        let (_, indexed) = create_with_index(with.path(), &files, slice_size, recovery);
        let without = tempfile::tempdir().unwrap();
        let sources = files
            .iter()
            .map(|(name, bytes)| {
                let path = without.path().join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, bytes).unwrap();
                path
            })
            .collect();
        let mut options = Par2CreatorOptions::with_output(
            without.path().join("set.par2"),
            Some(without.path().to_path_buf()),
            sources,
        );
        options.block_sizing = BlockSizing::Bytes(slice_size);
        options.recovery_amount = RecoveryAmount::Count(recovery);
        let creator = Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        let plain = creator.create(&plan).unwrap().output_paths;
        let expected = blake3_index_packet_len(
            files.len(),
            plan.source_slice_count as usize,
            plan.recovery_count as usize,
        )
        .unwrap();
        assert_eq!(indexed.len(), plain.len());
        assert!(indexed.len() > 1);
        for (indexed, plain) in indexed.iter().zip(&plain) {
            assert_eq!(indexed.file_name(), plain.file_name());
            let grew = fs::metadata(indexed).unwrap().len() - fs::metadata(plain).unwrap().len();
            assert_eq!(grew, expected, "{indexed:?}");
        }
    }
    assert_eq!(
        blake3_index_packet_len(0, 0, 0),
        Some((HEADER + INDEX_HEADER) as u64)
    );
    assert_eq!(
        blake3_index_packet_len(1, 2, 3),
        Some(108 + 64 + 64 + 3 * 52)
    );
    assert_eq!(blake3_index_packet_len(0, 8 * 1024 * 1024 / 32, 0), None);
    assert_eq!(
        blake3_index_packet_len(usize::MAX, usize::MAX, usize::MAX),
        None
    );
}

/// A set loaded from packets alone hands out its index while the set still
/// matches it, and the index rules a file from bytes fed in any order.
#[test]
fn a_set_from_packets_gives_its_index_while_it_describes_the_set() {
    let directory = tempfile::tempdir().unwrap();
    let files = [("a.bin", seeded(10_000, 1)), ("b.bin", seeded(5000, 2))];
    let (_, outputs) = create_with_index(directory.path(), &files, 4096, 2);
    let mut packets = Vec::new();
    for output in &outputs {
        let bytes = fs::read(output).unwrap();
        packets.extend(
            crate::packet::scan_packets(&bytes, 0)
                .unwrap()
                .into_iter()
                .map(|(packet, _)| packet),
        );
    }
    let set = crate::Par2FileSet::from_packets(packets.clone()).unwrap();
    let index = set.blake3_index().expect("the loaded index").clone();
    let (id, _) = set
        .files
        .iter()
        .find(|(_, desc)| desc.filename == "a.bin")
        .unwrap();
    let mut data = files[0].1.clone();
    let mut check = index.positional_check(id, usize::MAX).unwrap();
    let pieces: Vec<_> = data.chunks(1000).enumerate().collect();
    for (index, piece) in pieces.into_iter().rev() {
        check.feed(index as u64 * 1000, piece);
    }
    let verdict = check.finish();
    assert_eq!(verdict.slices, vec![Some(true); 3]);
    assert_eq!(verdict.full_matches, Some(true));
    data[5000] ^= 1;
    let mut check = index.positional_check(id, usize::MAX).unwrap();
    check.feed(0, &data);
    assert_eq!(
        check.finish().slices,
        vec![Some(true), Some(false), Some(true)]
    );
    assert!(
        index
            .positional_check(&crate::FileId::from_bytes([7; 16]), usize::MAX)
            .is_none()
    );

    let plain: Vec<_> = packets
        .iter()
        .filter(|packet| !matches!(packet, crate::Packet::Unknown { .. }))
        .cloned()
        .collect();
    assert!(
        crate::Par2FileSet::from_packets(plain)
            .unwrap()
            .blake3_index()
            .is_none()
    );

    let mut resized = set.clone();
    resized.slice_size = 8192;
    assert!(resized.blake3_index().is_none());
    let mut fewer = set.clone();
    fewer.files.remove(id);
    assert!(fewer.blake3_index().is_none());
    let mut reordered = set.clone();
    reordered.recovery_file_ids.reverse();
    assert!(reordered.blake3_index().is_none());
}
