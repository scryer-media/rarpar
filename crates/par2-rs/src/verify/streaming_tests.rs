//! Tests of the streaming checks ([`FileChecksumStream`], [`check_slices`])
//! against the path-based verification, on sets made by the crate's creator.

use std::fs;
use std::path::Path;

use super::*;
use crate::{
    BlockSizing, MemoryFileAccess, Par2Creator, Par2CreatorOptions, RecoveryAmount, SliceChecksum,
};

const PIECES: [usize; 6] = [1, 63, 64, 65, 4096, 700_000];

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|index| (index ^ seed).wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect()
}

/// Files for one slice size: one with a short last slice, one exactly two
/// slices, and one shorter than a slice. The creator leaves empty files out
/// of a set, since PAR2 cannot describe one.
fn files(slice: usize) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tail.bin", bytes(3 * slice + 1234, 7)),
        ("whole.bin", bytes(2 * slice, 11)),
        ("short.bin", bytes(slice / 2 + 3, 13)),
    ]
}

/// A set made by the crate's own creator over `files`, loaded, with the
/// files in memory by ID.
fn make_set(
    directory: &Path,
    slice: u64,
    files: &[(&str, Vec<u8>)],
) -> (Par2FileSet, Vec<(FileId, Vec<u8>)>) {
    let sources: Vec<_> = files
        .iter()
        .map(|(name, data)| {
            let path = directory.join(name);
            fs::write(&path, data).unwrap();
            path
        })
        .collect();
    let mut options = Par2CreatorOptions::with_output(
        directory.join("set.par2"),
        Some(directory.to_path_buf()),
        sources,
    );
    options.block_sizing = BlockSizing::Bytes(slice);
    options.recovery_amount = RecoveryAmount::Count(2);
    let creator = Par2Creator::new(options);
    let outcome = creator.create(&creator.plan().unwrap()).unwrap();
    let set = Par2FileSet::from_paths(&outcome.output_paths).unwrap();
    let by_id = files
        .iter()
        .map(|(name, data)| {
            let id = set
                .files
                .values()
                .find(|desc| desc.filename == *name)
                .unwrap()
                .file_id;
            (id, data.clone())
        })
        .collect();
    (set, by_id)
}

/// The consumer's pattern: one single-stream state per slice and a separate
/// whole-file pass.
fn single_stream(set: &Par2FileSet, id: &FileId, data: &[u8]) -> (Vec<bool>, bool) {
    let desc = set.file_description(id).unwrap();
    let checksums = set.file_checksums(id).unwrap_or(&[]);
    let valid = data
        .chunks(set.slice_size as usize)
        .zip(checksums)
        .map(|(slice, expected)| {
            let mut state = checksum::SliceChecksumState::new();
            state.update(slice);
            let (crc32, md5) = state.finalize(Some(set.slice_size));
            crc32 == expected.crc32 && md5 == expected.md5
        })
        .collect();
    let mut file = checksum::FileHashState::new();
    file.update(data);
    let mut quick = checksum::FileHashState::new();
    quick.update(&data[..data.len().min(QUICK_CHECK_16K_BYTES)]);
    let complete = data.len() as u64 == desc.length
        && file.finalize() == desc.hash_full
        && quick.finalize() == desc.hash_16k;
    (valid, complete)
}

fn stream(set: &Par2FileSet, id: &FileId, data: &[u8], piece: usize) -> FileChecksumVerdict {
    let mut stream = FileChecksumStream::new(set, id).unwrap();
    let mut seen = 0;
    for chunk in data.chunks(piece) {
        stream.update(chunk);
        // Verdicts appear as slices complete and never change.
        let verdicts = stream.slice_verdicts();
        assert!(verdicts.len() >= seen);
        seen = verdicts.len();
    }
    assert_eq!(stream.bytes_fed(), data.len() as u64);
    stream.finish()
}

/// The pool-hashing switch is off by default, reads back what it was given,
/// and leaves the MD5 verdicts as they are.
#[test]
fn file_checksum_stream_takes_the_pool_hashing_switch_and_judges_the_same() {
    let slice = 4096usize;
    let directory = tempfile::tempdir().unwrap();
    let (set, files) = make_set(directory.path(), slice as u64, &files(slice));
    for (id, data) in &files {
        let mut plain = FileChecksumStream::new(&set, id).unwrap();
        let mut switched = FileChecksumStream::new(&set, id).unwrap();
        assert!(!switched.pool_hashing());
        switched.set_pool_hashing(true);
        assert!(switched.pool_hashing());
        for piece in data.chunks(700_000) {
            plain.update(piece);
            switched.update(piece);
        }
        assert_eq!(plain.finish(), switched.finish());
    }
}

#[test]
fn file_checksum_stream_matches_path_and_single_stream_verdicts() {
    for slice in [4096usize, 768_000, 1024 * 1024] {
        let directory = tempfile::tempdir().unwrap();
        let (set, files) = make_set(directory.path(), slice as u64, &files(slice));
        let mut access = MemoryFileAccess::new();
        for (id, data) in &files {
            access.add_file(*id, data.clone());
        }
        for (id, data) in &files {
            let path_slices = verify_slices(&set, id, &access).unwrap();
            let path_full = verify_full_hash(&set, id, &access).unwrap();
            assert_eq!(
                single_stream(&set, id, data),
                (path_slices.clone(), path_full)
            );
            assert!(path_full, "slice {slice}");
            for piece in PIECES {
                let verdict = stream(&set, id, data, piece);
                assert_eq!(
                    verdict.valid_slices, path_slices,
                    "slice {slice} piece {piece}"
                );
                assert!(verdict.complete, "slice {slice} piece {piece}");
                let desc = set.file_description(id).unwrap();
                assert_eq!(verdict.hash_full, Some(desc.hash_full));
                assert_eq!(verdict.hash_16k, Some(desc.hash_16k));
            }
        }
    }
}

#[test]
fn file_checksum_stream_finds_a_flipped_byte_in_each_slice() {
    for slice in [4096usize, 768_000] {
        let directory = tempfile::tempdir().unwrap();
        let (set, files) = make_set(directory.path(), slice as u64, &files(slice));
        let (id, clean) = &files[0];
        let slices = clean.len().div_ceil(slice);
        for damaged in 0..slices {
            let mut data = clean.clone();
            let at = (damaged * slice + 17).min(data.len() - 1);
            data[at] ^= 0x40;
            let mut access = MemoryFileAccess::new();
            access.add_file(*id, data.clone());
            let path_slices = verify_slices(&set, id, &access).unwrap();
            assert_eq!(path_slices.iter().filter(|valid| !**valid).count(), 1);
            for piece in [1, 65, 700_000] {
                let verdict = stream(&set, id, &data, piece);
                assert_eq!(
                    verdict.valid_slices, path_slices,
                    "slice {slice} piece {piece}"
                );
                assert!(!verdict.complete);
                assert_eq!(
                    verdict.hash_full, None,
                    "the file chain stops at a bad slice"
                );
            }
        }
    }
}

#[test]
fn file_checksum_stream_judges_short_and_long_input() {
    let slice = 4096;
    let directory = tempfile::tempdir().unwrap();
    let (set, files) = make_set(directory.path(), slice as u64, &files(slice));
    let (id, data) = &files[0];
    let short = stream(&set, id, &data[..data.len() - 1], 64);
    assert_eq!(short.valid_slices, vec![true, true, true, false]);
    assert!(!short.complete);
    let mut long = data.clone();
    long.push(0);
    let long = stream(&set, id, &long, 4096);
    assert_eq!(long.valid_slices, vec![true; 4]);
    assert!(!long.complete);
    assert_eq!(long.hash_full, None);
}

#[test]
fn check_slices_matches_single_stream_for_every_batch_size() {
    let slice = 4096u64;
    let data = bytes(19 * slice as usize + 100, 3);
    let pieces: Vec<&[u8]> = data.chunks(slice as usize).collect();
    let expected: Vec<SliceChecksum> = pieces
        .iter()
        .map(|piece| {
            let mut state = checksum::SliceChecksumState::new();
            state.update(piece);
            let (crc32, md5) = state.finalize(Some(slice));
            SliceChecksum { crc32, md5 }
        })
        .collect();
    for count in 1..=pieces.len() {
        // The last `count` slices, so the short last slice is in every batch.
        let start = pieces.len() - count;
        let verdicts = check_slices(&pieces[start..], &expected[start..], slice);
        assert_eq!(verdicts, vec![true; count], "count {count}");
        let mut wrong = expected[start..].to_vec();
        wrong[count / 2].md5[3] ^= 1;
        let verdicts = check_slices(&pieces[start..], &wrong, slice);
        let bad: Vec<_> = (0..count).map(|index| index != count / 2).collect();
        assert_eq!(verdicts, bad, "count {count}");
    }
    let mut damaged = data[..slice as usize].to_vec();
    damaged[100] ^= 1;
    assert_eq!(
        check_slices(&[&damaged, pieces[1]], &expected[..2], slice),
        vec![false, true]
    );
    // A slice longer than the slice size never matches.
    let long = &data[..slice as usize + 1];
    assert_eq!(check_slices(&[long], &expected[..1], slice), vec![false]);
}

/// The new entry points reach the paired kernel and the multi-buffer MD5 on
/// a host that has them.
#[test]
fn streaming_checks_reach_the_paired_and_multi_buffer_kernels() {
    let slice = 4096usize;
    let directory = tempfile::tempdir().unwrap();
    let (set, files) = make_set(directory.path(), slice as u64, &files(slice));
    let (id, data) = &files[0];

    #[cfg(par2_md5_asm)]
    {
        let before: usize = crate::md5_pair_asm::executions().iter().sum();
        assert!(stream(&set, id, data, 65).complete);
        let after: usize = crate::md5_pair_asm::executions().iter().sum();
        assert!(
            after > before,
            "FileChecksumStream reaches the paired kernel"
        );
    }
    #[cfg(not(par2_md5_asm))]
    assert!(stream(&set, id, data, 65).complete);

    let pieces: Vec<&[u8]> = data.chunks(slice).collect();
    let expected = set.file_checksums(id).unwrap();
    let before = MULTI_BATCHES.with(std::cell::Cell::get);
    assert_eq!(check_slices(&pieces, expected, slice as u64), vec![true; 4]);
    let after = MULTI_BATCHES.with(std::cell::Cell::get);
    if md5_simd::max_lanes() > 1 {
        assert!(after > before, "check_slices reaches the multi-buffer MD5");
    }
}

/// A file described with length zero, as a set from another creator could
/// carry it, is complete when no bytes are fed; empty pieces change nothing.
#[test]
fn file_checksum_stream_handles_an_empty_description_and_empty_pieces() {
    let slice = 4096;
    let directory = tempfile::tempdir().unwrap();
    let (mut set, files) = make_set(directory.path(), slice as u64, &files(slice));
    let (id, data) = &files[0];
    let mut stream_ = FileChecksumStream::new(&set, id).unwrap();
    for chunk in data.chunks(1000) {
        stream_.update(&[]);
        stream_.update(chunk);
    }
    assert!(stream_.finish().complete);
    // Nothing fed: no slice is valid and the file is incomplete.
    let nothing = FileChecksumStream::new(&set, id).unwrap().finish();
    assert_eq!(nothing.valid_slices, vec![false; 4]);
    assert!(!nothing.complete);

    let empty = checksum::md5(&[]);
    let description = set.files.get_mut(id).unwrap();
    description.length = 0;
    description.hash_full = empty;
    description.hash_16k = empty;
    set.slice_checksums.remove(id);
    let mut stream_ = FileChecksumStream::new(&set, id).unwrap();
    stream_.update(&[]);
    let verdict = stream_.finish();
    assert_eq!(verdict.valid_slices, Vec::<bool>::new());
    assert_eq!(verdict.hash_full, Some(empty));
    assert!(verdict.complete);
}

/// Measures one way of verifying every slice and the whole-file hash of a set
/// whose files and parity files lie in `PAR2_STREAM_BENCH_DIR` (`f1`..`f4`
/// and `set*.par2`), on the calling thread. `PAR2_STREAM_BENCH_MODE` picks
/// it: `read` only reads the files, `single` is one single-stream state per
/// slice plus a separate whole-file MD5, `paired` is [`FileChecksumStream`],
/// `batched` is [`check_slices`] plus a whole-file MD5, and `blake3` is
/// [`crate::Blake3FileCheck`]. Each file is read once, in 4 MiB pieces; the
/// timing is taken around the process from outside.
#[test]
#[ignore = "perf driver, run by hand in release mode"]
fn streaming_bench() {
    use std::io::Read;

    let directory = std::path::PathBuf::from(std::env::var("PAR2_STREAM_BENCH_DIR").unwrap());
    let mode = std::env::var("PAR2_STREAM_BENCH_MODE").unwrap();
    let mut paths: Vec<_> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "par2"))
        .collect();
    paths.sort();
    let set = Par2FileSet::from_paths(&paths).unwrap();
    #[cfg(feature = "blake3")]
    let verifier =
        (mode == "blake3").then(|| crate::Blake3Verifier::open_unpinned(&paths, &set).unwrap());
    let slice = set.slice_size as usize;
    let piece = (4 * 1024 * 1024 / slice).max(1) * slice;
    let mut buffer = vec![0u8; piece];
    let mut good = 0usize;
    for id in &set.recovery_file_ids {
        let desc = set.file_description(id).unwrap();
        let checksums = set.file_checksums(id).unwrap();
        let mut file = fs::File::open(directory.join(&desc.filename)).unwrap();
        let mut whole = checksum::FileHashState::new();
        let mut paired = (mode == "paired").then(|| FileChecksumStream::new(&set, id).unwrap());
        #[cfg(feature = "blake3")]
        let mut tree = verifier
            .as_ref()
            .map(|verifier| verifier.index().file_check(id).unwrap());
        let mut verdicts = vec![false; piece / slice];
        let mut at = 0usize;
        loop {
            let mut filled = 0;
            while filled < piece {
                let read = file.read(&mut buffer[filled..]).unwrap();
                if read == 0 {
                    break;
                }
                filled += read;
            }
            if filled == 0 {
                break;
            }
            let bytes = &buffer[..filled];
            let first = at / slice;
            match mode.as_str() {
                "single" => {
                    whole.update(bytes);
                    for (index, part) in bytes.chunks(slice).enumerate() {
                        let mut state = checksum::SliceChecksumState::new();
                        state.update(part);
                        let (crc32, md5) = state.finalize(Some(set.slice_size));
                        let expected = &checksums[first + index];
                        good += usize::from(crc32 == expected.crc32 && md5 == expected.md5);
                    }
                }
                "batched" => {
                    whole.update(bytes);
                    let parts: Vec<&[u8]> = bytes.chunks(slice).collect();
                    let out = &mut verdicts[..parts.len()];
                    check_slices_into(
                        &parts,
                        &checksums[first..first + parts.len()],
                        set.slice_size,
                        out,
                    );
                    good += out.iter().filter(|valid| **valid).count();
                }
                "read" => {}
                "paired" => paired.as_mut().unwrap().update(bytes),
                #[cfg(feature = "blake3")]
                "blake3" => {
                    tree.as_mut().unwrap().update(bytes);
                }
                other => panic!("unknown mode {other}"),
            }
            at += filled;
        }
        let complete = match mode.as_str() {
            "paired" => {
                let verdict = paired.take().unwrap().finish();
                good += verdict.valid_slices.iter().filter(|valid| **valid).count();
                verdict.complete
            }
            #[cfg(feature = "blake3")]
            "blake3" => {
                let verdict = tree.take().unwrap().finish();
                good += verdict.valid_slices.iter().filter(|valid| **valid).count();
                verdict.full_matches
            }
            "read" => true,
            _ => whole.finalize() == desc.hash_full,
        };
        assert!(complete, "{} verifies", desc.filename);
    }
    let total: usize = set.slice_checksums.values().map(Vec::len).sum();
    if mode != "read" {
        assert_eq!(good, total);
    }
    eprintln!("mode {mode}: {total} slices verified");
}
