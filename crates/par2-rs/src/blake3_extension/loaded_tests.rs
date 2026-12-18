//! Tests of the index a loaded set carries, and of the hash-blind streaming
//! checks ([`FileChecksumStream`], [`RecoveryBlockCheck`]) that use it,
//! against the path verification, on sets made by the crate's creator.

use std::fs;
use std::sync::Arc;

use crate::packet::header::TYPE_RECOVERY;
use crate::par2_set::Par2FileSetScanner;
use crate::{
    BlockSizing, FileChecksumStream, FileChecksumVerdict, FileId, MemoryFileAccess,
    PacketScanLimits, Par2Creator, Par2CreatorOptions, Par2Error, RecoveryAmount,
    RecoveryBlockCheck, VerificationResult, VerifyOptions, verify_all,
};

use super::*;

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|index| (index ^ seed).wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect()
}

struct Made {
    set: Par2FileSet,
    paths: Vec<PathBuf>,
    files: Vec<(FileId, Vec<u8>)>,
    _directory: tempfile::TempDir,
}

/// A set over `files` made by the crate's own creator, with the extension
/// when `blake3`, loaded from its paths.
fn make(slice: usize, blake3: bool, files: Vec<(&str, Vec<u8>)>) -> Made {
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
    let plan = creator.plan().unwrap();
    let paths = if blake3 {
        creator.create_blake3(&plan).unwrap().0.output_paths
    } else {
        creator.create(&plan).unwrap().output_paths
    };
    let set = Par2FileSet::from_paths(&paths).unwrap();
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
        paths,
        files,
        _directory: directory,
    }
}

/// One file with a short last slice, one of exactly two slices and one
/// shorter than a slice.
fn three_files(slice: usize) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tail.bin", bytes(3 * slice + 1234, 7)),
        ("whole.bin", bytes(2 * slice, 11)),
        ("short.bin", bytes(slice / 2 + 3, 13)),
    ]
}

/// Every packet of every parity file as bytes, in file order.
fn packet_bytes(paths: &[PathBuf]) -> Vec<Vec<u8>> {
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

/// The set loaded by each loader that keeps packets: from paths, from
/// bytes, through the scanner and from parsed packets.
fn loaded_sets(paths: &[PathBuf]) -> Vec<(&'static str, Par2FileSet)> {
    let files: Vec<Vec<u8>> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
    let views: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let mut scanner = Par2FileSetScanner::new(PacketScanLimits::default());
    for path in paths {
        scanner.scan_path(path).unwrap();
    }
    let packets = packet_bytes(paths)
        .iter()
        .map(|packet| crate::packet::parse_packet(packet, 0).unwrap().0)
        .collect();
    vec![
        ("from_paths", Par2FileSet::from_paths(paths).unwrap()),
        ("from_files", Par2FileSet::from_files(&views).unwrap()),
        ("scanner", scanner.finish().unwrap()),
        ("from_packets", Par2FileSet::from_packets(packets).unwrap()),
    ]
}

fn access(files: &[(FileId, Vec<u8>)]) -> MemoryFileAccess {
    let mut access = MemoryFileAccess::new();
    for (id, data) in files {
        access.add_file(*id, data.clone());
    }
    access
}

/// The path verification a caller gets by default: the BLAKE3 verifier when
/// the set carries an index, the standard one otherwise.
fn path_verify(
    made: &Made,
    set: &Par2FileSet,
    files: &[(FileId, Vec<u8>)],
) -> crate::Result<VerificationResult> {
    let access = access(files);
    if set.extension.index.is_some() {
        Blake3Verifier::open_unpinned(&made.paths, set)?.verify(
            set,
            &access,
            &VerifyOptions::default(),
        )
    } else {
        Ok(verify_all(set, &access))
    }
}

fn path_slices(result: &VerificationResult, id: &FileId) -> Vec<bool> {
    result
        .files
        .iter()
        .find(|file| file.file_id == *id)
        .unwrap()
        .valid_slices
        .clone()
}

fn stream(
    set: &Par2FileSet,
    id: &FileId,
    data: &[u8],
    piece: usize,
    pool_hashing: bool,
) -> FileChecksumVerdict {
    let mut stream = FileChecksumStream::new(set, id).unwrap();
    stream.set_pool_hashing(pool_hashing);
    let mut seen = 0;
    for chunk in data.chunks(piece) {
        stream.update(chunk);
        let verdicts = stream.slice_verdicts();
        assert!(verdicts.len() >= seen, "verdicts never retract");
        seen = verdicts.len();
    }
    stream.finish()
}

/// Whether `data` and file `id` agree on the first 16 KiB, by MD5.
fn prefix_intact(set: &Par2FileSet, id: &FileId, data: &[u8]) -> bool {
    let desc = set.file_description(id).unwrap();
    crate::checksum::md5(&data[..data.len().min(16 * 1024)]) == desc.hash_16k
}

/// `files` with one byte flipped in slice `slice` of file `file`.
fn damaged(
    files: &[(FileId, Vec<u8>)],
    file: usize,
    slice: usize,
    size: usize,
) -> Vec<(FileId, Vec<u8>)> {
    let mut files = files.to_vec();
    let data = &mut files[file].1;
    let at = (slice * size + 17).min(data.len() - 1);
    data[at] ^= 0x40;
    files
}

/// Each loader captures the index of a set made with the extension and none
/// of one made without; the stream then gives the path verdicts, intact and
/// damaged, for every piece size, in the tree layout and outside it.
#[test]
fn loaded_sets_carry_the_index_and_streams_give_the_path_verdicts() {
    for (slice, pieces) in [
        (4096, &[1, 63, 65, 4096, 700_000][..]),
        (65_600, &[63, 65_537, 700_000][..]),
        (768_000, &[65, 700_000, 3 << 20][..]),
        (1 << 20, &[63, 65_537, 3 << 20][..]),
    ] {
        for blake3 in [true, false] {
            let made = make(slice, blake3, three_files(slice));
            for (loader, set) in loaded_sets(&made.paths) {
                assert_eq!(
                    set.extension.index.is_some(),
                    blake3,
                    "{loader} slice {slice}"
                );
            }
            for files in [
                made.files.clone(),
                damaged(&made.files, 0, 1, slice),
                damaged(&made.files, 1, 0, slice),
            ] {
                let result = path_verify(&made, &made.set, &files).unwrap();
                for (id, data) in &files {
                    let expected = path_slices(&result, id);
                    let intact = expected.iter().all(|&valid| valid);
                    for &piece in pieces {
                        let verdict = stream(&made.set, id, data, piece, false);
                        let case = format!("blake3 {blake3} slice {slice} piece {piece}");
                        assert_eq!(verdict.valid_slices, expected, "{case}");
                        assert_eq!(verdict.full_matches, intact, "{case}");
                        assert_eq!(verdict.complete, intact, "{case}");
                        assert_eq!(
                            verdict.prefix_matches,
                            prefix_intact(&made.set, id, data),
                            "{case}"
                        );
                    }
                }
            }
        }
    }
}

/// The pool-hashing switch, on or off and on pools of one, two and four
/// threads, leaves every verdict as it is, with and without an index.
#[test]
fn pool_hashing_gives_the_same_verdicts_with_and_without_an_index() {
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
    for slice in [64 << 10, 65_600] {
        for blake3 in [true, false] {
            let made = make(
                slice,
                blake3,
                vec![("data.bin", bytes(4 * floor + 4321, 7))],
            );
            for files in [made.files.clone(), damaged(&made.files, 0, 1, slice)] {
                let (id, data) = &files[0];
                let expected = path_slices(&path_verify(&made, &made.set, &files).unwrap(), id);
                for piece in [floor - 1, floor, floor + 1, 2 * floor + 1] {
                    let serial = stream(&made.set, id, data, piece, false);
                    assert_eq!(serial.valid_slices, expected, "{slice} {blake3} {piece}");
                    for pool in &pools {
                        for switch in [false, true] {
                            let found = pool.install(|| stream(&made.set, id, data, piece, switch));
                            assert_eq!(
                                found,
                                serial,
                                "slice {slice} blake3 {blake3} piece {piece} switch {switch} on {}",
                                pool.current_num_threads()
                            );
                        }
                    }
                }
            }
        }
    }
}

/// A set whose index does not authenticate, or no longer describes the set,
/// or contradicts itself, is checked with the standard checksums and gives
/// their verdicts.
#[test]
fn an_unusable_index_falls_back_to_the_standard_verdicts() {
    let slice = 4096;
    let made = make(slice, true, three_files(slice));

    // An extension copy whose body no longer authenticates, though its
    // packet MD5 is good.
    let mut volumes: Vec<Vec<u8>> = made.paths.iter().map(|p| fs::read(p).unwrap()).collect();
    for volume in &mut volumes {
        let mut offset = 0;
        while offset < volume.len() {
            let header = PacketHeader::parse(&volume[offset..], offset as u64).unwrap();
            let end = offset + header.length as usize;
            if volume[offset + 48..offset + 64] == PACKET_TYPE {
                let packet = &mut volume[offset..end];
                packet[HEADER + 40] ^= 1;
                let hash = crate::checksum::md5(&packet[32..]);
                packet[16..32].copy_from_slice(&hash);
            }
            offset = end;
        }
    }
    let views: Vec<&[u8]> = volumes.iter().map(Vec::as_slice).collect();
    let forged = Par2FileSet::from_files(&views).unwrap();
    assert!(forged.extension.index.is_none());

    // The set's ID changed after loading.
    let mut renamed = made.set.clone();
    renamed.recovery_set_id = crate::RecoverySetId::from_bytes([9; 16]);

    // An index whose full-file digests disagree with its slice digests.
    let mut inconsistent = made.set.clone();
    let mut index = clone_index(&inconsistent);
    for file in &mut index.index.files {
        file.full[0] ^= 1;
    }
    inconsistent.extension.index = Some(Arc::new(index));

    for (case, set) in [
        ("forged", &forged),
        ("renamed", &renamed),
        ("inconsistent", &inconsistent),
    ] {
        for files in [made.files.clone(), damaged(&made.files, 0, 2, slice)] {
            let result = verify_all(&made.set, &access(&files));
            for (id, data) in &files {
                let expected = path_slices(&result, id);
                let intact = expected.iter().all(|&valid| valid);
                for piece in [1, 65, 700_000] {
                    let verdict = stream(set, id, data, piece, true);
                    assert_eq!(verdict.valid_slices, expected, "{case} piece {piece}");
                    assert_eq!(verdict.full_matches, intact, "{case} piece {piece}");
                    assert_eq!(verdict.complete, intact, "{case} piece {piece}");
                }
            }
        }
    }
}

/// A copy of the set's loaded index that a test may change.
fn clone_index(set: &Par2FileSet) -> Blake3Index {
    set.extension.index.as_deref().unwrap().clone()
}

/// A set holding one file of eight slices whose index digest for slice
/// `wrong` is replaced, with the full-file digest made to match, so only
/// that slice's digest is wrong.
fn wrong_digest(slice: usize, wrong: usize) -> (Made, Par2FileSet) {
    let made = make(slice, true, vec![("data.bin", bytes(8 * slice - 5, 3))]);
    let mut set = made.set.clone();
    let mut index = clone_index(&set);
    index.index.slices[wrong] = [7; 32];
    let length = made.files[0].1.len() as u64;
    index.index.files[0].full = full_digest(length, slice as u64, &index.index.slices);
    set.extension.index = Some(Arc::new(index));
    (made, set)
}

/// When the standard checksums accept a slice the index rejected, the path
/// verification refuses the index; the stream then judges that slice and
/// every later one by the standard checksums, and gives their verdicts.
#[test]
fn an_index_the_standard_checksums_contradict_is_dropped_mid_stream() {
    let slice = 4096;
    for wrong in [0, 3, 7] {
        let (made, set) = wrong_digest(slice, wrong);
        let refused = path_verify(&made, &set, &made.files);
        assert!(
            matches!(refused, Err(Par2Error::Blake3IndexDisagreement { .. })),
            "{refused:?}"
        );
        let other = if wrong == 0 { 5 } else { 1 };
        for files in [made.files.clone(), damaged(&made.files, 0, other, slice)] {
            let (id, data) = &files[0];
            let expected = path_slices(&verify_all(&set, &access(&files)), id);
            let intact = expected.iter().all(|&valid| valid);
            for piece in [1, 65, 4095, 4096, 4097, 700_000] {
                let verdict = stream(&set, id, data, piece, false);
                assert_eq!(
                    verdict.valid_slices, expected,
                    "wrong {wrong} piece {piece}"
                );
                assert_eq!(verdict.full_matches, intact, "wrong {wrong} piece {piece}");
                assert_eq!(
                    verdict.prefix_matches,
                    prefix_intact(&set, id, data),
                    "wrong {wrong} piece {piece}"
                );
            }
        }
    }
}

/// Once four damaged slices are confirmed, a slice the index rejects is
/// damaged without a cross-check, as in the path verification.
#[test]
fn confirmed_damage_ends_the_cross_checks_as_the_path_verification_does() {
    let slice = 4096;
    let (made, set) = wrong_digest(slice, 6);
    let mut files = made.files.clone();
    for damaged_slice in 0..5 {
        files[0].1[damaged_slice * slice + 9] ^= 0x20;
    }
    let (id, data) = &files[0];
    let expected = path_slices(&path_verify(&made, &set, &files).unwrap(), id);
    assert_eq!(
        expected,
        vec![false, false, false, false, false, true, false, true]
    );
    for piece in [1, 65, 4096, 700_000] {
        assert_eq!(
            stream(&set, id, data, piece, false).valid_slices,
            expected,
            "piece {piece}"
        );
    }
}

/// Sets a carry budget for the stream on this thread, and restores the
/// worker's share when dropped.
struct CarryBudget;

impl CarryBudget {
    fn set(limit: usize) -> Self {
        super::loaded::TEST_CARRY.with(|cell| cell.set((Some(limit), 0)));
        Self
    }

    /// Cross-checks made from running checksums since `set`.
    fn from_checksums() -> usize {
        super::loaded::TEST_CARRY.with(|cell| cell.get().1)
    }
}

impl Drop for CarryBudget {
    fn drop(&mut self) {
        super::loaded::TEST_CARRY.with(|cell| cell.set((None, 0)));
    }
}

/// A slice whose earlier bytes outgrew the carry budget is cross-checked
/// from its running CRC32 and MD5, with the verdicts the in-memory carry
/// gives for the same bytes and pieces.
#[test]
fn a_cross_check_past_the_carry_budget_gives_the_in_memory_verdicts() {
    let slice = 4096;
    for wrong in [0, 3, 7] {
        let (made, set) = wrong_digest(slice, wrong);
        let other = if wrong == 0 { 5 } else { 1 };
        for files in [made.files.clone(), damaged(&made.files, 0, other, slice)] {
            let (id, data) = &files[0];
            for piece in [1, 65, 1000, 4095] {
                let in_memory = stream(&set, id, data, piece, false);
                let budget = CarryBudget::set(100);
                let bounded = stream(&set, id, data, piece, false);
                assert!(
                    CarryBudget::from_checksums() > 0,
                    "wrong {wrong} piece {piece}: no cross-check ran from checksums"
                );
                drop(budget);
                assert_eq!(bounded, in_memory, "wrong {wrong} piece {piece}");
            }
        }
    }
    let (made, set) = wrong_digest(slice, 6);
    let mut files = made.files.clone();
    for damaged_slice in 0..5 {
        files[0].1[damaged_slice * slice + 9] ^= 0x20;
    }
    let (id, data) = &files[0];
    for piece in [1, 65, 1000] {
        let in_memory = stream(&set, id, data, piece, false);
        let _budget = CarryBudget::set(100);
        assert_eq!(
            stream(&set, id, data, piece, false),
            in_memory,
            "piece {piece}"
        );
    }
}

/// A first-16-KiB digest the index got wrong is replaced by the File
/// Description's 16 KiB MD5.
#[test]
fn a_wrong_prefix_digest_is_replaced_by_the_standard_one() {
    let slice = 4096;
    let made = make(slice, true, three_files(slice));
    let mut set = made.set.clone();
    let mut index = clone_index(&set);
    for file in &mut index.index.files {
        file.prefix[0] ^= 1;
    }
    set.extension.index = Some(Arc::new(index));
    for files in [made.files.clone(), damaged(&made.files, 0, 1, slice)] {
        for (id, data) in &files {
            for piece in [1, 65, 700_000] {
                let verdict = stream(&set, id, data, piece, false);
                assert_eq!(verdict.prefix_matches, prefix_intact(&set, id, data));
            }
        }
    }
}

/// Recovery payloads and their packet hashes, by exponent.
fn recovery_blocks(paths: &[PathBuf]) -> Vec<(u32, [u8; 16], Vec<u8>)> {
    packet_bytes(paths)
        .into_iter()
        .filter(|packet| packet[48..64] == *TYPE_RECOVERY)
        .map(|packet| {
            let exponent = u32::from_le_bytes(packet[HEADER..HEADER + 4].try_into().unwrap());
            let hash = packet[16..32].try_into().unwrap();
            (exponent, hash, packet[HEADER + 4..].to_vec())
        })
        .collect()
}

/// The recovery-block check accepts each intact payload, in any piece size,
/// and rejects a damaged, short or long one and a wrong packet hash, with
/// and without an index.
#[test]
fn recovery_block_check_judges_payloads_with_and_without_an_index() {
    for blake3 in [true, false] {
        let made = make(4096, blake3, three_files(4096));
        let blocks = recovery_blocks(&made.paths);
        assert_eq!(blocks.len(), 3);
        let check = |exponent, hash, payload: &[u8], piece| {
            let mut check = RecoveryBlockCheck::new(&made.set, exponent, hash);
            for chunk in payload.chunks(piece) {
                check.update(chunk);
            }
            assert_eq!(check.bytes_fed(), payload.len() as u64);
            check.matches()
        };
        for (exponent, hash, payload) in &blocks {
            for piece in [1, 63, 4096, 700_000] {
                assert!(
                    check(*exponent, *hash, payload, piece),
                    "{blake3} {exponent}"
                );
            }
            let mut flipped = payload.clone();
            flipped[payload.len() / 2] ^= 1;
            assert!(!check(*exponent, *hash, &flipped, 65));
            assert!(!check(*exponent, *hash, &payload[1..], 65));
            let mut long = payload.clone();
            long.push(0);
            assert!(!check(*exponent, *hash, &long, 65));
            let mut wrong = *hash;
            wrong[0] ^= 1;
            assert!(!check(*exponent, wrong, payload, 65));
            assert!(!check(exponent + 1000, *hash, payload, 65));
        }
    }
}
