//! The positional check against [`Blake3FileCheck`], over sets made by the
//! crate's creator, with bytes fed in shuffled order and at unaligned
//! boundaries.

use std::fs;

use crate::{BlockSizing, FileId, Par2Creator, Par2CreatorOptions, RecoveryAmount};

use super::*;

fn seeded(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|value| (value ^ seed).wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect()
}

/// A small deterministic generator for cuts and orders.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

struct Made {
    index: Blake3Index,
    files: Vec<(FileId, Vec<u8>)>,
    _directory: tempfile::TempDir,
}

/// An index over `files`, made by the crate's creator and loaded through
/// the builder.
fn make(slice: u64, files: Vec<(&str, Vec<u8>)>) -> Made {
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
    options.block_sizing = BlockSizing::Bytes(slice);
    options.recovery_amount = RecoveryAmount::Count(2);
    let creator = Par2Creator::new(options);
    let (outcome, pin) = creator.create_blake3(&creator.plan().unwrap()).unwrap();
    let set = Par2FileSet::from_paths(&outcome.output_paths).unwrap();
    let mut builder = Blake3IndexBuilder::pinned(set.recovery_set_id, pin);
    for path in &outcome.output_paths {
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
    let files = files
        .into_iter()
        .filter_map(|(name, data)| {
            let desc = set.files.values().find(|desc| desc.filename == name)?;
            Some((desc.file_id, data))
        })
        .collect();
    Made {
        index,
        files,
        _directory: directory,
    }
}

/// `len` bytes cut into pieces: single bytes, pieces of a few bytes, pieces
/// around a chunk, whole slices at slice boundaries and pieces longer than a
/// slice, then shuffled.
fn shuffled_pieces(len: usize, slice: usize, rng: &mut Lcg) -> Vec<(usize, usize)> {
    let mut pieces = Vec::new();
    let mut at = 0;
    while at < len {
        let size = match rng.below(7) {
            6 if at % slice == 0 => slice,
            0 => 1,
            1 => 1 + rng.below(7),
            2 => 1000 + rng.below(100),
            3 => 1 + rng.below(slice),
            4 => slice + rng.below(slice),
            _ => 1 + rng.below(3 * 1024),
        };
        let end = (at + size).min(len);
        pieces.push((at, end));
        at = end;
    }
    for i in (1..pieces.len()).rev() {
        pieces.swap(i, rng.below(i + 1));
    }
    pieces
}

/// The verdicts [`Blake3FileCheck`] gives `data` fed in order.
fn in_order(index: &Blake3Index, id: &FileId, data: &[u8]) -> (Vec<bool>, bool) {
    let mut check = index.file_check(id).unwrap();
    check.update(data);
    let verdict = check.finish();
    (verdict.valid_slices, verdict.full_matches)
}

/// Feed `data` in shuffled unaligned pieces, hashing each on another thread
/// through the layout and accepting it here. Every slice is ruled the
/// moment its last byte arrives.
fn positional(
    index: &Blake3Index,
    id: &FileId,
    data: &[u8],
    seed: u64,
    memory_limit: usize,
) -> Blake3PositionalVerdict {
    let mut check = index.positional_check(id, memory_limit).unwrap();
    let layout = check.layout();
    let slice = layout.slice_size() as usize;
    let mut rng = Lcg(seed);
    let pieces = shuffled_pieces(data.len(), slice, &mut rng);
    let mut ruled = Vec::new();
    let mut missing: Vec<usize> = (0..layout.slice_count())
        .map(|number| (data.len() - number * slice).min(slice))
        .collect();
    for (start, end) in pieces {
        let fed = std::thread::scope(|scope| {
            scope
                .spawn(|| layout.hash(start as u64, &data[start..end]))
                .join()
                .unwrap()
        });
        check.accept(fed);
        let mut at = start;
        while at < end {
            let number = at / slice;
            let part = ((number + 1) * slice).min(end) - at;
            missing[number] -= part;
            at += part;
            if missing[number] == 0 && memory_limit == usize::MAX {
                assert!(check.verdict(number).is_some(), "slice {number}");
            }
        }
        check.take_ruled(&mut ruled);
    }
    if memory_limit == usize::MAX {
        assert_eq!(check.held_bytes(), 0);
    }
    let verdict = check.finish();
    let mut from_ruled = vec![None; verdict.slices.len()];
    for (number, valid) in ruled {
        assert!(from_ruled[number].is_none(), "slice {number} ruled twice");
        from_ruled[number] = Some(valid);
    }
    assert_eq!(from_ruled, verdict.slices);
    verdict
}

/// Files with a short last slice, exactly whole slices, one slice and a
/// part of one, for a slice size in the tree layout and one outside it.
fn sets() -> Vec<(u64, Made)> {
    [4096u64, 3000, 64 * 1024]
        .into_iter()
        .map(|slice| {
            let s = slice as usize;
            let made = make(
                slice,
                vec![
                    ("tail.bin", seeded(5 * s + 1234, 7)),
                    ("whole.bin", seeded(3 * s, 11)),
                    ("one.bin", seeded(s, 13)),
                    ("part.bin", seeded(s / 3 + 5, 17)),
                    ("byte.bin", seeded(1, 19)),
                ],
            );
            (slice, made)
        })
        .collect()
}

#[test]
fn positional_check_matches_the_in_order_check() {
    for (slice, made) in sets() {
        assert_eq!(made.files.len(), 5);
        for (id, clean) in &made.files {
            let layout = made.index.file_layout(id).unwrap();
            assert_eq!(layout.length(), clean.len() as u64);
            assert_eq!(layout.slice_size(), slice);
            for seed in 0..4 {
                let (slices, full) = in_order(&made.index, id, clean);
                assert!(slices.iter().all(|&valid| valid));
                let verdict = positional(&made.index, id, clean, seed, usize::MAX);
                assert_eq!(
                    verdict.slices,
                    slices.iter().map(|&v| Some(v)).collect::<Vec<_>>(),
                    "slice {slice} seed {seed}"
                );
                assert_eq!(verdict.full_matches, Some(full));
                assert!(!verdict.overran);
            }
        }
    }
}

/// Whole slices fed at their boundaries, in reverse, are ruled as the
/// in-order check rules them, and nothing is held between pieces.
#[test]
fn whole_slices_are_ruled_with_nothing_held() {
    for (slice, made) in sets() {
        let s = slice as usize;
        for (id, clean) in &made.files {
            let mut damaged = clean.clone();
            damaged[clean.len() / 2] ^= 0x10;
            for data in [clean, &damaged] {
                let (slices, full) = in_order(&made.index, id, data);
                let mut check = made.index.positional_check(id, usize::MAX).unwrap();
                for start in (0..data.len()).step_by(s).rev() {
                    let end = (start + s).min(data.len());
                    check.feed(start as u64, &data[start..end]);
                    assert_eq!(check.held_bytes(), 0, "slice {slice} at {start}");
                    assert_eq!(check.verdict(start / s), Some(slices[start / s]));
                }
                let verdict = check.finish();
                assert_eq!(
                    verdict.slices,
                    slices.iter().map(|&v| Some(v)).collect::<Vec<_>>(),
                    "slice {slice}"
                );
                assert_eq!(verdict.full_matches, Some(full));
            }
        }
    }
}

#[test]
fn a_flipped_byte_fails_exactly_its_slice() {
    for (slice, made) in sets() {
        let s = slice as usize;
        let (id, clean) = &made.files[0];
        for damaged in 0..clean.len().div_ceil(s) {
            for within in [0, 1023, 1024, s / 2] {
                let mut data = clean.clone();
                let at = (damaged * s + within).min(data.len() - 1);
                data[at] ^= 0x40;
                let (slices, full) = in_order(&made.index, id, &data);
                assert_eq!(slices.iter().filter(|valid| !**valid).count(), 1);
                assert!(!full);
                let verdict = positional(&made.index, id, &data, damaged as u64, usize::MAX);
                assert_eq!(
                    verdict.slices,
                    slices.iter().map(|&v| Some(v)).collect::<Vec<_>>(),
                    "slice {slice} byte {at}"
                );
                assert_eq!(verdict.full_matches, Some(false));
            }
        }
    }
}

#[test]
fn an_overlap_leaves_its_slices_unruled() {
    for (slice, made) in sets() {
        let s = slice as usize;
        let (id, data) = &made.files[0];
        // A byte fed twice before its slice is done.
        let mut check = made.index.positional_check(id, usize::MAX).unwrap();
        check.feed(s as u64 + 10, &data[s + 10..s + 20]);
        check.feed(s as u64 + 15, &data[s + 15..s + 16]);
        check.feed(0, data);
        let verdict = check.finish();
        assert_eq!(verdict.slices[1], None, "slice {slice}");
        assert!(
            verdict
                .slices
                .iter()
                .enumerate()
                .all(|(n, v)| n == 1 || *v == Some(true))
        );
        assert_eq!(verdict.full_matches, None);
        // A piece straddling two ruled slices, fed again, unrules both.
        let mut check = made.index.positional_check(id, usize::MAX).unwrap();
        check.feed(0, data);
        assert_eq!(check.verdict(2), Some(true));
        check.feed(2 * s as u64 + s as u64 - 3, &data[3 * s - 3..3 * s + 3]);
        assert_eq!(check.verdict(2), None);
        assert_eq!(check.verdict(3), None);
        assert_eq!(check.held_bytes(), 0);
        let verdict = check.finish();
        assert_eq!(verdict.slices.iter().filter(|v| v.is_none()).count(), 2);
        // Bytes past the end are an overrun, not hashed.
        let mut check = made.index.positional_check(id, usize::MAX).unwrap();
        check.feed(0, data);
        check.feed(data.len() as u64, &[1, 2, 3]);
        let verdict = check.finish();
        assert!(verdict.overran);
        assert!(verdict.slices.iter().all(|v| *v == Some(true)));
        assert_eq!(verdict.full_matches, Some(false));
    }
}

#[test]
fn a_tiny_memory_limit_gives_up_slices_and_rules_the_rest() {
    for (slice, made) in sets() {
        let s = slice as usize;
        let (id, data) = &made.files[0];
        let (slices, _) = in_order(&made.index, id, data);
        for limit in [0, 1, 4 * 1024] {
            for seed in 0..3 {
                let verdict = positional(&made.index, id, data, seed, limit);
                for (number, got) in verdict.slices.iter().enumerate() {
                    if let Some(valid) = got {
                        assert_eq!(*valid, slices[number], "slice {slice} limit {limit}");
                    }
                }
                if verdict.slices.iter().any(Option::is_none) {
                    assert_eq!(verdict.full_matches, None);
                }
            }
        }
        // Fed in order with a limit of nothing, every slice still rules:
        // nothing is held between pieces that follow on.
        let mut check = made.index.positional_check(id, 0).unwrap();
        for (number, bytes) in data.chunks(s).enumerate() {
            check.feed((number * s) as u64, bytes);
        }
        let verdict = check.finish();
        assert_eq!(verdict.full_matches, Some(true), "slice {slice}");
    }
}

#[test]
fn bytes_hashed_for_another_layout_are_given_up() {
    let made = make(
        4096,
        vec![("a.bin", seeded(9000, 1)), ("b.bin", seeded(20_000, 2))],
    );
    let (a, a_data) = &made.files[0];
    let (b, _) = &made.files[1];
    let other = made.index.file_layout(b).unwrap();
    let mut check = made.index.positional_check(a, usize::MAX).unwrap();
    check.accept(other.hash(0, &a_data[..100]));
    check.feed(100, &a_data[100..]);
    let verdict = check.finish();
    assert_eq!(verdict.slices, vec![None, Some(true), Some(true)]);
}

#[test]
fn a_file_outside_the_index_has_no_check() {
    let made = make(4096, vec![("a.bin", seeded(9000, 1))]);
    let id = FileId::from_bytes([0xaa; 16]);
    assert!(made.index.file_layout(&id).is_none());
    assert!(made.index.positional_check(&id, usize::MAX).is_none());
}

/// Bytes fed with nothing in them change nothing.
#[test]
fn empty_pieces_change_nothing() {
    let made = make(4096, vec![("a.bin", seeded(9000, 1))]);
    let layout = made.index.file_layout(&made.files[0].0).unwrap();
    let empty = layout.hash(3, &[]);
    assert_eq!(empty.held_bytes(), 0);
    let mut check = made
        .index
        .positional_check(&made.files[0].0, usize::MAX)
        .unwrap();
    check.accept(empty);
    check.feed(0, &[]);
    assert_eq!(check.held_bytes(), 0);
    let verdict = check.finish();
    assert_eq!(verdict.slices, vec![None; 3]);
    assert_eq!(verdict.full_matches, None);
    assert!(!verdict.overran);
}

/// An empty file has no slices, and matches with no bytes fed. A set made
/// by the creator holds no empty file, so the check is made from the
/// digests the index would carry for one.
#[test]
fn an_empty_file_matches_with_no_bytes() {
    for slice in [4096, 3000] {
        let full = full_digest(0, slice, &[]);
        let check = Blake3PositionalCheck::for_digests(0, slice, Vec::new(), full, usize::MAX);
        assert_eq!(check.layout().slice_count(), 0);
        let verdict = check.finish();
        assert!(verdict.slices.is_empty());
        assert_eq!(verdict.full_matches, Some(true));
        let mut check = Blake3PositionalCheck::for_digests(0, slice, Vec::new(), full, usize::MAX);
        check.feed(0, &[1]);
        let verdict = check.finish();
        assert!(verdict.overran);
        assert_eq!(verdict.full_matches, Some(false));
    }
}

#[test]
fn the_check_moves_between_threads() {
    fn send<T: Send>() {}
    fn shared<T: Send + Sync + Copy>() {}
    send::<Blake3PositionalCheck>();
    send::<Blake3Fed>();
    shared::<Blake3FileLayout>();
}
