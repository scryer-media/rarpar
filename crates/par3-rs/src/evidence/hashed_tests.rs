//! Bytes hashed apart and accepted against the same bytes fed, over sets with
//! whole blocks, described tails, inline tails, unprotected runs and blocks
//! with no fingerprint, in shuffled order and at unaligned boundaries.

use super::*;
use crate::evidence::FileEvidence;
use crate::hash::{TAIL_HASH_LEN, rolling_hash};
use crate::packet::{
    BlockChecksum, ChunkDescription, ChunkTail, ExternalDataPacket, FilePacket, GaloisField,
    InputSetId, Packet, PacketBody, RootPacket, StartPacket,
};
use crate::runtime::{ExecutionOptions, MemoryBudget};
use crate::set::Par3Set;
use crate::source::{SourceId, SourceSnapshot};

const ID: InputSetId = InputSetId([3; 8]);

fn seeded(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|value| (value ^ seed).wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect()
}

struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % bound as u64) as usize
    }
}

/// One protected chunk of `blocks` whole blocks from `first_block` and a
/// tail of `tail` bytes, or an unprotected run.
enum Chunk {
    Protected { blocks: u64, tail: usize },
    Unprotected(u64),
}

/// A one-file set over `chunks`, its bytes, and its layout. Blocks listed in
/// `unchecked` get no checksum.
fn make_layout(
    block: u64,
    chunks: &[Chunk],
    unchecked: &[u64],
    seed: u32,
) -> (Arc<BlockLayout>, Vec<u8>) {
    let mut data = Vec::new();
    let mut protected = Vec::new();
    let mut descriptions = Vec::new();
    let mut next_block = 0;
    let mut checksums = BTreeMap::new();
    for (number, chunk) in chunks.iter().enumerate() {
        match *chunk {
            Chunk::Protected { blocks, tail } => {
                let len = (blocks * block) as usize + tail;
                let bytes = seeded(len, seed + number as u32);
                for step in 0..blocks {
                    let at = (step * block) as usize;
                    let piece = &bytes[at..at + block as usize];
                    checksums.insert(
                        next_block + step,
                        BlockChecksum {
                            rolling_hash: rolling_hash(piece),
                            fingerprint: crate::fingerprint(piece),
                        },
                    );
                }
                let tail_bytes = &bytes[(blocks * block) as usize..];
                let tail_desc = if tail == 0 {
                    ChunkTail::None
                } else if tail < TAIL_HASH_LEN {
                    ChunkTail::Inline(tail_bytes.to_vec())
                } else {
                    ChunkTail::Described {
                        rolling_hash: rolling_hash(&tail_bytes[..TAIL_HASH_LEN]),
                        fingerprint: crate::fingerprint(tail_bytes),
                        block_index: next_block + blocks,
                        offset: 0,
                    }
                };
                descriptions.push(ChunkDescription::Protected {
                    length: len as u64,
                    first_block_index: (blocks > 0).then_some(next_block),
                    tail: tail_desc,
                });
                next_block += blocks + u64::from(tail >= TAIL_HASH_LEN);
                protected.extend_from_slice(&bytes);
                data.extend_from_slice(&bytes);
            }
            Chunk::Unprotected(len) => {
                descriptions.push(ChunkDescription::Unprotected { length: len });
                data.extend_from_slice(&seeded(len as usize, seed + 1000 + number as u32));
            }
        }
    }
    for block in unchecked {
        checksums.remove(block);
    }
    let file = Packet::new(
        ID,
        PacketBody::File(FilePacket {
            name: "a.bin".to_owned(),
            quick_rolling_hash: crate::hash::quick_rolling_hash(&data),
            fingerprint: crate::fingerprint(&protected),
            option_hashes: Vec::new(),
            chunks: descriptions,
        }),
    );
    let mut packets = vec![
        Packet::new(
            ID,
            PacketBody::Start(StartPacket {
                parent_input_set_id: InputSetId::ZERO,
                parent_root_hash: [0; 16],
                block_size: block,
                galois_field: GaloisField {
                    size: 1,
                    generator: 0x1d,
                },
                legacy_random: None,
            }),
        ),
        Packet::new(
            ID,
            PacketBody::Root(RootPacket {
                lowest_unused_block_index: next_block,
                attributes: 0,
                option_hashes: Vec::new(),
                children: vec![file.hash()],
            }),
        ),
        file,
    ];
    // One External Data packet per contiguous run of checksummed blocks.
    let mut run: Vec<(u64, BlockChecksum)> = Vec::new();
    let mut flush = |run: &mut Vec<(u64, BlockChecksum)>| {
        if let Some(&(first, _)) = run.first() {
            packets.push(Packet::new(
                ID,
                PacketBody::ExternalData(ExternalDataPacket {
                    first_block_index: first,
                    checksums: run.drain(..).map(|(_, checksum)| checksum).collect(),
                }),
            ));
        }
    };
    for (index, checksum) in checksums {
        if run.last().is_some_and(|&(last, _)| last + 1 != index) {
            flush(&mut run);
        }
        run.push((index, checksum));
    }
    flush(&mut run);
    let set = Par3Set::from_packets_for(packets, ID).expect("the set builds");
    let layout = BlockLayout::new(&set, &ExecutionOptions::default()).expect("a layout");
    (Arc::new(layout), data)
}

fn layouts() -> Vec<(&'static str, Arc<BlockLayout>, Vec<u8>)> {
    use Chunk::{Protected, Unprotected};
    let cases: Vec<(&str, u64, Vec<Chunk>)> = vec![
        ("whole blocks", 4096, vec![Protected { blocks: 6, tail: 0 }]),
        (
            "described tail",
            4096,
            vec![Protected {
                blocks: 3,
                tail: 3000,
            }],
        ),
        (
            "inline tail",
            2048,
            vec![Protected {
                blocks: 4,
                tail: 17,
            }],
        ),
        (
            "unprotected runs",
            1024,
            vec![
                Protected {
                    blocks: 3,
                    tail: 700,
                },
                Unprotected(333),
                Protected { blocks: 2, tail: 9 },
                Unprotected(5000),
                Protected { blocks: 1, tail: 0 },
            ],
        ),
        (
            "small blocks",
            64,
            vec![Protected {
                blocks: 40,
                tail: 50,
            }],
        ),
        ("one block", 8192, vec![Protected { blocks: 1, tail: 0 }]),
    ];
    cases
        .into_iter()
        .enumerate()
        .map(|(seed, (name, block, chunks))| {
            let (layout, data) = make_layout(block, &chunks, &[], seed as u32 * 10);
            (name, layout, data)
        })
        .collect()
}

/// `len` bytes cut into pieces of single bytes, a few bytes, whole blocks at
/// block boundaries and runs over several blocks, then shuffled.
fn shuffled(len: usize, block: usize, rng: &mut Lcg) -> Vec<(usize, usize)> {
    let mut pieces = Vec::new();
    let mut at = 0;
    while at < len {
        let size = match rng.below(6) {
            0 => 1,
            1 => 1 + rng.below(9),
            2 if at % block == 0 => block,
            3 => 1 + rng.below(2 * block),
            4 => 1000 + rng.below(100),
            _ => 1 + rng.below(3 * block + 5000),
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

fn verifier(layout: &Arc<BlockLayout>, len: usize, options: ExecutionOptions) -> StreamingVerifier {
    let snapshot = SourceSnapshot {
        len: len as u64,
        generation: 1,
    };
    StreamingVerifier::new(Arc::clone(layout), 0, SourceId(1), snapshot, options).unwrap()
}

/// Whether extent `index` has anything to be checked against.
fn checked(layout: &BlockLayout, index: usize) -> bool {
    !matches!(expected(&layout.files[0].extents, index), Expected::Nothing)
}

/// The verdicts of `data` through `feed` and through `accept`, both in the
/// order `pieces` gives, with each hash made on another thread.
fn both_ways(
    layout: &Arc<BlockLayout>,
    data: &[u8],
    pieces: &[(usize, usize)],
    options: ExecutionOptions,
) -> (FileEvidence, FileEvidence, u64) {
    let mut fed = verifier(layout, data.len(), ExecutionOptions::default());
    for &(start, end) in pieces {
        fed.feed(start as u64, &data[start..end]).unwrap();
    }
    let mut accepted = verifier(layout, data.len(), options);
    let hashing = accepted.hashing();
    for &(start, end) in pieces {
        let hashed = std::thread::scope(|scope| {
            scope
                .spawn(|| hashing.hash(start as u64, &data[start..end]))
                .join()
                .unwrap()
        });
        accepted.accept(hashed).unwrap();
    }
    let dropped = accepted.dropped_frontiers();
    (fed.finish(), accepted.finish(), dropped)
}

#[test]
fn accept_rules_every_extent_as_feed_does() {
    for (name, layout, data) in layouts() {
        let extents = layout.files[0].extents.len();
        for seed in 0..6 {
            let mut rng = Lcg(seed);
            let pieces = shuffled(data.len(), layout.block_size as usize, &mut rng);
            let (fed, accepted, dropped) =
                both_ways(&layout, &data, &pieces, ExecutionOptions::default());
            assert_eq!(dropped, 0, "{name}");
            for index in 0..extents {
                let got = accepted.verdicts().get(index).unwrap();
                if checked(&layout, index) {
                    assert_eq!(
                        got,
                        fed.verdicts().get(index).unwrap(),
                        "{name} extent {index}"
                    );
                    assert_eq!(got, ExtentVerdict::Intact, "{name} extent {index}");
                } else if layout.files[0].extents.is_unprotected(index) {
                    assert_eq!(got, ExtentVerdict::Unprotected);
                }
            }
            assert_eq!(accepted.whole_matches(), None, "{name}");
        }
        // Fed in order through accept, the whole file is still not claimed.
        let pieces: Vec<_> = (0..data.len())
            .step_by(1500)
            .map(|at| (at, (at + 1500).min(data.len())))
            .collect();
        let (fed, accepted, _) = both_ways(&layout, &data, &pieces, ExecutionOptions::default());
        assert_eq!(fed.whole_matches(), Some(true), "{name}");
        assert_eq!(accepted.whole_matches(), None, "{name}");
    }
}

#[test]
fn a_flipped_byte_damages_exactly_its_extent() {
    for (name, layout, clean) in layouts() {
        let extents = &layout.files[0].extents;
        for target in 0..extents.len() {
            if !checked(&layout, target) {
                continue;
            }
            let range = extents.range(target).unwrap();
            let mut data = clean.clone();
            data[(range.start + (range.end - range.start) / 2) as usize] ^= 0x20;
            let mut rng = Lcg(target as u64);
            let pieces = shuffled(data.len(), layout.block_size as usize, &mut rng);
            let (fed, accepted, _) =
                both_ways(&layout, &data, &pieces, ExecutionOptions::default());
            for index in 0..extents.len() {
                if !checked(&layout, index) {
                    continue;
                }
                let got = accepted.verdicts().get(index).unwrap();
                assert_eq!(got, fed.verdicts().get(index).unwrap(), "{name} {index}");
                let want = if index == target {
                    ExtentVerdict::Damaged
                } else {
                    ExtentVerdict::Intact
                };
                assert_eq!(got, want, "{name} target {target} extent {index}");
            }
        }
    }
}

#[test]
fn a_tiny_budget_drops_open_extents_and_rules_the_rest() {
    let mut total_dropped = 0;
    let mut ruled = 0;
    for (name, layout, data) in layouts() {
        let extents = layout.files[0].extents.len();
        let evidence = crate::evidence::evidence_bytes(extents).unwrap();
        for room in [0, 4096 + 64, 4096 + 2048, 3 * 4096] {
            for seed in 0..3 {
                let options = ExecutionOptions {
                    memory: MemoryBudget::new(evidence + room),
                    ..ExecutionOptions::default()
                };
                let mut rng = Lcg(seed);
                let pieces = shuffled(data.len(), layout.block_size as usize, &mut rng);
                let (fed, accepted, dropped) = both_ways(&layout, &data, &pieces, options);
                total_dropped += dropped;
                ruled += accepted
                    .verdicts()
                    .iter()
                    .filter(|&v| v == ExtentVerdict::Intact)
                    .count();
                for index in 0..extents {
                    let got = accepted.verdicts().get(index).unwrap();
                    if got != ExtentVerdict::Unknown {
                        assert_eq!(got, fed.verdicts().get(index).unwrap(), "{name} {index}");
                    }
                }
            }
        }
    }
    assert!(total_dropped > 0);
    assert!(ruled > 0);
}

#[test]
fn overlapping_parts_drop_the_extent() {
    let (layout, data) = make_layout(4096, &[Chunk::Protected { blocks: 3, tail: 0 }], &[], 5);
    let mut accepted = verifier(&layout, data.len(), ExecutionOptions::default());
    let hashing = accepted.hashing();
    accepted
        .accept(hashing.hash(4100, &data[4100..4200]))
        .unwrap();
    accepted
        .accept(hashing.hash(4150, &data[4150..4300]))
        .unwrap();
    assert_eq!(accepted.dropped_frontiers(), 1);
    accepted.accept(hashing.hash(0, &data)).unwrap();
    // Bytes covering an extent whole rule it whatever was dropped.
    let evidence = accepted.finish();
    assert!(
        evidence
            .verdicts()
            .iter()
            .all(|v| v == ExtentVerdict::Intact)
    );

    let mut accepted = verifier(&layout, data.len(), ExecutionOptions::default());
    accepted
        .accept(hashing.hash(4100, &data[4100..4200]))
        .unwrap();
    accepted
        .accept(hashing.hash(4150, &data[4150..4300]))
        .unwrap();
    accepted
        .accept(hashing.hash(4096, &data[4096..4100]))
        .unwrap();
    accepted
        .accept(hashing.hash(4200, &data[4200..8192]))
        .unwrap();
    assert_eq!(
        accepted.finish().verdicts().get(1),
        Some(ExtentVerdict::Unknown)
    );
}

#[test]
fn an_extent_with_no_fingerprint_stays_unknown() {
    let (layout, data) = make_layout(1024, &[Chunk::Protected { blocks: 5, tail: 0 }], &[1, 3], 8);
    let pieces: Vec<_> = (0..data.len())
        .step_by(700)
        .map(|at| (at, (at + 700).min(data.len())))
        .collect();
    let (fed, accepted, _) = both_ways(&layout, &data, &pieces, ExecutionOptions::default());
    // Fed in order, the whole-file hash vouches for every extent.
    assert_eq!(fed.whole_matches(), Some(true));
    assert!(fed.verdicts().iter().all(|v| v == ExtentVerdict::Intact));
    assert_eq!(accepted.whole_matches(), None);
    let verdicts: Vec<_> = accepted.verdicts().iter().collect();
    assert_eq!(
        verdicts,
        [
            ExtentVerdict::Intact,
            ExtentVerdict::Unknown,
            ExtentVerdict::Intact,
            ExtentVerdict::Unknown,
            ExtentVerdict::Intact,
        ]
    );
}

#[test]
fn hashed_bytes_hold_no_copy_of_the_input() {
    let (layout, data) = make_layout(
        4096,
        &[Chunk::Protected {
            blocks: 1024,
            tail: 0,
        }],
        &[],
        4,
    );
    let hashing = ExtentHashing::new(Arc::clone(&layout), 0).unwrap();
    assert!(ExtentHashing::new(Arc::clone(&layout), 1).is_none());
    let hashed = hashing.hash(1000, &data[1000..data.len() - 1000]);
    assert!(hashed.held_bytes() < 16 * 1024, "{}", hashed.held_bytes());
    let mut accepted = verifier(&layout, data.len(), ExecutionOptions::default());
    accepted.accept(hashed).unwrap();
    accepted.accept(hashing.hash(0, &data[..1000])).unwrap();
    accepted
        .accept(hashing.hash((data.len() - 1000) as u64, &data[data.len() - 1000..]))
        .unwrap();
    assert!(
        accepted
            .finish()
            .verdicts()
            .iter()
            .all(|v| v == ExtentVerdict::Intact)
    );

    fn send<T: Send>() {}
    fn shared<T: Send + Sync + Clone>() {}
    send::<HashedExtents>();
    shared::<ExtentHashing>();
}

#[test]
fn bytes_past_the_source_are_refused() {
    let (layout, data) = make_layout(1024, &[Chunk::Protected { blocks: 2, tail: 0 }], &[], 2);
    let mut accepted = verifier(&layout, data.len() - 10, ExecutionOptions::default());
    let hashing = accepted.hashing();
    assert!(matches!(
        accepted.accept(hashing.hash(1000, &data[1000..])),
        Err(EngineError::InvalidState(_))
    ));
    assert!(matches!(
        accepted.accept(hashing.hash(u64::MAX, &[1])),
        Err(EngineError::InvalidState(_))
    ));
    let (other, _) = make_layout(1024, &[Chunk::Protected { blocks: 2, tail: 0 }], &[], 3);
    let foreign = ExtentHashing::new(other, 0).unwrap();
    assert!(matches!(
        accepted.accept(foreign.hash(0, &data[..10])),
        Err(EngineError::InvalidState(_))
    ));
}

/// The evidence and dropped count once `steps` have run on a fresh verifier.
fn after(
    layout: &Arc<BlockLayout>,
    len: usize,
    steps: impl FnOnce(&mut StreamingVerifier, &ExtentHashing),
) -> (FileEvidence, u64) {
    let mut accepted = verifier(layout, len, ExecutionOptions::default());
    let hashing = accepted.hashing();
    steps(&mut accepted, &hashing);
    let dropped = accepted.dropped_frontiers();
    (accepted.finish(), dropped)
}

#[test]
fn an_extent_covered_whole_again_takes_the_second_verdict() {
    let (layout, good) = make_layout(4096, &[Chunk::Protected { blocks: 3, tail: 0 }], &[], 7);
    let mut bad = good.clone();
    bad[5000] ^= 1;
    let block = 4096..8192;
    for (first, second, want) in [
        (&good, &bad, ExtentVerdict::Damaged),
        (&bad, &good, ExtentVerdict::Intact),
    ] {
        let (evidence, dropped) = after(&layout, good.len(), |verifier, hashing| {
            verifier
                .accept(hashing.hash(4096, &first[block.clone()]))
                .unwrap();
            verifier
                .accept(hashing.hash(4096, &second[block.clone()]))
                .unwrap();
        });
        assert_eq!(evidence.verdicts().get(1), Some(want));
        assert_eq!(dropped, 0);
        // A verdict `feed` gave is replaced the same way.
        let (evidence, _) = after(&layout, good.len(), |verifier, hashing| {
            verifier.feed(0, &first[..8192]).unwrap();
            verifier
                .accept(hashing.hash(4096, &second[block.clone()]))
                .unwrap();
        });
        assert_eq!(evidence.verdicts().get(1), Some(want));
    }
}

#[test]
fn a_part_over_a_ruled_extent_voids_it_until_tiled_again() {
    let (layout, good) = make_layout(4096, &[Chunk::Protected { blocks: 3, tail: 0 }], &[], 8);
    let mut bad = good.clone();
    bad[6000] ^= 1;
    for (ruled, tiled, want) in [
        (&good, &good, ExtentVerdict::Intact),
        (&good, &bad, ExtentVerdict::Damaged),
        (&bad, &good, ExtentVerdict::Intact),
    ] {
        let (evidence, dropped) = after(&layout, good.len(), |verifier, hashing| {
            verifier
                .accept(hashing.hash(4096, &ruled[4096..8192]))
                .unwrap();
            verifier
                .accept(hashing.hash(4100, &tiled[4100..4200]))
                .unwrap();
        });
        assert_eq!(evidence.verdicts().get(1), Some(ExtentVerdict::Unknown));
        assert_eq!(dropped, 1);
        let (evidence, dropped) = after(&layout, good.len(), |verifier, hashing| {
            verifier
                .accept(hashing.hash(4096, &ruled[4096..8192]))
                .unwrap();
            verifier
                .accept(hashing.hash(4100, &tiled[4100..4200]))
                .unwrap();
            verifier
                .accept(hashing.hash(4200, &tiled[4200..8192]))
                .unwrap();
            verifier
                .accept(hashing.hash(4096, &tiled[4096..4100]))
                .unwrap();
        });
        assert_eq!(evidence.verdicts().get(1), Some(want));
        assert_eq!(dropped, 1);
        // Its neighbours were never touched by the part.
        assert_eq!(evidence.verdicts().get(0), Some(ExtentVerdict::Unknown));
    }
}
