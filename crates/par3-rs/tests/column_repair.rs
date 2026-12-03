//! Column repair against reference sets, and sets this crate creates from
//! regenerated inputs: damage is made in memory on copies of the inputs, or
//! of a created set's carriers, the repair is handed to an in-memory writer,
//! and the result must equal the original bytes. Reference carriers are never
//! edited.
mod common;

use par3_rs::runtime::{EngineError, ExecutionOptions};
use par3_rs::session::{DamageMap, Par3RepairSession};
use par3_rs::source::{MemorySourceAccess, SourceId};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

/// Files bound to sources 1, 2, ... in layout order, with their original and
/// damaged contents.
struct Case {
    session: Par3RepairSession,
    names: Vec<String>,
    original: Vec<Vec<u8>>,
    damaged: Vec<Vec<u8>>,
}

impl Case {
    fn source(&self, name: &str) -> SourceId {
        SourceId(self.names.iter().position(|n| n == name).expect(name) as u64 + 1)
    }

    /// Plan and execute, apply every write to the damaged copies, and return
    /// the plan's need and the writes made.
    fn repair(
        &mut self,
        damage: &DamageMap,
    ) -> (
        par3_rs::session::ColumnRepairPlan,
        Vec<(SourceId, Range<u64>)>,
    ) {
        let plan = self.session.plan_column_repair(damage).expect("plan");
        let mut writes = Vec::new();
        let mut repaired = self.damaged.clone();
        self.session
            .execute_column_repair(&plan, &mut |source, offset, bytes| {
                let file = &mut repaired[source.0 as usize - 1];
                let end = offset as usize + bytes.len();
                if file.len() < end {
                    file.resize(end, 0);
                }
                file[offset as usize..end].copy_from_slice(bytes);
                writes.push((source, offset..end as u64));
                Ok(())
            })
            .expect("execute");
        for (index, name) in self.names.iter().enumerate() {
            let mut actual = repaired[index].clone();
            actual.truncate(self.original[index].len());
            assert!(actual == self.original[index], "{name} was not restored");
        }
        (plan, writes)
    }
}

/// Open a session over `carriers` and bind every file of the layout to its
/// bytes from `input`, damaged by `damage(name, bytes)`. A file `damage`
/// returns false for is missing.
fn open(
    carriers: &[Vec<u8>],
    input: impl Fn(&str) -> Vec<u8>,
    damage: impl Fn(&str, &mut Vec<u8>) -> bool,
) -> Case {
    let options = ExecutionOptions::default();
    let packets: Vec<_> = carriers
        .iter()
        .flat_map(|bytes| common::scanned_packets(bytes.clone(), &options))
        .collect();
    open_packets(packets, input, damage)
}

/// [`open`] over packets already scanned.
fn open_packets(
    packets: Vec<par3_rs::ingest::IngestedPacket>,
    input: impl Fn(&str) -> Vec<u8>,
    damage: impl Fn(&str, &mut Vec<u8>) -> bool,
) -> Case {
    open_packets_with(packets, ExecutionOptions::default(), input, damage)
}

/// [`open_packets`] under `options`.
fn open_packets_with(
    packets: Vec<par3_rs::ingest::IngestedPacket>,
    options: ExecutionOptions,
    input: impl Fn(&str) -> Vec<u8>,
    damage: impl Fn(&str, &mut Vec<u8>) -> bool,
) -> Case {
    let id = packets[0].input_set_id();
    let mut probe =
        Par3RepairSession::new(id, Arc::new(MemorySourceAccess::default()), options.clone())
            .unwrap();
    for packet in packets.iter().cloned() {
        probe.merge(packet).unwrap();
    }
    let layout = probe.layout().unwrap().expect("the set has its metadata");
    let names: Vec<String> = layout
        .files()
        .iter()
        .map(|file| file.path.clone())
        .collect();
    let mut access = MemorySourceAccess::default();
    let mut original = Vec::new();
    let mut damaged = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let bytes = input(name);
        let mut copy = bytes.clone();
        if damage(name, &mut copy) {
            access.insert(SourceId(index as u64 + 1), 1, copy.clone().into());
        } else {
            copy.clear();
        }
        original.push(bytes);
        damaged.push(copy);
    }
    let mut session = Par3RepairSession::new(id, Arc::new(access), options).unwrap();
    for (index, name) in names.iter().enumerate() {
        session.bind_file(name, SourceId(index as u64 + 1)).unwrap();
    }
    for packet in packets {
        session.merge(packet).unwrap();
    }
    Case {
        session,
        names,
        original,
        damaged,
    }
}

fn flip(bytes: &mut [u8], range: Range<usize>) {
    for byte in &mut bytes[range] {
        *byte ^= 0xa5;
    }
}

fn fft_input() -> Vec<u8> {
    (0..14000)
        .map(|i| ((i * 73 + i / 29) % 256) as u8)
        .collect()
}

fn advanced(names: &[&str]) -> Vec<Vec<u8>> {
    names
        .iter()
        .map(|name| common::advanced_fixture(name))
        .collect()
}

fn corpus(case: &str, names: &[&str]) -> Vec<Vec<u8>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(case);
    names
        .iter()
        .map(|name| std::fs::read(dir.join(name)).expect("corpus fixture"))
        .collect()
}

fn corpus_input(case: &str) -> impl Fn(&str) -> Vec<u8> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(case)
        .join("in");
    move |name| std::fs::read(dir.join(name)).expect("corpus input")
}

const FFT: &[&str] = &[
    "fft.par3",
    "fft.vol0+1.par3",
    "fft.vol1+2.par3",
    "fft.vol3+4.par3",
    "fft.vol7+1.par3",
];

#[test]
fn fft_gf8_repairs_three_damaged_blocks_from_two_recovery_blocks() {
    // Blocks 2, 5 and 9 are damaged, but never more than two at one column.
    // The set's index file and the two-block volume are all that is offered.
    let carriers = advanced(&["fft.par3", "fft.vol1+2.par3"]);
    let mut case = open(
        &carriers,
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 2 * 1024 + 100..2 * 1024 + 300);
            flip(bytes, 5 * 1024 + 200..5 * 1024 + 900);
            flip(bytes, 9 * 1024..9 * 1024 + 50);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage
        .add_range(input, 2 * 1024 + 100..2 * 1024 + 300)
        .add_range(input, 5 * 1024 + 200..5 * 1024 + 900)
        .add_range(input, 9 * 1024..9 * 1024 + 50);
    let need = case.session.column_repair_need(&damage).unwrap();
    assert_eq!(need.need(), 2);
    assert_eq!(need.cohort_needs[0].damaged_blocks, 3);
    assert!(need.is_ready());
    let (plan, writes) = case.repair(&damage);
    assert_eq!(plan.damaged_blocks(), 3);
    assert_eq!(plan.write_bytes(), 200 + 700 + 50);
    assert_eq!(writes.len(), 3, "one write per damaged range");
}

#[test]
fn fft_gf8_repairs_a_damaged_tail() {
    let mut case = open(
        &advanced(FFT),
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 13 * 1024 + 7..13 * 1024 + 600);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(input, 13 * 1024..14000);
    let (_, writes) = case.repair(&damage);
    assert_eq!(writes, vec![(input, 13 * 1024..14000)]);
}

#[test]
fn fft_gf16_repairs_odd_byte_damage_on_symbol_boundaries() {
    let carriers = advanced(&[
        "fft16.par3",
        "fft16.vol00+1.par3",
        "fft16.vol01+2.par3",
        "fft16.vol03+4.par3",
        "fft16.vol07+8.par3",
        "fft16.vol15+1.par3",
    ]);
    let mut case = open(
        &carriers,
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 7 * 64 + 33..7 * 64 + 34);
            flip(bytes, 100 * 64 + 1..100 * 64 + 62);
            flip(bytes, 13990..13999);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage
        .add_range(input, 7 * 64 + 33..7 * 64 + 34)
        .add_range(input, 100 * 64 + 1..100 * 64 + 62)
        .add_range(input, 13990..13999);
    let (plan, writes) = case.repair(&damage);
    assert_eq!(plan.damaged_blocks(), 3);
    // Only the named bytes are written, though whole symbols were rebuilt.
    let written: u64 = writes
        .iter()
        .map(|(_, range)| range.end - range.start)
        .sum();
    assert_eq!(written, 1 + 61 + 9);
}

#[test]
fn interleaved_fft_needs_recovery_per_cohort() {
    let carriers = advanced(&[
        "interleaved.par3",
        "interleaved.vol0+1.par3",
        "interleaved.vol1+2.par3",
    ]);
    // Blocks 0 and 3 share cohort 0 and overlap; block 1 is in cohort 1.
    let mut case = open(
        &carriers,
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 10..400);
            flip(bytes, 3 * 1024 + 300..3 * 1024 + 800);
            flip(bytes, 1024 + 5..1024 + 6);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage
        .add_range(input, 10..400)
        .add_range(input, 3 * 1024 + 300..3 * 1024 + 800)
        .add_range(input, 1024 + 5..1024 + 6);
    let need = case.session.column_repair_need(&damage).unwrap();
    assert_eq!(need.cohorts, 3);
    let per_cohort: Vec<(u64, u64, u64)> = need
        .cohort_needs
        .iter()
        .map(|cohort| (cohort.cohort, cohort.damaged_blocks, cohort.need))
        .collect();
    assert_eq!(per_cohort, vec![(0, 2, 2), (1, 1, 1)]);
    let (plan, _) = case.repair(&damage);
    assert_eq!(plan.windows(), 4);
}

#[test]
fn cauchy_gf8_repairs_full_blocks_and_packed_tails() {
    let carriers = corpus(
        "gf8_packed",
        &[
            "set.par3",
            "set.vol00+1.par3",
            "set.vol01+2.par3",
            "set.vol03+4.par3",
            "set.vol07+8.par3",
            "set.vol15+1.par3",
        ],
    );
    let input = corpus_input("gf8_packed");
    let lengths: BTreeMap<String, usize> = ["big.bin", "odd.bin", "sub/mid.bin", "tiny.bin"]
        .iter()
        .map(|name| (name.to_string(), input(name).len()))
        .collect();
    let damaged = |name: &str, len: usize| -> Vec<Range<usize>> {
        match name {
            "big.bin" => vec![4096 + 17..4096 + 2000, len - 10..len],
            "odd.bin" => vec![0..1, len - 3..len],
            _ => Vec::new(),
        }
    };
    let mut case = open(&carriers, &input, |name, bytes| {
        let len = bytes.len();
        for range in damaged(name, len) {
            flip(bytes, range);
        }
        true
    });
    let mut damage = DamageMap::new();
    for (name, len) in &lengths {
        let source = case.source(name);
        for range in damaged(name, *len) {
            damage.add_range(source, range.start as u64..range.end as u64);
        }
    }
    case.repair(&damage);
}

#[test]
fn cauchy_gf16_repairs_damage_across_files() {
    let carriers = corpus(
        "gf16_blocks",
        &[
            "set.par3",
            "set.vol00+01.par3",
            "set.vol01+02.par3",
            "set.vol03+04.par3",
        ],
    );
    let input = corpus_input("gf16_blocks");
    let mut case = open(&carriers, &input, |name, bytes| {
        if name == "long.bin" {
            flip(bytes, 1001..1999);
            flip(bytes, 9001..9002);
        }
        if name == "a.bin" {
            let len = bytes.len();
            flip(bytes, len / 2..len / 2 + 77);
        }
        true
    });
    let mut damage = DamageMap::new();
    let long = case.source("long.bin");
    let a = case.source("a.bin");
    let a_len = case.original[a.0 as usize - 1].len() as u64;
    damage
        .add_range(long, 1001..1999)
        .add_range(long, 9001..9002)
        .add_range(a, a_len / 2..a_len / 2 + 77);
    case.repair(&damage);
}

#[test]
fn a_missing_file_is_rebuilt_from_its_columns() {
    let carriers = corpus(
        "gf8_packed",
        &[
            "set.par3",
            "set.vol00+1.par3",
            "set.vol01+2.par3",
            "set.vol03+4.par3",
            "set.vol07+8.par3",
            "set.vol15+1.par3",
        ],
    );
    let input = corpus_input("gf8_packed");
    let mut case = open(&carriers, &input, |name, _| name != "odd.bin");
    let (_, writes) = case.repair(&DamageMap::new());
    let odd = case.source("odd.bin");
    assert!(writes.iter().all(|(source, _)| *source == odd));
}

#[test]
fn damage_left_out_of_the_map_is_caught_before_anything_is_written() {
    let mut case = open(
        &advanced(FFT),
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 4 * 1024 + 10..4 * 1024 + 20);
            flip(bytes, 4 * 1024 + 900..4 * 1024 + 901);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(input, 4 * 1024 + 10..4 * 1024 + 20);
    let plan = case.session.plan_column_repair(&damage).unwrap();
    let mut writes = 0;
    let error = case
        .session
        .execute_column_repair(&plan, &mut |_, _, _| {
            writes += 1;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(writes, 0);
    match error {
        EngineError::DamageNotCovered { source_id, range } => {
            assert_eq!(source_id, input);
            assert_eq!(range, 4 * 1024..5 * 1024);
        }
        other => panic!("expected DamageNotCovered, got {other:?}"),
    }
}

/// Only the extents the map names are checked: damage in an extent it does
/// not name is neither repaired nor reported, unless it lies in a column a
/// named extent is rebuilt from, where that extent's check catches it.
#[test]
fn damage_in_an_extent_the_map_does_not_name_is_not_examined() {
    let damaged = |bytes: &mut Vec<u8>| {
        flip(bytes, 4 * 1024 + 10..4 * 1024 + 20);
        flip(bytes, 9 * 1024 + 500..9 * 1024 + 510);
        true
    };
    let mut case = open(&advanced(FFT), |_| fft_input(), |_, bytes| damaged(bytes));
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(input, 4 * 1024 + 10..4 * 1024 + 20);
    let plan = case.session.plan_column_repair(&damage).unwrap();
    let mut repaired = case.damaged[0].clone();
    let outcome = case
        .session
        .execute_column_repair(&plan, &mut |_, offset, bytes| {
            repaired[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
            Ok(())
        })
        .expect("the named extent checks out");
    assert_eq!(outcome.checked_extents, 1);
    let original = &case.original[0];
    assert_eq!(repaired[4 * 1024..5 * 1024], original[4 * 1024..5 * 1024]);
    assert_ne!(
        repaired[9 * 1024..10 * 1024],
        original[9 * 1024..10 * 1024],
        "the unnamed extent is left as it was"
    );

    // Unnamed damage in a column the named extent is rebuilt from.
    let mut case = open(
        &advanced(FFT),
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 4 * 1024 + 10..4 * 1024 + 20);
            flip(bytes, 9 * 1024 + 10..9 * 1024 + 20);
            true
        },
    );
    let plan = case.session.plan_column_repair(&damage).unwrap();
    match case.session.execute_column_repair(&plan, &mut |_, _, _| {
        panic!("nothing is written when a check fails")
    }) {
        Err(EngineError::DamageNotCovered { source_id, range }) => {
            assert_eq!((source_id, range), (input, 4 * 1024..5 * 1024));
        }
        other => panic!("expected DamageNotCovered, got {other:?}"),
    }
}

/// Sources from `carriers` up are carriers whose generation moves on when
/// `changed` is set.
struct Shifting {
    inner: MemorySourceAccess,
    carriers: u64,
    changed: std::sync::atomic::AtomicBool,
}

impl par3_rs::source::SourceAccess for Shifting {
    fn snapshot(
        &self,
        source: SourceId,
    ) -> std::io::Result<Option<par3_rs::source::SourceSnapshot>> {
        let mut snapshot = self.inner.snapshot(source)?;
        if source.0 >= self.carriers
            && self.changed.load(std::sync::atomic::Ordering::Relaxed)
            && let Some(snapshot) = &mut snapshot
        {
            snapshot.generation += 1;
        }
        Ok(snapshot)
    }
    fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_at(source, offset, out)
    }
    fn next_available(&self, source: SourceId, offset: u64) -> std::io::Result<Option<Range<u64>>> {
        self.inner.next_available(source, offset)
    }
}

/// A plan that rebuilds a block from its Data packet, executed after that
/// packet's carrier changed and the session forgot it, is refused, not a
/// panic.
#[test]
fn a_data_packet_forgotten_after_planning_refuses_the_repair() {
    let names = [
        "data-dedup.par3",
        "data-dedup.part0+1.par3",
        "data-dedup.part1+2.par3",
        "data-dedup.part3+1.par3",
    ];
    let input: Vec<u8> = (0..3300).map(|i| ((i * 29 + i / 31) % 256) as u8).collect();
    let mut damaged = input.clone();
    flip(&mut damaged, 1024 + 10..1024 + 20);
    let mut inner = MemorySourceAccess::default();
    inner.insert(SourceId(1), 1, damaged.into());
    inner.insert(SourceId(2), 1, input.clone().into());
    for (index, name) in names.iter().enumerate() {
        inner.insert(
            SourceId(100 + index as u64),
            1,
            common::advanced_fixture(name).into(),
        );
    }
    let access = Arc::new(Shifting {
        inner,
        carriers: 100,
        changed: std::sync::atomic::AtomicBool::new(false),
    });
    let options = ExecutionOptions::default();
    let mut packets = Vec::new();
    for index in 0..names.len() {
        let mut scanner = par3_rs::ingest::PacketScanner::new(
            access.clone(),
            SourceId(100 + index as u64),
            options.clone(),
            par3_rs::ScanLimits::default(),
        )
        .unwrap();
        while let par3_rs::ingest::ScanEvent::Packet(packet) = scanner.poll().unwrap() {
            packets.push(packet);
        }
    }
    let id = packets[0].input_set_id();
    let mut session = Par3RepairSession::new(id, access.clone(), options).unwrap();
    session.bind_file("input.bin", SourceId(1)).unwrap();
    session.bind_file("copy.bin", SourceId(2)).unwrap();
    for packet in packets {
        session.merge(packet).unwrap();
    }
    let mut damage = DamageMap::new();
    damage.add_range(SourceId(1), 1024 + 10..1024 + 20);
    let plan = session.plan_column_repair(&damage).unwrap();
    assert_eq!(plan.damaged_blocks(), 1);

    access
        .changed
        .store(true, std::sync::atomic::Ordering::Relaxed);
    // The assessment forgets the payloads of the changed carriers.
    let _ = session.assess();
    let outcome = session.execute_column_repair(&plan, &mut |_, _, _| {
        panic!("nothing is written without the Data packet")
    });
    assert!(
        matches!(outcome, Err(EngineError::InvalidState(_))),
        "{outcome:?}"
    );
}

/// A source shorter than its recorded length is damaged from its end on,
/// whether or not the map says so. One longer than recorded keeps its extra
/// bytes: column repair never truncates.
#[test]
fn a_truncated_source_is_repaired_and_a_longer_one_is_not_cut() {
    let mut case = open(
        &advanced(FFT),
        |_| fft_input(),
        |_, bytes| {
            bytes.truncate(12 * 1024 + 300);
            flip(bytes, 2 * 1024..2 * 1024 + 8);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(input, 2 * 1024..2 * 1024 + 8);
    let (_, writes) = case.repair(&damage);
    // One write per damaged range within each extent.
    assert_eq!(
        writes,
        vec![
            (input, 2 * 1024..2 * 1024 + 8),
            (input, 12 * 1024 + 300..13 * 1024),
            (input, 13 * 1024..14000),
        ]
    );

    let mut case = open(
        &advanced(FFT),
        |_| fft_input(),
        |_, bytes| {
            bytes.extend_from_slice(b"trailing");
            flip(bytes, 2 * 1024..2 * 1024 + 8);
            true
        },
    );
    let mut damage = DamageMap::new();
    damage.add_range(input, 2 * 1024..2 * 1024 + 8);
    let (_, writes) = case.repair(&damage);
    assert_eq!(writes, vec![(input, 2 * 1024..2 * 1024 + 8)]);
}

/// Packets of `carrier`, scanned with recovery payloads deferred.
fn deferred_packets(carrier: Vec<u8>) -> Vec<par3_rs::ingest::IngestedPacket> {
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(9), 1, carrier.into());
    let mut scanner = par3_rs::ingest::PacketScanner::new(
        Arc::new(access),
        SourceId(9),
        ExecutionOptions::default(),
        par3_rs::ScanLimits::default(),
    )
    .unwrap()
    .defer_recovery_payloads();
    let mut packets = Vec::new();
    while let par3_rs::ingest::ScanEvent::Packet(packet) = scanner.poll().unwrap() {
        packets.push(packet);
    }
    packets
}

/// A repair that picks a damaged unchecked recovery payload is refused; it
/// does not fall back to another row. Checking the payloads first drops the
/// damaged one, and the repair then uses another.
#[test]
fn a_damaged_unchecked_row_refuses_the_repair_until_payloads_are_checked() {
    // A set created here from regenerated input, one recovery packet per
    // volume; the damage is a byte flipped in memory in the volume of the
    // first row, never in a reference carrier.
    let tree = common::TempTree::new("column-unchecked-row");
    let built = common::fft_block_set(14, 1024, 4, b"PAR3 unchecked row", &tree);
    let input = built.contents[0].1.clone();
    let options = ExecutionOptions::default();
    let mut carriers = Vec::new();
    for path in &built.paths {
        let bytes = std::fs::read(path).unwrap();
        let row = common::scanned_packets(bytes.clone(), &options)
            .into_iter()
            .find_map(|packet| match packet.payload()?.kind() {
                par3_rs::ingest::PayloadKind::Recovery { index, .. } => {
                    Some((index, packet.origin().offset))
                }
                _ => None,
            });
        carriers.push((row, bytes));
    }
    let first = carriers
        .iter()
        .filter_map(|(row, _)| *row)
        .min()
        .expect("the set has recovery packets");
    let mut packets = Vec::new();
    for (row, mut bytes) in carriers {
        if row.is_none() {
            packets.extend(common::scanned_packets(bytes, &options));
            continue;
        }
        if row == Some(first) {
            // Inside the payload, past the 48-byte header and the 40
            // identity bytes.
            bytes[first.1 as usize + 48 + 40 + 5] ^= 0x01;
        }
        packets.extend(deferred_packets(bytes));
    }
    let mut case = open_packets(
        packets,
        |_| input.clone(),
        |_, bytes| {
            flip(bytes, 3 * 1024 + 10..3 * 1024 + 20);
            true
        },
    );
    assert!(case.session.unchecked_payloads() > 1);
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(input, 3 * 1024 + 10..3 * 1024 + 20);
    let plan = case.session.plan_column_repair(&damage).unwrap();
    let refused = case
        .session
        .execute_column_repair(&plan, &mut |_, _, _| panic!("nothing is written"));
    assert!(refused.is_err(), "{refused:?}");

    assert_eq!(case.session.check_payloads().unwrap(), 1);
    case.repair(&damage);
}

#[test]
fn too_little_recovery_is_refused_at_plan_time() {
    let carriers = advanced(&["fft.par3", "fft.vol0+1.par3"]);
    let mut case = open(
        &carriers,
        |_| fft_input(),
        |_, bytes| {
            flip(bytes, 0..10);
            flip(bytes, 1024..1034);
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(input, 0..10).add_range(input, 1024..1034);
    let need = case.session.column_repair_need(&damage).unwrap();
    assert_eq!((need.need(), need.additional()), (2, 1));
    assert!(case.session.plan_column_repair(&damage).is_err());
}

#[test]
fn widespread_scattered_damage_prefers_ordinary_repair() {
    // A byte every 128 columns of every block, at a different column in each
    // block: over a hundred one-byte windows, each a separate decode with a
    // read call per block.
    let damaged: Vec<Range<usize>> = (0..13)
        .flat_map(|block| (0..8).map(move |k| block * 1024 + block * 8 + k * 128))
        .map(|at| at..at + 1)
        .collect();
    let carriers = advanced(&["fft.par3", "fft.vol1+2.par3"]);
    let mut case = open(
        &carriers,
        |_| fft_input(),
        |_, bytes| {
            for range in &damaged {
                flip(bytes, range.clone());
            }
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    for range in &damaged {
        damage.add_range(input, range.start as u64..range.end as u64);
    }
    let plan = case.session.plan_column_repair(&damage).unwrap();
    assert!(
        plan.cost_estimate().ordinary_is_cheaper(),
        "{:?}",
        plan.cost_estimate()
    );
}

#[test]
fn a_few_damaged_columns_of_wide_blocks_prefer_column_repair() {
    let tree = common::TempTree::new("column-wide");
    let set = common::fft_block_set(16, 1 << 20, 4, b"column wide", &tree);
    let carriers: Vec<Vec<u8>> = set
        .paths
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    let contents = set.contents.clone();
    let damaged = [
        3 << 20 | 4096..3 << 20 | 8192,
        11 << 20 | 6000..11 << 20 | 6100,
    ];
    let mut case = open(
        &carriers,
        |name| contents.iter().find(|(n, _)| n == name).unwrap().1.clone(),
        |_, bytes| {
            for range in &damaged {
                flip(bytes, range.clone());
            }
            true
        },
    );
    let input = case.source("input.bin");
    let mut damage = DamageMap::new();
    for range in &damaged {
        damage.add_range(input, range.start as u64..range.end as u64);
    }
    let (plan, _) = case.repair(&damage);
    let cost = plan.cost_estimate();
    assert!(!cost.ordinary_is_cheaper(), "{cost:?}");
    assert_eq!(plan.rebuilt_bytes(), 4096 + 100);
}

/// A Cauchy window's solve charges its coefficient inverse and bookkeeping,
/// as ordinary repair does, and a budget one byte short of everything the
/// repair charges refuses it with nothing written.
#[test]
fn a_cauchy_window_charges_its_inverse_and_a_tight_budget_refuses() {
    use par3_rs::runtime::{MemoryBudget, MemoryCategory};
    let tree = common::TempTree::new("column-cauchy-budget");
    let set = common::cauchy_block_set(16, 1 << 16, 8, b"column budget", &tree);
    let carriers: Vec<Vec<u8>> = set
        .paths
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    let input = set.contents[0].1.clone();
    let lost = 8usize;
    let damaged: Vec<Range<usize>> = (0..lost)
        .map(|block| (block << 16) + 1000..(block << 16) + 33_000)
        .collect();
    let case = |limit: usize| {
        let mut options = ExecutionOptions::default();
        options.memory = MemoryBudget::new(limit);
        let packets: Vec<_> = carriers
            .iter()
            .flat_map(|bytes| common::scanned_packets(bytes.clone(), &options))
            .collect();
        let mut case = open_packets_with(
            packets,
            options.clone(),
            |_| input.clone(),
            |_, bytes| {
                for range in &damaged {
                    flip(bytes, range.clone());
                }
                true
            },
        );
        let source = case.source("input.bin");
        let mut damage = DamageMap::new();
        for range in &damaged {
            damage.add_range(source, range.start as u64..range.end as u64);
        }
        let plan = case.session.plan_column_repair(&damage).unwrap();
        (case, plan, options.memory)
    };

    let (mut ample, plan, budget) = case(256 << 20);
    let opened = budget.used();
    ample
        .session
        .execute_column_repair(&plan, &mut |_, _, _| Ok(()))
        .unwrap();
    let ledger = budget.ledger();
    let tables = ledger.category(MemoryCategory::CodecTables);
    // n² GF(2^8) coefficients and 64 bytes a row, a flag per input block and
    // the row indices.
    let inverse = (lost * lost + 64 * lost + 16 + 8 * lost) as u64;
    assert_eq!((tables.reservations, tables.peak), (1, inverse));
    // The window's syndromes and read buffer.
    let window = ledger.category(MemoryCategory::CodecScratch).peak;
    assert_eq!(window, 32_000 * (lost as u64 + 1));

    // While the window decodes, the session holds what it opened with, the
    // rebuilt bytes, the window and the inverse. One byte short of that
    // refuses the repair; the window alone would have fitted.
    let during = opened as u64 + plan.rebuilt_bytes() + window + inverse;
    let (mut tight, plan, budget) = case(during as usize - 1);
    assert_eq!(budget.used(), opened);
    let refused = tight
        .session
        .execute_column_repair(&plan, &mut |_, _, _| panic!("nothing is written"));
    assert!(refused.is_err(), "{refused:?}");
    let (mut exact, plan, _) = case(during as usize);
    exact
        .session
        .execute_column_repair(&plan, &mut |_, _, _| Ok(()))
        .unwrap();
}

/// Damage the map leaves out of a named extent is caught even where the
/// decode rebuilds it: the check sees the extent as the writes leave it, not
/// as the decode window holds it. `damage(bytes)` corrupts the input; `named`
/// is all the map reports. Nothing may be written.
fn left_out_damage_is_not_covered(
    carriers: &[Vec<u8>],
    input: &[u8],
    name: &str,
    damage: impl Fn(&mut Vec<u8>),
    named: &[Range<u64>],
) {
    let mut case = open(
        carriers,
        |_| input.to_vec(),
        |file, bytes| {
            if file == name {
                damage(bytes);
            }
            true
        },
    );
    let source = case.source(name);
    let mut map = DamageMap::new();
    for range in named {
        map.add_range(source, range.clone());
    }
    let plan = case.session.plan_column_repair(&map).unwrap();
    let mut writes = 0;
    let error = case
        .session
        .execute_column_repair(&plan, &mut |_, _, _| {
            writes += 1;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(writes, 0);
    assert!(
        matches!(error, EngineError::DamageNotCovered { source_id, .. } if source_id == source),
        "{error:?}"
    );
}

/// A created FFT set of eight 4 KiB blocks, with its carriers and input.
fn created_fft_set(label: &str) -> (Vec<Vec<u8>>, Vec<u8>) {
    let tree = common::TempTree::new(label);
    let set = common::fft_block_set(8, 4096, 4, label.as_bytes(), &tree);
    let carriers = set
        .paths
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    (carriers, set.contents[0].1.clone())
}

#[test]
fn damage_left_out_between_merged_ranges_is_not_covered() {
    // Bytes 100, 110 and 120 of the first block are damaged; the map names
    // 100 and 120, which one window decodes together with 110 between them.
    let (carriers, input) = created_fft_set("column-merged-gap");
    left_out_damage_is_not_covered(
        &carriers,
        &input,
        "input.bin",
        |bytes| {
            for at in [100, 110, 120] {
                bytes[at] ^= 0x5a;
            }
        },
        &[100..101, 120..121],
    );
}

#[test]
fn damage_left_out_of_an_aligned_symbol_is_not_covered() {
    // Both bytes of one GF(2^16) symbol are damaged; the map names the first,
    // and the decode rebuilds the whole symbol. 300 blocks need GF(2^16).
    let tree = common::TempTree::new("column-aligned-symbol");
    let set = common::cauchy_block_set(300, 256, 2, b"column aligned symbol", &tree);
    let carriers: Vec<Vec<u8>> = set
        .paths
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    let input = set.contents[0].1.clone();
    left_out_damage_is_not_covered(
        &carriers,
        &input,
        "input.bin",
        |bytes| {
            bytes[200] ^= 0x5a;
            bytes[201] ^= 0x5a;
        },
        std::slice::from_ref(&(200..201)),
    );
}

#[test]
fn damage_left_out_of_a_block_a_data_packet_carries_is_not_covered() {
    use par3_rs::creation::{CreationOptions, CreationPlan, CreationSource, VolumeLayout};
    // A set created here that stores its blocks in Data packets as well.
    let tree = common::TempTree::new("column-data-packet");
    let input: Vec<u8> = (0..4 * 1024u32)
        .map(|i| ((i * 37 + i / 13) % 256) as u8)
        .collect();
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, input.clone().into());
    let options = CreationOptions {
        block_size: 1024,
        recovery_count: 2,
        store_data: true,
        volumes: VolumeLayout::Uniform(1),
        ..CreationOptions::default()
    };
    let sources = [CreationSource {
        name: "input.bin".to_owned(),
        source: SourceId(1),
    }];
    let plan = CreationPlan::build(Arc::new(access), &sources, options).unwrap();
    let carriers: Vec<Vec<u8>> = plan
        .execute(&tree.path().join("set"), tree.path())
        .unwrap()
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    left_out_damage_is_not_covered(
        &carriers,
        &input,
        "input.bin",
        |bytes| {
            bytes[1024 + 10] ^= 0x5a;
            bytes[1024 + 20] ^= 0x5a;
        },
        std::slice::from_ref(&(1024 + 10..1024 + 11)),
    );
}

#[test]
fn a_plan_made_before_a_file_was_rebound_is_refused() {
    let (carriers, input) = created_fft_set("column-rebound");
    let mut case = open(
        &carriers,
        |_| input.clone(),
        |_, bytes| {
            flip(bytes, 100..110);
            true
        },
    );
    let source = case.source("input.bin");
    let mut damage = DamageMap::new();
    damage.add_range(source, 100..110);
    let plan = case.session.plan_column_repair(&damage).unwrap();
    case.session.bind_file("input.bin", SourceId(99)).unwrap();
    let refused = case
        .session
        .execute_column_repair(&plan, &mut |_, _, _| panic!("nothing is written"));
    assert!(
        matches!(refused, Err(EngineError::InvalidState(_))),
        "{refused:?}"
    );
    // Bound back as planned, the plan runs.
    case.session.bind_file("input.bin", source).unwrap();
    case.repair(&damage);
}

#[test]
fn damage_left_out_of_an_inline_extent_is_not_covered() {
    use par3_rs::creation::{CreationOptions, CreationPlan, CreationSource};
    // A set created here whose file ends in a ten-byte tail the metadata
    // carries inline. Two of its bytes are damaged; the map names one.
    let tree = common::TempTree::new("column-inline-tail");
    let input: Vec<u8> = (0..2 * 1024 + 10u32)
        .map(|i| ((i * 41 + i / 7) % 256) as u8)
        .collect();
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, input.clone().into());
    let options = CreationOptions {
        block_size: 1024,
        recovery_count: 2,
        ..CreationOptions::default()
    };
    let sources = [CreationSource {
        name: "input.bin".to_owned(),
        source: SourceId(1),
    }];
    let plan = CreationPlan::build(Arc::new(access), &sources, options).unwrap();
    let carriers: Vec<Vec<u8>> = plan
        .execute(&tree.path().join("set"), tree.path())
        .unwrap()
        .iter()
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    let damage = |bytes: &mut Vec<u8>| {
        bytes[2048 + 2] ^= 0x5a;
        bytes[2048 + 7] ^= 0x5a;
    };
    left_out_damage_is_not_covered(
        &carriers,
        &input,
        "input.bin",
        damage,
        std::slice::from_ref(&(2048 + 2..2048 + 3)),
    );
    // Named whole, the same damage is repaired from the metadata's bytes.
    let mut case = open(
        &carriers,
        |_| input.clone(),
        |_, bytes| {
            damage(bytes);
            true
        },
    );
    let source = case.source("input.bin");
    let mut map = DamageMap::new();
    map.add_range(source, 2048 + 2..2048 + 3);
    map.add_range(source, 2048 + 7..2048 + 8);
    let plan = case.session.plan_column_repair(&map).unwrap();
    let mut written = Vec::new();
    let outcome = case
        .session
        .execute_column_repair(&plan, &mut |_, at, bytes| {
            written.push((at, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
    assert_eq!(outcome.checked_extents, 1);
    assert_eq!(
        written,
        [(2050, vec![input[2050]]), (2055, vec![input[2055]]),]
    );
}
