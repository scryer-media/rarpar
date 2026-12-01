//! The default codec: FFT with the smallest geometry that holds the requested
//! recovery, created and repaired through the public engine at the edges of
//! that geometry — recovery equal to, and several times, the input count, a
//! single input with many recovery blocks, the largest single cohort, and an
//! input count that needs cohorts.
mod common;

use par3_rs::creation::{CreationCodec, CreationOptions, CreationPlan, CreationSource};
use par3_rs::ingest::{PacketScanner, ScanEvent};
use par3_rs::runtime::{EngineError, MemoryBudget};
use par3_rs::session::RepairStatus;
use par3_rs::source::{DiskSourceAccess, MemorySourceAccess, SourceId};
use std::sync::Arc;

fn input(len: usize, label: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let mut hasher = blake3::Hasher::new();
    hasher.update(label);
    hasher.finalize_xof().fill(&mut bytes);
    bytes
}

/// Create a one-file set with the default codec, flip one byte in each of
/// `lost` blocks of a regenerated copy, and repair it. Returns the codec the
/// plan chose and the recovery count it wrote.
fn round_trip(
    block_size: u64,
    blocks: u64,
    recovery: u64,
    lost: &[u64],
    big: bool,
) -> (CreationCodec, u64) {
    let label = format!("fft default {block_size} {blocks} {recovery}");
    let bytes = input((block_size * blocks) as usize, label.as_bytes());
    let mut options = CreationOptions {
        block_size,
        recovery_count: recovery,
        ..CreationOptions::default()
    };
    assert_eq!(options.codec, CreationCodec::FftAuto);
    if big {
        options.execution.memory = MemoryBudget::new(512 << 20);
        options.execution.retained_bytes = 256 << 20;
    }
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, bytes.clone().into());
    let sources = [CreationSource {
        name: "input.bin".into(),
        source: SourceId(1),
    }];
    let plan = CreationPlan::build(Arc::new(access), &sources, options.clone()).unwrap();
    let chosen = plan.requirements().codec;
    let written = plan.requirements().recovery_count;
    assert_eq!(plan.requirements().blocks, blocks);
    let id = plan.input_set_id();
    let tree = common::TempTree::new("fft-default");
    let carriers = plan.execute(&tree.path().join("set"), tree.path()).unwrap();

    let mut damaged = bytes.clone();
    for &block in lost {
        damaged[(block * block_size + block % block_size) as usize] ^= 0xa5;
    }
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 2, damaged.into());
    let mut session =
        par3_rs::Par3RepairSession::new(id, Arc::new(access), options.execution.clone()).unwrap();
    session.bind_file("input.bin", SourceId(1)).unwrap();
    for path in &carriers {
        let mut disk = DiskSourceAccess::with_options(options.execution.clone());
        disk.insert(SourceId(99), path.clone());
        let mut scanner = PacketScanner::new(
            Arc::new(disk),
            SourceId(99),
            options.execution.clone(),
            par3_rs::ScanLimits::default(),
        )
        .unwrap();
        loop {
            match scanner.poll().unwrap() {
                ScanEvent::Packet(packet) => {
                    session.merge(packet).unwrap();
                }
                ScanEvent::End => break,
                ScanEvent::NeedData { .. } => panic!("incomplete carrier"),
            }
        }
    }
    let assessment = session.assess().unwrap();
    assert_eq!(assessment.status, RepairStatus::Ready, "{label}");
    let output = common::TempTree::new("fft-default-repaired");
    let report = session.repair(output.path(), false).unwrap();
    assert_eq!(report.reconstructed_blocks, lost.len() as u64, "{label}");
    assert_eq!(
        std::fs::read(output.path().join("input.bin")).unwrap(),
        bytes,
        "{label}"
    );
    (chosen, written)
}

fn fft(capacity_log2: i8, interleave: u64) -> CreationCodec {
    CreationCodec::Fft {
        capacity_log2,
        interleave,
    }
}

/// Recovery below, equal to and several times the input count, with every
/// input block lost whenever the recovery covers them all.
#[test]
fn default_fft_repairs_any_recovery_to_input_ratio() {
    let all = |n: u64| (0..n).collect::<Vec<_>>();
    // 10% of 200 blocks, five lost.
    assert_eq!(
        round_trip(256, 200, 20, &[0, 17, 99, 150, 199], false),
        (fft(5, 0), 20)
    );
    // R = N: every block lost.
    assert_eq!(round_trip(256, 64, 64, &all(64), false), (fft(6, 0), 64));
    // R = 3N.
    assert_eq!(round_trip(256, 5, 15, &all(5), false), (fft(4, 0), 15));
    // One input block, many recovery blocks.
    assert_eq!(round_trip(64, 1, 1000, &[0], false), (fft(10, 0), 1000));
    // Two inputs, R past one cohort's 32,768: two cohorts of one input.
    assert_eq!(
        round_trip(64, 2, 40_000, &all(2), false),
        (fft(15, 1), 40_000)
    );
    // A single recovery block over many inputs is their XOR.
    assert_eq!(round_trip(64, 300, 1, &[123], false), (fft(0, 0), 1));
}

/// The largest single cohort: 32,768 inputs and 32,768 recovery blocks fill
/// GF(2^16), and losing every input block still repairs.
#[test]
fn default_fft_fills_the_largest_single_cohort() {
    let lost: Vec<u64> = (0..32_768).collect();
    assert_eq!(
        round_trip(64, 32_768, 32_768, &lost, true),
        (fft(15, 0), 32_768)
    );
}

/// Past 65,535 inputs one cohort cannot hold the set, so the default takes
/// the fewest cohorts that do and completes the count to whole rows.
#[test]
fn default_fft_interleaves_only_past_one_cohort() {
    let lost: Vec<u64> = (1000..1300).collect();
    assert_eq!(
        round_trip(16, 65_600, 6_559, &lost, true),
        (fft(12, 1), 6_560)
    );
}

/// A request that no FFT geometry holds is refused at plan time.
#[test]
fn default_fft_refuses_what_no_geometry_holds() {
    for (source, recovery) in [(1, 32_769), (2, 0)] {
        let mut access = MemorySourceAccess::default();
        access.insert(SourceId(1), 1, Arc::from(&[1u8; 64][..]));
        access.insert(SourceId(2), 1, Arc::from(&b""[..]));
        let result = CreationPlan::build(
            Arc::new(access),
            &[CreationSource {
                name: "input.bin".into(),
                source: SourceId(source),
            }],
            CreationOptions {
                block_size: 64,
                recovery_count: recovery,
                ..CreationOptions::default()
            },
        );
        assert!(
            matches!(result, Err(EngineError::Unsupported(_))),
            "{source} {recovery}"
        );
    }
}
