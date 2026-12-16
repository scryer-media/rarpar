//! Creation past the 65,536 blocks one GF(2^16) cohort can address: the
//! default codec splits the inputs over interleaved cohorts, keeps the
//! requested recovery to whole rows, and a repair session restores a damaged
//! block from the set it wrote. Blocks are two bytes, the smallest a 16-bit
//! field allows, so the counts stay cheap.
mod common;

use par3_rs::creation::{
    CreationCodec, CreationOptions, CreationPlan, CreationShape, CreationSource, VolumeLayout,
    minimum_creation_memory,
};
use par3_rs::runtime::{EngineError, ExecutionOptions, MemoryBudget};
use par3_rs::session::{Par3RepairSession, RepairStatus};
use par3_rs::source::{MemorySourceAccess, SourceId};
use std::sync::Arc;

const BLOCK: u64 = 2;

fn input(blocks: u64) -> Vec<u8> {
    (0..blocks * BLOCK)
        .map(|i| (i.wrapping_mul(0x9e37_79b9) >> 7) as u8 ^ (i >> 17) as u8)
        .collect()
}

/// A byte budget, held to the address space on a 32-bit target.
const fn budget(bytes: u64) -> usize {
    if bytes > usize::MAX as u64 {
        usize::MAX
    } else {
        bytes as usize
    }
}

fn execution() -> ExecutionOptions {
    let mut execution = ExecutionOptions::for_creation();
    execution.workers = 2;
    execution.memory = MemoryBudget::new(budget(8 << 30));
    execution.retained_bytes = budget(4 << 30);
    execution
}

/// What a set of `blocks` input blocks at `percent` recovery was written
/// with, after a repair of `damage` (global block indices) restored it.
struct Written {
    cohorts: u64,
    recovery: u64,
    codec: CreationCodec,
}

fn create_and_repair(blocks: u64, percent: u32, damage: &[u64]) -> Written {
    let tree = common::TempTree::new("creation-scale");
    let bytes = input(blocks);
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, bytes.clone().into());
    let sources = [CreationSource {
        name: "big.bin".to_owned(),
        source: SourceId(1),
    }];
    let options = CreationOptions {
        block_size: BLOCK,
        // One carrier: every carrier repeats the whole metadata, which grows
        // with the block count.
        volumes: VolumeLayout::Uniform(1 << 40),
        execution: execution(),
        ..CreationOptions::default()
    };
    let plan =
        CreationPlan::build_with_recovery_percent(Arc::new(access), &sources, options, percent)
            .unwrap();
    let requirements = plan.requirements().clone();
    assert_eq!(requirements.blocks, blocks);
    let wanted = (blocks * u64::from(percent)).div_ceil(100);
    let cohorts = requirements.cohorts;
    assert!(requirements.recovery_count >= wanted);
    assert!(requirements.recovery_count - wanted < cohorts);
    assert!(requirements.recovery_count.is_multiple_of(cohorts));
    let out = tree.path().join("out");
    let scratch = tree.path().join("scratch");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&scratch).unwrap();
    let paths = plan.execute(&out.join("big"), &scratch).unwrap();
    let id = par3_rs::Par3Set::from_packets(common::packets_of(&std::fs::read(&paths[0]).unwrap()))
        .unwrap()[0]
        .input_set_id();

    let mut damaged = bytes.clone();
    for block in damage {
        damaged[(block * BLOCK) as usize] ^= 0x5a;
    }
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 2, damaged.into());
    let options = execution();
    let mut session = Par3RepairSession::new(id, Arc::new(access), options.clone()).unwrap();
    session.bind_file("big.bin", SourceId(1)).unwrap();
    for path in &paths {
        for packet in common::scanned_packets(std::fs::read(path).unwrap(), &options) {
            session.merge(packet).unwrap();
        }
    }
    assert_eq!(session.assess().unwrap().status, RepairStatus::Ready);
    let repaired = tree.path().join("repaired");
    std::fs::create_dir_all(&repaired).unwrap();
    let report = session.repair(&repaired, false).unwrap();
    assert_eq!(report.reconstructed_blocks, damage.len() as u64);
    assert!(
        std::fs::read(repaired.join("big.bin")).unwrap() == bytes,
        "repair differs"
    );
    drop(session);
    assert_eq!(options.memory.used(), 0);
    Written {
        cohorts,
        recovery: requirements.recovery_count,
        codec: requirements.codec,
    }
}

#[test]
fn forty_thousand_blocks_fit_one_cohort() {
    let written = create_and_repair(40_000, 10, &[0, 39_999]);
    assert_eq!(written.cohorts, 1);
    assert_eq!(written.recovery, 4_000);
    assert_eq!(
        written.codec,
        CreationCodec::Fft {
            capacity_log2: 12,
            interleave: 0
        }
    );
}

#[test]
fn seventy_thousand_blocks_split_over_two_cohorts() {
    // One damaged block in each cohort, and two in one.
    let written = create_and_repair(70_000, 10, &[1, 34_568, 69_998]);
    assert_eq!(written.cohorts, 2);
    assert_eq!(written.recovery, 7_000);
    assert_eq!(
        written.codec,
        CreationCodec::Fft {
            capacity_log2: 12,
            interleave: 1
        }
    );
}

#[test]
fn two_hundred_thousand_blocks_split_over_four_cohorts() {
    let written = create_and_repair(200_000, 10, &[3, 100_000, 199_999]);
    assert_eq!(written.cohorts, 4);
    assert_eq!(written.recovery, 20_000);
    assert_eq!(
        written.codec,
        CreationCodec::Fft {
            capacity_log2: 13,
            interleave: 3
        }
    );
}

#[test]
#[ignore = "1.5M blocks write one carrier with 18 copies of about 36 MB of metadata; too slow for the default suite"]
fn one_and_a_half_million_blocks_split_over_twenty_seven_cohorts() {
    let written = create_and_repair(1_500_000, 10, &[7, 750_000, 1_499_999]);
    assert_eq!(written.cohorts, 27);
    // 150,000 requested, completed to whole rows of 27.
    assert_eq!(written.recovery, 150_012);
    assert_eq!(
        written.codec,
        CreationCodec::Fft {
            capacity_log2: 13,
            interleave: 26
        }
    );
}

/// A cohort's recovery repairs only its own inputs: with two cohorts of two
/// recovery rows each, three losses in one cohort are not repairable though
/// the set carries four recovery blocks, while two in each cohort are.
#[test]
fn recovery_serves_only_its_own_cohort() {
    let tree = common::TempTree::new("creation-cohorts");
    let bytes = input(16);
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, bytes.clone().into());
    let sources = [CreationSource {
        name: "small.bin".to_owned(),
        source: SourceId(1),
    }];
    let options = CreationOptions {
        block_size: BLOCK,
        codec: CreationCodec::Fft {
            capacity_log2: 1,
            interleave: 1,
        },
        recovery_count: 4,
        volumes: VolumeLayout::Uniform(4),
        execution: execution(),
        ..CreationOptions::default()
    };
    let plan = CreationPlan::build(Arc::new(access), &sources, options).unwrap();
    let out = tree.path().join("out");
    let scratch = tree.path().join("scratch");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&scratch).unwrap();
    let paths = plan.execute(&out.join("small"), &scratch).unwrap();
    let id = par3_rs::Par3Set::from_packets(common::packets_of(&std::fs::read(&paths[0]).unwrap()))
        .unwrap()[0]
        .input_set_id();
    let assess = |damage: &[u64]| {
        let mut damaged = bytes.clone();
        for block in damage {
            damaged[(block * BLOCK) as usize] ^= 0x5a;
        }
        let mut access = MemorySourceAccess::default();
        access.insert(SourceId(1), 2, damaged.into());
        let options = execution();
        let mut session = Par3RepairSession::new(id, Arc::new(access), options.clone()).unwrap();
        session.bind_file("small.bin", SourceId(1)).unwrap();
        for path in &paths {
            for packet in common::scanned_packets(std::fs::read(path).unwrap(), &options) {
                session.merge(packet).unwrap();
            }
        }
        let assessed = session.assess().unwrap();
        let cohort = assessed
            .requirements
            .iter()
            .find(|r| r.cohort == 0)
            .map(|r| (r.cohorts, r.lost, r.additional));
        (assessed.status, cohort)
    };
    // Blocks 0, 2 and 4 are all in cohort 0.
    assert_eq!(
        assess(&[0, 2, 4]),
        (RepairStatus::NeedRecovery, Some((2, 3, 1)))
    );
    // Two in each cohort.
    assert_eq!(assess(&[0, 1, 2, 3]).0, RepairStatus::Ready);
}

/// The stated minimum holds for a set split over cohorts: build and
/// execution succeed at exactly it with the bytes of an unconstrained run,
/// one byte fewer is refused, and the figure from counts is never below it.
#[test]
fn an_interleaved_plan_runs_in_its_stated_minimum() {
    let blocks = 70_000;
    let bytes = input(blocks);
    let options = |memory: usize| {
        let mut execution = execution();
        execution.memory = MemoryBudget::new(memory);
        CreationOptions {
            block_size: BLOCK,
            recovery_count: 7_000,
            volumes: VolumeLayout::Uniform(1 << 40),
            execution,
            ..CreationOptions::default()
        }
    };
    let plan = |memory: usize| {
        let mut access = MemorySourceAccess::default();
        access.insert(SourceId(1), 1, bytes.clone().into());
        let sources = [CreationSource {
            name: "big.bin".to_owned(),
            source: SourceId(1),
        }];
        CreationPlan::build(Arc::new(access), &sources, options(memory))
    };
    let tree = common::TempTree::new("creation-scale-minimum");
    let folder = |name: &str| {
        let path = tree.path().join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    };
    let (out1, out2, out3) = (folder("o1"), folder("o2"), folder("o3"));
    let (scratch1, scratch2, scratch3) = (folder("s1"), folder("s2"), folder("s3"));
    let free = plan(budget(8 << 30)).unwrap();
    assert_eq!(free.requirements().cohorts, 2);
    let minimum = free
        .memory_requirements(&out2.join("set"), &scratch2)
        .unwrap()
        .minimum_bytes;
    let counted = minimum_creation_memory(
        &options(budget(8 << 30)),
        CreationShape::new(1, blocks, "big.bin".len() as u64),
        &out2.join("set"),
        &scratch2,
    )
    .unwrap();
    assert!(counted >= minimum, "{counted} < {minimum}");
    let written = plan(minimum)
        .and_then(|plan| plan.execute(&out2.join("set"), &scratch2))
        .unwrap_or_else(|error| panic!("under {minimum}: {error:?}"));
    let expected = free.execute(&out1.join("set"), &scratch1).unwrap();
    assert_eq!(written.len(), expected.len());
    for (one, other) in written.iter().zip(&expected) {
        assert!(
            std::fs::read(one).unwrap() == std::fs::read(other).unwrap(),
            "{one:?}"
        );
    }
    let under = plan(minimum - 1).and_then(|plan| plan.execute(&out3.join("set"), &scratch3));
    assert!(
        matches!(under, Err(EngineError::ResourceLimit(_))),
        "{under:?}"
    );
    assert!(std::fs::read_dir(&out3).unwrap().next().is_none());
    assert!(std::fs::read_dir(&scratch3).unwrap().next().is_none());
}

/// Without deduplication the plan holds a checksum per input block and a
/// carrier entry per recovery block, so 200,000 blocks at 10% plan and write
/// inside 8 MiB under the default retained-plan limit. Deduplication charges
/// its worst case per block, which that limit still refuses.
#[test]
fn two_hundred_thousand_blocks_plan_and_write_in_eight_mebibytes() {
    const BUDGET: usize = 8 << 20;
    let sources = [CreationSource {
        name: "big.bin".to_owned(),
        source: SourceId(1),
    }];
    let access = |blocks: u64| {
        let mut access = MemorySourceAccess::default();
        access.insert(SourceId(1), 1, input(blocks).into());
        Arc::new(access)
    };
    let mut options = CreationOptions {
        block_size: BLOCK,
        volumes: VolumeLayout::Uniform(1 << 40),
        ..CreationOptions::default()
    };
    options.execution.memory = MemoryBudget::new(BUDGET);
    let memory = options.execution.memory.clone();
    let plan =
        CreationPlan::build_with_recovery_percent(access(200_000), &sources, options.clone(), 10)
            .unwrap();
    assert_eq!(plan.requirements().cohorts, 4);
    let tree = common::TempTree::new("creation-scale-budget");
    plan.execute(&tree.path().join("set"), tree.path()).unwrap();
    assert!(memory.peak() <= BUDGET, "{} > {BUDGET}", memory.peak());

    let options = CreationOptions {
        block_size: BLOCK,
        deduplication: par3_rs::creation::Deduplication::Aligned,
        ..CreationOptions::default()
    };
    let refused = CreationPlan::build_with_recovery_percent(access(70_000), &sources, options, 10);
    let refused = format!("{:?}", refused.err());
    assert!(
        refused.contains("ResourceLimit") && refused.contains("retained creation plan"),
        "{refused}"
    );
}

/// What the counts alone say a posting-sized set needs: 768,000-byte blocks,
/// 10% recovery, without deduplication, one file per 1 GiB. Up to 1 TiB
/// (1.43 million blocks) it is inside 64 MiB.
#[test]
fn a_posting_set_up_to_a_tebibyte_needs_under_sixty_four_mebibytes() {
    let tree = common::TempTree::new("creation-scale-posting");
    for gib in [10u64, 100, 1024] {
        let block = 768_000u64;
        let blocks = (gib << 30).div_ceil(block);
        let mut options = CreationOptions {
            block_size: block,
            recovery_count: blocks.div_ceil(10),
            ..CreationOptions::default()
        };
        options.execution.memory = MemoryBudget::new(usize::MAX);
        let minimum = minimum_creation_memory(
            &options,
            CreationShape::new(gib, blocks, gib * 12),
            &tree.path().join("set"),
            tree.path(),
        )
        .unwrap();
        assert!(minimum < 64 << 20, "{gib} GiB, {blocks} blocks: {minimum}");
    }
}
