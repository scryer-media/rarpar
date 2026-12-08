//! A carrier with one metadata copy, chosen through
//! `CreationPlan::set_metadata_copies`: its sizes follow, the set it writes
//! verifies and repairs with carriers missing, and choosing the reference
//! schedule again writes the bytes a plain plan writes.
mod common;

use par3_rs::creation::{
    CreationOptions, CreationPlan, CreationSource, MetadataCopies, VolumeLayout,
};
use par3_rs::runtime::{ExecutionOptions, MemoryBudget};
use par3_rs::session::{Par3RepairSession, RepairStatus};
use par3_rs::source::{MemorySourceAccess, SourceId};
use std::path::PathBuf;
use std::sync::Arc;

const BLOCK: u64 = 1024;
const BLOCKS: u64 = 200;

fn input() -> Vec<u8> {
    (0..BLOCKS * BLOCK - 300)
        .map(|i| (i.wrapping_mul(0x9e37_79b9) >> 7) as u8 ^ (i / 977) as u8)
        .collect()
}

fn execution() -> ExecutionOptions {
    let mut execution = ExecutionOptions::for_creation();
    execution.memory = MemoryBudget::new(256 << 20);
    execution
}

fn plan(volumes: VolumeLayout, copies: Option<MetadataCopies>) -> CreationPlan {
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 1, input().into());
    let options = CreationOptions {
        block_size: BLOCK,
        recovery_count: 40,
        volumes,
        execution: execution(),
        ..CreationOptions::default()
    };
    let sources = [CreationSource {
        name: "data.bin".to_owned(),
        source: SourceId(1),
    }];
    let mut plan = CreationPlan::build(Arc::new(access), &sources, options).unwrap();
    if let Some(copies) = copies {
        plan.set_metadata_copies(copies).unwrap();
    }
    plan
}

fn write(plan: &CreationPlan, tree: &common::TempTree, name: &str) -> Vec<PathBuf> {
    let out = tree.path().join(name);
    std::fs::create_dir_all(&out).unwrap();
    plan.execute(&out.join("set"), &out).unwrap()
}

#[test]
fn one_copy_per_carrier_sizes_each_carrier_to_its_payload_and_one_copy() {
    let reference = plan(VolumeLayout::Uniform(8), None);
    let once = plan(VolumeLayout::Uniform(8), Some(MetadataCopies::Once));
    let metadata = once.requirements().metadata_bytes;
    let packet = BLOCK + 88;
    assert_eq!(once.requirements().output_sizes.len(), 6);
    assert_eq!(once.requirements().output_sizes[0], metadata);
    for &size in &once.requirements().output_sizes[1..] {
        assert_eq!(size, metadata + 8 * packet);
    }
    let fewer: u64 = once.requirements().output_sizes.iter().sum();
    let more: u64 = reference.requirements().output_sizes.iter().sum();
    let common_bytes = more - fewer;
    // Three further copies (floor(log2 8)) of the common packets per carrier.
    assert_eq!(common_bytes % 15, 0);

    let tree = common::TempTree::new("metadata-copies-sizes");
    let paths = write(&once, &tree, "once");
    for (path, size) in paths.iter().zip(&once.requirements().output_sizes) {
        assert_eq!(std::fs::metadata(path).unwrap().len(), *size, "{path:?}");
    }

    // A size limit fits more payload in a carrier that repeats nothing.
    let limit = VolumeLayout::SizeLimited(metadata * 4 + 6 * packet);
    let reference = plan(limit, None);
    let once = plan(limit, Some(MetadataCopies::Once));
    assert!(
        once.requirements().output_sizes.len() < reference.requirements().output_sizes.len(),
        "{:?} vs {:?}",
        once.requirements().output_sizes,
        reference.requirements().output_sizes
    );
}

#[test]
fn choosing_the_reference_schedule_writes_the_default_bytes() {
    let tree = common::TempTree::new("metadata-copies-default");
    let default = write(&plan(VolumeLayout::Uniform(8), None), &tree, "default");
    let mut chosen = plan(VolumeLayout::Uniform(8), Some(MetadataCopies::Once));
    chosen
        .set_metadata_copies(MetadataCopies::Reference)
        .unwrap();
    let chosen = write(&chosen, &tree, "chosen");
    assert_eq!(default.len(), chosen.len());
    for (one, other) in default.iter().zip(&chosen) {
        assert_eq!(one.file_name(), other.file_name());
        assert!(
            std::fs::read(one).unwrap() == std::fs::read(other).unwrap(),
            "{one:?}"
        );
    }
}

#[test]
fn a_one_copy_set_verifies_and_repairs_without_its_index_and_a_carrier() {
    let tree = common::TempTree::new("metadata-copies-repair");
    let once = plan(VolumeLayout::Uniform(8), Some(MetadataCopies::Once));
    let paths = write(&once, &tree, "once");
    assert_eq!(paths.len(), 6);
    let id = once.input_set_id();
    let bytes = input();
    // 30 damaged blocks; four carriers of eight recovery blocks are left.
    let mut damaged = bytes.clone();
    for block in (0..BLOCKS - 1).step_by(6).take(30) {
        damaged[(block * BLOCK) as usize] ^= 0x5a;
    }
    let mut access = MemorySourceAccess::default();
    access.insert(SourceId(1), 2, damaged.into());
    let options = execution();
    let mut session = Par3RepairSession::new(id, Arc::new(access), options.clone()).unwrap();
    session.bind_file("data.bin", SourceId(1)).unwrap();
    for path in [&paths[1], &paths[3], &paths[4], &paths[5]] {
        for packet in common::scanned_packets(std::fs::read(path).unwrap(), &options) {
            session.merge(packet).unwrap();
        }
    }
    assert_eq!(session.assess().unwrap().status, RepairStatus::Ready);
    let repaired = tree.path().join("repaired");
    std::fs::create_dir_all(&repaired).unwrap();
    let report = session.repair(&repaired, false).unwrap();
    assert_eq!(report.reconstructed_blocks, 30);
    assert!(
        std::fs::read(repaired.join("data.bin")).unwrap() == bytes,
        "repair differs"
    );
}
