use std::fs;
use std::path::Path;

use crate::{
    BlockSizing, DiskFileAccess, Par2CreateOutcome, Par2Creator, Par2CreatorOptions,
    RecoveryAmount, VerifyOptions, execute_repair, plan_repair, verify_all_with_options,
};

use super::*;

fn create(directory: &Path) -> (Par2CreateOutcome, Blake3Pin, Vec<u8>) {
    let data: Vec<u8> = (0..8435u32)
        .map(|value| value.wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect();
    let source = directory.join("source.bin");
    fs::write(&source, &data).unwrap();
    let mut options = Par2CreatorOptions::with_output(
        directory.join("set.par2"),
        Some(directory.to_path_buf()),
        vec![source],
    );
    options.block_sizing = BlockSizing::Bytes(8192);
    options.recovery_amount = RecoveryAmount::Count(8);
    let creator = Par2Creator::new(options);
    let (outcome, pin) = creator.create_blake3(&creator.plan().unwrap()).unwrap();
    (outcome, pin, data)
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

fn rewrite_md5(packet: &mut [u8]) {
    let hash = md5(&packet[32..]);
    packet[16..32].copy_from_slice(&hash);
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
    assert!(
        verifier
            .verify_directory(&set, directory.path(), &strict)
            .is_err()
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
    assert!(
        embedded
            .verify_directory(&set, directory.path(), &VerifyOptions::default())
            .is_err()
    );
    let rows_before = set.recovery_block_count();
    let mut embedded_verdict = verdict.clone();
    assert!(
        embedded
            .prepare_repair(&mut set, &mut embedded_verdict)
            .is_err()
    );
    assert_eq!(set.recovery_block_count(), rows_before);
    assert_eq!(
        embedded_verdict.recovery_blocks_available,
        verdict.recovery_blocks_available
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
fn bad_or_conflicting_pins_and_changed_standard_metadata_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let (made, pin, _) = create(directory.path());
    let set = Par2FileSet::from_paths(&made.output_paths).unwrap();
    let original = fs::read(&made.main_path).unwrap();
    let (ext, _) = packet_offset(&original, PacketType::Unknown(PACKET_TYPE)).unwrap();

    let wrong = Blake3Pin(blake3::hash(b"unrelated"));
    assert!(Blake3Verifier::open(&made.output_paths, &set, wrong).is_err());
    fs::write(&made.main_path, &original[..ext]).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_err());

    let mut bad_md5 = original.clone();
    bad_md5[ext + HEADER] ^= 1;
    fs::write(&made.main_path, bad_md5).unwrap();
    assert!(Blake3Verifier::open_unpinned(&made.output_paths, &set).is_err());

    let mut conflicting = original.clone();
    let mut second = original[ext..].to_vec();
    second[HEADER] ^= 1;
    rewrite_md5(&mut second);
    conflicting.extend_from_slice(&second);
    fs::write(&made.main_path, conflicting).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_err());
    assert!(Blake3Verifier::open_unpinned(&made.output_paths, &set).is_err());

    let mut changed = original.clone();
    let (at, header) = packet_offset(&changed, PacketType::FileDescription).unwrap();
    changed[at + HEADER + 16] ^= 1;
    rewrite_md5(&mut changed[at..at + header.length as usize]);
    fs::write(&made.main_path, changed).unwrap();
    assert!(Blake3Verifier::open(&made.output_paths, &set, pin).is_err());
}

#[cfg(unix)]
#[test]
fn pinned_verification_refuses_source_symlinks() {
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
    assert!(
        verifier
            .verify_directory(&set, directory.path(), &VerifyOptions::default())
            .is_err()
    );
}
