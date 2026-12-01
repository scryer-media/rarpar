#[path = "support/par2cmdline_turbo_support.rs"]
mod support;

use std::fs;
use std::path::{Path, PathBuf};

use par2_rs::{
    BlockSizing, Par2Creator, Par2CreatorOptions, Par2FileSet, Par2Repairer, Par2RepairerOptions,
    RecoveryAmount, VolumeScheme,
};
use tempfile::tempdir;

fn par2_files(directory: &Path, stem: &str) -> Vec<PathBuf> {
    let mut paths = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("par2"))
                && path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(stem))
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

#[test]
#[ignore = "requires a direct PAR2 compatibility executable"]
fn creation_interoperates_in_both_directions() {
    let binaries = support::par2_interop_binaries();
    assert!(
        !binaries.is_empty(),
        "no PAR2 interoperability binary is configured; set PAR2_INTEROP_BINARIES to a platform path list or PAR2_TURBO_BINARY to one executable"
    );

    let directory = tempdir().unwrap();
    fs::write(directory.path().join("empty.bin"), []).unwrap();
    fs::write(directory.path().join("odd.bin"), [1, 2, 3, 4, 5]).unwrap();
    fs::write(
        directory.path().join("payload.bin"),
        (0..4096)
            .map(|index| (index * 17) as u8)
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let mut local_options = Par2CreatorOptions::with_output(
        directory.path().join("local-set"),
        Some(directory.path().to_path_buf()),
        vec![
            directory.path().join("empty.bin"),
            directory.path().join("odd.bin"),
            directory.path().join("payload.bin"),
        ],
    );
    local_options.block_sizing = BlockSizing::Bytes(4);
    local_options.recovery_amount = RecoveryAmount::Count(8);
    local_options.volume_count = Some(3);
    local_options.volume_scheme = VolumeScheme::Variable;
    let local_creator = Par2Creator::new(local_options);
    let local_plan = local_creator.plan().unwrap();
    assert_eq!(local_plan.sources.len(), 2);
    assert!(
        local_plan
            .sources
            .iter()
            .all(|source| source.par2_name != "empty.bin")
    );
    assert_eq!(
        local_plan
            .volumes
            .iter()
            .map(|volume| volume.recovery_count)
            .collect::<Vec<_>>(),
        vec![3, 3, 2]
    );
    let local_outcome = local_creator.create(&local_plan).unwrap();

    for (index, binary) in binaries.iter().enumerate() {
        let binary_label = binary.display();
        let verify_local = support::run_par2_binary(
            binary,
            directory.path(),
            &["verify", local_outcome.main_path.to_str().unwrap()],
        );
        assert!(
            verify_local.status.success(),
            "{binary_label}: external verification of local output failed: {}",
            String::from_utf8_lossy(&verify_local.stderr)
        );

        fs::remove_file(directory.path().join("odd.bin")).unwrap();
        let repair_local = support::run_par2_binary(
            binary,
            directory.path(),
            &["repair", local_outcome.main_path.to_str().unwrap()],
        );
        assert!(
            repair_local.status.success(),
            "{binary_label}: external repair of local output failed: {}",
            String::from_utf8_lossy(&repair_local.stderr)
        );
        assert_eq!(
            fs::read(directory.path().join("odd.bin")).unwrap(),
            [1, 2, 3, 4, 5]
        );

        let external_stem = format!("external-set-{index}");
        let external_output = format!("{external_stem}.par2");
        let external_create_args = vec![
            "create",
            "-r150",
            "-n3",
            external_output.as_str(),
            "empty.bin",
            "odd.bin",
            "payload.bin",
        ];
        let external_create =
            support::run_par2_binary(binary, directory.path(), &external_create_args);
        assert!(
            external_create.status.success(),
            "{binary_label}: external creation failed: {}",
            String::from_utf8_lossy(&external_create.stderr)
        );
        let external_paths = par2_files(directory.path(), &external_stem);
        assert!(external_paths.len() > 1);
        let external_set = Par2FileSet::from_paths(&external_paths).unwrap();
        let mut local_options =
            Par2RepairerOptions::new(directory.path().to_path_buf(), external_paths.clone());
        local_options.file_set = Some(external_set);
        let verified = Par2Repairer::new(local_options).verify_or_repair().unwrap();
        assert_eq!(verified.verification.total_missing_blocks, 0);

        fs::remove_file(directory.path().join("odd.bin")).unwrap();
        let mut repair_options =
            Par2RepairerOptions::new(directory.path().to_path_buf(), external_paths);
        repair_options.repair = true;
        let repaired = Par2Repairer::new(repair_options)
            .verify_or_repair()
            .unwrap();
        assert_eq!(
            fs::read(directory.path().join("odd.bin")).unwrap(),
            [1, 2, 3, 4, 5]
        );
        assert!(matches!(
            repaired.status,
            par2_rs::Par2RepairStatus::Repaired | par2_rs::Par2RepairStatus::Verified
        ));
    }
}

const SLICE: u64 = 65536;

fn generated(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

/// Two sources and a set over them with room for both repairs below.
fn repairable_set(directory: &Path) -> (Vec<PathBuf>, Vec<(PathBuf, Vec<u8>)>) {
    let sources: Vec<(PathBuf, Vec<u8>)> =
        [(7 * SLICE as usize + 999, 11u32), (6 * SLICE as usize, 23)]
            .into_iter()
            .enumerate()
            .map(|(index, (len, seed))| {
                let path = directory.join(format!("data{index}.bin"));
                let bytes = generated(len, seed);
                fs::write(&path, &bytes).unwrap();
                (path, bytes)
            })
            .collect();
    let mut options = Par2CreatorOptions::with_output(
        directory.join("set.par2"),
        Some(directory.to_path_buf()),
        sources.iter().map(|(path, _)| path.clone()).collect(),
    );
    options.block_sizing = BlockSizing::Bytes(SLICE);
    options.recovery_amount = RecoveryAmount::Count(12);
    let creator = Par2Creator::new(options);
    let outcome = creator.create(&creator.plan().unwrap()).unwrap();
    (outcome.output_paths, sources)
}

/// Flip bytes in two slices of the first source, or delete the second.
fn damage(sources: &[(PathBuf, Vec<u8>)], deleted: bool) -> PathBuf {
    if deleted {
        fs::remove_file(&sources[1].0).unwrap();
        return sources[1].0.clone();
    }
    let mut bytes = sources[0].1.clone();
    bytes[2 * SLICE as usize + 5] ^= 0x20;
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&sources[0].0, bytes).unwrap();
    sources[0].0.clone()
}

fn on_threads<T: Send>(threads: usize, work: impl FnOnce() -> T + Send) -> T {
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap()
        .install(work)
}

/// A staged repair restores damaged and deleted files byte for byte, keeping
/// the damaged original as a backup or purging it, on one worker and on many.
#[test]
fn staged_repair_restores_files_byte_for_byte() {
    for deleted in [false, true] {
        for purge in [false, true] {
            for threads in [1, 8] {
                let label = format!("deleted={deleted} purge={purge} threads={threads}");
                let directory = tempdir().unwrap();
                let (paths, sources) = repairable_set(directory.path());
                let damaged = damage(&sources, deleted);
                let mut options = Par2RepairerOptions::new(directory.path().to_path_buf(), paths);
                options.repair = true;
                options.purge = purge;
                let outcome =
                    on_threads(threads, || Par2Repairer::new(options).verify_or_repair()).unwrap();
                assert_eq!(
                    outcome.status,
                    par2_rs::Par2RepairStatus::Repaired,
                    "{label}"
                );
                for (path, bytes) in &sources {
                    assert_eq!(&fs::read(path).unwrap(), bytes, "{label}");
                }
                let backup = damaged.with_file_name(format!(
                    "{}.1",
                    damaged.file_name().unwrap().to_string_lossy()
                ));
                assert_eq!(backup.exists(), !deleted && !purge, "{label}");
            }
        }
    }
}

/// A repair in place through `execute_repair_with_options` restores damaged
/// and deleted files byte for byte, on one worker and on many.
#[test]
fn in_place_repair_restores_files_byte_for_byte() {
    for deleted in [false, true] {
        for threads in [1, 8] {
            let label = format!("deleted={deleted} threads={threads}");
            let directory = tempdir().unwrap();
            let (paths, sources) = repairable_set(directory.path());
            damage(&sources, deleted);
            let set = Par2FileSet::from_paths(&paths).unwrap();
            let mut disk = par2_rs::DiskFileAccess::new(directory.path().to_path_buf(), &set);
            let verification = par2_rs::verify_all(&set, &disk);
            let plan = par2_rs::plan_repair(&set, &verification).unwrap();
            on_threads(threads, || {
                par2_rs::execute_repair_with_options(
                    &plan,
                    &set,
                    &mut disk,
                    &par2_rs::RepairOptions::default(),
                )
            })
            .unwrap();
            drop(disk);
            for (path, bytes) in &sources {
                assert_eq!(&fs::read(path).unwrap(), bytes, "{label}");
            }
        }
    }
}

/// The reference implementation verifies sets this crate repaired, staged
/// and in place.
#[test]
#[ignore = "requires a direct PAR2 compatibility executable"]
fn the_reference_verifies_sets_we_repaired() {
    let binaries = support::par2_interop_binaries();
    assert!(
        !binaries.is_empty(),
        "no PAR2 interoperability binary is configured; set PAR2_INTEROP_BINARIES to a platform path list or PAR2_TURBO_BINARY to one executable"
    );
    for binary in &binaries {
        for deleted in [false, true] {
            for staged in [false, true] {
                let label = format!("{} deleted={deleted} staged={staged}", binary.display());
                let directory = tempdir().unwrap();
                let (paths, sources) = repairable_set(directory.path());
                damage(&sources, deleted);
                if staged {
                    let mut options =
                        Par2RepairerOptions::new(directory.path().to_path_buf(), paths.clone());
                    options.repair = true;
                    // Purge would delete the PAR2 files the reference reads.
                    options.purge = false;
                    Par2Repairer::new(options).verify_or_repair().unwrap();
                } else {
                    let set = Par2FileSet::from_paths(&paths).unwrap();
                    let mut disk =
                        par2_rs::DiskFileAccess::new(directory.path().to_path_buf(), &set);
                    let verification = par2_rs::verify_all(&set, &disk);
                    let plan = par2_rs::plan_repair(&set, &verification).unwrap();
                    par2_rs::execute_repair_with_options(
                        &plan,
                        &set,
                        &mut disk,
                        &par2_rs::RepairOptions::default(),
                    )
                    .unwrap();
                }
                let verify = support::run_par2_binary(
                    binary,
                    directory.path(),
                    &["verify", paths[0].to_str().unwrap()],
                );
                assert!(
                    verify.status.success(),
                    "{label}: {:?}\n{}\n{}",
                    verify.status,
                    String::from_utf8_lossy(&verify.stdout),
                    String::from_utf8_lossy(&verify.stderr)
                );
            }
        }
    }
}
