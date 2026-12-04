use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn run(root: &Path, args: &[&str], code: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "args={args:?}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn input(root: &Path, name: &str) -> Vec<u8> {
    let bytes: Vec<_> = (0..1024)
        .map(|index| ((index * 31 + index / 256) % 251) as u8)
        .collect();
    std::fs::write(root.join(name), &bytes).unwrap();
    bytes
}

/// Zero the payload of every Recovery Data packet in `path` whose recovery
/// block index `select`s, leaving the other packets and the file's shape alone.
fn damage_recovery_blocks(path: &Path, select: impl Fn(u64) -> bool) {
    let mut bytes = std::fs::read(path).unwrap();
    let mut damaged = 0;
    for (offset, packet) in par3_rs::scan_packets_from_path(path).unwrap() {
        let par3_rs::PacketBody::RecoveryData(recovery) = packet.body() else {
            continue;
        };
        if !select(recovery.recovery_block_index) {
            continue;
        }
        let start = offset as usize + par3_rs::HEADER_SIZE;
        let end = offset as usize + packet.len() as usize;
        bytes[start..end].fill(0);
        damaged += 1;
    }
    assert!(
        damaged > 0,
        "no selected recovery blocks in {}",
        path.display()
    );
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn many_carriers_keep_handle_headroom_for_verify_and_repair() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    let created = run(
        root,
        &[
            "par3",
            "create",
            "set",
            "data.bin",
            "-s",
            "256",
            "-c",
            "40",
            "--volume-blocks",
            "1",
        ],
        0,
    );
    assert!(created["outputs"].as_array().unwrap().len() > 32);
    run(root, &["par3", "verify", "set.par3"], 0);
    for auto in [false, true] {
        std::fs::remove_file(root.join("data.bin")).unwrap();
        if auto {
            run(root, &["auto", "."], 0);
        } else {
            run(root, &["par3", "repair", "set.par3"], 0);
        }
        assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
    }
}

#[test]
fn explicit_carrier_limit_counts_candidates_not_unrelated_siblings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "0"],
        0,
    );
    for index in 0..8 {
        std::fs::create_dir(root.join(format!("directory{index}"))).unwrap();
        std::fs::write(root.join(format!("unrelated{index}.txt")), b"unrelated").unwrap();
    }
    run(root, &["inspect", "set.par3", "--max-files", "1"], 0);
    run(
        root,
        &[
            "par3",
            "verify",
            "set.par3",
            "--max-files",
            "1",
            "--par-placement",
            "canonical",
        ],
        0,
    );
    // A clean smart verify needs no placement search. The unrelated candidates
    // exceed its search budget, but they are never enumerated.
    run(
        root,
        &[
            "par3",
            "verify",
            "set.par3",
            "--max-files",
            "1",
            "--par-placement",
            "smart",
        ],
        0,
    );
    let missing = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args([
            "par3",
            "verify",
            "set.par3",
            "--search-dir",
            "missing-directory",
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    std::fs::copy(root.join("set.par3"), root.join("renamed-recovery")).unwrap();
    let inspected = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args(["inspect", "set.par3", "--max-files", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(inspected.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&inspected.stderr).contains("max files"));
    run(
        root,
        &[
            "par3",
            "verify",
            "set.par3",
            "--max-files",
            "1",
            "--par-placement",
            "canonical",
        ],
        4,
    );
}

#[cfg(unix)]
#[test]
fn repair_dry_run_does_not_require_writable_destination() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "4"],
        0,
    );
    std::fs::remove_file(root.join("data.bin")).unwrap();
    let permissions = std::fs::metadata(root).unwrap().permissions();
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Restore permissions even if a regression makes the CLI fail.
    let result = std::panic::catch_unwind(|| {
        run(
            root,
            &[
                "par3",
                "repair",
                "set.par3",
                "--dry-run",
                "--par-placement",
                "canonical",
            ],
            0,
        )
    });
    std::fs::set_permissions(root, permissions).unwrap();
    result.unwrap();
    assert!(!root.join("data.bin").exists());
}

#[test]
fn overwrite_rejects_obsolete_carriers_before_changing_any_output() {
    for data_packets in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        input(root, "data.bin");
        let mut args = vec![
            "par3",
            "create",
            "set",
            "data.bin",
            "-s",
            "256",
            "-c",
            "4",
            "--volume-blocks",
            "1",
        ];
        if data_packets {
            args.push("--data-packets");
        }
        let old = run(root, &args, 0);
        let before: Vec<_> = old["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| {
                let path = root.join(name.as_str().unwrap());
                (path.clone(), std::fs::read(path).unwrap())
            })
            .collect();
        std::fs::write(root.join("data.bin"), vec![7; 1024]).unwrap();
        for dry in [true, false] {
            let mut replacement = vec![
                "par3",
                "create",
                "set",
                "data.bin",
                "-s",
                "256",
                "-c",
                "1",
                "--overwrite",
            ];
            if dry {
                replacement.push("--dry-run");
            }
            run(root, &replacement, 3);
            for (path, bytes) in &before {
                assert_eq!(&std::fs::read(path).unwrap(), bytes);
            }
        }
    }
}

#[test]
fn repair_and_auto_keep_renamed_sibling_carriers() {
    for auto in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let bytes = input(root, "data.bin");
        let created = run(
            root,
            &[
                "par3",
                "create",
                "set",
                "data.bin",
                "-s",
                "256",
                "-c",
                "4",
                "--volume-blocks",
                "1",
            ],
            0,
        );
        for (index, path) in created["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .skip(1)
            .enumerate()
        {
            let renamed = if index % 2 == 0 {
                format!("recovery{index}")
            } else {
                format!("recovery{index}.download")
            };
            std::fs::rename(root.join(path.as_str().unwrap()), root.join(renamed)).unwrap();
        }
        std::fs::remove_file(root.join("data.bin")).unwrap();
        if auto {
            run(root, &["auto", "."], 0);
        } else {
            run(root, &["par3", "repair", "set.par3"], 0);
        }
        assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
    }
}

#[test]
fn insufficient_par3_does_not_preempt_sufficient_par2() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    run(
        root,
        &[
            "par",
            "create",
            "set",
            "data.bin",
            "--block-size",
            "256",
            "--recovery-count",
            "4",
        ],
        0,
    );
    run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "0"],
        0,
    );
    std::fs::remove_file(root.join("data.bin")).unwrap();
    let report = run(root, &["auto", ".", "--par-placement", "canonical"], 0);
    let actions = report["executed_actions"].as_array().unwrap();
    assert_eq!(actions[0]["success"], false);
    assert!(
        actions
            .iter()
            .any(|action| action["action"] == "par_verify_repair" && action["success"] == true)
    );
    assert_eq!(actions.last().unwrap()["success"], true);
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
}

#[test]
fn repair_dry_run_enforces_cauchy_ceiling_but_does_not_limit_fft() {
    for codec in ["cauchy", "fft"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mut bytes = input(root, "data.bin");
        let mut create = vec![
            "par3", "create", "set", "data.bin", "-s", "256", "-c", "1", "--codec", codec,
        ];
        if codec == "fft" {
            create.extend(["--capacity-log2", "1"]);
        }
        run(root, &create, 0);
        bytes[0] ^= 1;
        std::fs::write(root.join("data.bin"), &bytes).unwrap();
        let expected = if codec == "cauchy" { 4 } else { 0 };
        run(
            root,
            &[
                "par3",
                "repair",
                "set.par3",
                "--dry-run",
                "--par3-max-lost-blocks",
                "0",
            ],
            expected,
        );
        assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
        run(
            root,
            &["par3", "repair", "set.par3", "--par3-max-lost-blocks", "0"],
            expected,
        );
    }
}

#[test]
fn repair_rejects_target_filesystem_aliases_before_installation() {
    use par3_rs::creation::{CreationOptions, CreationPlan, CreationSource};
    use par3_rs::source::{MemorySourceAccess, SourceId};
    use std::sync::Arc;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    // Virtual sources represent distinct names from a case-sensitive producer.
    let mut source = MemorySourceAccess::default();
    source.insert(SourceId(0), 0, Arc::from(&b"first member"[..]));
    source.insert(SourceId(1), 0, Arc::from(&b"second member"[..]));
    let members = [
        CreationSource {
            name: "A".into(),
            source: SourceId(0),
        },
        CreationSource {
            name: "a".into(),
            source: SourceId(1),
        },
    ];
    let plan = CreationPlan::build(
        Arc::new(source),
        &members,
        CreationOptions {
            block_size: 256,
            recovery_count: 0,
            // Both members are inline, so the set has no blocks for an FFT matrix.
            codec: par3_rs::creation::CreationCodec::Cauchy,
            ..CreationOptions::default()
        },
    )
    .unwrap();
    plan.execute(&root.join("set"), root).unwrap();
    std::fs::write(root.join("CaseProbe"), []).unwrap();
    let aliases = root.join("caseprobe").exists();
    std::fs::remove_file(root.join("CaseProbe")).unwrap();
    run(
        root,
        &["par3", "repair", "set.par3"],
        if aliases { 3 } else { 0 },
    );
    if aliases {
        assert!(!root.join("A").exists());
        assert!(!root.join("a").exists());
    } else {
        assert_eq!(std::fs::read(root.join("A")).unwrap(), b"first member");
        assert_eq!(std::fs::read(root.join("a")).unwrap(), b"second member");
    }
}

/// par3-rs issues no storage barriers; `--fsync` is the opt-in that syncs
/// the files `par3 create` and `par3 repair` wrote, and the report says
/// which way each run went. `--buffered` is gone, and verify writes nothing
/// so it takes no `--fsync`.
#[test]
fn create_and_repair_report_and_honour_fsync() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    let create = |stem: &str, extra: &[&str]| {
        let mut args = vec!["par3", "create", stem, "data.bin", "-s", "256", "-c", "2"];
        args.extend(extra);
        run(root, &args, 0)
    };
    let plain = create("plain.par3", &[]);
    assert_eq!(plain["fsync"], false);
    let synced = create("synced.par3", &["--fsync"]);
    assert_eq!(synced["fsync"], true);
    for (left, right) in plain["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(synced["outputs"].as_array().unwrap())
    {
        let left = std::fs::read(root.join(left.as_str().unwrap())).unwrap();
        let right = std::fs::read(root.join(right.as_str().unwrap())).unwrap();
        assert_eq!(left.len(), right.len());
    }
    run(root, &["par3", "verify", "synced.par3"], 0);

    let mut damaged = bytes.clone();
    damaged[10] ^= 0x80;
    std::fs::write(root.join("data.bin"), &damaged).unwrap();
    let repaired = run(root, &["par3", "repair", "synced.par3", "--fsync"], 0);
    assert_eq!(repaired["fsync"], true);
    assert_eq!(repaired["installed"].as_array().unwrap().len(), 1);
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);

    std::fs::write(root.join("data.bin"), &damaged).unwrap();
    let repaired = run(root, &["par3", "repair", "plain.par3"], 0);
    assert_eq!(repaired["fsync"], false);
    // Neither repair kept a backup: that takes --backup.
    assert!(repaired["installed"][0]["backup"].is_null());
    assert!(!root.join("data.bin.1").exists());
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);

    for args in [
        &["par3", "create", "gone.par3", "data.bin", "--buffered"][..],
        &["par3", "verify", "plain.par3", "--fsync"][..],
        &["par3", "repair", "plain.par3", "--no-backup"][..],
        &["par3", "verify", "plain.par3", "--no-backup"][..],
        &["par3", "inside", "repair", "plain.par3", "--no-backup"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn repair_help_lists_backup_and_not_no_backup() {
    for args in [
        &["par3", "repair", "--help"][..],
        &["par3", "inside", "repair", "--help"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("--backup"), "{args:?}: {help}");
        assert!(help.contains("numbered backup"), "{args:?}: {help}");
        assert!(!help.contains("--no-backup"), "{args:?}: {help}");
    }
}

#[test]
fn cauchy_create_verify_repair_preserves_clean_files_and_backups() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    std::fs::write(root.join("clean.txt"), b"keep this file").unwrap();
    let created = run(
        root,
        &[
            "par3",
            "create",
            "set.par3",
            "data.bin",
            "clean.txt",
            "-s",
            "256",
            "-c",
            "2",
            "--codec",
            "cauchy",
        ],
        0,
    );
    assert_eq!(created["outputs"][0], "set.par3");
    assert_eq!(created["codec"], "cauchy");
    run(root, &["par3", "verify", "set.par3"], 0);
    let clean_time = std::fs::metadata(root.join("clean.txt"))
        .unwrap()
        .modified()
        .unwrap();
    let mut damaged = bytes.clone();
    damaged[10] ^= 0x80;
    std::fs::write(root.join("data.bin"), &damaged).unwrap();
    let verify = run(root, &["par3", "verify", "set.par3"], 1);
    assert_eq!(verify["status"], "Ready");
    let planned = run(root, &["par3", "repair", "set.par3", "--dry-run"], 0);
    assert_eq!(planned["installed"], serde_json::json!([]));
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), damaged);
    let repaired = run(root, &["par3", "repair", "set.par3", "--backup"], 0);
    assert_eq!(repaired["installed"].as_array().unwrap().len(), 1);
    let backup = repaired["installed"][0]["backup"].as_str().unwrap();
    assert_eq!(std::fs::read(root.join(backup)).unwrap(), damaged);
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(root.join("clean.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        clean_time
    );
    run(root, &["par3", "verify", "set.par3"], 0);
}

/// Every `--read-strategy` shape reaches the same verdict on a source large
/// enough to be read from several threads, and reports the named shape
/// without detecting anything.
#[test]
fn read_strategies_agree() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let original: Vec<u8> = (0..9_500_000u32)
        .map(|index| ((index * 31 + index / 256) % 251) as u8)
        .collect();
    std::fs::write(root.join("data.bin"), &original).unwrap();
    run(
        root,
        &[
            "par3", "create", "set.par3", "data.bin", "-s", "65536", "-c", "4",
        ],
        0,
    );
    for damaged in [false, true] {
        let mut bytes = original.clone();
        if damaged {
            bytes[5_000_000] ^= 1;
        }
        std::fs::write(root.join("data.bin"), &bytes).unwrap();
        let mut verdicts = Vec::new();
        for shape in ["sequential", "positioned", "prefetch"] {
            let mut report = run(
                root,
                &["--read-strategy", shape, "par3", "verify", "set.par3"],
                i32::from(damaged),
            );
            assert_eq!(report["read_strategy"]["shape"], shape);
            assert!(report["read_strategy"]["medium"].is_null());
            assert_eq!(report["read_strategy"]["detection_syscalls"], 0);
            report.as_object_mut().unwrap().remove("read_strategy");
            verdicts.push(report);
        }
        assert!(verdicts.iter().all(|verdict| *verdict == verdicts[0]));
    }
}

/// Which matrix packets the carriers of `stem` hold: (Cauchy, FFT).
fn matrix_packets(root: &Path, stem: &str) -> (usize, usize) {
    let (mut cauchy, mut fft) = (0, 0);
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with(stem) || !name.ends_with(".par3") {
            continue;
        }
        for (_, packet) in par3_rs::scan_packets_from_path(&path).unwrap() {
            match packet.body() {
                par3_rs::PacketBody::CauchyMatrix(_) => cauchy += 1,
                par3_rs::PacketBody::FftMatrix(_) => fft += 1,
                _ => {}
            }
        }
    }
    (cauchy, fft)
}

/// A plain create writes an FFT set sized to the requested recovery, which
/// verifies and repairs; `--codec cauchy` still writes a Cauchy set.
#[test]
fn default_create_is_fft_and_cauchy_stays_selectable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    let created = run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "64", "-r", "40"],
        0,
    );
    // 16 blocks at 40% is 7 recovery blocks, held by a capacity of 8.
    assert_eq!(created["codec"], "fft");
    assert_eq!(created["capacity_log2"], 3);
    assert_eq!(created["interleave"], 0);
    assert_eq!(created["recovery_blocks"], 7);
    let (cauchy, fft) = matrix_packets(root, "set.");
    assert_eq!(cauchy, 0);
    assert!(fft > 0);
    run(root, &["par3", "verify", "set.par3"], 0);
    let mut damaged = bytes.clone();
    for block in [0usize, 3, 4, 9, 10, 11, 15] {
        damaged[block * 64 + 7] ^= 0x5a;
    }
    std::fs::write(root.join("data.bin"), &damaged).unwrap();
    run(root, &["par3", "verify", "set.par3"], 1);
    run(root, &["par3", "repair", "set.par3"], 0);
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);

    let created = run(
        root,
        &[
            "par3", "create", "other", "data.bin", "-s", "64", "-r", "40", "--codec", "cauchy",
        ],
        0,
    );
    assert_eq!(created["codec"], "cauchy");
    assert_eq!(created["capacity_log2"], serde_json::Value::Null);
    assert_eq!(created["recovery_blocks"], 7);
    let (cauchy, fft) = matrix_packets(root, "other.");
    assert!(cauchy > 0);
    assert_eq!(fft, 0);
}

/// A request no FFT geometry holds is a usage error that names the way to
/// a Cauchy set; FFT is never swapped for Cauchy behind the operator's back.
#[test]
fn a_request_beyond_every_fft_geometry_is_a_usage_error() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::write(root.join("one.bin"), [7u8; 64]).unwrap();
    std::fs::write(root.join("empty.bin"), []).unwrap();
    for args in [
        // One block can carry at most 32768 recovery blocks.
        &[
            "par3", "create", "set", "one.bin", "-s", "64", "-c", "32769",
        ][..],
        // No input block at all.
        &["par3", "create", "set", "empty.bin", "-s", "64", "-c", "0"][..],
        // A stream's length, and so its geometry, is unknown in advance.
        &[
            "par3", "create", "set", "-", "--name", "s.bin", "-s", "64", "-c", "2",
        ][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
            .current_dir(root)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("--codec cauchy"), "{args:?}: {stderr}");
        assert!(!root.join("set.par3").exists());
    }
    let created = run(
        root,
        &[
            "par3", "create", "set", "one.bin", "-s", "64", "-c", "32769", "--codec", "cauchy",
        ],
        0,
    );
    assert_eq!(created["codec"], "cauchy");
}

#[test]
fn fft_auto_repairs_missing_input_with_interleaved_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    let created = run(
        root,
        &[
            "par3",
            "create",
            "fft",
            "data.bin",
            "-s",
            "256",
            "-c",
            "4",
            "--codec",
            "fft",
            "--capacity-log2",
            "2",
            "--interleave",
            "1",
            "--volume-blocks",
            "2",
        ],
        0,
    );
    assert_eq!(created["cohorts"], 2);
    std::fs::remove_file(root.join("data.bin")).unwrap();
    let plan = run(root, &["inspect", "fft.par3"], 0);
    assert_eq!(plan["par3_sets"].as_array().unwrap().len(), 1);
    let auto = run(root, &["fft.par3"], 0);
    assert_eq!(auto["executed_actions"][0]["action"], "par3_verify_repair");
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
}

#[test]
fn data_only_and_deduplicated_creation_restore_aliases() {
    for dedup in ["aligned", "sliding"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let bytes = input(root, "first.bin");
        std::fs::write(root.join("alias.bin"), &bytes).unwrap();
        let created = run(
            root,
            &[
                "par3",
                "create",
                "data",
                "first.bin",
                "alias.bin",
                "-s",
                "256",
                "-c",
                "0",
                "--data-packets",
                "--dedup",
                dedup,
            ],
            0,
        );
        assert!(created["reused_blocks"].as_u64().unwrap() > 0);
        std::fs::remove_file(root.join("first.bin")).unwrap();
        std::fs::remove_file(root.join("alias.bin")).unwrap();
        run(root, &["par3", "repair", "data.par3"], 0);
        assert_eq!(std::fs::read(root.join("first.bin")).unwrap(), bytes);
        assert_eq!(std::fs::read(root.join("alias.bin")).unwrap(), bytes);
    }
}

#[test]
fn smart_placement_recovers_renamed_data_without_parity() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "0"],
        0,
    );
    std::fs::create_dir(root.join("candidates")).unwrap();
    std::fs::rename(root.join("data.bin"), root.join("candidates/renamed.bin")).unwrap();
    run(
        root,
        &["par3", "repair", "set.par3", "--par-placement", "canonical"],
        1,
    );
    run(
        root,
        &["par3", "repair", "set.par3", "--search-dir", "candidates"],
        0,
    );
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
}

#[test]
fn creation_dry_run_overwrite_and_resource_limits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    let args = [
        "par3", "create", "out/set", "data.bin", "-s", "256", "-r", "50",
    ];
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    run(root, &dry, 0);
    assert!(!root.join("out").exists());
    run(root, &args, 0);
    run(root, &args, 3);
    let mut overwrite = args.to_vec();
    overwrite.push("--overwrite");
    run(root, &overwrite, 0);
    run(
        root,
        &[
            "par3",
            "verify",
            "out/set.par3",
            "-C",
            ".",
            "--par3-memory-mib",
            "0",
        ],
        4,
    );
    let verify = run(root, &["par3", "verify", "out/set.par3", "-C", "."], 0);
    assert_eq!(verify["status"], "Complete");
}

#[test]
fn creation_places_a_relative_output_under_the_global_output_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    let created = run(
        root,
        &[
            "-o", "sets", "par3", "create", "set.par3", "data.bin", "-s", "256", "-r", "50",
        ],
        0,
    );
    assert!(root.join("sets/set.par3").is_file(), "{created}");
    assert!(!root.join("set.par3").exists());
    let verify = run(root, &["par3", "verify", "sets/set.par3", "-C", "."], 0);
    assert_eq!(verify["status"], "Complete");

    // An absolute OUTPUT wins over -o.
    let absolute = root.join("abs/set.par3");
    run(
        root,
        &[
            "-o",
            "sets",
            "par3",
            "create",
            absolute.to_str().unwrap(),
            "data.bin",
            "-s",
            "256",
            "-r",
            "50",
        ],
        0,
    );
    assert!(absolute.is_file());
    assert!(!root.join("sets/abs").exists());
}

#[test]
fn directory_requires_set_selection_and_invalid_carrier_fails_auto() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "a.bin");
    input(root, "b.bin");
    let a = run(root, &["par3", "create", "a", "a.bin", "-s", "256"], 0);
    run(root, &["par3", "create", "b", "b.bin", "-s", "256"], 0);
    run(root, &["par3", "verify", "."], 2);
    run(
        root,
        &[
            "par3",
            "verify",
            ".",
            "--set-id",
            a["set_id"].as_str().unwrap(),
        ],
        0,
    );
    std::fs::write(root.join("invalid.par3"), b"not a PAR3 packet").unwrap();
    // Auto errors are printed on stderr, matching other automatic pipeline failures.
    let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args(["auto", "invalid.par3"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn symlink_member_is_rejected_without_touching_its_target() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "4"],
        0,
    );
    std::fs::remove_file(root.join("data.bin")).unwrap();
    std::fs::write(root.join("outside.bin"), b"keep").unwrap();
    std::os::unix::fs::symlink("outside.bin", root.join("data.bin")).unwrap();
    run(root, &["par3", "repair", "set.par3"], 3);
    assert_eq!(std::fs::read(root.join("outside.bin")).unwrap(), b"keep");
}

#[test]
fn cleanup_resolves_separate_carriers_against_the_working_directory() {
    for (standalone, protect_all) in [(false, true), (true, true), (false, false), (true, false)] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::create_dir(root.join("protection")).unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/par2-rs/tests/fixtures/rar5_lz_plain");
        let mut names = Vec::new();
        for entry in std::fs::read_dir(fixture).unwrap() {
            let entry = entry.unwrap();
            if entry.path().extension().is_some_and(|ext| ext == "rar") {
                let name = entry.file_name().into_string().unwrap();
                std::fs::copy(entry.path(), root.join("data").join(&name)).unwrap();
                names.push(name);
            }
        }
        assert!(!names.is_empty());
        names.sort();
        let mut create = vec![
            "par3",
            "create",
            "protection/set",
            "--base-path",
            "data",
            "-s",
            "65536",
            "-c",
            "0",
            "--data-packets",
        ];
        assert!(names.len() > 1, "regression requires a multivolume archive");
        create.extend(
            names
                .iter()
                .take(if protect_all { names.len() } else { 1 })
                .map(String::as_str),
        );
        let created = run(root, &create, 0);
        std::fs::remove_file(root.join("data").join(&names[0])).unwrap();
        let mut auto = vec!["auto", "protection", "-C", "data", "--output", "extracted"];
        if !standalone {
            auto.extend(["--delete-sources", "--permanent-delete"]);
        }
        run(root, &auto, 0);
        if standalone {
            run(
                root,
                &[
                    "cleanup",
                    "protection",
                    "-C",
                    "data",
                    "--output",
                    "extracted",
                    "--permanent-delete",
                ],
                0,
            );
        }
        assert!(root.join("extracted/rar5_lz_plain_clip.mkv").is_file());
        for name in names {
            assert!(!root.join("data").join(name).exists());
        }
        for path in created["outputs"].as_array().unwrap() {
            assert!(!root.join(path.as_str().unwrap()).exists());
        }
    }
}

#[test]
fn auto_restores_rar_before_extraction_and_cleans_only_consumed_carriers() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/par2-rs/tests/fixtures/rar5_lz_plain");
    let mut names = Vec::new();
    for entry in std::fs::read_dir(fixture).unwrap() {
        let entry = entry.unwrap();
        if entry.path().extension().is_some_and(|ext| ext == "rar") {
            let name = entry.file_name().into_string().unwrap();
            std::fs::copy(entry.path(), root.join(&name)).unwrap();
            names.push(name);
        }
    }
    assert!(!names.is_empty(), "existing RAR corpus must be hydrated");
    names.sort();
    let mut args = vec![
        "par3",
        "create",
        "archive",
        "--block-size",
        "65536",
        "--recovery-count",
        "0",
        "--data-packets",
    ];
    args.extend(names.iter().map(String::as_str));
    let created = run(root, &args, 0);
    std::fs::remove_file(root.join(&names[0])).unwrap();
    let result = run(
        root,
        &["auto", ".", "--delete-sources", "--permanent-delete"],
        0,
    );
    assert_eq!(
        result["executed_actions"][0]["action"],
        "par3_verify_repair"
    );
    assert!(root.join("rar5_lz_plain_clip.mkv").is_file());
    for name in names {
        assert!(!root.join(name).exists());
    }
    for path in created["outputs"].as_array().unwrap() {
        assert!(!root.join(path.as_str().unwrap()).exists());
    }
}

#[test]
fn interleaved_recovery_counts_are_completed_to_whole_rows() {
    // Four blocks over two cohorts: 25% asks for one block, which is half a
    // row, and an explicit three is one and a half.
    for (flag, value) in [("-r", "25"), ("-c", "3"), ("-c", "1")] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let bytes = input(root, "data.bin");
        let created = run(
            root,
            &[
                "par3",
                "create",
                "set",
                "data.bin",
                "-s",
                "256",
                flag,
                value,
                "--codec",
                "fft",
                "--capacity-log2",
                "2",
                "--interleave",
                "1",
            ],
            0,
        );
        assert_eq!(created["cohorts"], 2, "{flag} {value}");
        let outputs: Vec<_> = created["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap().to_string())
            .collect();
        let rows = if value == "3" { 2 } else { 1 };
        let carried: u64 = outputs
            .iter()
            .filter_map(|path| path.rsplit_once('+'))
            .map(|(_, tail)| tail.trim_end_matches(".par3").parse::<u64>().unwrap())
            .sum();
        assert_eq!(carried, rows, "{flag} {value}: {outputs:?}");
        // Two rows hold a whole cohort's two blocks; one row does not.
        std::fs::remove_file(root.join("data.bin")).unwrap();
        let report = run(root, &["par3", "repair", "set.par3"], i32::from(rows == 1));
        if rows == 2 {
            assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
        } else {
            assert_eq!(report["status"], "NeedRecovery", "{flag} {value}");
        }
    }
}

#[test]
fn interleaved_first_recovery_inside_a_row_is_a_usage_error() {
    // No carrier name describes a partial row, so a first index that starts
    // inside one is refused as a command-line error naming the cohort count,
    // not as an engine-state failure.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args([
            "par3",
            "create",
            "set",
            "data.bin",
            "-s",
            "256",
            "--codec",
            "fft",
            "--capacity-log2",
            "2",
            "--interleave",
            "1",
            "--first-recovery",
            "1",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "stderr={stderr}");
    assert!(
        stderr.contains("--first-recovery must be a multiple of the cohort count (2)"),
        "stderr={stderr}"
    );
    assert!(!root.join("set.par3").exists());
}

#[test]
#[cfg(not(windows))] // the host itself refuses to create the reserved name
fn an_unsafe_protected_name_is_refused_as_an_unsafe_operation() {
    // A reserved device name is one this platform's repair could never write,
    // so creation refuses it before it writes a byte of the set, and that is a
    // rejected unsafe operation rather than a data failure.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "con.txt");
    let output = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args(["par3", "create", "set", "con.txt", "-s", "256"])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(3),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!root.join("set.par3").exists());
}

#[test]
fn fft_surplus_in_one_cohort_cannot_cover_the_other() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    input(root, "data.bin");
    run(
        root,
        &[
            "par3",
            "create",
            "set",
            "data.bin",
            "-s",
            "256",
            "-c",
            "4",
            "--codec",
            "fft",
            "--capacity-log2",
            "2",
            "--interleave",
            "1",
            "--volume-blocks",
            "2",
        ],
        0,
    );
    // A carrier holds one whole row, one recovery block per cohort, so a
    // cohort's recovery can only be lost inside the carriers, not with them.
    for name in ["set.vol0+1.par3", "set.vol1+1.par3"] {
        damage_recovery_blocks(&root.join(name), |index| index % 2 == 1);
    }
    std::fs::remove_file(root.join("data.bin")).unwrap();
    let report = run(
        root,
        &["par3", "repair", "set.par3", "--par-placement", "canonical"],
        1,
    );
    assert_eq!(report["status"], "NeedRecovery");
    assert_eq!(report["requirements"][0]["additional"], 0);
    assert_eq!(report["requirements"][1]["additional"], 2);
    assert!(!root.join("data.bin").exists());
}

#[test]
fn base_path_and_inline_empty_files_are_supported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir(root.join("inputs")).unwrap();
    std::fs::write(root.join("inputs/empty"), b"").unwrap();
    std::fs::write(root.join("inputs/tiny"), b"inline").unwrap();
    run(
        root,
        &[
            "par3",
            "create",
            "set",
            "empty",
            "tiny",
            "--codec",
            "cauchy",
            "--base-path",
            "inputs",
            "-c",
            "0",
        ],
        0,
    );
    std::fs::remove_file(root.join("inputs/empty")).unwrap();
    std::fs::remove_file(root.join("inputs/tiny")).unwrap();
    run(root, &["par3", "repair", "set.par3", "-C", "inputs"], 0);
    assert_eq!(std::fs::read(root.join("inputs/tiny")).unwrap(), b"inline");
    assert!(std::fs::read(root.join("inputs/empty")).unwrap().is_empty());
}

#[test]
fn auto_repairs_independent_copies_without_counting_rediscovery_twice() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir(root.join("one")).unwrap();
    std::fs::create_dir(root.join("two")).unwrap();
    let bytes = input(&root.join("one"), "data.bin");
    run(
        &root.join("one"),
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "4"],
        0,
    );
    for entry in std::fs::read_dir(root.join("one")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), root.join("two").join(entry.file_name())).unwrap();
    }
    std::fs::remove_file(root.join("one/data.bin")).unwrap();
    std::fs::remove_file(root.join("two/data.bin")).unwrap();
    let report = run(root, &["auto", ".", "--max-files", "10"], 0);
    assert_eq!(report["par3_sets"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read(root.join("one/data.bin")).unwrap(), bytes);
    assert_eq!(std::fs::read(root.join("two/data.bin")).unwrap(), bytes);
}

#[test]
fn auto_uses_valid_packets_despite_an_unusable_sibling_carrier() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    run(
        root,
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "4"],
        0,
    );
    // Model an unavailable carrier by truncation; no packet bytes are edited.
    std::fs::write(root.join("omitted.par3"), []).unwrap();
    std::fs::remove_file(root.join("data.bin")).unwrap();
    run(root, &["auto", "."], 0);
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
    assert!(root.join("omitted.par3").exists());
}

#[test]
fn directory_selection_uses_the_selected_carriers_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir(root.join("nested")).unwrap();
    let bytes = input(&root.join("nested"), "data.bin");
    run(
        &root.join("nested"),
        &["par3", "create", "set", "data.bin", "-s", "256", "-c", "4"],
        0,
    );
    run(root, &["par3", "verify", "."], 0);
    std::fs::remove_file(root.join("nested/data.bin")).unwrap();
    run(root, &["par3", "repair", "."], 0);
    assert_eq!(std::fs::read(root.join("nested/data.bin")).unwrap(), bytes);
    assert!(!root.join("data.bin").exists());
}

/// Overwrite the recovery data of every Recovery Data packet in `path` whose
/// recovery block index `select`s, leaving its identity fields readable.
fn damage_recovery_data(path: &Path, select: impl Fn(u64) -> bool) -> usize {
    let mut bytes = std::fs::read(path).unwrap();
    let mut damaged = 0;
    for (offset, packet) in par3_rs::scan_packets_from_path(path).unwrap() {
        let par3_rs::PacketBody::RecoveryData(recovery) = packet.body() else {
            continue;
        };
        if !select(recovery.recovery_block_index) {
            continue;
        }
        let start = offset as usize + par3_rs::HEADER_SIZE + 40;
        let end = offset as usize + packet.len() as usize;
        for byte in &mut bytes[start..end] {
            *byte ^= 0x5a;
        }
        damaged += 1;
    }
    std::fs::write(path, bytes).unwrap();
    damaged
}

#[test]
fn clean_verify_counts_recovery_unchecked_and_damage_refuses_a_bad_packet() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    run(
        root,
        &[
            "par3",
            "create",
            "set",
            "data.bin",
            "-s",
            "256",
            "-c",
            "4",
            "--volume-blocks",
            "1",
        ],
        0,
    );
    let mut damaged = 0;
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "par3")
        {
            damaged += damage_recovery_data(&path, |index| index == 0);
        }
    }
    assert_eq!(damaged, 1);

    // A clean verify steps over recovery data and says so.
    let clean = run(root, &["par3", "verify", "set.par3"], 0);
    assert_eq!(clean["status"], "Complete");
    assert_eq!(clean["recovery_checked"], false);
    assert_eq!(clean["unchecked_recovery_packets"], 4);
    // A strict one hashes it all and drops the damaged packet.
    let strict = run(root, &["--strict", "par3", "verify", "set.par3"], 0);
    assert_eq!(strict["status"], "Complete");
    assert_eq!(strict["recovery_checked"], true);
    assert_eq!(strict["unchecked_recovery_packets"], 0);

    // Four lost blocks need all four recovery packets: the damaged one is
    // refused, so the verify and the repair both come up one short.
    let mut lost = bytes.clone();
    for block in 0..4 {
        lost[block * 256] ^= 0xff;
    }
    std::fs::write(root.join("data.bin"), &lost).unwrap();
    let verify = run(root, &["par3", "verify", "set.par3"], 1);
    assert_eq!(verify["status"], "NeedRecovery");
    assert_eq!(verify["recovery_checked"], true);
    assert_eq!(
        verify["requirements"][0]["available"],
        serde_json::json!([1, 2, 3])
    );
    assert_eq!(verify["requirements"][0]["additional"], 1);
    let repair = run(root, &["par3", "repair", "set.par3"], 1);
    assert_eq!(repair["status"], "NeedRecovery");
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), lost);

    // Three lost blocks repair from the three sound packets.
    let mut three = bytes.clone();
    for block in 0..3 {
        three[block * 256] ^= 0xff;
    }
    std::fs::write(root.join("data.bin"), &three).unwrap();
    let repaired = run(root, &["par3", "repair", "set.par3"], 0);
    assert_eq!(repaired["status"], "Repaired");
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
}

#[test]
fn a_damaged_recovery_packet_falls_back_to_a_sound_copy_in_another_carrier() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bytes = input(root, "data.bin");
    run(
        root,
        &[
            "par3",
            "create",
            "set",
            "data.bin",
            "-s",
            "256",
            "-c",
            "4",
            "--volume-blocks",
            "1",
        ],
        0,
    );
    // The volume carrying recovery block 0, and a second carrier holding a
    // copy of it.
    let volume = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "par3")
                && par3_rs::scan_packets_from_path(path)
                    .unwrap()
                    .iter()
                    .any(|(_, packet)| {
                        matches!(
                            packet.body(),
                            par3_rs::PacketBody::RecoveryData(recovery)
                                if recovery.recovery_block_index == 0
                        )
                    })
        })
        .expect("a volume with recovery block 0");
    let copy = root.join("set.copy.par3");
    std::fs::copy(&volume, &copy).unwrap();
    let sound = std::fs::read(&volume).unwrap();

    // Four lost blocks need all four recovery packets. Whichever carrier is
    // read first holds the damaged copy, so damage each in turn: the check
    // that refuses it falls back to the sound one.
    let mut lost = bytes.clone();
    for block in 0..4 {
        lost[block * 256] ^= 0xff;
    }
    for damaged in [&volume, &copy] {
        std::fs::write(&volume, &sound).unwrap();
        std::fs::write(&copy, &sound).unwrap();
        assert_eq!(damage_recovery_data(damaged, |index| index == 0), 1);
        std::fs::write(root.join("data.bin"), &lost).unwrap();
        let verify = run(root, &["par3", "verify", "set.par3"], 1);
        assert_eq!(verify["status"], "Ready", "{}", damaged.display());
        assert_eq!(verify["requirements"][0]["additional"], 0);
        let repaired = run(root, &["par3", "repair", "set.par3"], 0);
        assert_eq!(repaired["status"], "Repaired", "{}", damaged.display());
        assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
    }
}
