use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarpar"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn fixture(parts: &[&str]) -> PathBuf {
    let mut path = repo_root();
    for part in parts {
        path.push(part);
    }
    path
}

fn copy_dir_recursive(source: &Path, dest: &Path) {
    std::fs::create_dir_all(dest).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let source_path = entry.path();
        let dest_path = dest.join(entry.file_name());
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            copy_dir_recursive(&source_path, &dest_path);
        } else if file_type.is_file() {
            std::fs::copy(&source_path, &dest_path).unwrap();
        }
    }
}

fn run(args: &[&OsStr]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn run_in_dir(dir: &Path, args: &[&OsStr]) -> Output {
    Command::new(bin())
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn run_with_input(args: &[&OsStr], input: &[u8]) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn root_version_reports_rarpar_version() {
    let output = run(&[OsStr::new("--version")]);
    assert!(
        output.status.success(),
        "--version failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!("rarpar {}", env!("CARGO_PKG_VERSION"))
    );
    assert!(!stdout.contains("UNRAR"));
}

#[test]
fn root_help_leads_with_natural_workflow() {
    let output = run(&[OsStr::new("--help")]);
    assert!(
        output.status.success(),
        "--help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("rarpar <path>"));
    assert!(stdout.contains("rarpar inspect --json <path>"));
    assert!(stdout.contains("rarpar cleanup --dry-run <path>"));
    assert!(!stdout.contains("UNRAR"));
}

#[test]
fn command_help_documents_mutation_safety() {
    let auto = run(&[OsStr::new("auto"), OsStr::new("--help")]);
    assert!(
        auto.status.success(),
        "auto --help failed: {}",
        String::from_utf8_lossy(&auto.stderr)
    );
    let auto_stdout = String::from_utf8_lossy(&auto.stdout);
    assert!(auto_stdout.contains("verification enabled"));
    assert!(auto_stdout.contains("verified successful extraction"));

    let cleanup = run(&[OsStr::new("cleanup"), OsStr::new("--help")]);
    assert!(
        cleanup.status.success(),
        "cleanup --help failed: {}",
        String::from_utf8_lossy(&cleanup.stderr)
    );
    let cleanup_stdout = String::from_utf8_lossy(&cleanup.stdout);
    assert!(cleanup_stdout.contains("Validate expected extracted outputs"));
    assert!(cleanup_stdout.contains("dry-run"));
}

#[test]
fn par_help_documents_canonical_placement_mode() {
    let output = run(&[
        OsStr::new("par"),
        OsStr::new("verify"),
        OsStr::new("--help"),
    ]);
    assert!(
        output.status.success(),
        "par verify --help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--par-placement"));
    assert!(stdout.contains("canonical"));
    assert!(stdout.contains("renamed or moved"));
}

#[test]
fn par_create_help_documents_output_and_file_contract() {
    let output = run(&[
        OsStr::new("par"),
        OsStr::new("create"),
        OsStr::new("--help"),
    ]);
    assert!(
        output.status.success(),
        "par create --help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("<OUTPUT>"));
    assert!(stdout.contains("<FILE>..."));
    assert!(stdout.contains("--block-size"));
    assert!(stdout.contains("--block-count"));
    assert!(stdout.contains("--recovery-percent"));
    assert!(stdout.contains("--recovery-count"));
    assert!(stdout.contains("--memory-mib"));
    assert!(stdout.contains("variable"));
    assert!(stdout.contains("uniform"));
    assert!(stdout.contains("limited"));
}

#[test]
fn par_create_rejects_missing_files_and_fractional_recovery_percent() {
    let missing_file = run(&[OsStr::new("par"), OsStr::new("create"), OsStr::new("set")]);
    assert_eq!(missing_file.status.code(), Some(2));

    let fractional_percent = run(&[
        OsStr::new("par"),
        OsStr::new("create"),
        OsStr::new("set"),
        OsStr::new("input.bin"),
        OsStr::new("--recovery-percent"),
        OsStr::new("5.5"),
    ]);
    assert_eq!(fractional_percent.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&fractional_percent.stderr).contains("invalid value"));
}

#[test]
fn par_create_rejects_volume_count_above_public_limit() {
    let output = run(&[
        OsStr::new("par"),
        OsStr::new("create"),
        OsStr::new("set"),
        OsStr::new("input.bin"),
        OsStr::new("--volume-count"),
        OsStr::new("32"),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid value"));
}

#[test]
fn par_create_dry_run_reports_real_plan_without_outputs() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("input.bin"), b"123456789").unwrap();
    let output_path = temp.path().join("set");

    let output = run_in_dir(
        temp.path(),
        &[
            OsStr::new("--dry-run"),
            OsStr::new("--json"),
            OsStr::new("par"),
            OsStr::new("create"),
            output_path.as_os_str(),
            OsStr::new("--block-size"),
            OsStr::new("4"),
            OsStr::new("--recovery-count"),
            OsStr::new("1"),
            OsStr::new("input.bin"),
        ],
    );
    assert!(
        output.status.success(),
        "dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "create");
    assert_eq!(report["status"], "planned");
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["plan"]["slice_size"], 4);
    assert_eq!(report["plan"]["file_count"], 1);
    assert_eq!(report["plan"]["volume_count"], 1);
    assert_eq!(report["plan"]["volume_scheme"], "variable");
    assert_eq!(report["plan"]["source_slice_count"], 3);
    assert_eq!(report["plan"]["recovery_count"], 1);
    assert_eq!(report["plan"]["sources"][0]["par2_name"], "input.bin");
    assert_eq!(
        report["plan"]["recovery_set_id"].as_str().unwrap().len(),
        32
    );
    assert!(report["plan"]["memory"]["controller_overhead_blocks"].is_number());
    assert!(report["plan"]["memory"]["critical_packet_bytes"].is_number());
    assert!(report["plan"]["memory"]["main_file_id_workspace_bytes"].is_number());
    assert!(report["plan"]["memory"]["packet_build_workspace_bytes"].is_number());
    assert!(report["plan"]["memory"]["validation_workspace_bytes"].is_number());
    assert!(report["plan"]["memory"]["total_creation_peak_bytes"].is_number());
    assert_eq!(report["plan"]["backend_selected"], "cpu");
    assert_eq!(report["outcome"]["backend_selected"], "cpu");
    assert_eq!(report["outcome"]["dry_run"], true);
    for path in report["plan"]["output_paths"].as_array().unwrap() {
        assert!(!Path::new(path.as_str().unwrap()).exists());
    }
}

#[test]
fn par_create_json_reports_real_outcome_and_writes_outputs() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("input.bin"), b"123456789").unwrap();
    let output_path = temp.path().join("set");

    let output = run_in_dir(
        temp.path(),
        &[
            OsStr::new("--json"),
            OsStr::new("par"),
            OsStr::new("create"),
            output_path.as_os_str(),
            OsStr::new("--block-size"),
            OsStr::new("4"),
            OsStr::new("--recovery-count"),
            OsStr::new("1"),
            OsStr::new("--volume-count"),
            OsStr::new("1"),
            OsStr::new("--volume-scheme"),
            OsStr::new("uniform"),
            OsStr::new("input.bin"),
        ],
    );
    assert!(
        output.status.success(),
        "create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "created");
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["outcome"]["backend_requested"], "cpu");
    assert_eq!(report["outcome"]["backend_selected"], "cpu");
    assert_eq!(report["outcome"]["dry_run"], false);
    assert_eq!(report["outcome"]["recovery_count"], 1);
    assert!(report["outcome"]["bytes_written"].as_u64().unwrap() > 0);
    assert_eq!(
        report["outcome"]["output_paths"].as_array().unwrap().len(),
        2
    );
    for path in report["outcome"]["output_paths"].as_array().unwrap() {
        assert!(Path::new(path.as_str().unwrap()).is_file());
    }
}

#[test]
fn experimental_blake3_cli_creates_checks_and_repairs_a_set() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("data.bin");
    let original = vec![0x37; 2 * 1024 * 1024 + 19];
    std::fs::write(temp.path().join("tail.bin"), b"partial slice").unwrap();
    std::fs::write(&source, &original).unwrap();
    let invoke = |args: &[&str]| {
        Command::new(bin())
            .current_dir(temp.path())
            .args(args)
            .output()
            .unwrap()
    };
    let create = invoke(&[
        "par",
        "create",
        "--json",
        "--experimental-blake3",
        "-s",
        "1048580",
        "--recovery-count",
        "2",
        "set.par2",
        "data.bin",
        "tail.bin",
    ]);
    assert_success(&create, "experimental create");
    let verify = invoke(&[
        "par",
        "verify",
        "--quiet",
        "--experimental-blake3",
        "set.par2",
    ]);
    assert_success(&verify, "embedded verification");
    assert!(
        verify.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let mut damaged = original.clone();
    damaged[3] ^= 1;
    std::fs::write(&source, &damaged).unwrap();
    for mode in ["--quiet", "--json"] {
        let output = invoke(&["par", "verify", mode, "--experimental-blake3", "set.par2"]);
        assert!(!output.status.success());
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if mode == "--json" {
            assert!(serde_json::from_slice::<serde_json::Value>(&output.stdout).is_ok());
        }
    }
    let repair = invoke(&["par", "repair", "set.par2"]);
    assert_success(&repair, "BLAKE3 repair with valid metadata");
    assert!(
        repair.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&repair.stderr)
    );
    assert_eq!(std::fs::read(&source).unwrap(), original);
    // Damage the extension packet in every output while preserving the
    // standard packets; one damaged copy alone keeps the BLAKE3 path.
    let outputs: Vec<_> = std::fs::read_dir(temp.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "par2"))
        .collect();
    assert!(outputs.len() > 1);
    for path in &outputs {
        let mut packets = std::fs::read(path).unwrap();
        let offset = packets
            .windows(16)
            .position(|kind| kind == b"b3sumIDXv01\0\0\0\0\0")
            .unwrap();
        packets[offset + 16] ^= 1;
        std::fs::write(path, packets).unwrap();
    }
    // With healthy sources, only the damaged BLAKE3 index can trigger this fallback.
    std::fs::write(&source, &original).unwrap();
    let verify = invoke(&["par", "verify", "set.par2"]);
    assert_success(&verify, "standard verify with a corrupt BLAKE3 index");
    assert!(String::from_utf8_lossy(&verify.stderr).contains("using standard PAR2 checks"));
    std::fs::write(&source, &damaged).unwrap();
    let repair = invoke(&["par", "repair", "--experimental-blake3", "set.par2"]);
    assert_success(&repair, "standard repair after a BLAKE3 mismatch");
    assert!(String::from_utf8_lossy(&repair.stderr).contains("using standard PAR2 checks"));
    assert_eq!(std::fs::read(&source).unwrap(), original);
    assert_success(
        &invoke(&["par", "verify", "--strict", "set.par2"]),
        "standard verify",
    );
}

/// `par create`, `verify` and `repair` report the BLAKE3 index pin, the same
/// value each time, in text and in `--json`.
#[test]
fn par_commands_report_the_blake3_pin() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("data.bin");
    let original: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&source, &original).unwrap();
    let invoke = |args: &[&str]| {
        Command::new(bin())
            .current_dir(temp.path())
            .args(args)
            .output()
            .unwrap()
    };
    let json = |output: &std::process::Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let create = invoke(&[
        "--json",
        "par",
        "create",
        "-s",
        "65536",
        "--recovery-count",
        "2",
        "set.par2",
        "data.bin",
    ]);
    assert_success(&create, "create");
    let pin = json(&create)["outcome"]["blake3_pin"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(pin.len(), 64);
    assert!(pin.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let verify = invoke(&["--json", "par", "verify", "set.par2"]);
    assert_success(&verify, "verify");
    assert_eq!(json(&verify)["blake3_pin"], pin.as_str());
    let verify = invoke(&["par", "verify", "set.par2"]);
    assert_success(&verify, "text verify");
    assert!(String::from_utf8_lossy(&verify.stdout).contains(&format!("blake3 pin: {pin}")));

    let mut damaged = original.clone();
    damaged[70_000] ^= 1;
    std::fs::write(&source, &damaged).unwrap();
    let repair = invoke(&["--json", "par", "repair", "set.par2"]);
    assert_success(&repair, "repair");
    assert_eq!(json(&repair)["blake3_pin"], pin.as_str());
    assert_eq!(std::fs::read(&source).unwrap(), original);

    // Text create prints the pin; a set without the index has none.
    let again = tempfile::tempdir().unwrap();
    std::fs::write(again.path().join("data.bin"), &original).unwrap();
    let run = |args: &[&str]| {
        Command::new(bin())
            .current_dir(again.path())
            .args(args)
            .output()
            .unwrap()
    };
    let text = run(&[
        "par",
        "create",
        "-s",
        "65536",
        "--recovery-count",
        "2",
        "a.par2",
        "data.bin",
    ]);
    assert_success(&text, "text create");
    assert!(String::from_utf8_lossy(&text.stderr).contains(&format!("blake3 pin: {pin}")));
    let standard = run(&[
        "--json",
        "par",
        "create",
        "--no-blake3",
        "-s",
        "65536",
        "--recovery-count",
        "2",
        "b.par2",
        "data.bin",
    ]);
    assert_success(&standard, "create without the index");
    assert!(json(&standard)["outcome"]["blake3_pin"].is_null());
    let verify = run(&["--json", "par", "verify", "b.par2"]);
    assert_success(&verify, "standard verify");
    assert!(json(&verify)["blake3_pin"].is_null());
}

/// Every `--read-strategy` shape creates the same set and reaches the same
/// verdicts, with and without the BLAKE3 index, and reports the named shape
/// without detecting anything.
#[test]
fn par_read_strategies_agree() {
    let temp = tempfile::tempdir().unwrap();
    let original: Vec<u8> = (0..9_500_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(temp.path().join("data.bin"), &original).unwrap();
    let invoke = |args: &[&str]| {
        let output = Command::new(bin())
            .current_dir(temp.path())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), json)
    };
    let shapes = ["sequential", "positioned", "prefetch"];
    for index in [true, false] {
        let mut sets = Vec::new();
        for shape in shapes {
            let name = format!("{shape}-{index}.par2");
            let mut args = vec!["--read-strategy", shape, "par", "create", "-s", "65536"];
            if !index {
                args.push("--no-blake3");
            }
            args.extend(["--recovery-count", "4", &name, "data.bin"]);
            let (code, _) = invoke(&args);
            assert_eq!(code, Some(0), "create {shape}");
            sets.push(name);
        }
        let first = std::fs::read(temp.path().join(&sets[0])).unwrap();
        for set in &sets[1..] {
            assert_eq!(
                std::fs::read(temp.path().join(set)).unwrap(),
                first,
                "{set}"
            );
        }
        for damaged in [false, true] {
            let mut bytes = original.clone();
            if damaged {
                bytes[5_000_000] ^= 1;
            }
            std::fs::write(temp.path().join("data.bin"), &bytes).unwrap();
            let mut verdicts = Vec::new();
            for shape in shapes {
                let (code, json) = invoke(&["--read-strategy", shape, "par", "verify", &sets[0]]);
                assert_eq!(json["read_strategy"]["shape"], shape);
                assert_eq!(json["read_strategy"]["requested"], shape);
                assert!(json["read_strategy"]["medium"].is_null());
                assert_eq!(json["read_strategy"]["detection_syscalls"], 0);
                // The message leads with the elapsed time.
                let message = json["message"].as_str().unwrap();
                let message = message.split_once(": ").map_or(message, |(_, rest)| rest);
                verdicts.push((code, json["success"].clone(), message.to_owned()));
            }
            assert_eq!(verdicts[0].0, Some(if damaged { 1 } else { 0 }));
            assert!(
                verdicts.iter().all(|verdict| *verdict == verdicts[0]),
                "{verdicts:?}"
            );
        }
        std::fs::write(temp.path().join("data.bin"), &original).unwrap();
    }
}

/// `par create` embeds the BLAKE3 index unless `--no-blake3` is given, and
/// writes a standard set when the index cannot cover the plan.
#[test]
fn par_create_embeds_the_blake3_index_unless_disabled() {
    let has_index = |dir: &Path| {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "par2"))
            .any(|path| {
                std::fs::read(path)
                    .unwrap()
                    .windows(16)
                    .any(|kind| kind == b"b3sumIDXv01\0\0\0\0\0")
            })
    };
    let create = |extra: &[&str]| {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("data.bin"), vec![0x5a; 200_000]).unwrap();
        let mut args = vec!["par", "create", "--quiet", "-s", "65536"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["set.par2", "data.bin"]);
        let output = Command::new(bin())
            .current_dir(temp.path())
            .args(&args)
            .output()
            .unwrap();
        (temp, output)
    };

    let (dir, output) = create(&["--recovery-count", "2"]);
    assert_success(&output, "default create");
    assert!(has_index(dir.path()));

    let (dir, output) = create(&["--recovery-count", "2", "--experimental-blake3"]);
    assert_success(&output, "create with the former flag");
    assert!(has_index(dir.path()));

    let (dir, output) = create(&["--recovery-count", "2", "--no-blake3"]);
    assert_success(&output, "create without the index");
    assert!(!has_index(dir.path()));
    let verify = Command::new(bin())
        .current_dir(dir.path())
        .args(["par", "verify", "set.par2"])
        .output()
        .unwrap();
    assert_success(&verify, "standard verify");
    assert!(verify.stderr.is_empty());

    // No recovery rows: outside what the index covers, so a standard set.
    let (dir, output) = create(&["--recovery-count", "0"]);
    assert_success(&output, "create without recovery rows");
    assert!(!has_index(dir.path()));

    let (_dir, output) = create(&["--no-blake3", "--experimental-blake3"]);
    assert!(!output.status.success());
}

/// A source that grew is damage on a set without the BLAKE3 index too:
/// repair rebuilds its damaged slices and trims it to the described length.
#[test]
fn par_repair_without_the_index_truncates_a_source_longer_than_described() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write(dir.join("data.bin"), &original).unwrap();
    let invoke = |args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let create = invoke(&[
        "par",
        "create",
        "--quiet",
        "--no-blake3",
        "-s",
        "65536",
        "--recovery-count",
        "4",
        "set.par2",
        "data.bin",
    ]);
    assert_success(&create, "create without the index");

    let mut grown = original.clone();
    grown.extend_from_slice(b"appended");
    grown[100] ^= 1;
    std::fs::write(dir.join("data.bin"), &grown).unwrap();
    let verify = invoke(&["par", "verify", "set.par2"]);
    assert!(!verify.status.success());
    let output = invoke(&["par", "repair", "set.par2"]);
    assert_success(&output, "repair of an oversized, damaged source");
    assert!(String::from_utf8_lossy(&output.stdout).contains("truncated 1 file(s)"));
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
}

/// On a set with the BLAKE3 index, a source that is only longer than
/// described, and sits in a search directory, is restored into the set's
/// directory at its described length.
#[test]
fn par_repair_restores_an_oversized_source_from_a_search_directory() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write(dir.join("data.bin"), &original).unwrap();
    let invoke = |args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let create = invoke(&[
        "par",
        "create",
        "--quiet",
        "-s",
        "65536",
        "--recovery-count",
        "4",
        "set.par2",
        "data.bin",
    ]);
    assert_success(&create, "create");

    let mut grown = original.clone();
    grown.extend_from_slice(b"appended");
    std::fs::remove_file(dir.join("data.bin")).unwrap();
    std::fs::create_dir(dir.join("elsewhere")).unwrap();
    std::fs::write(dir.join("elsewhere/data.bin"), &grown).unwrap();
    let output = invoke(&["par", "repair", "--search-dir", "elsewhere", "set.par2"]);
    assert_success(&output, "repair from a search directory");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
    assert_eq!(
        std::fs::read(dir.join("elsewhere/data.bin")).unwrap(),
        grown
    );
    let verify = invoke(&["par", "verify", "set.par2"]);
    assert_success(&verify, "verify after the repair");
}

/// Every packet of every .par2 file in `dir`, passed to `edit` and re-signed
/// with the packet MD5 that follows from its new bytes.
fn rewrite_par2_packets(dir: &Path, mut edit: impl FnMut(&mut [u8])) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(OsStr::to_str) != Some("par2") {
            continue;
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let mut at = 0;
        while at + 64 <= bytes.len() {
            assert_eq!(&bytes[at..at + 8], b"PAR2\0PKT");
            let len = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
            let packet = &mut bytes[at..at + len];
            edit(packet);
            let digest = par2_rs::checksum::md5(&packet[32..]);
            packet[16..32].copy_from_slice(&digest);
            at += len;
        }
        std::fs::write(&path, bytes).unwrap();
    }
}

/// An index whose whole-file digest is wrong does not fail a repair that
/// restored the file: the repair is confirmed with the standard checks.
#[test]
fn par_repair_succeeds_when_the_index_file_digest_is_wrong() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write(dir.join("data.bin"), &original).unwrap();
    let invoke = |args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let create = invoke(&[
        "par",
        "create",
        "--quiet",
        "-s",
        "65536",
        "--recovery-count",
        "4",
        "set.par2",
        "data.bin",
    ]);
    assert_success(&create, "create");
    // The index body: a 44-byte header, then each file's whole-file and
    // prefix digests.
    let mut edited = 0;
    rewrite_par2_packets(dir, |packet| {
        if &packet[48..64] == b"b3sumIDXv01\0\0\0\0\0" {
            packet[64 + 44] ^= 1;
            edited += 1;
        }
    });
    assert!(edited > 0, "the set carries the index");

    let mut damaged = original.clone();
    damaged[2 * 65536 + 5] ^= 0x20;
    std::fs::write(dir.join("data.bin"), &damaged).unwrap();
    let output = invoke(&["par", "repair", "set.par2"]);
    assert_success(&output, "repair under a wrong whole-file digest");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("verifying the repair with standard PAR2 checks"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
}

/// Repair restores a damaged file and a deleted one byte for byte, with and
/// without the BLAKE3 index, on one worker thread and on many, in default and
/// strict mode. Rebuilt slices are checked as they are written.
#[test]
fn par_repair_restores_damaged_and_deleted_files_byte_for_byte() {
    const SLICE: usize = 65536;
    let generated = |len: usize, mut state: u32| -> Vec<u8> {
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    };
    let first = generated(7 * SLICE + 999, 0x1234_5679);
    let second = generated(6 * SLICE + 3, 0x0bad_cafd);
    for index in [true, false] {
        for threads in ["1", "8"] {
            for strict in [false, true] {
                let label = format!("index={index} threads={threads} strict={strict}");
                let temp = tempfile::tempdir().unwrap();
                let dir = temp.path();
                std::fs::write(dir.join("a.bin"), &first).unwrap();
                std::fs::write(dir.join("b.bin"), &second).unwrap();
                let invoke = |args: &[&str]| {
                    Command::new(bin())
                        .current_dir(dir)
                        .env("RAYON_NUM_THREADS", threads)
                        .args(args)
                        .output()
                        .unwrap()
                };
                let mut create = vec!["par", "create", "--quiet", "-s", "65536"];
                if !index {
                    create.push("--no-blake3");
                }
                create.extend_from_slice(&["--recovery-count", "12", "set.par2", "a.bin", "b.bin"]);
                assert_success(&invoke(&create), &label);

                let mut damaged = first.clone();
                damaged[2 * SLICE + 5] ^= 0x20;
                let last = damaged.len() - 1;
                damaged[last] ^= 1;
                std::fs::write(dir.join("a.bin"), &damaged).unwrap();
                std::fs::remove_file(dir.join("b.bin")).unwrap();

                let mut repair = vec!["par", "repair"];
                if strict {
                    repair.push("--strict");
                }
                repair.push("set.par2");
                assert_success(&invoke(&repair), &label);
                assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), first, "{label}");
                assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), second, "{label}");
                assert_success(&invoke(&["par", "verify", "set.par2"]), &label);
            }
        }
    }
}

/// Bytes inserted into or deleted from a source shift every later slice. A
/// repair finds those slices at their new offsets, moves them back, and
/// rebuilds only the slices the edit itself destroyed, with and without the
/// BLAKE3 index.
#[test]
fn par_repair_moves_displaced_slices_back_into_place() {
    const SLICE: usize = 65536;
    let mut state = 0x9e37_79b9u32;
    let original: Vec<u8> = (0..40 * SLICE + 3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let edit = |offset: usize, delete: usize, insert: &[u8]| {
        let mut bytes = original.clone();
        bytes.splice(offset..offset + delete, insert.iter().copied());
        bytes
    };
    // (case, damaged bytes, displaced slices, rebuilt slices)
    let cases = [
        ("insert", edit(10 * SLICE + 5, 0, &[0xa5; 1000]), 30, 1),
        ("delete", edit(10 * SLICE + 5, 1000, &[]), 30, 1),
        ("insert at 0", edit(0, 0, &[0x11; 1000]), 41, 0),
    ];
    for index in [true, false] {
        for (case, damaged, moved, rebuilt) in &cases {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            std::fs::write(dir.join("data.bin"), &original).unwrap();
            std::fs::write(dir.join("other.bin"), &original[..5 * SLICE]).unwrap();
            let invoke = |args: &[&str]| {
                Command::new(bin())
                    .current_dir(dir)
                    .args(args)
                    .output()
                    .unwrap()
            };
            let mut create = vec!["par", "create", "--quiet", "-s", "65536"];
            create.extend_from_slice(&["--recovery-count", "2"]);
            if !index {
                create.push("--no-blake3");
            }
            create.extend_from_slice(&["set.par2", "data.bin", "other.bin"]);
            assert_success(&invoke(&create), "create");
            std::fs::write(dir.join("data.bin"), damaged).unwrap();
            let label = format!("{case}, index {index}");

            let dry = invoke(&["par", "repair", "--dry-run", "set.par2"]);
            assert_success(&dry, &label);
            let stdout = String::from_utf8_lossy(&dry.stdout);
            assert!(
                stdout.contains(&format!("would move {moved} displaced slice(s)")),
                "{label}: {stdout}"
            );
            assert_eq!(&std::fs::read(dir.join("data.bin")).unwrap(), damaged);

            let output = invoke(&["par", "repair", "set.par2"]);
            assert_success(&output, &label);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains(&format!("moved {moved} displaced slice(s) into place")),
                "{label}: {stdout}"
            );
            assert!(
                stdout.contains(&format!("repairing {rebuilt} slice(s)")),
                "{label}: {stdout}"
            );
            assert!(
                std::fs::read(dir.join("data.bin")).unwrap() == original,
                "{label}"
            );
            assert_success(&invoke(&["par", "verify", "--strict", "set.par2"]), &label);
            let leftovers: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|name| name.to_string_lossy().starts_with(".weaver-par2-repair"))
                .collect();
            assert!(leftovers.is_empty(), "{label}: {leftovers:?}");
        }
    }
}

/// Displaced slices count towards what a repair has, but slices that are
/// truly damaged still have to fit the recovery data: past it the repair
/// reports the deficit and writes nothing.
#[test]
fn par_repair_counts_displaced_slices_against_corruption() {
    const SLICE: usize = 65536;
    let mut state = 0x2545_f491u32;
    let original: Vec<u8> = (0..30 * SLICE)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    // 50 bytes inserted into slice 3, then slices 12 and 20 (and 25)
    // corrupted at their displaced offsets.
    let damage = |corrupt: &[usize]| {
        let mut bytes = original.clone();
        bytes.splice(3 * SLICE + 100..3 * SLICE + 100, [0x77; 50]);
        for slice in corrupt {
            bytes[slice * SLICE + 500] ^= 0xff;
        }
        bytes
    };
    for (corrupt, success) in [(&[12usize, 20][..], true), (&[12, 20, 25][..], false)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::write(dir.join("data.bin"), &original).unwrap();
        let invoke = |args: &[&str]| {
            Command::new(bin())
                .current_dir(dir)
                .args(args)
                .output()
                .unwrap()
        };
        assert_success(
            &invoke(&[
                "par",
                "create",
                "--quiet",
                "--no-blake3",
                "-s",
                "65536",
                "--recovery-count",
                "3",
                "set.par2",
                "data.bin",
            ]),
            "create",
        );
        let damaged = damage(corrupt);
        std::fs::write(dir.join("data.bin"), &damaged).unwrap();
        let output = invoke(&["par", "repair", "set.par2"]);
        assert_eq!(output.status.success(), success, "{corrupt:?}");
        if success {
            assert!(std::fs::read(dir.join("data.bin")).unwrap() == original);
        } else {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                text.contains("repairability: insufficient (need 4, have 3, deficit 1)"),
                "{text}"
            );
            assert!(std::fs::read(dir.join("data.bin")).unwrap() == damaged);
        }
    }
}

/// A BLAKE3 set of `data.bin` and `tail.bin` in `dir`, with its index and
/// recovery volumes. Returns the original `data.bin` bytes.
fn experimental_blake3_set(dir: &Path) -> Vec<u8> {
    let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write(dir.join("data.bin"), &original).unwrap();
    std::fs::write(dir.join("tail.bin"), b"partial slice").unwrap();
    let create = Command::new(bin())
        .current_dir(dir)
        .args([
            "par",
            "create",
            "--quiet",
            "-s",
            "65536",
            "--recovery-count",
            "4",
            "set.par2",
            "data.bin",
            "tail.bin",
        ])
        .output()
        .unwrap();
    assert_success(&create, "default create");
    original
}

fn experimental_blake3_volumes(dir: &Path) -> Vec<PathBuf> {
    let mut volumes: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with("set.vol"))
        })
        .collect();
    volumes.sort();
    volumes
}

fn assert_stayed_on_blake3(output: &Output, context: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("using standard PAR2 checks"),
        "{context}: {stderr}"
    );
}

#[test]
fn experimental_blake3_cli_keeps_blake3_through_parity_and_source_damage() {
    let invoke = |dir: &Path, args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let repair = ["par", "repair", "--experimental-blake3", "set.par2"];

    // A renamed source is found by placement and moved back while a missing
    // one is rebuilt.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    std::fs::rename(dir.join("data.bin"), dir.join("renamed.bin")).unwrap();
    std::fs::remove_file(dir.join("tail.bin")).unwrap();
    let output = invoke(dir, &repair);
    assert_success(&output, "repair of a renamed source");
    assert_stayed_on_blake3(&output, "renamed source");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("renames=1"), "{stdout}");
    assert!(stdout.contains("normalized file placement"), "{stdout}");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
    assert_eq!(
        std::fs::read(dir.join("tail.bin")).unwrap(),
        b"partial slice"
    );
    assert!(!dir.join("renamed.bin").exists());

    // Damaged parity files stay on BLAKE3, and repair writes nothing to the
    // temporary directory.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    let index = dir.join("set.par2");
    let mut bytes = b"PAR2\0PKT junk before the first packet".to_vec();
    bytes.extend(std::fs::read(&index).unwrap());
    std::fs::write(&index, bytes).unwrap();
    let volumes = experimental_blake3_volumes(dir);
    assert!(volumes.len() >= 2, "{volumes:?}");
    let first = std::fs::read(&volumes[0]).unwrap();
    std::fs::write(&volumes[0], &first[..first.len() / 2]).unwrap();
    let mut damaged = original.clone();
    damaged[5] ^= 1;
    std::fs::write(dir.join("data.bin"), &damaged).unwrap();
    let verify = invoke(dir, &["par", "verify", "--experimental-blake3", "set.par2"]);
    assert!(!verify.status.success());
    assert_stayed_on_blake3(&verify, "verify with damaged parity");
    let scratch = tempfile::tempdir().unwrap();
    let output = Command::new(bin())
        .current_dir(dir)
        .env("TMPDIR", scratch.path())
        .args(repair)
        .output()
        .unwrap();
    assert_success(&output, "repair with damaged parity");
    assert_stayed_on_blake3(&output, "repair with damaged parity");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
    assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0);

    // Verify and repair named by a recovery volume stay on the BLAKE3 path.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    let volume = experimental_blake3_volumes(dir)[0].clone();
    let volume = volume.file_name().unwrap().to_str().unwrap();
    let verify = invoke(dir, &["par", "verify", "--experimental-blake3", volume]);
    assert_success(&verify, "verify through a recovery volume");
    assert_stayed_on_blake3(&verify, "verify through a recovery volume");
    let mut damaged = original.clone();
    damaged[200_000] ^= 1;
    std::fs::write(dir.join("data.bin"), &damaged).unwrap();
    let output = invoke(dir, &["par", "repair", volume]);
    assert_success(&output, "repair through a recovery volume");
    assert_stayed_on_blake3(&output, "repair through a recovery volume");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);

    // Every recovery volume carries the index: a damaged copy in the index
    // file, or no index file at all, keeps the BLAKE3 path, which repairs a
    // source that is only longer than described.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    let index = dir.join("set.par2");
    let mut packets = std::fs::read(&index).unwrap();
    let at = packets
        .windows(16)
        .position(|kind| kind == b"b3sumIDXv01\0\0\0\0\0")
        .unwrap();
    packets[at + 16] ^= 1;
    std::fs::write(&index, packets).unwrap();
    let mut grown = original.clone();
    grown.extend_from_slice(b"appended");
    grown[100] ^= 1;
    std::fs::write(dir.join("data.bin"), &grown).unwrap();
    let output = invoke(dir, &["par", "repair", "set.par2"]);
    assert_success(&output, "repair with a damaged index-file copy");
    assert_stayed_on_blake3(&output, "damaged index-file copy");
    assert!(String::from_utf8_lossy(&output.stdout).contains("truncated 1 file(s)"));
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
    std::fs::remove_file(&index).unwrap();
    std::fs::write(dir.join("data.bin"), &grown).unwrap();
    let volume = experimental_blake3_volumes(dir)[1].clone();
    let volume = volume.file_name().unwrap().to_str().unwrap();
    let output = invoke(dir, &["par", "repair", volume]);
    assert_success(&output, "repair without the index file");
    assert_stayed_on_blake3(&output, "no index file");
    assert!(String::from_utf8_lossy(&output.stdout).contains("truncated 1 file(s)"));
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);

    // A source longer than described is damage; repair truncates it.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    let mut grown = original.clone();
    grown.extend_from_slice(b"appended");
    std::fs::write(dir.join("data.bin"), &grown).unwrap();
    let verify = invoke(dir, &["par", "verify", "--experimental-blake3", "set.par2"]);
    assert!(!verify.status.success());
    assert_stayed_on_blake3(&verify, "verify of an oversized source");
    let output = invoke(dir, &repair);
    assert_success(&output, "repair of an oversized source");
    assert!(String::from_utf8_lossy(&output.stdout).contains("truncated 1 file(s)"));
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
    grown[9] ^= 1;
    std::fs::write(dir.join("data.bin"), &grown).unwrap();
    let output = invoke(dir, &repair);
    assert_success(&output, "repair of an oversized, damaged source");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);

    // A symlinked source is reported missing and its target is not read
    // or written.
    #[cfg(unix)]
    {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let original = experimental_blake3_set(dir);
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("data.bin");
        std::fs::rename(dir.join("data.bin"), &target).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("data.bin")).unwrap();
        let verify = invoke(
            dir,
            &[
                "par",
                "verify",
                "--experimental-blake3",
                "--par-placement",
                "canonical",
                "set.par2",
            ],
        );
        assert!(!verify.status.success());
        assert_stayed_on_blake3(&verify, "verify of a symlinked source");
        assert_eq!(std::fs::read(&target).unwrap(), original);
    }
}

/// A parity file that ends in a few stray bytes, a partial packet header
/// among them, is read as the standard scan reads it.
#[test]
fn blake3_open_tolerates_a_partial_trailing_header() {
    let invoke = |dir: &Path, args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let tails: [&[u8]; 3] = [b"x", b"PAR2\0P", b"PAR2\0PKT\x40\0\0\0\0\0\0\0partial"];
    for tail in tails {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let original = experimental_blake3_set(dir);
        let mut parity = experimental_blake3_volumes(dir);
        parity.push(dir.join("set.par2"));
        for path in &parity {
            let mut bytes = std::fs::read(path).unwrap();
            bytes.extend_from_slice(tail);
            std::fs::write(path, bytes).unwrap();
        }
        for args in [
            &["par", "verify", "set.par2"][..],
            &["par", "verify", "--experimental-blake3", "set.par2"],
        ] {
            let verify = invoke(dir, args);
            assert_success(&verify, "verify with a stray tail");
            assert_stayed_on_blake3(&verify, "verify with a stray tail");
        }
        let mut damaged = original.clone();
        damaged[70_000] ^= 1;
        std::fs::write(dir.join("data.bin"), &damaged).unwrap();
        let repair = invoke(dir, &["par", "repair", "set.par2"]);
        assert_success(&repair, "repair with a stray tail");
        assert_stayed_on_blake3(&repair, "repair with a stray tail");
        assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
    }
}

/// Make slice digest `slice` of the BLAKE3 index wrong in every parity file
/// of `dir`, with each packet's MD5 recomputed, as an index written wrong by
/// its creator would carry it.
fn break_index_slice_digest(dir: &Path, slice: usize) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "par2") {
            break_index_slice_digest_in(&path, slice);
        }
    }
}

/// [`break_index_slice_digest`] for one parity file.
fn break_index_slice_digest_in(path: &Path, slice: usize) {
    break_index_digest_in(path, |files| files * 64 + slice * 32);
}

/// Make the first file's full-file digest (`prefix` false) or first-16-KiB
/// digest (`prefix` true) of the BLAKE3 index wrong in every parity file of
/// `dir`, as [`break_index_slice_digest`] does for a slice digest.
fn break_index_file_digest(dir: &Path, prefix: bool) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "par2") {
            break_index_digest_in(&path, |_| if prefix { 32 } else { 0 });
        }
    }
}

/// Fill the 32-byte digest at `at(files)` bytes past the index body's
/// counts with a wrong value and recompute the packet MD5.
fn break_index_digest_in(path: &Path, at: impl Fn(usize) -> usize) {
    {
        let mut bytes = std::fs::read(path).unwrap();
        let mut from = 0;
        while let Some(found) = bytes[from..]
            .windows(16)
            .position(|kind| kind == b"b3sumIDXv01\0\0\0\0\0")
        {
            // The packet type sits 48 bytes into the 64-byte header; the
            // body holds a 32-byte metadata digest, three counts, 64 bytes
            // per file and then the slice digests.
            let start = from + found - 48;
            let len = u64::from_le_bytes(bytes[start + 8..start + 16].try_into().unwrap()) as usize;
            let files =
                u32::from_le_bytes(bytes[start + 104..start + 108].try_into().unwrap()) as usize;
            let at = start + 64 + 44 + at(files);
            bytes[at..at + 32].fill(0x5a);
            let hash = par2_rs::checksum::md5(&bytes[start + 32..start + len]);
            bytes[start + 16..start + 32].copy_from_slice(&hash);
            from = start + len;
        }
        std::fs::write(path, bytes).unwrap();
    }
}

/// An index whose full-file or first-16-KiB digest contradicts slice digests
/// that match does not make a strict verify of a correct stream fail: the
/// stream takes the standard checks, as the disk verify does. A damaged
/// stream still fails.
#[test]
fn a_strict_stream_survives_an_index_that_contradicts_itself() {
    let original: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for (prefix, notice) in [(false, "full-file digest"), (true, "first-16-KiB digest")] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::write(dir.join("data.bin"), &original).unwrap();
        let invoke = |args: &[&str]| {
            Command::new(bin())
                .current_dir(dir)
                .args(args)
                .output()
                .unwrap()
        };
        let create = invoke(&[
            "par",
            "create",
            "-s",
            "65536",
            "--recovery-count",
            "4",
            "set.par2",
            "data.bin",
        ]);
        assert_success(&create, "create");
        break_index_file_digest(dir, prefix);
        let disk = invoke(&["par", "verify", "--strict", "set.par2"]);
        assert_success(&disk, "strict disk verify");
        let stream = |bytes: &[u8]| {
            let mut child = Command::new(bin())
                .current_dir(dir)
                .args([
                    "par", "verify", "--strict", "set.par2", "--name", "data.bin",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(bytes).unwrap();
            child.wait_with_output().unwrap()
        };
        let clean = stream(&original);
        assert_success(&clean, notice);
        let stderr = String::from_utf8_lossy(&clean.stderr);
        assert!(
            stderr.contains(notice) && stderr.contains("contradicts"),
            "{notice}: {stderr}"
        );
        for at in [100, 299_000] {
            let mut damaged = original.clone();
            damaged[at] ^= 1;
            assert!(
                !stream(&damaged).status.success(),
                "{notice}: a stream flipped at {at} verified"
            );
        }
    }
}

/// A deferred volume whose index copy differs from the one the first open
/// accepted makes the reopen after deferred volumes fail; the flow then uses
/// the standard checks, as when the first open fails.
#[test]
fn a_conflicting_index_in_a_deferred_volume_falls_back_to_standard_checks() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    let volume = experimental_blake3_volumes(dir)[0].clone();
    break_index_slice_digest_in(&volume, 0);
    // A name the fast pass does not match: the volume is read only once
    // verification finds damage.
    std::fs::rename(&volume, dir.join("obfuscated.bin")).unwrap();
    let mut damaged = original.clone();
    damaged[70_000] ^= 1;
    std::fs::write(dir.join("data.bin"), &damaged).unwrap();
    for args in [
        &["par", "verify", "set.par2"][..],
        &["par", "repair", "set.par2"],
    ] {
        let output = Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("BLAKE3 index unavailable")
                && stderr.contains("using standard PAR2 checks"),
            "{args:?}: {stderr}"
        );
        if args[1] == "repair" {
            assert_success(&output, "repair after a conflicting deferred index");
        }
    }
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
}

/// An index that marks an intact slice damaged is dropped: verify and
/// repair warn once and use the standard checks. A slice that fails both
/// checks is damage and keeps the BLAKE3 path.
#[test]
fn an_index_that_disagrees_with_the_standard_checksums_is_dropped() {
    let invoke = |dir: &Path, args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let warning = "BLAKE3 index disagrees with standard checksums";

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    let mut damaged = original.clone();
    damaged[70_000] ^= 1;
    std::fs::write(dir.join("data.bin"), &damaged).unwrap();
    let verify = invoke(dir, &["par", "verify", "set.par2"]);
    assert_stayed_on_blake3(&verify, "truly damaged slice");
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        stdout.contains("damaged: data.bin (1 bad slice(s))"),
        "{stdout}"
    );

    for slice in [0, 3] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let original = experimental_blake3_set(dir);
        break_index_slice_digest(dir, slice);
        let verify = invoke(dir, &["par", "verify", "set.par2"]);
        assert_success(&verify, "verify with a wrong index digest");
        let stderr = String::from_utf8_lossy(&verify.stderr);
        assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
        assert!(stderr.contains("using standard PAR2 checks"), "{stderr}");
        let stdout = String::from_utf8_lossy(&verify.stdout);
        assert!(
            stdout.contains("summary: 2 complete, 0 damaged, 0 missing"),
            "{stdout}"
        );
        assert!(!stdout.contains("blake3 pin:"), "{stdout}");

        let json = invoke(dir, &["--json", "par", "verify", "set.par2"]);
        assert_success(&json, "json verify with a wrong index digest");
        let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert!(report["blake3_pin"].is_null(), "{report}");

        // Slice 1 of data.bin is neither of the slices whose digest is
        // wrong, whichever file the index lists first.
        let mut damaged = original.clone();
        damaged[70_000] ^= 1;
        std::fs::write(dir.join("data.bin"), &damaged).unwrap();
        let repair = invoke(dir, &["par", "repair", "set.par2"]);
        assert_success(&repair, "repair with a wrong index digest");
        let stderr = String::from_utf8_lossy(&repair.stderr);
        assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
        assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
        assert_eq!(
            std::fs::read(dir.join("tail.bin")).unwrap(),
            b"partial slice"
        );
    }
}

/// An index whose digest rejects a correctly rebuilt slice repeats the
/// repair with the standard checks; the report carries no pin for it.
#[test]
fn a_rebuilt_slice_the_index_rejects_reports_no_pin() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write(dir.join("data.bin"), &original).unwrap();
    std::fs::write(dir.join("tail.bin"), b"partial slice").unwrap();
    let create = Command::new(bin())
        .current_dir(dir)
        .args([
            "par",
            "create",
            "--quiet",
            "-s",
            "65536",
            "--recovery-count",
            "6",
            "set.par2",
            "data.bin",
            "tail.bin",
        ])
        .output()
        .unwrap();
    assert_success(&create, "create");
    // data.bin's five slices are rebuilt from nothing; digest 2 is one of
    // them whichever file the index lists first.
    break_index_slice_digest(dir, 2);
    std::fs::remove_file(dir.join("data.bin")).unwrap();
    let repair = Command::new(bin())
        .current_dir(dir)
        .args(["--json", "par", "repair", "set.par2"])
        .output()
        .unwrap();
    assert_success(&repair, "repair after the index rejects a rebuilt slice");
    let report: serde_json::Value = serde_json::from_slice(&repair.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert!(report["blake3_pin"].is_null(), "{report}");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
}

/// Recovery volumes added to an indexed set without the index hold rows the
/// index has no digest for. When the indexed rows cannot cover the damage,
/// verify and repair take the standard checks, which use those rows.
#[test]
fn rows_outside_the_index_keep_a_set_repairable() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
    std::fs::write(dir.join("data.bin"), &original).unwrap();
    std::fs::write(dir.join("tail.bin"), b"partial slice").unwrap();
    let create = |args: &[&str]| {
        let output = Command::new(bin())
            .current_dir(dir)
            .args(["par", "create", "--quiet", "-s", "65536"])
            .args(args)
            .args(["data.bin", "tail.bin"])
            .output()
            .unwrap();
        assert_success(&output, &format!("create {args:?}"));
    };
    create(&["--recovery-count", "2", "set.par2"]);
    create(&[
        "--no-blake3",
        "-f",
        "2",
        "--recovery-count",
        "4",
        "set.more.par2",
    ]);
    // data.bin's five slices need five rows: two indexed, four more without
    // a digest.
    std::fs::remove_file(dir.join("data.bin")).unwrap();
    let invoke = |args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let verify = invoke(&["par", "verify", "set.par2"]);
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(stdout.contains("repairability: repairable"), "{stdout}");
    let verify = invoke(&["--json", "par", "verify", "set.par2"]);
    let report: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(report["success"], false, "{report}");
    assert!(report["blake3_pin"].is_null(), "{report}");

    let repair = invoke(&["par", "repair", "set.par2"]);
    assert_success(&repair, "repair with rows outside the index");
    let stderr = String::from_utf8_lossy(&repair.stderr);
    assert!(
        stderr.contains("has no digest for") && stderr.contains("using standard PAR2 checks"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
}

/// A file that placement moves to another description's name is not also
/// realigned under its own: `b` holds `a`'s content, so it is renamed to `a`
/// and `b` is rebuilt, though `b`'s slices sit in that content swapped. The
/// displacement scan places those bytes as `a`'s slices, at their own
/// offsets, and does not locate them a second time as `b`'s.
#[test]
fn a_placement_move_source_is_not_realigned() {
    for (index, mirrored) in [(true, false), (true, true), (false, false), (false, true)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let x: Vec<u8> = (0..65_536u32).map(|i| (i * 7 + i / 251) as u8).collect();
        let y: Vec<u8> = (0..65_536u32)
            .map(|i| (i * 13 + i / 97 + 5) as u8)
            .collect();
        let a = [x.as_slice(), y.as_slice()].concat();
        let b = [y.as_slice(), x.as_slice()].concat();
        std::fs::write(dir.join("a.bin"), &a).unwrap();
        std::fs::write(dir.join("b.bin"), &b).unwrap();
        let mut create = vec![
            "par",
            "create",
            "--quiet",
            "-s",
            "65536",
            "--recovery-count",
            "4",
        ];
        if !index {
            create.push("--no-blake3");
        }
        create.extend(["set.par2", "a.bin", "b.bin"]);
        let made = Command::new(bin())
            .current_dir(dir)
            .args(&create)
            .output()
            .unwrap();
        assert_success(&made, "create");
        if mirrored {
            std::fs::remove_file(dir.join("b.bin")).unwrap();
            std::fs::write(dir.join("a.bin"), &b).unwrap();
        } else {
            std::fs::remove_file(dir.join("a.bin")).unwrap();
            std::fs::write(dir.join("b.bin"), &a).unwrap();
        }
        let repair = Command::new(bin())
            .current_dir(dir)
            .args(["par", "repair", "set.par2"])
            .output()
            .unwrap();
        assert_success(&repair, &format!("repair, index={index}"));
        assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
        assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b);
    }
}

/// A damaged Creator length that spans intact recovery packets hides them
/// from the BLAKE3 open, which steps over the packet by that length. The
/// standard scan still finds them, and the BLAKE3 path uses them once their
/// index digests match.
#[test]
fn blake3_repair_finds_recovery_rows_behind_a_damaged_creator_length() {
    let invoke = |dir: &Path, args: &[&str]| {
        Command::new(bin())
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap()
    };
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let original = experimental_blake3_set(dir);
    // Two volumes joined into one: the first part's Creator packet now
    // precedes the second part's recovery packets.
    let volumes = experimental_blake3_volumes(dir);
    assert_eq!(volumes.len(), 3, "{volumes:?}");
    let mut joined = std::fs::read(&volumes[0]).unwrap();
    joined.extend(std::fs::read(&volumes[1]).unwrap());
    std::fs::remove_file(&volumes[0]).unwrap();
    std::fs::remove_file(&volumes[1]).unwrap();
    let creators: Vec<usize> = joined
        .windows(16)
        .enumerate()
        .filter(|(_, kind)| *kind == b"PAR 2.0\0Creator\0")
        .map(|(at, _)| at - 48)
        .collect();
    assert_eq!(creators.len(), 2);
    let span = (creators[1] - creators[0]) as u64;
    joined[creators[0] + 8..creators[0] + 16].copy_from_slice(&span.to_le_bytes());
    std::fs::write(dir.join("set.vol0+3.par2"), joined).unwrap();

    // Three of the five data slices damaged; the BLAKE3 open alone sees two
    // recovery rows.
    let mut damaged = original.clone();
    for slice in [0, 2, 4] {
        damaged[slice * 65536 + 9] ^= 1;
    }
    std::fs::write(dir.join("data.bin"), &damaged).unwrap();
    let verify = invoke(dir, &["par", "verify", "set.par2"]);
    assert!(!verify.status.success());
    assert_stayed_on_blake3(&verify, "verify behind a damaged Creator length");
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(stdout.contains("recovery blocks available: 4"), "{stdout}");
    let repair = invoke(dir, &["par", "repair", "set.par2"]);
    assert_success(&repair, "repair behind a damaged Creator length");
    assert_stayed_on_blake3(&repair, "repair behind a damaged Creator length");
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), original);
}

/// Under a descriptor limit the embedded check exceeds by holding every
/// source open, verify and repair fall back to the standard checks.
#[cfg(unix)]
#[test]
fn blake3_descriptor_exhaustion_falls_back_to_standard_checks() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let names: Vec<String> = (0..96).map(|index| format!("f{index:03}.bin")).collect();
    for (index, name) in names.iter().enumerate() {
        let bytes: Vec<u8> = (0..3000u32)
            .map(|value| (value.wrapping_mul(31) ^ index as u32) as u8)
            .collect();
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let mut args = vec![
        "par",
        "create",
        "--quiet",
        "-s",
        "4096",
        "--recovery-count",
        "2",
        "set.par2",
    ];
    args.extend(names.iter().map(String::as_str));
    let create = Command::new(bin())
        .current_dir(dir)
        .args(&args)
        .output()
        .unwrap();
    assert_success(&create, "create of 96 files");
    let limited = |args: &str| {
        Command::new("sh")
            .current_dir(dir)
            .arg("-c")
            .arg(format!("ulimit -n 64 && exec \"$0\" {args}"))
            .arg(bin())
            .output()
            .unwrap()
    };
    let verify = limited("par verify set.par2");
    assert_success(&verify, "verify under a descriptor limit");
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(stderr.contains("using standard PAR2 checks"), "{stderr}");
    let original = std::fs::read(dir.join("f007.bin")).unwrap();
    let mut damaged = original.clone();
    damaged[100] ^= 1;
    std::fs::write(dir.join("f007.bin"), damaged).unwrap();
    let repair = limited("par repair set.par2");
    assert_success(&repair, "repair under a descriptor limit");
    let stderr = String::from_utf8_lossy(&repair.stderr);
    assert!(stderr.contains("using standard PAR2 checks"), "{stderr}");
    assert_eq!(std::fs::read(dir.join("f007.bin")).unwrap(), original);
}

#[test]
fn par_create_places_the_set_under_the_global_output_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::write(root.join("input.bin"), b"0123456789abcdef").unwrap();
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::write(root.join("data/other.bin"), b"fedcba9876543210").unwrap();
    std::fs::create_dir_all(root.join("sets")).unwrap();
    let create = |extra: &[&str]| {
        let mut args: Vec<&OsStr> = ["-o", "sets", "par", "create"]
            .iter()
            .chain(extra)
            .map(OsStr::new)
            .collect();
        args.extend(
            ["--block-size", "4", "--recovery-count", "1"]
                .iter()
                .map(OsStr::new),
        );
        run_in_dir(root, &args)
    };
    let succeeded = |output: &Output| {
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };

    // The set lands under -o; the input is still found beside OUTPUT as typed.
    succeeded(&create(&["set.par2", "input.bin"]));
    assert!(root.join("sets/set.par2").is_file());
    assert!(!root.join("set.par2").exists());
    let verify = run_in_dir(
        root,
        &[
            OsStr::new("par"),
            OsStr::new("verify"),
            OsStr::new("sets/set.par2"),
            OsStr::new("."),
        ],
    );
    succeeded(&verify);

    // An explicit --base-path is used as given, not moved under -o.
    succeeded(&create(&["--base-path", "data", "named.par2", "other.bin"]));
    assert!(root.join("sets/named.par2").is_file());
    assert!(!root.join("sets/data").exists());
    let verify = run_in_dir(
        root,
        &[
            OsStr::new("par"),
            OsStr::new("verify"),
            OsStr::new("sets/named.par2"),
            OsStr::new("data"),
        ],
    );
    succeeded(&verify);
}

#[test]
fn par_create_progress_reports_true_scan_totals_without_flooding() {
    let temp = tempfile::tempdir().unwrap();
    let sizes = [100_000usize, 50_000, 25_000];
    for (index, size) in sizes.iter().enumerate() {
        std::fs::write(
            temp.path().join(format!("input{index}.bin")),
            vec![index as u8 + 1; *size],
        )
        .unwrap();
    }
    let total_bytes: usize = sizes.iter().sum();
    let output_path = temp.path().join("set");

    // No --json/--quiet: progress goes to stderr. The source scan hashes
    // files concurrently; the callback must still end the scan phase on the
    // true cumulative byte count (a flush line, not a racy sample), and the
    // 250 ms throttle must hold (three progress-callback regressions in a
    // row shipped because nothing asserted on this output).
    let output = run_in_dir(
        temp.path(),
        &[
            OsStr::new("par"),
            OsStr::new("create"),
            output_path.as_os_str(),
            OsStr::new("--block-size"),
            OsStr::new("4096"),
            OsStr::new("--recovery-count"),
            OsStr::new("1"),
            OsStr::new("--volume-count"),
            OsStr::new("1"),
            OsStr::new("--volume-scheme"),
            OsStr::new("uniform"),
            OsStr::new("input0.bin"),
            OsStr::new("input1.bin"),
            OsStr::new("input2.bin"),
        ],
    );
    assert!(
        output.status.success(),
        "create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let progress_lines: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("create "))
        .collect();
    assert!(
        progress_lines
            .iter()
            .any(|line| line.contains(&format!("({total_bytes} bytes)"))),
        "no progress line reports the true scan total of {total_bytes} bytes: {progress_lines:?}"
    );
    assert!(
        progress_lines.len() <= 40,
        "progress flooded: {} lines",
        progress_lines.len()
    );
}

#[test]
fn par_create_rejects_existing_outputs_without_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("input.bin"), b"123456789").unwrap();
    let output_path = temp.path().join("set");
    let args = [
        OsStr::new("par"),
        OsStr::new("create"),
        output_path.as_os_str(),
        OsStr::new("--block-size"),
        OsStr::new("4"),
        OsStr::new("--recovery-count"),
        OsStr::new("1"),
        OsStr::new("--volume-count"),
        OsStr::new("1"),
        OsStr::new("input.bin"),
    ];

    let first = run_in_dir(temp.path(), &args);
    assert!(first.status.success());
    let main_path = temp.path().join("set.par2");
    let original = std::fs::read(&main_path).unwrap();

    let second = run_in_dir(temp.path(), &args);
    assert_eq!(second.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&second.stderr).contains("already exists"));
    assert_eq!(std::fs::read(&main_path).unwrap(), original);

    let overwritten = run_in_dir(
        temp.path(),
        &[
            OsStr::new("--overwrite"),
            OsStr::new("--quiet"),
            OsStr::new("par"),
            OsStr::new("create"),
            output_path.as_os_str(),
            OsStr::new("--block-size"),
            OsStr::new("4"),
            OsStr::new("--recovery-count"),
            OsStr::new("1"),
            OsStr::new("--volume-count"),
            OsStr::new("1"),
            OsStr::new("input.bin"),
        ],
    );
    assert!(overwritten.status.success());
    assert!(overwritten.stdout.is_empty());
    assert!(overwritten.stderr.is_empty());
    assert!(main_path.is_file());
}

#[test]
fn par_canonical_placement_does_not_scan_for_renamed_files() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    std::fs::rename(
        work_dir.join("fixture_rar5_lz_plain.part2.rar"),
        work_dir.join("relocated-volume"),
    )
    .unwrap();

    let canonical = run(&[
        OsStr::new("par"),
        OsStr::new("verify"),
        OsStr::new("--par-placement"),
        OsStr::new("canonical"),
        work_dir.as_os_str(),
    ]);
    assert!(
        !canonical.status.success(),
        "canonical placement must not hash-scan renamed files: stdout={} stderr={}",
        String::from_utf8_lossy(&canonical.stdout),
        String::from_utf8_lossy(&canonical.stderr)
    );

    let smart = run(&[
        OsStr::new("par"),
        OsStr::new("verify"),
        OsStr::new("--par-placement"),
        OsStr::new("smart"),
        work_dir.as_os_str(),
    ]);
    assert!(
        smart.status.success(),
        "smart placement should locate the renamed volume: stdout={} stderr={}",
        String::from_utf8_lossy(&smart.stdout),
        String::from_utf8_lossy(&smart.stderr)
    );
}

#[test]
fn inspect_detects_obfuscated_rar_by_magic_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let obfuscated = temp.path().join("download-piece-001");
    std::fs::copy(source, &obfuscated).unwrap();

    let output = run(&[
        std::ffi::OsStr::new("inspect"),
        std::ffi::OsStr::new("--json"),
        obfuscated.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["rar_sets"].as_array().unwrap().len(), 1);
    assert_eq!(
        json["files"][0]["kind"]["rar_volume"]["files"][0],
        "small.txt"
    );
}

#[test]
fn rar_extract_writes_outputs_and_rejects_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();

    let first = run(&[
        std::ffi::OsStr::new("rar"),
        std::ffi::OsStr::new("extract"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        first.status.success(),
        "extract failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(out_dir.join("small.txt").is_file());

    let second = run(&[
        std::ffi::OsStr::new("rar"),
        std::ffi::OsStr::new("extract"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert_eq!(second.status.code(), Some(3));
}

#[test]
fn rar_extract_accepts_password_file() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_hp_store.rar",
    ]);
    let pass_file = temp.path().join("passwords.txt");
    std::fs::write(&pass_file, "wrong\nsecretpass\n").unwrap();
    let out_dir = temp.path().join("out");

    let output = run(&[
        std::ffi::OsStr::new("--password-file"),
        pass_file.as_os_str(),
        std::ffi::OsStr::new("rar"),
        std::ffi::OsStr::new("extract"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "encrypted extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("small.txt").is_file());
}

#[test]
fn auto_permanent_delete_removes_consumed_sources_after_success() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let archive = temp.path().join("rar5_store.rar");
    std::fs::copy(source, &archive).unwrap();

    let output = run(&[
        std::ffi::OsStr::new("auto"),
        std::ffi::OsStr::new("--delete-sources"),
        std::ffi::OsStr::new("--permanent-delete"),
        archive.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "auto cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!archive.exists(), "source archive should be deleted");
    assert!(temp.path().join("small.txt").is_file());
}

#[test]
fn auto_json_outputs_single_final_report() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let archive = temp.path().join("rar5_store.rar");
    std::fs::copy(source, &archive).unwrap();

    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--json"),
        archive.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "auto --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout should be a single JSON document: {error}\nstdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(json["executed_actions"].as_array().unwrap().len(), 1);
    assert_eq!(json["executed_actions"][0]["action"], "rar_extract");
    assert!(temp.path().join("small.txt").is_file());
}

#[test]
fn auto_extracts_classic_multivolume_ppmd_set() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let download_dir = temp.path().join("download");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&download_dir).unwrap();
    for name in [
        "rar4_ppm_oldmv.rar",
        "rar4_ppm_oldmv.r00",
        "rar4_ppm_oldmv.r01",
        "rar4_ppm_oldmv.r02",
    ] {
        std::fs::copy(fixture_dir.join(name), download_dir.join(name)).unwrap();
    }

    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--output"),
        out_dir.as_os_str(),
        download_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "classic PPMd volume extraction failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = std::fs::read(out_dir.join("ppmd-oldmv.txt")).unwrap();
    assert_eq!(bytes.len(), 256 * 1024);
    assert_eq!(&bytes[..16], b"cevAd36NmwQavaFb");
}

#[test]
fn auto_rediscovers_rar_volumes_after_par2_repair() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    let missing_volume = work_dir.join("fixture_rar5_lz_plain.part2.rar");
    std::fs::remove_file(&missing_volume).unwrap();

    let output = run(&[OsStr::new("auto"), work_dir.as_os_str()]);
    assert!(
        output.status.success(),
        "auto repair/extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        missing_volume.is_file(),
        "PAR2 repair should recreate the missing RAR volume"
    );
    assert!(work_dir.join("rar5_lz_plain_clip.mkv").is_file());
}

// Generate with the CLI, then drop whole authenticated packets. The Main
// packet still advertises both files and every retained packet keeps its hash.
fn par_metadata_fixture(root: &Path, main_only: bool, keep_deferred: bool) {
    std::fs::write(root.join("a.bin"), b"AAAA").unwrap();
    std::fs::write(root.join("b.bin"), b"BBBB").unwrap();
    let created = run_in_dir(
        root,
        &[
            OsStr::new("par"),
            OsStr::new("create"),
            OsStr::new("set.par2"),
            OsStr::new("--block-size"),
            OsStr::new("4"),
            OsStr::new("--recovery-count"),
            OsStr::new("1"),
            OsStr::new("a.bin"),
            OsStr::new("b.bin"),
        ],
    );
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let paths: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    for (index, path) in paths.into_iter().enumerate() {
        if path.extension() != Some(OsStr::new("par2")) {
            continue;
        }
        if keep_deferred && path.file_name() != Some(OsStr::new("set.par2")) {
            // An intact volume under a name the fast pass does not match, so
            // only the deferred pass can find its descriptions.
            std::fs::rename(&path, root.join(format!("obfuscated{index}.bin"))).unwrap();
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let mut retained = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let len =
                u64::from_le_bytes(bytes[offset + 8..offset + 16].try_into().unwrap()) as usize;
            let packet = &bytes[offset..offset + len];
            let kind = &packet[48..64];
            let keep = if main_only {
                kind == b"PAR 2.0\0Main\0\0\0\0" || kind == b"PAR 2.0\0Creator\0"
            } else {
                kind != b"PAR 2.0\0FileDesc"
                    || packet[120..]
                        .strip_suffix(&[0, 0, 0])
                        .unwrap_or(&packet[120..])
                        != b"b.bin"
            };
            if keep {
                retained.extend_from_slice(packet);
            }
            offset += len;
        }
        std::fs::write(path, retained).unwrap();
    }
}

fn par_metadata_snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().into(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect()
}

#[test]
fn par_missing_descriptions_refuse_verify_and_repair_without_writes() {
    for main_only in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        par_metadata_fixture(root, main_only, false);
        std::fs::remove_file(root.join("b.bin")).unwrap();
        let before = par_metadata_snapshot(root);
        for placement in ["smart", "canonical"] {
            for strict in [false, true] {
                for (command, dry_run) in [("verify", false), ("repair", false), ("repair", true)] {
                    let mut process = Command::new(bin());
                    process
                        .current_dir(root)
                        .args(["--json", "--par-placement", placement]);
                    if strict {
                        process.arg("--strict");
                    }
                    if dry_run {
                        process.arg("--dry-run");
                    }
                    let output = process.args(["par", command, "set.par2"]).output().unwrap();
                    assert!(
                        !output.status.success(),
                        "{main_only} {placement} {strict} {command}: {}",
                        String::from_utf8_lossy(&output.stdout)
                    );
                    assert_eq!(par_metadata_snapshot(root), before);
                }
            }
        }
    }
}

#[test]
fn par_defers_recovery_until_strict_or_damaged_and_repairs_only_from_valid_packets() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let run = |args: &[&str]| {
        Command::new(bin())
            .current_dir(root)
            .args(args)
            .output()
            .unwrap()
    };
    let data: Vec<u8> = (0..16384).map(|i| (i / 4096 + i % 173) as u8).collect();
    let source = root.join("data.bin");
    std::fs::write(&source, &data).unwrap();
    assert!(
        run(&[
            "par",
            "create",
            "--block-size",
            "4096",
            "--recovery-count",
            "2",
            "set.par2",
            "data.bin"
        ])
        .status
        .success()
    );
    let mut originals = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("par2") {
            continue;
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let original = bytes.clone();
        let mut offset = 0;
        while offset < bytes.len() {
            let len =
                u64::from_le_bytes(bytes[offset + 8..offset + 16].try_into().unwrap()) as usize;
            if &bytes[offset + 48..offset + 64] == b"PAR 2.0\0RecvSlic" {
                bytes[offset + 68] ^= 1;
            }
            offset += len;
        }
        if bytes != original {
            std::fs::write(&path, bytes).unwrap();
            originals.push((path, original));
        }
    }
    assert!(!originals.is_empty());
    let verify = run(&["par", "verify", "set.par2"]);
    assert!(verify.status.success());
    assert!(
        String::from_utf8_lossy(&verify.stdout).contains("recovery blocks available: unchecked")
    );
    // Strict checks every recovery block against the set's BLAKE3 index and
    // rejects each damaged one.
    let strict = run(&["--strict", "par", "verify", "set.par2"]);
    assert!(strict.status.success());
    assert!(String::from_utf8_lossy(&strict.stdout).contains("recovery blocks available: 0"));
    assert!(String::from_utf8_lossy(&strict.stdout).contains("blake3 pin: "));
    let mut damaged = data.clone();
    damaged[9000] ^= 1;
    std::fs::write(&source, &damaged).unwrap();
    for command in ["verify", "repair"] {
        let result = run(&["par", command, "set.par2"]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("recovery blocks available: 0"));
        assert_eq!(std::fs::read(&source).unwrap(), damaged);
    }
    let (path, original) = &originals[0];
    std::fs::write(path, original).unwrap();
    assert!(run(&["par", "repair", "set.par2"]).status.success());
    assert_eq!(std::fs::read(source).unwrap(), data);
}

/// `--strict` is a full verify. With a valid BLAKE3 index it checks every
/// slice, each file's full-file and 16 KiB digests and every recovery block
/// with the index, and reports what the standard MD5 checks of the same set
/// without the index report. With a damaged index it takes the MD5 checks.
#[test]
fn par_strict_with_the_index_reports_what_the_md5_checks_report() {
    let temp = tempfile::tempdir().unwrap();
    let original: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let indexed = temp.path().join("indexed");
    let plain = temp.path().join("plain");
    let in_dir = |dir: &Path, args: &[&str], input: Option<&[u8]>| {
        let mut command = Command::new(bin());
        command.current_dir(dir).args(args);
        match input {
            None => command.output().unwrap(),
            Some(input) => {
                let mut child = command
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(input).unwrap();
                child.wait_with_output().unwrap()
            }
        }
    };
    for (dir, index) in [(&indexed, true), (&plain, false)] {
        std::fs::create_dir(dir).unwrap();
        std::fs::write(dir.join("data.bin"), &original).unwrap();
        let mut args = vec!["par", "create", "-s", "65536", "--recovery-count", "4"];
        if !index {
            args.push("--no-blake3");
        }
        args.extend(["set.par2", "data.bin"]);
        assert_success(&in_dir(dir, &args, None), "create");
    }
    // The verdict lines of a text report, and whether it used the index.
    let report = |dir: &Path, strict: bool| {
        let mut args = vec!["par", "verify", "set.par2"];
        if strict {
            args.push("--strict");
        }
        let output = in_dir(dir, &args, None);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<String> = stdout
            .lines()
            .filter(|line| {
                [
                    "  damaged",
                    "  missing",
                    "summary:",
                    "missing blocks:",
                    "repairability:",
                ]
                .iter()
                .any(|start| line.starts_with(start))
            })
            .map(str::to_owned)
            .collect();
        (
            output.status.success(),
            lines,
            stdout.contains("blake3 pin: "),
        )
    };
    let stream = |dir: &Path, bytes: &[u8]| {
        let args = [
            "--json", "par", "verify", "set.par2", "--name", "data.bin", "--strict",
        ];
        let output = in_dir(dir, &args, Some(bytes));
        let mut json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        json.as_object_mut().unwrap().remove("message");
        (output.status.success(), json)
    };

    type Damage = fn(&mut Vec<u8>);
    let damages: [(&str, Damage); 5] = [
        ("clean", |_| {}),
        ("flipped byte in the first slice", |bytes| bytes[100] ^= 1),
        ("flipped byte in the last slice", |bytes| {
            bytes[299_000] ^= 1
        }),
        ("truncated", |bytes| bytes.truncate(250_000)),
        ("over-long", |bytes| bytes.extend_from_slice(&[9; 64])),
    ];
    for (name, damage) in damages {
        let mut bytes = original.clone();
        damage(&mut bytes);
        for dir in [&indexed, &plain] {
            std::fs::write(dir.join("data.bin"), &bytes).unwrap();
        }
        let (ok, lines, pinned) = report(&indexed, true);
        assert!(pinned, "{name}: strict uses a valid index");
        assert_eq!(ok, name == "clean", "{name}: {lines:?}");
        let (plain_ok, plain_lines, plain_pinned) = report(&plain, true);
        assert!(!plain_pinned);
        assert_eq!((ok, &lines), (plain_ok, &plain_lines), "{name}: strict");
        let (default_ok, default_lines, _) = report(&indexed, false);
        if name != "clean" {
            assert_eq!(
                (ok, &lines),
                (default_ok, &default_lines),
                "{name}: default"
            );
        }
        assert_eq!(
            stream(&indexed, &bytes),
            stream(&plain, &bytes),
            "{name}: stream"
        );
    }
    for dir in [&indexed, &plain] {
        std::fs::write(dir.join("data.bin"), &original).unwrap();
    }

    // A flipped byte in one recovery payload: that block is rejected, by its
    // BLAKE3 digest with the index and by its packet MD5 without it.
    for dir in [&indexed, &plain] {
        let volume = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.to_string_lossy().contains(".vol"))
            .unwrap();
        let mut bytes = std::fs::read(&volume).unwrap();
        let at = bytes
            .windows(16)
            .position(|kind| kind == b"PAR 2.0\0RecvSlic")
            .unwrap()
            - 48;
        bytes[at + 64 + 4 + 1000] ^= 1;
        std::fs::write(&volume, bytes).unwrap();
    }
    let (ok, lines, pinned) = report(&indexed, true);
    assert!(ok && pinned);
    assert!(
        lines.contains(&"missing blocks: 0, recovery blocks available: 3".to_owned()),
        "{lines:?}"
    );
    assert_eq!(report(&plain, true).1, lines);
    let (_, default_lines, _) = report(&indexed, false);
    assert!(
        default_lines
            .contains(&"missing blocks: 0, recovery blocks available: unchecked".to_owned()),
        "{default_lines:?}"
    );

    // A damaged index: strict takes the standard MD5 checks.
    for path in std::fs::read_dir(&indexed).unwrap() {
        let path = path.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "par2") {
            let mut packets = std::fs::read(&path).unwrap();
            if let Some(offset) = packets
                .windows(16)
                .position(|kind| kind == b"b3sumIDXv01\0\0\0\0\0")
            {
                packets[offset + 16] ^= 1;
                std::fs::write(&path, packets).unwrap();
            }
        }
    }
    let mut bytes = original.clone();
    bytes[200_000] ^= 1;
    for dir in [&indexed, &plain] {
        std::fs::write(dir.join("data.bin"), &bytes).unwrap();
    }
    let output = in_dir(&indexed, &["par", "verify", "--strict", "set.par2"], None);
    assert!(String::from_utf8_lossy(&output.stderr).contains("using standard PAR2 checks"));
    let (ok, lines, pinned) = report(&indexed, true);
    assert!(!ok && !pinned);
    assert_eq!(report(&plain, true), (ok, lines, false));
}

#[test]
fn par_strict_requires_the_description_hash_on_disk_and_stdin() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = std::fs::read(fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_lz.rar",
    ]))
    .unwrap();
    std::fs::write(root.join("archive.rar"), &data).unwrap();
    let set = root.join("set.par2");
    let created = Command::new(bin())
        .current_dir(root)
        .args([
            "par",
            "create",
            "--block-size",
            "4096",
            "--recovery-count",
            "0",
            "set.par2",
            "archive.rar",
        ])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );

    // Keep the slice hashes and File ID intact, but give the file description
    // a different full MD5 and recompute its packet checksum.
    let mut packets = std::fs::read(&set).unwrap();
    let mut remaining = packets.as_mut_slice();
    while !remaining.is_empty() {
        let len = u64::from_le_bytes(remaining[8..16].try_into().unwrap()) as usize;
        let (packet, rest) = remaining.split_at_mut(len);
        if &packet[48..64] == b"PAR 2.0\0FileDesc" {
            packet[80] ^= 1;
            let hash = par2_rs::checksum::md5(&packet[32..]);
            packet[16..32].copy_from_slice(&hash);
        }
        remaining = rest;
    }
    std::fs::write(&set, packets).unwrap();
    let clean_stream = run_with_input(
        &[
            OsStr::new("par"),
            OsStr::new("verify"),
            set.as_os_str(),
            OsStr::new("--name"),
            OsStr::new("archive.rar"),
            OsStr::new("--json"),
        ],
        &data,
    );
    let report: serde_json::Value = serde_json::from_slice(&clean_stream.stdout).unwrap();
    assert_eq!(
        report["stream"].get("recovery_blocks_available"),
        Some(&serde_json::Value::Null)
    );
    let delete = run(&[
        OsStr::new("auto"),
        temp.path().as_os_str(),
        OsStr::new("--delete-sources"),
    ]);
    assert!(!delete.status.success());
    assert_eq!(std::fs::read(root.join("archive.rar")).unwrap(), data);
    for strict in [false, true] {
        for command in ["verify", "repair"] {
            let mut args = vec![OsStr::new("par"), OsStr::new(command), set.as_os_str()];
            if strict {
                args.push(OsStr::new("--strict"));
            }
            let mut experimental = args.clone();
            experimental.push(OsStr::new("--experimental-blake3"));
            assert_eq!(run(&experimental).status.success(), !strict);
            assert_eq!(
                run(&args).status.success(),
                !strict,
                "{command}, strict={strict}"
            );
            if command == "verify" {
                args.extend([OsStr::new("--name"), OsStr::new("archive.rar")]);
                assert_eq!(
                    run_with_input(&args, &data).status.success(),
                    !strict,
                    "stdin, strict={strict}"
                );
            }
        }
    }
    let direct = Command::new(bin())
        .current_dir(root)
        .args([
            "rar",
            "extract",
            "archive.rar",
            "out",
            "--delete-sources",
            "--permanent-delete",
        ])
        .output()
        .unwrap();
    assert_success(&direct, "explicit RAR extraction");
    assert!(!root.join("archive.rar").exists());
    assert!(set.is_file());
}

#[test]
fn par_repair_rejects_damaged_files_with_zero_bad_slices() {
    let temp = tempfile::tempdir().unwrap();
    // A zero-length description with a nonempty source has no slices to repair.
    let empty = temp.path();
    std::fs::write(empty.join("zero.bin"), b"keep").unwrap();
    assert_success(
        &Command::new(bin())
            .current_dir(empty)
            .args([
                "par",
                "create",
                "--block-size",
                "16",
                "--recovery-count",
                "0",
                "zero.par2",
                "zero.bin",
            ])
            .output()
            .unwrap(),
        "create",
    );
    let index = empty.join("zero.par2");
    let mut bytes = std::fs::read(&index).unwrap();
    let mut packets = bytes.as_mut_slice();
    while !packets.is_empty() {
        let len = u64::from_le_bytes(packets[8..16].try_into().unwrap()) as usize;
        let (packet, rest) = packets.split_at_mut(len);
        if &packet[48..64] == b"PAR 2.0\0FileDesc" {
            packet[112..120].fill(0);
            let hash = par2_rs::checksum::md5(&packet[32..]);
            packet[16..32].copy_from_slice(&hash);
        }
        packets = rest;
    }
    std::fs::write(index, bytes).unwrap();
    let compat = Command::new(bin())
        .current_dir(empty)
        .args(["r", "zero.par2", "zero*"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(compat.stdout)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["All files are correct"]
    );
    for command in ["verify", "repair"] {
        let result = Command::new(bin())
            .current_dir(empty)
            .args(["par", command, "zero.par2", "--par-placement", "canonical"])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{command}");
        if command == "repair" {
            assert!(String::from_utf8_lossy(&result.stderr).contains(
                "failed PAR2 file-description validation but has no damaged slices to repair"
            ));
        }
        assert_eq!(std::fs::read(empty.join("zero.bin")).unwrap(), b"keep");
    }
}

#[test]
fn par2cmdline_stdout_contract() {
    for slice_size in [65536, 4 * 1024 * 1024 + 4] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let source = root.join("data.bin");
        // Bytes that do not repeat: a damaged slice of uniform bytes would be
        // found again one byte further on, and need no recovery data.
        let mut state = 0x6a09_e667u32;
        let data: Vec<u8> = (0..slice_size + 128)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        std::fs::write(&source, &data).unwrap();
        let run = |args: &[&str]| {
            Command::new(bin())
                .current_dir(root)
                .args(args)
                .output()
                .unwrap()
        };
        let check = |expected: &[&str]| {
            let output = run(&["r", "set.par2", "data*"]);
            assert_eq!(
                String::from_utf8(output.stdout)
                    .unwrap()
                    .lines()
                    .collect::<Vec<_>>(),
                expected
            );
        };
        assert_success(
            &run(&[
                "par",
                "create",
                "--block-size",
                &slice_size.to_string(),
                "--recovery-count",
                "1",
                "set.par2",
                "data.bin",
            ]),
            "create",
        );
        check(&["All files are correct"]);
        let mut damaged = data.clone();
        damaged[16] ^= 1;
        std::fs::write(&source, &damaged).unwrap();
        check(&[
            "Repair is required",
            "Repair is possible",
            "Repair complete",
        ]);
        assert_eq!(std::fs::read(&source).unwrap(), data);
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_string_lossy().contains(".vol") {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
        std::fs::write(&source, damaged).unwrap();
        check(&[
            "Repair is required.",
            "You need 1 more recovery blocks to be able to repair.",
        ]);
        std::fs::write(&source, data).unwrap();
        let index = root.join("set.par2");
        let mut bytes = std::fs::read(&index).unwrap();
        let mut packets = bytes.as_mut_slice();
        while !packets.is_empty() {
            let len = u64::from_le_bytes(packets[8..16].try_into().unwrap()) as usize;
            let (packet, rest) = packets.split_at_mut(len);
            if &packet[48..64] == b"PAR 2.0\0FileDesc" {
                packet[80] ^= 1;
                let hash = par2_rs::checksum::md5(&packet[32..]);
                packet[16..32].copy_from_slice(&hash);
            }
            packets = rest;
        }
        std::fs::write(index, bytes).unwrap();
        check(&["All files are correct"]);
    }
}

#[test]
fn par_missing_description_is_loaded_from_a_deferred_volume() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    par_metadata_fixture(root, false, true);
    let before = par_metadata_snapshot(root);
    for placement in ["smart", "canonical"] {
        let output = run_in_dir(
            root,
            &[
                OsStr::new("--json"),
                OsStr::new("--par-placement"),
                OsStr::new(placement),
                OsStr::new("par"),
                OsStr::new("verify"),
                OsStr::new("set.par2"),
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(par_metadata_snapshot(root), before);
    }
}

#[test]
fn par_repair_dry_run_does_not_create_missing_file() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    let missing_volume = work_dir.join("fixture_rar5_lz_plain.part2.rar");
    std::fs::remove_file(&missing_volume).unwrap();

    let output = run(&[
        OsStr::new("--dry-run"),
        OsStr::new("par"),
        OsStr::new("repair"),
        work_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "dry-run repair failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !missing_volume.exists(),
        "dry-run must not recreate missing files"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("dry-run: would repair"));
}

#[test]
fn par_repair_accepts_relative_par2_file_and_emits_json() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);

    let output = run_in_dir(
        &work_dir,
        &[
            OsStr::new("--json"),
            OsStr::new("par"),
            OsStr::new("repair"),
            OsStr::new("fixture_rar5_lz_plain_repair.par2"),
        ],
    );
    assert!(
        output.status.success(),
        "relative PAR2 repair failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "repair");
    assert_eq!(report["success"], true);
    assert_eq!(report["repaired"], false);
    assert!(report["recovery_blocks_needed"].is_null());
}

#[test]
fn sab_par2_repair_invocation_accepts_a_healthy_set() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    let par2_path = work_dir.join("fixture_rar5_lz_plain_repair.par2");
    let wildcard = work_dir.join("fixture_rar5_lz_plain*");

    let output = run(&[
        OsStr::new("r"),
        OsStr::new("-t6"),
        par2_path.as_os_str(),
        wildcard.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "SAB PAR2 invocation failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "All files are correct"
    );
}

#[test]
fn sab_par2_repair_invocation_accepts_a_recovery_volume_as_parfile() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    std::fs::remove_file(work_dir.join("fixture_rar5_lz_plain.part2.rar")).unwrap();

    let output = run(&[
        OsStr::new("r"),
        OsStr::new("-t6"),
        work_dir
            .join("fixture_rar5_lz_plain_repair.vol00+2.par2")
            .as_os_str(),
        work_dir.join("fixture_rar5_lz_plain*").as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "SAB PAR2 recovery-volume invocation failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Repair is required"));
    assert!(stdout.contains("Repair is possible"));
    assert!(stdout.contains("Repair complete"));
    assert!(work_dir.join("fixture_rar5_lz_plain.part2.rar").is_file());
}

#[test]
fn sab_par2_repair_invocation_requests_missing_recovery_blocks() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    std::fs::remove_file(work_dir.join("fixture_rar5_lz_plain.part2.rar")).unwrap();
    for entry in std::fs::read_dir(&work_dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().contains(".vol"))
        {
            std::fs::remove_file(path).unwrap();
        }
    }

    let output = run(&[
        OsStr::new("r"),
        OsStr::new("-t6"),
        work_dir
            .join("fixture_rar5_lz_plain_repair.par2")
            .as_os_str(),
        work_dir.join("fixture_rar5_lz_plain*").as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("You need ")
            && String::from_utf8_lossy(&output.stdout).contains("to be able to repair."),
        "unexpected downloader output: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let json = run(&[
        OsStr::new("--json"),
        OsStr::new("par"),
        OsStr::new("repair"),
        work_dir.as_os_str(),
    ]);
    assert_eq!(json.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["success"], false);
    assert!(report["recovery_blocks_needed"].as_u64().is_some());
}

#[test]
fn rar_extract_retries_member_wrong_password_candidates() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_enc_store.rar",
    ]);
    let pass_file = temp.path().join("passwords.txt");
    std::fs::write(&pass_file, "wrong\ntestpass123\n").unwrap();
    let out_dir = temp.path().join("out");

    let output = run(&[
        OsStr::new("--password-file"),
        pass_file.as_os_str(),
        OsStr::new("rar"),
        OsStr::new("extract"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "member-encrypted extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("small.txt").is_file());
}

/// `rar extract` tries no password and then each candidate in order, names a
/// member on every attempt that reaches it, and reports a password none of
/// them match as a failure. A header-encrypted archive names no member until
/// its headers decrypt.
#[test]
fn rar_extract_password_attempts_keep_their_output() {
    let fixtures = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    for (archive, right, attempts_naming_the_member) in [
        ("rar5_enc_store.rar", "testpass123", [2, 3]),
        ("rar5_hp_store.rar", "secretpass", [1, 1]),
    ] {
        for (candidates, named) in [
            (format!("{right}\n"), attempts_naming_the_member[0]),
            (format!("wrong\n{right}\n"), attempts_naming_the_member[1]),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let pass_file = temp.path().join("passwords.txt");
            std::fs::write(&pass_file, &candidates).unwrap();
            let out_dir = temp.path().join("out");
            let output = run_in_dir_with_password_file(
                temp.path(),
                &pass_file,
                &[
                    OsStr::new("rar"),
                    OsStr::new("extract"),
                    fixtures.join(archive).as_os_str(),
                    out_dir.as_os_str(),
                ],
            );
            assert_success(&output, archive);
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                "Extracting  small.txt\n".repeat(named),
                "{archive} with {candidates:?}"
            );
            assert!(out_dir.join("small.txt").is_file());
        }

        let temp = tempfile::tempdir().unwrap();
        let pass_file = temp.path().join("passwords.txt");
        std::fs::write(&pass_file, "wrong\n").unwrap();
        let out_dir = temp.path().join("out");
        let output = run_in_dir_with_password_file(
            temp.path(),
            &pass_file,
            &[
                OsStr::new("rar"),
                OsStr::new("extract"),
                fixtures.join(archive).as_os_str(),
                out_dir.as_os_str(),
            ],
        );
        assert!(!output.status.success(), "{archive} took a wrong password");
        assert!(!out_dir.join("small.txt").exists());
    }
}

/// A solid set whose first attempt was refused for want of a password is
/// decoded from its first member again once one is given.
#[test]
fn rar_test_retries_a_solid_encrypted_archive() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar4",
        "test_read_format_rar4_solid_encrypted.rar",
    ]);
    let pass_file = temp.path().join("passwords.txt");
    std::fs::write(&pass_file, "password\n").unwrap();
    let output = run_in_dir_with_password_file(
        temp.path(),
        &pass_file,
        &[OsStr::new("rar"), OsStr::new("test"), archive.as_os_str()],
    );
    assert_success(&output, "rar test of a solid encrypted archive");
}

#[cfg(unix)]
#[test]
fn cleanup_rejects_wrong_symlink_output() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_symlink.rar",
    ]);
    let archive = temp.path().join("rar5_symlink.rar");
    std::fs::copy(source, &archive).unwrap();

    let extract = run(&[
        OsStr::new("rar"),
        OsStr::new("extract"),
        archive.as_os_str(),
        temp.path().as_os_str(),
    ]);
    assert!(
        extract.status.success(),
        "symlink fixture extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&extract.stdout),
        String::from_utf8_lossy(&extract.stderr)
    );
    let link = temp.path().join("link_to_hello.txt");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, b"not a symlink").unwrap();

    let cleanup = run(&[
        OsStr::new("cleanup"),
        OsStr::new("--permanent-delete"),
        archive.as_os_str(),
    ]);
    assert_eq!(
        cleanup.status.code(),
        Some(1),
        "cleanup should fail validation: stdout={} stderr={}",
        String::from_utf8_lossy(&cleanup.stdout),
        String::from_utf8_lossy(&cleanup.stderr)
    );
    assert!(
        archive.exists(),
        "source archive must remain after failed cleanup validation"
    );
}

#[test]
fn compat_unrar_no_args_does_not_emit_unrar_banner() {
    let output = Command::new(bin()).output().unwrap();
    assert_eq!(output.status.code(), Some(2));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("UNRAR"), "stdout was {stdout}");
    assert!(!stderr.contains("UNRAR"), "stderr was {stderr}");
}

#[test]
fn compat_unrar_extract_emits_downloader_contract() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let out_dir = temp.path().join("out");

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-idp"),
        OsStr::new("-scf"),
        OsStr::new("-o+"),
        OsStr::new("-ai"),
        OsStr::new("-p-"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "compat extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Extracting from "));
    assert!(stdout.contains("Extracting  "));
    assert!(stdout.contains(" OK"));
    assert!(stdout.contains("All OK"));
    assert!(!stdout.contains("UNRAR"));
    assert!(out_dir.join("small.txt").is_file());
}

#[test]
fn compat_unrar_extract_accepts_relative_archive_path() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let download_dir = temp.path().join("download");
    std::fs::create_dir_all(&download_dir).unwrap();
    for volume in 1..=5 {
        let name = format!("rar4_tiny_volumes.part{volume}.rar");
        std::fs::copy(fixture_dir.join(&name), download_dir.join(name)).unwrap();
    }
    let out_dir = temp.path().join("out");

    let output = run_in_dir(
        &download_dir,
        &[
            OsStr::new("x"),
            OsStr::new("-o+"),
            OsStr::new("rar4_tiny_volumes.part1.rar"),
            out_dir.as_os_str(),
        ],
    );
    assert!(
        output.status.success(),
        "relative compat extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("random_4k.bin").is_file());
}

#[test]
fn compat_unrar_extract_accepts_bare_relative_wildcard() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let download_dir = temp.path().join("download");
    std::fs::create_dir_all(&download_dir).unwrap();
    for volume in 1..=5 {
        let name = format!("rar4_tiny_volumes.part{volume}.rar");
        std::fs::copy(fixture_dir.join(&name), download_dir.join(name)).unwrap();
    }
    let out_dir = temp.path().join("out");

    let output = run_in_dir(
        &download_dir,
        &[
            OsStr::new("x"),
            OsStr::new("-o+"),
            OsStr::new("*.rar"),
            out_dir.as_os_str(),
        ],
    );
    assert!(
        output.status.success(),
        "wildcard compat extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("random_4k.bin").is_file());
}

#[test]
fn compat_unrar_extracts_header_encrypted_multivolume_set() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    let download_dir = temp.path().join("download");
    std::fs::create_dir_all(&download_dir).unwrap();
    for volume in 1..=5 {
        let name = format!("rar5_enc_mv_store.part{volume}.rar");
        std::fs::copy(fixture_dir.join(&name), download_dir.join(name)).unwrap();
    }
    let archive = download_dir.join("rar5_enc_mv_store.part1.rar");
    let out_dir = temp.path().join("out");

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-o+"),
        OsStr::new("-ptestpass123"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "encrypted multivolume extraction failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("binary.bin").is_file());
}

#[test]
fn compat_unrar_extract_restores_missing_recovery_volume() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    let download_dir = temp.path().join("download");
    std::fs::create_dir_all(&download_dir).unwrap();
    let present = [
        "rar5_recovery_volumes.part01.rar",
        "rar5_recovery_volumes.part02.rar",
        "rar5_recovery_volumes.part03.rar",
        "rar5_recovery_volumes.part04.rar",
        "rar5_recovery_volumes.part06.rar",
        "rar5_recovery_volumes.part07.rar",
        "rar5_recovery_volumes.part08.rar",
        "rar5_recovery_volumes.part09.rar",
        "rar5_recovery_volumes.part10.rar",
        "rar5_recovery_volumes.part01.rev",
        "rar5_recovery_volumes.part02.rev",
    ];
    for name in present {
        std::fs::copy(fixture_dir.join(name), download_dir.join(name)).unwrap();
    }
    let archive = download_dir.join("rar5_recovery_volumes.part01.rar");
    let restored = download_dir.join("rar5_recovery_volumes.part05.rar");
    let out_dir = temp.path().join("out");

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-o+"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "recovery-volume extraction failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(restored.is_file());
    assert!(out_dir.join("payload.bin").is_file());
}

#[test]
fn compat_unrar_lb_lists_bare_member_names() {
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);

    let output = run(&[OsStr::new("lb"), archive.as_os_str()]);
    assert!(
        output.status.success(),
        "compat list failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "small.txt\n");
}

#[test]
fn compat_unrar_overwrite_skip_preserves_existing_file() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("small.txt"), b"keep me").unwrap();

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-o-"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "compat skip failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(out_dir.join("small.txt")).unwrap(),
        b"keep me"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("All OK"));
}

#[test]
fn compat_unrar_wrong_password_uses_unrar_exit_code() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_hp_store.rar",
    ]);

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-pwrong"),
        archive.as_os_str(),
        temp.path().as_os_str(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(11),
        "wrong password should use UnRAR password exit: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("password is incorrect"));
}

#[test]
fn compat_unrar_incremental_vp_continue_extracts_after_later_volumes_arrive() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&download_dir).unwrap();

    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let first = download_dir.join("rar4_tiny_volumes.part1.rar");
    std::fs::copy(fixture_dir.join("rar4_tiny_volumes.part1.rar"), &first).unwrap();

    let mut child = Command::new(bin())
        .args([
            OsStr::new("x"),
            OsStr::new("-vp"),
            OsStr::new("-o+"),
            first.as_os_str(),
            out_dir.as_os_str(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn({
        let fixture_dir = fixture_dir.clone();
        let download_dir = download_dir.clone();
        move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            for volume in 2..=5 {
                let name = format!("rar4_tiny_volumes.part{volume}.rar");
                std::fs::copy(fixture_dir.join(&name), download_dir.join(&name)).unwrap();
            }
            stdin.write_all(b"C\nC\nC\nC\n").unwrap();
        }
    });

    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        output.status.success(),
        "incremental compat extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Insert disk with "));
    assert!(stdout.contains("[C]ontinue, [Q]uit "));
    assert!(stdout.contains("All OK"));
    assert!(out_dir.join("random_4k.bin").is_file());
}

#[test]
fn compat_unrar_incremental_vp_quit_exits_fatal() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    std::fs::create_dir_all(&download_dir).unwrap();

    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let first = download_dir.join("rar4_tiny_volumes.part1.rar");
    std::fs::copy(fixture_dir.join("rar4_tiny_volumes.part1.rar"), &first).unwrap();

    let output = run_with_input(
        &[
            OsStr::new("x"),
            OsStr::new("-vp"),
            OsStr::new("-o+"),
            first.as_os_str(),
            temp.path().as_os_str(),
        ],
        b"Q\n",
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "incremental quit should be fatal: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[C]ontinue, [Q]uit "));
    assert!(stdout.contains("User break"));
    assert!(!stdout.contains("All OK"));
}

#[test]
fn default_path_invocation_runs_auto_workflow() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let archive = temp.path().join("release.rar");
    std::fs::copy(source, &archive).unwrap();

    let output = run(&[archive.as_os_str()]);
    assert!(
        output.status.success(),
        "default auto invocation failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(temp.path().join("small.txt").is_file());
}

#[test]
fn rar_list_and_test_validate_a_real_archive() {
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);

    let list = run(&[OsStr::new("rar"), OsStr::new("list"), archive.as_os_str()]);
    assert!(
        list.status.success(),
        "rar list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&list.stdout), "small.txt\n");

    let test = run(&[OsStr::new("rar"), OsStr::new("test"), archive.as_os_str()]);
    assert!(
        test.status.success(),
        "rar test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&test.stdout),
        String::from_utf8_lossy(&test.stderr)
    );
}

/// Run `rarpar` from `dir` with `--password-file pass_file`.
fn run_in_dir_with_password_file(dir: &Path, pass_file: &Path, args: &[&OsStr]) -> Output {
    Command::new(bin())
        .current_dir(dir)
        .arg("--password-file")
        .arg(pass_file)
        .args(args)
        .output()
        .unwrap()
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rar_list_and_test_follow_the_volume_chain() {
    // Two members over nine volumes, the second starting in volume 5: naming
    // the first volume has to reach the second member and every volume of
    // both.
    let first = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_mv_store_pair.part01.rar",
    ]);
    let list = run(&[OsStr::new("rar"), OsStr::new("list"), first.as_os_str()]);
    assert_success(&list, "rar list");
    assert_eq!(
        String::from_utf8_lossy(&list.stdout),
        "Silver.Horizon.S02E01.mkv\nSilver.Horizon.S02E02.mkv\n"
    );
    let test = run(&[OsStr::new("rar"), OsStr::new("test"), first.as_os_str()]);
    assert_success(&test, "rar test of a RAR5 volume set");

    let first = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar4",
        "rar4_tiny_volumes.part1.rar",
    ]);
    let test = run(&[OsStr::new("rar"), OsStr::new("test"), first.as_os_str()]);
    assert_success(&test, "rar test of a RAR4 volume set");
}

#[test]
fn rar_list_and_test_refuse_a_missing_archive_as_missing_input() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("absent.rar");
    for command in ["list", "test"] {
        let output = run(&[OsStr::new("rar"), OsStr::new(command), missing.as_os_str()]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "rar {command}: {stderr}");
        assert!(
            stderr.contains(&format!("input path does not exist: {}", missing.display())),
            "rar {command}: {stderr}"
        );
    }
}

#[test]
fn rar_list_and_test_take_the_volume_set_under_another_case_of_its_name() {
    // Named `SET.part01.rar` over volumes stored as `set.partNN.rar`, the set
    // is all nine volumes where the filesystem ignores case. Where it does
    // not, no file has the uppercase name.
    let temp = tempfile::tempdir().unwrap();
    let rar5 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    for volume in 1..=9 {
        std::fs::copy(
            rar5.join(format!("rar5_mv_store_pair.part{volume:02}.rar")),
            temp.path().join(format!("set.part{volume:02}.rar")),
        )
        .unwrap();
    }
    let named = temp.path().join("SET.part01.rar");
    if std::fs::File::open(&named).is_err() {
        eprintln!("skipping test: this filesystem tells SET.part01.rar from set.part01.rar");
        return;
    }

    let list = run(&[OsStr::new("rar"), OsStr::new("list"), named.as_os_str()]);
    assert_success(&list, "rar list");
    assert_eq!(
        String::from_utf8_lossy(&list.stdout),
        "Silver.Horizon.S02E01.mkv\nSilver.Horizon.S02E02.mkv\n"
    );
    let test = run(&[OsStr::new("rar"), OsStr::new("test"), named.as_os_str()]);
    assert_success(&test, "rar test");
}

/// On APFS as macOS formats it by default, which ignores case, volumes stored
/// under three spellings of the set's name are one set, as the filesystem
/// itself treats them.
#[cfg(target_os = "macos")]
#[test]
fn rar_list_on_apfs_joins_volumes_stored_under_mixed_case_names() {
    let temp = tempfile::tempdir().unwrap();
    let rar5 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    let spellings = ["set", "Set", "SET"];
    for volume in 1..=9 {
        std::fs::copy(
            rar5.join(format!("rar5_mv_store_pair.part{volume:02}.rar")),
            temp.path()
                .join(format!("{}.part{volume:02}.rar", spellings[volume % 3])),
        )
        .unwrap();
    }
    if std::fs::File::open(temp.path().join("sEt.part01.rar")).is_err() {
        eprintln!("skipping test: this APFS volume is case-sensitive");
        return;
    }
    let named = temp.path().join("sEt.part01.rar");
    let list = run(&[OsStr::new("rar"), OsStr::new("list"), named.as_os_str()]);
    assert_success(&list, "rar list");
    assert_eq!(
        String::from_utf8_lossy(&list.stdout),
        "Silver.Horizon.S02E01.mkv\nSilver.Horizon.S02E02.mkv\n"
    );
}

#[test]
fn rar_test_decrypts_a_member_split_across_volumes() {
    // One encrypted member over five volumes: tested from the first volume
    // alone, its packed data stops at a size that is not a whole number of
    // AES blocks.
    let temp = tempfile::tempdir().unwrap();
    let pass_file = temp.path().join("passwords.txt");
    std::fs::write(&pass_file, "testpass123\n").unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let test = run_in_dir_with_password_file(
        &fixture_dir,
        &pass_file,
        &[
            OsStr::new("rar"),
            OsStr::new("test"),
            OsStr::new("rar4_enc_mv_store.part1.rar"),
        ],
    );
    assert_success(&test, "rar test of an encrypted RAR4 volume set");
}

#[test]
fn rar_commands_accept_a_bare_archive_name() {
    let temp = tempfile::tempdir().unwrap();
    let rar4 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let rar5 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    for volume in 1..=5 {
        let name = format!("rar4_tiny_volumes.part{volume}.rar");
        std::fs::copy(rar4.join(&name), temp.path().join(name)).unwrap();
    }
    std::fs::copy(
        rar5.join("rar5_hp_store.rar"),
        temp.path().join("rar5_hp_store.rar"),
    )
    .unwrap();
    let pass_file = temp.path().join("passwords.txt");
    std::fs::write(&pass_file, "secretpass\n").unwrap();

    // A header-encrypted archive and a volume set both make discovery list
    // the archive's directory, which a bare name's empty parent is not.
    for (archive, member) in [
        ("rar4_tiny_volumes.part1.rar", "random_4k.bin"),
        ("rar5_hp_store.rar", "small.txt"),
    ] {
        let out = format!("out-{archive}");
        for args in [
            vec!["rar", "list", archive],
            vec!["rar", "test", archive],
            vec!["rar", "extract", archive, out.as_str()],
        ] {
            let args = args.iter().map(OsStr::new).collect::<Vec<_>>();
            let output = run_in_dir_with_password_file(temp.path(), &pass_file, &args);
            assert_success(&output, &format!("{args:?}"));
        }
        assert!(temp.path().join(&out).join(member).is_file());
    }
}

#[test]
fn rar_restore_volumes_restores_a_missing_volume_explicitly() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    let download_dir = temp.path().join("download");
    std::fs::create_dir_all(&download_dir).unwrap();
    for name in [
        "rar5_recovery_volumes.part01.rar",
        "rar5_recovery_volumes.part02.rar",
        "rar5_recovery_volumes.part03.rar",
        "rar5_recovery_volumes.part04.rar",
        "rar5_recovery_volumes.part06.rar",
        "rar5_recovery_volumes.part07.rar",
        "rar5_recovery_volumes.part08.rar",
        "rar5_recovery_volumes.part09.rar",
        "rar5_recovery_volumes.part10.rar",
        "rar5_recovery_volumes.part01.rev",
        "rar5_recovery_volumes.part02.rev",
    ] {
        std::fs::copy(fixture_dir.join(name), download_dir.join(name)).unwrap();
    }
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");
    let restored = download_dir.join("rar5_recovery_volumes.part05.rar");

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        first.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "explicit volume restore failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(restored.is_file());
}

/// Copy the ten RAR5 data volumes of `rar5_recovery_volumes` and its two
/// `.rev` files into `dir`.
fn copy_rar5_recovery_set(dir: &Path) {
    let rar5 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    std::fs::create_dir_all(dir).unwrap();
    let volumes = (1..=10).map(|volume| format!("rar5_recovery_volumes.part{volume:02}.rar"));
    let revs = (1..=2).map(|volume| format!("rar5_recovery_volumes.part{volume:02}.rev"));
    for name in volumes.chain(revs) {
        std::fs::copy(rar5.join(&name), dir.join(&name)).unwrap();
    }
}

/// Invert the byte of `path` that `at` picks from the file's length, in a
/// test's own copy of a fixture.
fn flip_byte(path: &Path, at: impl FnOnce(usize) -> usize) {
    let mut bytes = std::fs::read(path).unwrap();
    let offset = at(bytes.len());
    bytes[offset] ^= 0xff;
    std::fs::write(path, bytes).unwrap();
}

/// The names in `dir`, sorted, to show a dry run left it as it was.
fn listing(dir: &Path) -> Vec<std::ffi::OsString> {
    let mut names = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn assert_data_failure(output: &Output, what: &str) {
    assert_eq!(
        output.status.code(),
        Some(1),
        "{what}: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rar_test_volumes_checks_each_named_recovery_volume() {
    let temp = tempfile::tempdir().unwrap();
    copy_rar5_recovery_set(temp.path());
    let rar4 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    let rar3_rev = temp.path().join("rar3_recovery_volumes.part1.rev");
    std::fs::copy(rar4.join("rar3_recovery_volumes.part1.rev"), &rar3_rev).unwrap();
    let first = temp.path().join("rar5_recovery_volumes.part01.rev");
    let second = temp.path().join("rar5_recovery_volumes.part02.rev");
    let volume = temp.path().join("rar5_recovery_volumes.part01.rar");
    let missing = temp.path().join("rar5_recovery_volumes.part03.rev");

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("test-volumes"),
        first.as_os_str(),
        second.as_os_str(),
    ]);
    assert_success(&output, "rar test-volumes");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}: OK\n{}: OK\n", first.display(), second.display())
    );

    // A RAR5 .rev's CRC32 covers everything after its header, the last byte
    // included.
    flip_byte(&second, |len| len - 1);
    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("test-volumes"),
        first.as_os_str(),
        second.as_os_str(),
        volume.as_os_str(),
        missing.as_os_str(),
        rar3_rev.as_os_str(),
    ]);
    assert_data_failure(&output, "rar test-volumes --json over a damaged .rev");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "rar_test_volumes");
    assert_eq!(report["success"], false);
    let results = report["results"].as_array().unwrap();
    let statuses = results
        .iter()
        .map(|result| {
            (
                result["path"].as_str().unwrap().to_string(),
                result["format"].as_str(),
                result["status"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        statuses,
        [
            (first.display().to_string(), Some("rar5"), "ok"),
            (second.display().to_string(), Some("rar5"), "crc_mismatch"),
            (volume.display().to_string(), None, "not_recovery_volume"),
            (missing.display().to_string(), None, "missing"),
            (rar3_rev.display().to_string(), Some("rar4"), "ok"),
        ]
    );
    assert!(results[0]["expected_crc32"].is_null() && results[0]["actual_crc32"].is_null());
    let expected = results[1]["expected_crc32"].as_u64().unwrap();
    let actual = results[1]["actual_crc32"].as_u64().unwrap();
    assert_ne!(expected, actual);

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("test-volumes"),
        first.as_os_str(),
        second.as_os_str(),
        volume.as_os_str(),
        missing.as_os_str(),
    ]);
    assert_data_failure(&output, "rar test-volumes over a damaged .rev");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!(
            "{}: OK\n{}: CRC32 mismatch (expected {expected:08x}, actual {actual:08x})\n\
             {}: not a recovery volume\n{}: missing\n",
            first.display(),
            second.display(),
            volume.display(),
            missing.display()
        )
    );
}

#[test]
fn rar_restore_volumes_dry_run_plans_without_writing() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    let missing = download_dir.join("rar5_recovery_volumes.part05.rar");
    std::fs::remove_file(&missing).unwrap();
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");
    let before = listing(&download_dir);

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --dry-run");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "would restore 1 volume(s) (rar5_recovery_volumes.part05.rar) using 1 of 2 usable \
         recovery volume(s)\n"
    );
    assert_eq!(listing(&download_dir), before);

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --dry-run --json");
    assert_eq!(listing(&download_dir), before);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["command"], "rar_restore_volumes");
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["success"], true);
    assert!(report["outcome"].is_null());
    let plan = &report["plan"];
    assert_eq!(plan["format"], "rar5");
    assert_eq!(plan["data_count"], 10);
    assert_eq!(plan["recovery_count"], 2);
    assert_eq!(plan["needed"], 1);
    assert_eq!(plan["usable_recovery_count"], 2);
    assert_eq!(plan["sufficient"], true);
    let data_volumes = plan["data_volumes"].as_array().unwrap();
    assert_eq!(data_volumes.len(), 10);
    let rebuilt = data_volumes
        .iter()
        .filter(|volume| volume["status"] != "valid")
        .collect::<Vec<_>>();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0]["index"], 4);
    assert_eq!(rebuilt[0]["status"], "missing");
    assert!(rebuilt[0]["path"].is_null());
    assert_eq!(rebuilt[0]["output_path"], missing.display().to_string());
    assert!(rebuilt[0]["set_aside_path"].is_null());
    let recovery_volumes = plan["recovery_volumes"].as_array().unwrap();
    assert_eq!(recovery_volumes.len(), 2);
    assert!(
        recovery_volumes
            .iter()
            .all(|volume| volume["status"] == "ok" && volume["usable"] == true)
    );
    // Volume numbers count the ten data volumes first.
    let numbers = recovery_volumes
        .iter()
        .map(|volume| (volume["slot"].as_u64(), volume["volume_number"].as_u64()))
        .collect::<Vec<_>>();
    assert_eq!(numbers, [(Some(0), Some(10)), (Some(1), Some(11))]);
}

#[test]
fn rar_restore_volumes_json_reports_the_restore() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    let missing = download_dir.join("rar5_recovery_volumes.part05.rar");
    std::fs::remove_file(&missing).unwrap();
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --json");
    assert!(missing.is_file());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "rar_restore_volumes");
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["success"], true);
    assert_eq!(
        report["message"],
        "restored 1 volume(s) (rar5_recovery_volumes.part05.rar) from 2 recovery volume(s) read"
    );
    assert!(report["plan"].is_null());
    let outcome = &report["outcome"];
    assert_eq!(
        outcome["restored_paths"],
        serde_json::json!([missing.display().to_string()])
    );
    assert_eq!(outcome["missing_volume_numbers"], serde_json::json!([4]));
    assert_eq!(outcome["used_recovery_paths"].as_array().unwrap().len(), 2);

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes over a whole set");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "nothing to restore: all data volumes valid\n"
    );
}

#[test]
fn rar_restore_volumes_dry_run_fails_short_of_recovery_volumes() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
    for name in [
        "rar5_recovery_volumes.part03.rar",
        "rar5_recovery_volumes.part07.rar",
    ] {
        flip_byte(&download_dir.join(name), |len| len / 2);
    }
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");
    let before = listing(&download_dir);

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_data_failure(&output, "rar restore-volumes --dry-run short of .rev files");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "insufficient recovery volumes: need 3, have 2 for rar5_recovery_volumes.part03.rar, \
         rar5_recovery_volumes.part05.rar, rar5_recovery_volumes.part07.rar\n"
    );

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_data_failure(
        &output,
        "rar restore-volumes --dry-run --json short of .rev files",
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], false);
    assert_eq!(report["plan"]["sufficient"], false);
    assert_eq!(report["plan"]["needed"], 3);
    assert_eq!(report["plan"]["usable_recovery_count"], 2);
    let statuses = report["plan"]["data_volumes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|volume| volume["status"] != "valid")
        .map(|volume| {
            (
                volume["index"].as_u64().unwrap(),
                volume["status"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        statuses,
        [(2, "crc_mismatch"), (4, "missing"), (6, "crc_mismatch")]
    );
    assert_eq!(listing(&download_dir), before);
}

#[test]
fn auto_dry_run_fails_a_set_short_of_recovery_volumes() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
    for name in [
        "rar5_recovery_volumes.part03.rar",
        "rar5_recovery_volumes.part07.rar",
    ] {
        flip_byte(&download_dir.join(name), |len| len / 2);
    }
    let before = listing(&download_dir);

    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--dry-run"),
        download_dir.as_os_str(),
    ]);
    assert_data_failure(&output, "auto --dry-run short of .rev files");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(
            "dry-run rar_restore_volumes [failed]: insufficient recovery volumes: need 3, have 2"
        ),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--dry-run"),
        OsStr::new("--json"),
        download_dir.as_os_str(),
    ]);
    assert_data_failure(&output, "auto --dry-run --json short of .rev files");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    let actions = report["executed_actions"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["action"], "rar_restore_volumes");
    assert_eq!(actions[0]["success"], false);
    assert!(actions[0].get("deferred_to").is_none());
    assert!(
        actions[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("insufficient recovery volumes: need 3, have 2 for ")
    );
    assert_eq!(listing(&download_dir), before);
}

/// The names of `rar5_recovery_volumes` data volumes `numbers`.
fn rar5_volume_names(numbers: impl IntoIterator<Item = usize>) -> Vec<String> {
    numbers
        .into_iter()
        .map(|volume| format!("rar5_recovery_volumes.part{volume:02}.rar"))
        .collect()
}

/// Create a `PAR2` or `PAR3` set named `set` in `dir` over `files`, with 16
/// recovery blocks of 256 bytes: enough to rebuild any three of the
/// `rar5_recovery_volumes` data volumes.
fn create_parity(dir: &Path, parity: &str, files: &[String]) {
    create_parity_with(dir, parity, files, 16);
}

/// [`create_parity`] with `recovery_count` recovery blocks; one is short of
/// any damaged `rar5_recovery_volumes` data volume.
fn create_parity_with(dir: &Path, parity: &str, files: &[String], recovery_count: usize) {
    let recovery_count = recovery_count.to_string();
    let mut create = match parity {
        "PAR2" => vec![
            "--quiet",
            "par",
            "create",
            "set",
            "--block-size",
            "256",
            "--recovery-count",
            &recovery_count,
        ],
        _ => vec![
            "--quiet",
            "par3",
            "create",
            "set",
            "-s",
            "256",
            "-c",
            &recovery_count,
        ],
    };
    create.extend(files.iter().map(String::as_str));
    let create = create.into_iter().map(OsStr::new).collect::<Vec<_>>();
    assert_success(&run_in_dir(dir, &create), parity);
}

/// Remove volume 5 of the RAR5 set in `dir` and damage volumes 3 and 7: one
/// volume more than its two `.rev` files restore.
fn damage_three_rar5_volumes(dir: &Path) {
    std::fs::remove_file(dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
    for name in rar5_volume_names([3, 7]) {
        flip_byte(&dir.join(name), |len| len / 2);
    }
}

/// `auto --dry-run --json` over `dir`, with its exit code and its steps.
fn auto_dry_run_steps(dir: &Path) -> (Option<i32>, Vec<serde_json::Value>) {
    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--dry-run"),
        OsStr::new("--json"),
        dir.as_os_str(),
    ]);
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "auto --dry-run --json: {error}: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(report["dry_run"], true);
    let actions = report["executed_actions"].as_array().unwrap().clone();
    (output.status.code(), actions)
}

/// `auto --dry-run --json` over `dir`, with its exit code and its one
/// restore step; every parity step before it passes.
fn auto_dry_run_restore_step(dir: &Path) -> (Option<i32>, serde_json::Value) {
    let (code, actions) = auto_dry_run_steps(dir);
    let (restores, parity): (Vec<_>, Vec<_>) = actions
        .iter()
        .partition(|action| action["action"] == "rar_restore_volumes");
    assert_eq!(restores.len(), 1, "{actions:?}");
    for step in parity {
        assert!(
            step["action"].as_str().unwrap().contains("par")
                && step["success"] == true
                && step.get("deferred_to").is_none(),
            "{step}"
        );
    }
    (code, restores[0].clone())
}

/// A parity set short of the recovery data its damaged volumes need fails
/// the real run at its repair, before any restore, so the dry run assesses
/// each repair the same way and fails the parity step and the restore it
/// would otherwise have deferred, instead of passing on the volumes the set
/// merely lists.
#[test]
fn auto_dry_run_fails_a_restore_deferred_to_parity_short_of_recovery_data() {
    let damaged = rar5_volume_names([3, 5, 7]).join(", ");
    for (parity, step) in [
        ("PAR2", "par_verify_repair"),
        ("PAR3", "par3_verify_repair"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let download_dir = temp.path().join("download");
        copy_rar5_recovery_set(&download_dir);
        create_parity_with(&download_dir, parity, &rar5_volume_names(1..=10), 1);
        damage_three_rar5_volumes(&download_dir);
        let before = listing(&download_dir);

        let (code, actions) = auto_dry_run_steps(&download_dir);
        assert_eq!(code, Some(1), "auto --dry-run with {parity}: {actions:?}");
        let steps = actions
            .iter()
            .map(|action| {
                (
                    action["action"].as_str().unwrap(),
                    action["success"].as_bool().unwrap(),
                    action.get("deferred_to").cloned(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            steps,
            [(step, false, None), ("rar_restore_volumes", false, None)],
            "{actions:?}"
        );
        assert_eq!(
            actions[1]["message"],
            format!("insufficient recovery volumes: need 3, have 2 for {damaged}")
        );
        let output = run(&[
            OsStr::new("auto"),
            OsStr::new("--dry-run"),
            download_dir.as_os_str(),
        ]);
        assert_data_failure(&output, &format!("auto --dry-run with {parity}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!("dry-run {step} [failed]: "))
                && stdout.contains(
                    "dry-run rar_restore_volumes [failed]: insufficient recovery volumes"
                ),
            "{stdout}"
        );
        assert_eq!(listing(&download_dir), before, "the dry run wrote a file");

        let out_dir = temp.path().join("out");
        assert_data_failure(
            &auto_into(&download_dir, &out_dir),
            &format!("auto with {parity}"),
        );
    }
}

/// The real run repairs with PAR3, then PAR2, then reassesses the PAR3 sets
/// that were short, so a PAR3 set short of recovery data whose incomplete
/// files a sufficient PAR2 set rebuilds is repaired by the time the restore
/// runs. The dry run, which repairs nothing, defers that set to the PAR2
/// repair instead of failing it, and the restore to both.
#[test]
fn auto_dry_run_defers_a_short_par3_set_to_the_par2_repair_before_it() {
    let damaged = rar5_volume_names([3, 5, 7]).join(", ");
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    create_parity_with(&download_dir, "PAR3", &rar5_volume_names(1..=10), 1);
    create_parity(&download_dir, "PAR2", &rar5_volume_names(1..=10));
    damage_three_rar5_volumes(&download_dir);

    let (code, actions) = auto_dry_run_steps(&download_dir);
    assert_eq!(code, Some(0), "{actions:?}");
    let steps = actions
        .iter()
        .map(|action| {
            (
                action["action"].as_str().unwrap(),
                action["success"].as_bool().unwrap(),
                action.get("deferred_to").and_then(|to| to.as_str()),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        steps,
        [
            ("par3_verify_repair", false, None),
            ("par_verify_repair", true, None),
            ("par3_verify_repair", true, Some("par2")),
            ("rar_restore_volumes", true, Some("par2+par3")),
        ],
        "{actions:?}"
    );
    assert_eq!(
        actions[2]["message"],
        format!("PAR2 repair runs first for {damaged}")
    );
    assert_eq!(
        actions[3]["message"],
        format!(
            "insufficient recovery volumes: need 3, have 2 for {damaged}; PAR3 and PAR2 \
             repairs run first for {damaged}"
        )
    );

    let out_dir = temp.path().join("out");
    assert_success(&auto_into(&download_dir, &out_dir), "auto");
    assert!(out_dir.join("payload.bin").is_file());
}

/// The real `auto` run over `dir`, extracting into `out_dir`.
fn auto_into(dir: &Path, out_dir: &Path) -> Output {
    run(&[
        OsStr::new("--quiet"),
        OsStr::new("auto"),
        OsStr::new("--output"),
        out_dir.as_os_str(),
        dir.as_os_str(),
    ])
}

/// `auto` repairs with PAR2 or PAR3 before it restores from `.rev` files, so
/// a dry run that finds too few `.rev` files for a set whose damaged volumes
/// parity protects defers to that repair instead of failing; the real run
/// then repairs the set without them.
#[test]
fn auto_dry_run_leaves_a_short_restore_to_the_parity_repair_before_it() {
    let damaged = rar5_volume_names([3, 5, 7]).join(", ");
    for (parity, deferred_to) in [("PAR2", "par2"), ("PAR3", "par3")] {
        let temp = tempfile::tempdir().unwrap();
        let download_dir = temp.path().join("download");
        copy_rar5_recovery_set(&download_dir);
        create_parity(&download_dir, parity, &rar5_volume_names(1..=10));
        damage_three_rar5_volumes(&download_dir);

        let (code, action) = auto_dry_run_restore_step(&download_dir);
        assert_eq!(code, Some(0), "auto --dry-run with {parity}: {action}");
        assert_eq!(action["success"], true);
        assert_eq!(action["deferred_to"], deferred_to);
        assert_eq!(
            action["message"],
            format!(
                "insufficient recovery volumes: need 3, have 2 for {damaged}; {parity} repair \
                 runs first for {damaged}"
            )
        );
        let output = run(&[
            OsStr::new("auto"),
            OsStr::new("--dry-run"),
            download_dir.as_os_str(),
        ]);
        assert_success(&output, &format!("auto --dry-run with {parity}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("dry-run rar_restore_volumes [deferred]: insufficient recovery"),
            "{stdout}"
        );

        let out_dir = temp.path().join("out");
        assert_success(
            &auto_into(&download_dir, &out_dir),
            &format!("auto with {parity}"),
        );
        assert!(out_dir.join("payload.bin").is_file());
    }
}

/// Parity counts toward a short restore only for the damaged volumes it
/// names: a PAR2 set over a file beside the volumes, or over volumes that
/// are intact, rebuilds none of them, so the dry run fails as the real run
/// does.
#[test]
fn auto_dry_run_fails_a_short_restore_parity_does_not_cover() {
    for nfo_only in [true, false] {
        let case = if nfo_only {
            "PAR2 over the .nfo only"
        } else {
            "PAR2 over volumes 1-4 with 5-7 missing"
        };
        let temp = tempfile::tempdir().unwrap();
        let download_dir = temp.path().join("download");
        copy_rar5_recovery_set(&download_dir);
        if nfo_only {
            let nfo = "rar5_recovery_volumes.nfo".to_string();
            std::fs::write(download_dir.join(&nfo), [b'n'; 4096]).unwrap();
            create_parity(&download_dir, "PAR2", &[nfo]);
            damage_three_rar5_volumes(&download_dir);
        } else {
            create_parity(&download_dir, "PAR2", &rar5_volume_names(1..=4));
            for name in rar5_volume_names(5..=7) {
                std::fs::remove_file(download_dir.join(name)).unwrap();
            }
        }

        let (code, action) = auto_dry_run_restore_step(&download_dir);
        assert_eq!(code, Some(1), "auto --dry-run, {case}: {action}");
        assert_eq!(action["success"], false, "{case}");
        assert!(action.get("deferred_to").is_none(), "{case}: {action}");
        let message = action["message"].as_str().unwrap();
        assert!(
            message.starts_with("insufficient recovery volumes: need 3, have 2 for ")
                && !message.contains("first for"),
            "{case}: {message}"
        );

        let output = auto_into(&download_dir, &temp.path().join("out"));
        assert_data_failure(&output, &format!("auto, {case}"));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("insufficient RAR5 recovery volumes: need 3, have 2"),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// A PAR3 set over exactly the volumes that are gone covers them although
/// none of them is present to match by: the dry run defers, and the real run
/// rebuilds them from PAR3 and extracts.
#[test]
fn auto_dry_run_defers_to_parity_over_exactly_the_missing_volumes() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    let removed = rar5_volume_names([3, 5, 7]);
    create_parity(&download_dir, "PAR3", &removed);
    for name in &removed {
        std::fs::remove_file(download_dir.join(name)).unwrap();
    }

    let (code, action) = auto_dry_run_restore_step(&download_dir);
    assert_eq!(code, Some(0), "{action}");
    assert_eq!(action["success"], true);
    assert_eq!(action["deferred_to"], "par3");
    let removed = removed.join(", ");
    assert_eq!(
        action["message"],
        format!(
            "insufficient recovery volumes: need 3, have 2 for {removed}; PAR3 repair runs \
             first for {removed}"
        )
    );

    let out_dir = temp.path().join("out");
    assert_success(&auto_into(&download_dir, &out_dir), "auto with PAR3");
    assert!(out_dir.join("payload.bin").is_file());
}

/// A `.rev` file the parity lists is rebuilt before the restore, like a
/// data volume, so the dry run counts it among the usable recovery volumes
/// by then and defers a restore it makes sufficient instead of failing it.
/// The real run then repairs the `.rev` file, restores from it and
/// extracts.
#[test]
fn auto_dry_run_defers_to_parity_over_a_missing_recovery_volume() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    let rev = "rar5_recovery_volumes.part02.rev".to_string();
    create_parity(&download_dir, "PAR2", std::slice::from_ref(&rev));
    std::fs::remove_file(download_dir.join(&rev)).unwrap();
    let removed = rar5_volume_names([3, 5]);
    for name in &removed {
        std::fs::remove_file(download_dir.join(name)).unwrap();
    }

    let (code, action) = auto_dry_run_restore_step(&download_dir);
    assert_eq!(code, Some(0), "{action}");
    assert_eq!(action["success"], true);
    assert_eq!(action["deferred_to"], "par2");
    assert_eq!(
        action["message"],
        format!(
            "insufficient recovery volumes: need 2, have 1 for {}; PAR2 repair runs first for \
             {rev}",
            removed.join(", ")
        )
    );

    let out_dir = temp.path().join("out");
    assert_success(&auto_into(&download_dir, &out_dir), "auto with PAR2");
    assert!(out_dir.join("payload.bin").is_file());
}

/// A set with no `.rev` file on disk is restored by the real run only once
/// the parity has rebuilt its `.rev` files, so the dry run defers that
/// restore to the parity without a plan, having nothing to plan from, and
/// plans nothing at all for a set whose `.rev` files no parity lists.
#[test]
fn auto_dry_run_defers_to_parity_over_every_missing_recovery_volume() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    let revs = [1, 2]
        .map(|rev| format!("rar5_recovery_volumes.part{rev:02}.rev"))
        .to_vec();
    create_parity(&download_dir, "PAR3", &revs);
    for name in &revs {
        std::fs::remove_file(download_dir.join(name)).unwrap();
    }
    std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();

    let (code, action) = auto_dry_run_restore_step(&download_dir);
    assert_eq!(code, Some(0), "{action}");
    assert_eq!(action["success"], true);
    assert_eq!(action["deferred_to"], "par3");
    assert_eq!(
        action["message"],
        format!(
            "no recovery volumes present to plan with; PAR3 repair runs first for {}",
            revs.join(", ")
        )
    );

    let out_dir = temp.path().join("out");
    assert_success(&auto_into(&download_dir, &out_dir), "auto with PAR3");
    assert!(out_dir.join("payload.bin").is_file());

    let unlisted = temp.path().join("unlisted");
    copy_rar5_recovery_set(&unlisted);
    for name in &revs {
        std::fs::remove_file(unlisted.join(name)).unwrap();
    }
    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--dry-run"),
        OsStr::new("--json"),
        unlisted.as_os_str(),
    ]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["executed_actions"].as_array().unwrap().len(), 0);
}

/// A data volume is placed by its name and judged by its size and CRC32,
/// never by its headers, so one whose headers are damaged plans as the
/// restore treats it: the dry run would restore it from the `.rev` files,
/// or defers to the parity over it when they are too few, and the real run
/// then restores or repairs it.
#[test]
fn auto_dry_run_plans_a_volume_with_damaged_headers_as_the_real_run_restores_it() {
    let damaged = "rar5_recovery_volumes.part03.rar";
    // Byte 13 is the type of the volume's first header.
    let damage_headers = |dir: &Path| flip_byte(&dir.join(damaged), |_| 13);

    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    damage_headers(&download_dir);
    let before = listing(&download_dir);
    let (code, action) = auto_dry_run_restore_step(&download_dir);
    assert_eq!(code, Some(0), "{action}");
    assert_eq!(action["success"], true);
    assert!(action.get("deferred_to").is_none(), "{action}");
    assert_eq!(
        action["message"],
        format!(
            "would restore 1 volume(s) ({damaged}) using 1 of 2 usable recovery volume(s); \
             would set aside 1 damaged volume(s) as .bad"
        )
    );
    assert_eq!(listing(&download_dir), before);

    let out_dir = temp.path().join("out");
    assert_success(
        &auto_into(&download_dir, &out_dir),
        "auto over a volume with damaged headers",
    );
    assert!(out_dir.join("payload.bin").is_file());
    let rar5 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5"]);
    assert_eq!(
        std::fs::read(download_dir.join(damaged)).unwrap(),
        std::fs::read(rar5.join(damaged)).unwrap()
    );
    assert!(download_dir.join(format!("{damaged}.bad")).is_file());

    for (parity, deferred_to) in [("PAR2", "par2"), ("PAR3", "par3")] {
        let temp = tempfile::tempdir().unwrap();
        let download_dir = temp.path().join("download");
        copy_rar5_recovery_set(&download_dir);
        create_parity(&download_dir, parity, &rar5_volume_names(1..=10));
        std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
        flip_byte(
            &download_dir.join("rar5_recovery_volumes.part07.rar"),
            |len| len / 2,
        );
        damage_headers(&download_dir);

        let (code, action) = auto_dry_run_restore_step(&download_dir);
        assert_eq!(code, Some(0), "auto --dry-run with {parity}: {action}");
        assert_eq!(action["success"], true);
        assert_eq!(action["deferred_to"], deferred_to);
        let bad = rar5_volume_names([3, 5, 7]).join(", ");
        assert_eq!(
            action["message"],
            format!(
                "insufficient recovery volumes: need 3, have 2 for {bad}; {parity} repair runs \
                 first for {bad}"
            )
        );

        let out_dir = temp.path().join("out");
        assert_success(
            &auto_into(&download_dir, &out_dir),
            &format!("auto with {parity} over a volume with damaged headers"),
        );
        assert!(out_dir.join("payload.bin").is_file());
    }
}

/// Copy the five RAR3 data volumes of `rar3_recovery_volumes` and its two
/// `.rev` files into `dir`.
fn copy_rar3_recovery_set(dir: &Path) {
    let rar4 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    std::fs::create_dir_all(dir).unwrap();
    let volumes = (1..=5).map(|volume| format!("rar3_recovery_volumes.part{volume}.rar"));
    let revs = (1..=2).map(|volume| format!("rar3_recovery_volumes.part{volume}.rev"));
    for name in volumes.chain(revs) {
        std::fs::copy(rar4.join(&name), dir.join(&name)).unwrap();
    }
}

/// A set whose restore cannot be planned is a failed step of the dry run,
/// not the end of it: the sets after it are planned and the report printed.
#[test]
fn auto_dry_run_records_a_set_it_cannot_plan_and_plans_the_rest() {
    let temp = tempfile::tempdir().unwrap();
    // Sets are planned in directory order, so the broken one comes first.
    // Discovery takes a stray `part11` into the set by its name, but the
    // `.rev` files describe ten data volumes, so the restore refuses it.
    let broken = temp.path().join("a");
    copy_rar5_recovery_set(&broken);
    std::fs::copy(
        broken.join("rar5_recovery_volumes.part10.rar"),
        broken.join("rar5_recovery_volumes.part11.rar"),
    )
    .unwrap();
    let healthy = temp.path().join("b");
    copy_rar3_recovery_set(&healthy);
    let before = (listing(&broken), listing(&healthy));

    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--dry-run"),
        OsStr::new("--json"),
        broken.as_os_str(),
        healthy.as_os_str(),
    ]);
    assert_data_failure(&output, "auto --dry-run --json over an unplannable set");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    let actions = report["executed_actions"].as_array().unwrap();
    let steps = actions
        .iter()
        .map(|action| {
            (
                action["action"].as_str().unwrap(),
                action["success"].as_bool().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        steps,
        [
            ("rar_restore_volumes", false),
            ("rar_restore_volumes", true)
        ],
        "{actions:?}"
    );
    let message = actions[0]["message"].as_str().unwrap();
    assert!(
        message.starts_with("cannot plan restore: ")
            && message.ends_with(
                "rar5_recovery_volumes.part11.rar names data volume 11, but its recovery set \
                 has 10 data volumes"
            ),
        "{message}"
    );
    assert_eq!(
        actions[1]["message"],
        "nothing to restore: all data volumes valid"
    );

    let output = run(&[
        OsStr::new("auto"),
        OsStr::new("--dry-run"),
        broken.as_os_str(),
        healthy.as_os_str(),
    ]);
    assert_data_failure(&output, "auto --dry-run over an unplannable set");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("rarpar discovery\n"), "{stdout}");
    assert!(
        stdout.contains("dry-run rar_restore_volumes [failed]: cannot plan restore: "),
        "{stdout}"
    );
    assert_eq!((listing(&broken), listing(&healthy)), before);
}

/// A volume damaged in place is set aside as `.bad` before it is rebuilt. A
/// dry run names that backup, and when one is already there fails as the
/// restore does, with the same message and exit code.
#[test]
fn rar_restore_volumes_dry_run_foresees_an_existing_bad_volume_backup() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    let damaged = download_dir.join("rar5_recovery_volumes.part03.rar");
    flip_byte(&damaged, |len| len / 2);
    let backup = download_dir.join("rar5_recovery_volumes.part03.rar.bad");
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --dry-run --json");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["message"],
        "would restore 1 volume(s) (rar5_recovery_volumes.part03.rar) using 1 of 2 usable \
         recovery volume(s); would set aside 1 damaged volume(s) as .bad"
    );
    let volume = &report["plan"]["data_volumes"][2];
    assert_eq!(volume["status"], "crc_mismatch");
    assert_eq!(volume["path"], damaged.display().to_string());
    assert_eq!(volume["output_path"], damaged.display().to_string());
    assert_eq!(volume["set_aside_path"], backup.display().to_string());

    std::fs::write(&backup, b"an earlier backup").unwrap();
    let before = listing(&download_dir);
    let refusal = format!(
        "refusing to overwrite existing bad-volume backup {}",
        backup.display()
    );
    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "dry run: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{refusal}\n")
    );
    assert_eq!(listing(&download_dir), before);

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        first.as_os_str(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "restore: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&refusal),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run(&[
        OsStr::new("--overwrite"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --dry-run --overwrite");
}

/// With `--output`, a volume is rebuilt into that directory, and a file
/// already there stops the restore and fails the dry run alike.
#[test]
fn rar_restore_volumes_dry_run_foresees_an_existing_output() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let existing = out_dir.join("rar5_recovery_volumes.part05.rar");
    std::fs::write(&existing, b"another file").unwrap();
    let refusal = format!(
        "refusing to overwrite existing restored volume {}",
        existing.display()
    );

    for dry_run in [true, false] {
        let mut args = vec![
            OsStr::new("--output"),
            out_dir.as_os_str(),
            OsStr::new("rar"),
            OsStr::new("restore-volumes"),
        ];
        if dry_run {
            args.push(OsStr::new("--dry-run"));
        }
        args.push(first.as_os_str());
        let output = run(&args);
        assert_data_failure(
            &output,
            &format!("restore over an existing output, dry run {dry_run}"),
        );
        let shown = if dry_run {
            &output.stdout
        } else {
            &output.stderr
        };
        assert!(
            String::from_utf8_lossy(shown).contains(&refusal),
            "dry run {dry_run}: {}",
            String::from_utf8_lossy(shown)
        );
    }
    assert_eq!(std::fs::read(&existing).unwrap(), b"another file");
}

#[test]
fn quiet_restore_plans_and_volume_tests_print_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");
    let first_rev = download_dir.join("rar5_recovery_volumes.part01.rev");
    let second_rev = download_dir.join("rar5_recovery_volumes.part02.rev");
    let commands = [
        vec![
            OsStr::new("--quiet"),
            OsStr::new("rar"),
            OsStr::new("restore-volumes"),
            OsStr::new("--dry-run"),
            first.as_os_str(),
        ],
        vec![
            OsStr::new("--quiet"),
            OsStr::new("auto"),
            OsStr::new("--dry-run"),
            download_dir.as_os_str(),
        ],
        vec![
            OsStr::new("--quiet"),
            OsStr::new("rar"),
            OsStr::new("test-volumes"),
            first_rev.as_os_str(),
            second_rev.as_os_str(),
        ],
    ];
    for args in &commands {
        let output = run(args);
        assert_success(&output, &format!("{args:?}"));
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "{args:?}"
        );
    }

    // Failing, they still print nothing: the exit code says it.
    flip_byte(&second_rev, |len| len - 1);
    for name in rar5_volume_names([3, 7]) {
        std::fs::remove_file(download_dir.join(name)).unwrap();
    }
    for args in &commands {
        let output = run(args);
        assert_data_failure(&output, &format!("{args:?}"));
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "{args:?}"
        );
    }
}

/// A path that cannot be read is reported `unreadable` with its I/O error
/// kind; the other paths are still tested.
#[test]
fn rar_test_volumes_reports_an_unreadable_path_and_tests_the_rest() {
    let temp = tempfile::tempdir().unwrap();
    copy_rar5_recovery_set(temp.path());
    let first = temp.path().join("rar5_recovery_volumes.part01.rev");
    let unreadable = temp.path().join("directory.rev");
    std::fs::create_dir(&unreadable).unwrap();
    let second = temp.path().join("rar5_recovery_volumes.part02.rev");

    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("test-volumes"),
        first.as_os_str(),
        unreadable.as_os_str(),
        second.as_os_str(),
    ]);
    assert_data_failure(&output, "rar test-volumes over a directory");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines = stdout.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(lines[0], format!("{}: OK", first.display()));
    let unreadable_line = lines[1].to_string();
    assert_eq!(lines[2], format!("{}: OK", second.display()));

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("test-volumes"),
        first.as_os_str(),
        unreadable.as_os_str(),
        second.as_os_str(),
    ]);
    assert_data_failure(&output, "rar test-volumes --json over a directory");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], false);
    let results = report["results"].as_array().unwrap();
    let statuses = results
        .iter()
        .map(|result| result["status"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(statuses, ["ok", "unreadable", "ok"]);
    assert_eq!(results[1]["path"], unreadable.display().to_string());
    assert!(results[1]["format"].is_null());
    // The kind differs by platform (a directory opens on Unix but not on
    // Windows), so it is checked only to agree between the two outputs.
    let kind = results[1]["message"].as_str().unwrap();
    assert!(!kind.is_empty());
    assert_eq!(
        unreadable_line,
        format!("{}: unreadable ({kind})", unreadable.display())
    );
    assert!(results[0]["message"].is_null() && results[2]["message"].is_null());
}

#[test]
fn rar_restore_volumes_plans_and_restores_a_rar3_set() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar3_recovery_set(&download_dir);
    let missing = download_dir.join("rar3_recovery_volumes.part3.rar");
    std::fs::remove_file(&missing).unwrap();
    let first = download_dir.join("rar3_recovery_volumes.part1.rar");

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        OsStr::new("--dry-run"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --dry-run --json over RAR3");
    assert!(!missing.exists());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["message"],
        "would restore 1 volume(s) (rar3_recovery_volumes.part3.rar) using 1 of 2 usable \
         recovery volume(s)"
    );
    let plan = &report["plan"];
    assert_eq!(plan["format"], "rar4");
    assert_eq!(plan["data_count"], 5);
    assert_eq!(plan["needed"], 1);
    assert_eq!(plan["usable_recovery_count"], 2);
    let numbers = plan["recovery_volumes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|volume| volume["volume_number"].as_u64())
        .collect::<Vec<_>>();
    assert_eq!(numbers, [Some(5), Some(6)]);
    let rebuilt = plan["data_volumes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|volume| volume["status"] != "valid")
        .collect::<Vec<_>>();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0]["index"], 2);
    assert_eq!(rebuilt[0]["status"], "missing");
    assert_eq!(rebuilt[0]["output_path"], missing.display().to_string());

    let output = run(&[
        OsStr::new("--json"),
        OsStr::new("rar"),
        OsStr::new("restore-volumes"),
        first.as_os_str(),
    ]);
    assert_success(&output, "rar restore-volumes --json over RAR3");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let read = report["outcome"]["used_recovery_paths"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(
        report["message"],
        format!(
            "restored 1 volume(s) (rar3_recovery_volumes.part3.rar) from {read} recovery \
             volume(s) read"
        )
    );
    assert_eq!(
        report["outcome"]["missing_volume_numbers"],
        serde_json::json!([2])
    );
    let rar4 = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar4"]);
    assert_eq!(
        std::fs::read(&missing).unwrap(),
        std::fs::read(rar4.join("rar3_recovery_volumes.part3.rar")).unwrap()
    );
}

#[test]
fn cleanup_deletes_validated_sources_after_explicit_extraction() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let archive = temp.path().join("release.rar");
    std::fs::copy(source, &archive).unwrap();

    let extract = run(&[
        OsStr::new("rar"),
        OsStr::new("extract"),
        archive.as_os_str(),
        temp.path().as_os_str(),
    ]);
    assert!(extract.status.success());

    let cleanup = run(&[
        OsStr::new("cleanup"),
        OsStr::new("--permanent-delete"),
        archive.as_os_str(),
    ]);
    assert!(
        cleanup.status.success(),
        "cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&cleanup.stdout),
        String::from_utf8_lossy(&cleanup.stderr)
    );
    assert!(!archive.exists());
}

#[test]
fn compat_unrar_e_flattens_member_paths() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_dirs.rar",
    ]);
    let out_dir = temp.path().join("out");

    let output = run(&[
        OsStr::new("e"),
        OsStr::new("-o+"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "compat flat extraction failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("a.txt").is_file());
    assert!(out_dir.join("b.txt").is_file());
    assert!(!out_dir.join("dir1").exists());
}

#[test]
fn compat_unrar_test_writes_nothing_for_plain_files() {
    let tmp = tempfile::tempdir().unwrap();
    for name in ["rar5_multifile_store.rar", "rar5_symlink.rar"] {
        let archive = fixture(&["crates", "unrar-rs", "tests", "fixtures", "rar5", name]);
        let test = Command::new(bin())
            .env("TMPDIR", tmp.path())
            .args([OsStr::new("t"), archive.as_os_str()])
            .output()
            .unwrap();
        assert!(
            test.status.success(),
            "compat test of {name} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&test.stdout),
            String::from_utf8_lossy(&test.stderr)
        );
        assert!(String::from_utf8_lossy(&test.stdout).contains("All OK"));
        // The scratch tree a link set needs is removed when the run ends;
        // a set of plain files never creates one.
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            0,
            "{name} left files in TMPDIR"
        );
    }
    let store = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_multifile_store.rar",
    ]);
    let native = Command::new(bin())
        .env("TMPDIR", tmp.path().join("absent"))
        .env("TMP", tmp.path().join("absent"))
        .args([OsStr::new("rar"), OsStr::new("test"), store.as_os_str()])
        .output()
        .unwrap();
    assert_success(
        &native,
        "native test of plain members without writable scratch",
    );
    let stdout = String::from_utf8_lossy(
        &Command::new(bin())
            .env("TMPDIR", "/nonexistent-rarpar-test-tmpdir")
            .args([OsStr::new("t"), store.as_os_str()])
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    assert!(
        stdout.contains("All OK"),
        "plain files needed a scratch tree: {stdout}"
    );
}

#[test]
fn compat_unrar_test_and_list_cover_operational_commands() {
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_multifile_store.rar",
    ]);

    let test = run(&[OsStr::new("t"), archive.as_os_str()]);
    assert!(
        test.status.success(),
        "compat test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&test.stdout),
        String::from_utf8_lossy(&test.stderr)
    );
    assert!(String::from_utf8_lossy(&test.stdout).contains("Testing from "));
    assert!(String::from_utf8_lossy(&test.stdout).contains("All OK"));

    let list = run(&[OsStr::new("l"), archive.as_os_str()]);
    assert!(
        list.status.success(),
        "compat list failed: stdout={} stderr={}",
        String::from_utf8_lossy(&list.stdout),
        String::from_utf8_lossy(&list.stderr)
    );
    let stdout = String::from_utf8_lossy(&list.stdout);
    for name in ["hello.txt", "second.txt", "random_512.bin"] {
        assert!(stdout.contains(name), "missing {name} from {stdout}");
    }
}

/// CRC-32 (IEEE), bitwise: enough to reseal one tampered RAR5 header.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn read_rar5_vint(data: &[u8], pos: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = data[*pos];
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// Flip one byte of the first file header's data CRC32 in a RAR5 archive
/// and reseal that header's own CRC, so the header still parses and only
/// the member's checksum is wrong.
fn tamper_rar5_data_crc(archive: &mut [u8]) {
    const SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";
    const FILE_HEADER: u64 = 2;
    const END_OF_ARCHIVE: u64 = 5;
    assert!(archive.starts_with(SIGNATURE), "not a RAR5 archive");
    let mut block = SIGNATURE.len();
    while block < archive.len() {
        let mut pos = block + 4;
        let header_size = read_rar5_vint(archive, &mut pos) as usize;
        let header_end = pos + header_size;
        let kind = read_rar5_vint(archive, &mut pos);
        let flags = read_rar5_vint(archive, &mut pos);
        if flags & 0x1 != 0 {
            read_rar5_vint(archive, &mut pos); // extra area size
        }
        let data_size = if flags & 0x2 != 0 {
            read_rar5_vint(archive, &mut pos) as usize
        } else {
            0
        };
        if kind == FILE_HEADER {
            let file_flags = read_rar5_vint(archive, &mut pos);
            read_rar5_vint(archive, &mut pos); // unpacked size
            read_rar5_vint(archive, &mut pos); // attributes
            if file_flags & 0x2 != 0 {
                pos += 4; // mtime
            }
            assert!(file_flags & 0x4 != 0, "fixture member carries no CRC32");
            archive[pos] ^= 0xff;
            let header_crc = crc32_ieee(&archive[block + 4..header_end]);
            archive[block..block + 4].copy_from_slice(&header_crc.to_le_bytes());
            return;
        }
        assert_ne!(kind, END_OF_ARCHIVE, "no file header before the end");
        block = header_end + data_size;
    }
    panic!("no file header in the archive");
}

/// `t` still verifies a stored member's checksum on the sink path: a member
/// whose recorded CRC32 does not match its data fails the test.
#[test]
fn compat_unrar_test_reports_a_tampered_crc() {
    let temp = tempfile::tempdir().unwrap();
    let source = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let mut bytes = std::fs::read(&source).unwrap();
    tamper_rar5_data_crc(&mut bytes);
    let archive = temp.path().join("tampered.rar");
    std::fs::write(&archive, &bytes).unwrap();

    let intact = run(&[OsStr::new("t"), source.as_os_str()]);
    assert!(
        intact.status.success(),
        "untampered fixture failed: stdout={} stderr={}",
        String::from_utf8_lossy(&intact.stdout),
        String::from_utf8_lossy(&intact.stderr)
    );

    let test = run(&[OsStr::new("t"), archive.as_os_str()]);
    let stdout = String::from_utf8_lossy(&test.stdout);
    assert_eq!(
        test.status.code(),
        Some(3),
        "tampered CRC must fail the test: stdout={stdout} stderr={}",
        String::from_utf8_lossy(&test.stderr)
    );
    assert!(
        stdout.contains("small.txt - CRC failed"),
        "missing CRC failure: {stdout}"
    );
    assert!(!stdout.contains("All OK"), "reported success: {stdout}");
}

#[test]
fn compat_unrar_auto_rename_and_suppression_switches_are_honored() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_store.rar",
    ]);
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("small.txt"), b"original").unwrap();

    let renamed = run(&[
        OsStr::new("x"),
        OsStr::new("-or"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        renamed.status.success(),
        "compat auto-rename failed: stdout={} stderr={}",
        String::from_utf8_lossy(&renamed.stdout),
        String::from_utf8_lossy(&renamed.stderr)
    );
    assert_eq!(
        std::fs::read(out_dir.join("small.txt")).unwrap(),
        b"original"
    );
    assert!(out_dir.join("small(1).txt").is_file());

    let quiet = run(&[
        OsStr::new("x"),
        OsStr::new("-idq"),
        OsStr::new("-y"),
        OsStr::new("-ai"),
        OsStr::new("-scf"),
        OsStr::new("-tsm-"),
        OsStr::new("-mlp"),
        OsStr::new("-om"),
        OsStr::new("-om1"),
        OsStr::new("-om-"),
        OsStr::new("-ri6:10"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        quiet.status.success(),
        "compat accepted switches failed: stdout={} stderr={}",
        String::from_utf8_lossy(&quiet.stdout),
        String::from_utf8_lossy(&quiet.stderr)
    );
    assert!(quiet.stdout.is_empty());

    let names_hidden = run(&[
        OsStr::new("x"),
        OsStr::new("-idn"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        names_hidden.status.success(),
        "compat name suppression failed: stdout={} stderr={}",
        String::from_utf8_lossy(&names_hidden.stdout),
        String::from_utf8_lossy(&names_hidden.stderr)
    );
    let stdout = String::from_utf8_lossy(&names_hidden.stdout);
    assert!(stdout.contains("All OK"));
    assert!(!stdout.contains("small.txt"));
}

#[test]
fn compat_unrar_password_disabled_returns_password_exit() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_hp_store.rar",
    ]);

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-p-"),
        archive.as_os_str(),
        temp.path().as_os_str(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(11),
        "disabled password should use the password exit: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("password is incorrect"));
}

#[test]
fn compat_unrar_rejects_every_unsupported_modifying_command() {
    for command in [
        "a", "c", "cf", "ch", "cw", "d", "f", "i", "k", "m", "r", "rc", "rn", "rr", "rv", "s", "u",
        "v",
    ] {
        let output = run(&[OsStr::new(command), OsStr::new("ignored.rar")]);
        assert_eq!(
            output.status.code(),
            Some(7),
            "{command} should return the command-line exit: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Unsupported command"),
            "{command} did not identify the unsupported command"
        );
    }
}

#[test]
fn compat_par2_repair_honors_base_directory() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_dir = fixture(&["crates", "par2-rs", "tests", "fixtures", "rar5_lz_plain"]);
    let work_dir = temp.path().join("rar5_lz_plain");
    copy_dir_recursive(&fixture_dir, &work_dir);
    let par2_path = work_dir.join("fixture_rar5_lz_plain_repair.par2");

    let output = run_in_dir(
        temp.path(),
        &[
            OsStr::new("r"),
            OsStr::new("-B"),
            work_dir.as_os_str(),
            par2_path.as_os_str(),
            work_dir.join("fixture_rar5_lz_plain*").as_os_str(),
        ],
    );
    assert!(
        output.status.success(),
        "compat PAR2 base-directory repair failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "All files are correct"
    );
}

#[test]
fn compat_par2_facade_is_consumer_side_only() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("ledger.bin"), b"invented input bytes").unwrap();
    for (args, message) in [
        (
            &["c", "set.par2", "ledger.bin"][..],
            "rarpar does not create PAR2 files through the par2cmdline facade (c is not supported)",
        ),
        (
            &["create", "-r10", "set.par2", "ledger.bin"],
            "(create is not supported); use `rarpar par create`.",
        ),
        (
            &["v", "set.par2"],
            "rarpar does not verify through the par2cmdline facade (v is not supported)",
        ),
        (&["verify", "set.par2"], "(verify is not supported)"),
        (
            &["r", "-s100", "set.par2"],
            "Cannot specify block size unless creating.",
        ),
        (
            &["r", "-B", ".", "-r10", "set.par2"],
            "Cannot specify redundancy unless creating.",
        ),
        (
            &["r", "-b4", "set.par2"],
            "Cannot specify block count unless creating.",
        ),
        (
            &["r", "-c2", "set.par2"],
            "Cannot specify recovery block count unless creating.",
        ),
        (
            &["r", "-f1", "set.par2"],
            "Cannot specify first block number unless creating.",
        ),
        (
            &["r", "-u", "set.par2"],
            "Cannot specify uniform files unless creating.",
        ),
        (
            &["r", "-l", "set.par2"],
            "Cannot specify limit files unless creating.",
        ),
        (
            &["r", "-n2", "set.par2"],
            "Cannot specify recovery file count unless creating.",
        ),
        (
            &["r", "-R", "set.par2"],
            "Cannot specific Recursive unless creating.",
        ),
    ] {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let output = run_in_dir(temp.path(), &args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{args:?}: {stderr}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
    // Nothing was written.
    let mut names: Vec<_> = std::fs::read_dir(temp.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["ledger.bin"]);
}

/// A symlink at a missing volume's output name, even one pointing nowhere,
/// is a directory entry the restore's exclusive create refuses, so the dry
/// run refuses it too instead of following the link and finding the name
/// free. The link is left as it was.
#[cfg(unix)]
#[test]
fn rar_restore_volumes_dry_run_foresees_a_dangling_symlink_at_the_output() {
    let temp = tempfile::tempdir().unwrap();
    let download_dir = temp.path().join("download");
    copy_rar5_recovery_set(&download_dir);
    std::fs::remove_file(download_dir.join("rar5_recovery_volumes.part05.rar")).unwrap();
    let first = download_dir.join("rar5_recovery_volumes.part01.rar");
    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let occupied = out_dir.join("rar5_recovery_volumes.part05.rar");
    std::os::unix::fs::symlink("nowhere", &occupied).unwrap();
    let refusal = format!(
        "refusing to overwrite existing restored volume {}",
        occupied.display()
    );

    for dry_run in [true, false] {
        let mut args = vec![
            OsStr::new("--output"),
            out_dir.as_os_str(),
            OsStr::new("rar"),
            OsStr::new("restore-volumes"),
        ];
        if dry_run {
            args.push(OsStr::new("--dry-run"));
        }
        args.push(first.as_os_str());
        let output = run(&args);
        assert_data_failure(
            &output,
            &format!("restore over a dangling symlink, dry run {dry_run}"),
        );
        let shown = if dry_run {
            &output.stdout
        } else {
            &output.stderr
        };
        assert!(
            String::from_utf8_lossy(shown).contains(&refusal),
            "dry run {dry_run}: {}",
            String::from_utf8_lossy(shown)
        );
    }
    assert_eq!(
        std::fs::read_link(&occupied).unwrap(),
        Path::new("nowhere"),
        "the link was replaced"
    );
    assert_eq!(listing(&out_dir).len(), 1);
}

/// libarchive's RAR5 hard-link fixture: `file.txt`, then `hardlink.txt`, a
/// hard link whose target is `file.txt`.
#[cfg(unix)]
fn rar5_hardlink_fixture() -> PathBuf {
    fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "test_read_format_rar5_hardlink.rar",
    ])
}

/// An outside directory with one 0600 file, for the hard-link symlink tests.
#[cfg(unix)]
fn outside_secret(base: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let outside = base.join("outside");
    std::fs::create_dir(&outside).unwrap();
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, b"outside bytes").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    secret
}

#[cfg(unix)]
fn assert_outside_secret_untouched(secret: &Path) {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::metadata(secret).unwrap();
    assert_eq!(std::fs::read(secret).unwrap(), b"outside bytes");
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(
        std::fs::read_dir(secret.parent().unwrap()).unwrap().count(),
        1
    );
}

/// `x -o-` keeps an existing `file.txt`; when that name is a symlink to a
/// file outside the destination, the hard link `hardlink.txt` must not be
/// made to it (UnRAR 7.30 beta 2 blocks hard-link targets through
/// symlinks), and the outside file keeps its bytes, mode and link count.
#[cfg(unix)]
#[test]
fn compat_unrar_keep_existing_refuses_hardlink_through_symlink() {
    let temp = tempfile::tempdir().unwrap();
    let secret = outside_secret(temp.path());
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();
    std::os::unix::fs::symlink(&secret, out_dir.join("file.txt")).unwrap();

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-o-"),
        rar5_hardlink_fixture().as_os_str(),
        out_dir.as_os_str(),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(2), "stdout={stdout}");
    assert!(
        stdout.contains("unsafe link target for hardlink.txt: file.txt"),
        "stdout={stdout}"
    );
    assert!(std::fs::symlink_metadata(out_dir.join("hardlink.txt")).is_err());
    assert_outside_secret_untouched(&secret);
}

/// `x -o-` with a real existing `file.txt`: unchanged, it is kept and the
/// hard link is made to it.
#[cfg(unix)]
#[test]
fn compat_unrar_keep_existing_still_links_to_a_real_file() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().unwrap();
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();
    std::fs::write(out_dir.join("file.txt"), b"kept").unwrap();

    let output = run(&[
        OsStr::new("x"),
        OsStr::new("-o-"),
        rar5_hardlink_fixture().as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(out_dir.join("file.txt")).unwrap(), b"kept");
    assert_eq!(
        std::fs::metadata(out_dir.join("hardlink.txt"))
            .unwrap()
            .ino(),
        std::fs::metadata(out_dir.join("file.txt")).unwrap().ino()
    );
}

/// A fresh `rar extract` still produces a hard link sharing `file.txt`'s
/// inode.
#[cfg(unix)]
#[test]
fn rar_extract_hardlink_shares_the_extracted_inode() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().unwrap();
    let out_dir = temp.path().join("out");
    let output = run(&[
        OsStr::new("rar"),
        OsStr::new("extract"),
        rar5_hardlink_fixture().as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let file = std::fs::metadata(out_dir.join("file.txt")).unwrap();
    assert_eq!(
        std::fs::metadata(out_dir.join("hardlink.txt"))
            .unwrap()
            .ino(),
        file.ino()
    );
    assert_eq!(file.nlink(), 2);
}

/// `rar extract --overwrite` over a destination whose `file.txt` is a
/// symlink to an outside file replaces the symlink with the extracted file
/// before the hard link is made, so the link lands inside and the outside
/// file is untouched.
#[cfg(unix)]
#[test]
fn rar_extract_overwrite_never_links_through_a_destination_symlink() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().unwrap();
    let secret = outside_secret(temp.path());
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();
    std::os::unix::fs::symlink(&secret, out_dir.join("file.txt")).unwrap();

    let output = run(&[
        OsStr::new("--overwrite"),
        OsStr::new("rar"),
        OsStr::new("extract"),
        rar5_hardlink_fixture().as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let file = std::fs::symlink_metadata(out_dir.join("file.txt")).unwrap();
    assert!(file.file_type().is_file());
    assert_eq!(
        std::fs::metadata(out_dir.join("hardlink.txt"))
            .unwrap()
            .ino(),
        file.ino()
    );
    assert_outside_secret_untouched(&secret);
}

/// `rar extract` makes a folder member as it makes files: a symlink at its
/// name is replaced by a folder, never followed, and the folder gets its
/// archived time after the members inside it are written.
#[cfg(unix)]
#[test]
fn rar_extract_makes_folders_without_following_links() {
    let temp = tempfile::tempdir().unwrap();
    let archive = fixture(&[
        "crates",
        "unrar-rs",
        "tests",
        "fixtures",
        "rar5",
        "rar5_dirs.rar",
    ]);
    let started = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    let outside = temp.path().join("outside");
    let out_dir = temp.path().join("out");
    std::fs::create_dir(&outside).unwrap();
    std::fs::create_dir(&out_dir).unwrap();
    std::os::unix::fs::symlink(&outside, out_dir.join("subdir")).unwrap();
    let output = run(&[
        OsStr::new("--overwrite"),
        OsStr::new("rar"),
        OsStr::new("extract"),
        archive.as_os_str(),
        out_dir.as_os_str(),
    ]);
    assert_success(&output, "rar extract over a planted link");
    assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    for name in ["subdir", "subdir/nested"] {
        let folder = std::fs::symlink_metadata(out_dir.join(name)).unwrap();
        assert!(folder.is_dir(), "{name}");
        assert!(folder.modified().unwrap() < started, "{name}");
    }
    assert!(out_dir.join("subdir/a.txt").is_file());
    assert!(out_dir.join("subdir/nested/b.txt").is_file());
}
