//! Standard input through the PAR commands: `par3 create -` builds a set from
//! a pipe, and `par verify --name` checks one protected file from a pipe.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const PIPE_CHUNK: usize = 64 << 10;

fn rarpar(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Runs rarpar with `input` fed to its standard input in chunks from one
/// thread while another drains standard error and this one drains standard
/// output, so the child sees true pipes in both directions.
fn through_pipes(root: &Path, args: &[&str], input: Vec<u8>) -> Output {
    feed_through_pipes(root, args, input).0
}

/// [`through_pipes`], also saying whether the pipe took every input byte:
/// false when the child closed it before the stream ended.
fn feed_through_pipes(root: &Path, args: &[&str], input: Vec<u8>) -> (Output, bool) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rarpar"))
        .current_dir(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || {
        for chunk in input.chunks(PIPE_CHUNK) {
            if stdin.write_all(chunk).is_err() {
                // The child stopped reading; its exit status tells why.
                return false;
            }
        }
        true
    });
    let mut stderr = child.stderr.take().unwrap();
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    let status = child.wait().unwrap();
    let fed = feeder.join().unwrap();
    let output = Output {
        status,
        stdout,
        stderr: errors.join().unwrap(),
    };
    (output, fed)
}

#[track_caller]
fn ok(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[track_caller]
fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}: stdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Deterministic bytes that do not repeat at block boundaries.
fn sample(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

#[track_caller]
fn usage_error(output: &Output, mentions: &[&str]) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for text in mentions {
        assert!(stderr.contains(text), "{text:?} not in {stderr}");
    }
}

// ---------------------------------------------------------------------------
// par3 create from standard input

/// The verdicts `par3 verify` gives for the set at `index`.
fn par3_verdicts(root: &Path, index: &str) -> (Option<i32>, Value) {
    let output = rarpar(root, &["--json", "par3", "verify", index]);
    let report = json(&output);
    let files: Vec<Value> = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| {
            let name = Path::new(file["path"].as_str().unwrap())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            serde_json::json!({"name":name,"complete":file["complete"],
                "verified_prefix":file["verified_prefix"]})
        })
        .collect();
    (output.status.code(), serde_json::json!(files))
}

#[test]
fn par3_create_from_a_pipe_verifies_and_repairs_like_a_set_made_from_the_file() {
    // Few blocks code in GF(2^8); past 128 the set moves to GF(2^16) and the
    // stream drops its GF(2^8) rows on the way.
    for (len, block, rows, field) in [
        (300_017usize, "65536", "3", 1u64),
        (3 << 20, "16384", "8", 2),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let piped = temp.path().join("piped");
        let from_file = temp.path().join("from_file");
        std::fs::create_dir_all(&piped).unwrap();
        std::fs::create_dir_all(&from_file).unwrap();
        let data = sample(len, len as u64);

        // No INPUT: standard input is a pipe, so it is the input.
        let created = through_pipes(
            &piped,
            &[
                "--json", "par3", "create", "--codec", "cauchy", "set.par3", "--name", "data.bin",
                "-s", block, "-c", rows,
            ],
            data.clone(),
        );
        ok(&created);
        let report = json(&created);
        assert_eq!(report["source_bytes"], len as u64);
        assert_eq!(report["field_bytes"], field, "{len} bytes");
        assert_eq!(report["recovery_blocks"], rows.parse::<u64>().unwrap());
        assert!(!piped.join("data.bin").exists());

        std::fs::write(piped.join("data.bin"), &data).unwrap();
        std::fs::write(from_file.join("data.bin"), &data).unwrap();
        ok(&rarpar(
            &from_file,
            &[
                "par3", "create", "--codec", "cauchy", "set.par3", "data.bin", "-s", block, "-c",
                rows,
            ],
        ));

        let ours = par3_verdicts(&piped, "set.par3");
        assert_eq!(ours.0, Some(0));
        assert_eq!(ours, par3_verdicts(&from_file, "set.par3"));

        // Damage the file on disk: both sets see it and repair it.
        for root in [&piped, &from_file] {
            let mut damaged = data.clone();
            for at in [len / 3, len / 2] {
                damaged[at] ^= 0xA5;
            }
            std::fs::write(root.join("data.bin"), &damaged).unwrap();
        }
        let ours = par3_verdicts(&piped, "set.par3");
        assert_eq!(ours.0, Some(1));
        assert_eq!(ours, par3_verdicts(&from_file, "set.par3"));
        ok(&rarpar(&piped, &["par3", "repair", "set.par3"]));
        assert!(std::fs::read(piped.join("data.bin")).unwrap() == data);
    }
}

#[test]
fn par3_create_from_a_pipe_too_short_for_a_block_still_makes_a_set() {
    // 32 bytes hold no 40-byte block, so the set has no recovery rows and
    // codes in GF(2^8), whatever the requested count; at 256 rows and above
    // the stream starts out coding only in GF(2^16).
    for rows in ["255", "256", "1000"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let data = sample(32, 41);
        let created = through_pipes(
            root,
            &[
                "--json", "par3", "create", "--codec", "cauchy", "set.par3", "--name", "tiny.bin",
                "-s", "40", "-c", rows,
            ],
            data.clone(),
        );
        ok(&created);
        let report = json(&created);
        assert_eq!(report["blocks"], 0, "{rows} rows");
        assert_eq!(report["recovery_blocks"], 0, "{rows} rows");
        assert_eq!(report["field_bytes"], 1, "{rows} rows");
        std::fs::write(root.join("tiny.bin"), &data).unwrap();
        assert_eq!(par3_verdicts(root, "set.par3").0, Some(0), "{rows} rows");
    }
}

#[test]
fn par3_create_from_a_pipe_honours_dash_and_the_output_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join("sets")).unwrap();
    let data = sample(200_000, 3);
    let args = [
        "par3",
        "create",
        "--codec",
        "cauchy",
        "sets",
        "-",
        "--name",
        "piece.bin",
        "-s",
        "4096",
        "-c",
        "2",
    ];
    ok(&through_pipes(root, &args, data.clone()));
    assert!(root.join("sets/piece.bin.par3").is_file());
    // An existing set is not replaced without --overwrite.
    let again = through_pipes(root, &args, data.clone());
    assert_eq!(again.status.code(), Some(3));
    let mut overwrite = vec!["--overwrite"];
    overwrite.extend_from_slice(&args);
    ok(&through_pipes(root, &overwrite, data.clone()));

    std::fs::write(root.join("sets/piece.bin"), &data).unwrap();
    let (code, _) = par3_verdicts(&root.join("sets"), "piece.bin.par3");
    assert_eq!(code, Some(0));

    // The global -o directory takes a relative OUTPUT, and a directory OUTPUT
    // inside it still takes --name.
    std::fs::create_dir_all(root.join("global/inner")).unwrap();
    ok(&through_pipes(
        root,
        &[
            "-o",
            "global",
            "par3",
            "create",
            "--codec",
            "cauchy",
            "inner",
            "-",
            "--name",
            "piece.bin",
            "-s",
            "4096",
            "-c",
            "2",
        ],
        data.clone(),
    ));
    assert!(root.join("global/inner/piece.bin.par3").is_file());
    assert!(!root.join("inner").exists());
    std::fs::write(root.join("global/inner/piece.bin"), &data).unwrap();
    let (code, _) = par3_verdicts(&root.join("global/inner"), "piece.bin.par3");
    assert_eq!(code, Some(0));
}

#[track_caller]
fn code_of(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn par3_create_from_a_pipe_honours_fsync() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = sample(100_000, 7);
    for (fsync, flag) in [(false, None), (true, Some("--fsync"))] {
        let mut args = vec![
            "--json",
            "par3",
            "create",
            "--codec",
            "cauchy",
            "set.par3",
            "-",
            "--name",
            "piece.bin",
            "-s",
            "4096",
            "-c",
            "2",
        ];
        if fsync {
            args.insert(0, "--overwrite");
        }
        args.extend(flag);
        let created = through_pipes(root, &args, data.clone());
        ok(&created);
        // As `par3 create` over a file reports it: only --fsync syncs the
        // files written.
        assert_eq!(json(&created)["fsync"], fsync);
    }
    std::fs::write(root.join("piece.bin"), &data).unwrap();
    let (code, _) = par3_verdicts(root, "set.par3");
    assert_eq!(code, Some(0));
}

/// The names in `directory`, sorted.
fn listing(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn par3_create_from_a_pipe_refuses_to_leave_obsolete_volumes_behind() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join("sets")).unwrap();
    let data = sample(200_000, 3);
    let create = |count: &'static str, overwrite: bool| {
        let mut args = Vec::new();
        if overwrite {
            args.push("--overwrite");
        }
        args.extend_from_slice(&[
            "par3",
            "create",
            "--codec",
            "cauchy",
            "sets/set.par3",
            "-",
            "--name",
            "piece.bin",
            "-s",
            "4096",
            "-c",
            count,
        ]);
        through_pipes(root, &args, data.clone())
    };
    ok(&create("8", false));
    let before = listing(&root.join("sets"));
    assert_eq!(before.len(), 5, "{before:?}");
    let contents: Vec<Vec<u8>> = before
        .iter()
        .map(|name| std::fs::read(root.join("sets").join(name)).unwrap())
        .collect();

    // Fewer recovery blocks would leave the old set's later volumes behind,
    // authenticated and beside a set they no longer belong to, as `par3
    // create` over a file refuses; the old set stays whole.
    let fewer = create("1", true);
    assert_eq!(
        fewer.status.code(),
        Some(3),
        "stderr={}",
        String::from_utf8_lossy(&fewer.stderr)
    );
    assert!(String::from_utf8_lossy(&fewer.stderr).contains("obsolete"));
    assert_eq!(listing(&root.join("sets")), before);
    for (name, content) in before.iter().zip(&contents) {
        assert_eq!(
            &std::fs::read(root.join("sets").join(name)).unwrap(),
            content
        );
    }

    // A larger count renames the volumes (`vol00+01` for 16 blocks), so the
    // old `vol0+1` would be left too; the same layout replaces every carrier.
    code_of(&create("16", true), 3);
    assert_eq!(listing(&root.join("sets")), before);
    ok(&create("8", true));
    std::fs::write(root.join("sets/piece.bin"), &data).unwrap();
    let (code, _) = par3_verdicts(&root.join("sets"), "set.par3");
    assert_eq!(code, Some(0));
}

#[test]
fn par3_create_from_a_pipe_takes_a_par3_suffix_in_any_case_as_the_carrier() {
    let temp = tempfile::tempdir().unwrap();
    let (piped, from_file) = (temp.path().join("piped"), temp.path().join("from_file"));
    std::fs::create_dir_all(&piped).unwrap();
    std::fs::create_dir_all(&from_file).unwrap();
    let data = sample(5000, 23);
    let args = [
        "par3", "create", "--codec", "cauchy", "SET.PAR3", "-", "--name", "data", "-s", "1024",
        "-c", "1",
    ];
    // The set is named off `SET`, as `par3 create` over the file names it,
    // not `SET.PAR3.par3`.
    ok(&through_pipes(&piped, &args, data.clone()));
    assert_eq!(listing(&piped), ["SET.par3", "SET.vol0+1.par3"]);
    std::fs::write(from_file.join("data"), &data).unwrap();
    ok(&rarpar(
        &from_file,
        &[
            "par3", "create", "--codec", "cauchy", "SET.PAR3", "data", "-s", "1024", "-c", "1",
        ],
    ));
    assert_eq!(listing(&from_file), ["SET.par3", "SET.vol0+1.par3", "data"]);
    std::fs::write(piped.join("data"), &data).unwrap();
    assert_eq!(par3_verdicts(&piped, "SET.par3").0, Some(0));
    std::fs::remove_file(piped.join("data")).unwrap();
    // The set is not replaced without --overwrite.
    code_of(&through_pipes(&piped, &args, data.clone()), 3);

    // Where names fold case, an existing `SET.PAR3` is the set's index, so
    // it is refused without --overwrite as well.
    for name in listing(&piped) {
        std::fs::remove_file(piped.join(name)).unwrap();
    }
    std::fs::write(piped.join("SET.PAR3"), b"someone else's").unwrap();
    if piped.join("SET.par3").exists() {
        code_of(&through_pipes(&piped, &args, data.clone()), 3);
        assert_eq!(listing(&piped), ["SET.PAR3"]);
        assert_eq!(
            std::fs::read(piped.join("SET.PAR3")).unwrap(),
            b"someone else's"
        );
    }
}

#[test]
fn par3_create_from_a_pipe_too_short_for_a_block_leaves_no_volumes_behind() {
    // 32 bytes hold no 4096-byte block and are too short for a tail block,
    // so the set is its index alone, not the volumes -c names: replacing a
    // set that has those volumes would leave them authenticated beside an
    // index they no longer belong to.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for directory in ["sets", "short"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let create = |output: &str, data: Vec<u8>, overwrite: bool| {
        let mut args = Vec::new();
        if overwrite {
            args.push("--overwrite");
        }
        args.extend_from_slice(&[
            "par3",
            "create",
            "--codec",
            "cauchy",
            output,
            "-",
            "--name",
            "piece.bin",
            "-s",
            "4096",
            "-c",
            "2",
        ]);
        through_pipes(root, &args, data)
    };
    ok(&create("sets/set.par3", sample(200_000, 3), false));
    let before = listing(&root.join("sets"));
    assert!(before.len() > 1, "{before:?}");
    let contents: Vec<Vec<u8>> = before
        .iter()
        .map(|name| std::fs::read(root.join("sets").join(name)).unwrap())
        .collect();

    let short = create("sets/set.par3", sample(32, 5), true);
    code_of(&short, 3);
    assert!(String::from_utf8_lossy(&short.stderr).contains("obsolete"));
    assert_eq!(listing(&root.join("sets")), before);
    for (name, content) in before.iter().zip(&contents) {
        assert_eq!(
            &std::fs::read(root.join("sets").join(name)).unwrap(),
            content
        );
    }

    // A previous set that is an index alone is replaced as before.
    ok(&create("short/set.par3", sample(32, 5), false));
    let data = sample(32, 7);
    ok(&create("short/set.par3", data.clone(), true));
    assert_eq!(listing(&root.join("short")), ["set.par3"]);
    std::fs::write(root.join("short/piece.bin"), &data).unwrap();
    assert_eq!(par3_verdicts(&root.join("short"), "set.par3").0, Some(0));
}

#[test]
fn par3_create_from_a_pipe_checks_its_directory_before_reading() {
    // A pipe cannot be read twice, so a set directory that cannot be made or
    // written fails before the first byte is read: the pipe closes on the
    // feeder with the stream unread, not once the whole stream is consumed.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = sample(8 << 20, 9);
    let args = |output: &'static str| {
        vec![
            "par3", "create", "--codec", "cauchy", output, "-", "--name", "f", "-s", "4096", "-c",
            "1",
        ]
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A link to nothing cannot be made a directory, even by root.
        std::os::unix::fs::symlink(root.join("gone"), root.join("dangling")).unwrap();
        let (dangling, fed) = feed_through_pipes(root, &args("dangling/set.par3"), data.clone());
        code_of(&dangling, 1);
        assert!(!fed, "the stream was read before the directory was made");
        assert!(String::from_utf8_lossy(&dangling.stderr).contains("cannot take the set's files"));

        let locked = root.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root writes through the mode bits; the case holds where they bind.
        if std::fs::write(locked.join("probe"), b"").is_err() {
            let (refused, fed) = feed_through_pipes(root, &args("locked/set.par3"), data.clone());
            code_of(&refused, 1);
            assert!(!fed, "the stream was read before the directory was tried");
            assert!(listing(&locked).is_empty());
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // A dry run still creates nothing.
    let mut dry = vec!["--dry-run"];
    dry.extend(args("new/set.par3"));
    ok(&through_pipes(root, &dry, data));
    assert!(!root.join("new").exists());
}

#[test]
fn par3_create_from_a_pipe_needs_what_the_length_would_choose() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = sample(10_000, 5);
    let missing = through_pipes(
        root,
        &["par3", "create", "--codec", "cauchy", "set.par3", "-"],
        data.clone(),
    );
    usage_error(
        &missing,
        &["--name", "-s/--block-size", "-c/--recovery-count"],
    );
    let only_count = through_pipes(
        root,
        &[
            "par3", "create", "--codec", "cauchy", "set.par3", "-", "--name", "a", "-c", "1",
        ],
        data.clone(),
    );
    usage_error(&only_count, &["-s/--block-size"]);
    let percent = through_pipes(
        root,
        &[
            "par3", "create", "--codec", "cauchy", "set.par3", "-", "--name", "a", "-s", "4096",
            "-r", "10",
        ],
        data.clone(),
    );
    usage_error(&percent, &["-c/--recovery-count", "-r/--recovery-percent"]);
    let path_name = through_pipes(
        root,
        &[
            "par3", "create", "--codec", "cauchy", "set.par3", "-", "--name", "dir/a", "-s",
            "4096", "-c", "1",
        ],
        data.clone(),
    );
    usage_error(&path_name, &["--name"]);
    std::fs::write(root.join("a.bin"), &data).unwrap();
    let mixed = through_pipes(
        root,
        &[
            "par3", "create", "--codec", "cauchy", "set.par3", "a.bin", "-",
        ],
        data.clone(),
    );
    usage_error(&mixed, &["cannot be mixed"]);
    let name_without_stream = rarpar(
        root,
        &[
            "par3", "create", "--codec", "cauchy", "set.par3", "a.bin", "--name", "a",
        ],
    );
    usage_error(&name_without_stream, &["--name"]);
    assert!(!root.join("set.par3").exists());
}

// ---------------------------------------------------------------------------
// par verify of one protected file from standard input

/// A PAR2 set over two files, with the data files left beside it.
fn par2_set(root: &Path) -> (Vec<u8>, Vec<u8>) {
    let first = sample(1_500_000, 11);
    let second = sample(400_000, 13);
    std::fs::write(root.join("first.bin"), &first).unwrap();
    std::fs::write(root.join("second.bin"), &second).unwrap();
    ok(&rarpar(
        root,
        &[
            "par",
            "create",
            "set.par2",
            "first.bin",
            "second.bin",
            "-s",
            "65536",
            "--recovery-count",
            "4",
        ],
    ));
    (first, second)
}

#[test]
fn par_verify_reads_one_protected_file_from_a_pipe() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, second) = par2_set(root);
    // The files on disk play no part: the stream is the file.
    std::fs::remove_file(root.join("first.bin")).unwrap();

    for (name, data) in [("first.bin", &first), ("second.bin", &second)] {
        let verified = through_pipes(
            root,
            &["--json", "par", "verify", "set.par2", "--name", name],
            data.clone(),
        );
        ok(&verified);
        let report = json(&verified);
        assert_eq!(report["success"], true);
        assert_eq!(report["stream"]["slice_checksums"], true);
        assert_eq!(report["stream"]["bytes"], data.len() as u64);
        assert_eq!(report["stream"]["damaged_slices"], serde_json::json!([]));
        assert_eq!(report["stream"]["missing_slices"], 0);
    }

    // Two damaged slices are named; the file is still repairable.
    let mut damaged = first.clone();
    damaged[70_000] ^= 1;
    damaged[5 * 65_536 + 3] ^= 0x80;
    let verified = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        damaged,
    );
    assert_eq!(verified.status.code(), Some(1));
    let report = json(&verified);
    assert_eq!(report["success"], false);
    assert_eq!(
        report["stream"]["damaged_slices"],
        serde_json::json!([1, 5])
    );
    assert_eq!(report["stream"]["repairable"], true);

    // A short stream leaves its last slices missing; a long one is refused.
    let short = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        first[..1_000_000].to_vec(),
    );
    assert_eq!(short.status.code(), Some(1));
    let report = json(&short);
    assert_eq!(report["stream"]["missing_slices"], 23 - 15);
    let mut long = first.clone();
    long.extend_from_slice(b"extra");
    let long = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        long,
    );
    assert_eq!(long.status.code(), Some(1));
    assert_eq!(json(&long)["stream"]["trailing_bytes"], 5);
}

/// Rewrites a PAR2 set's packets as an untrusted writer could: the Main
/// packet declares `slice_size`, and every packet is re-signed with the set
/// ID and packet MD5 that follow from it, so the set still parses.
fn forge_slice_size(par2: &[u8], slice_size: u64) -> Vec<u8> {
    const MAGIC: &[u8; 8] = b"PAR2\0PKT";
    const MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
    let mut packets = Vec::new();
    let mut at = 0;
    while at + 64 <= par2.len() {
        assert_eq!(&par2[at..at + 8], MAGIC);
        let len = u64::from_le_bytes(par2[at + 8..at + 16].try_into().unwrap()) as usize;
        packets.push(par2[at..at + len].to_vec());
        at += len;
    }
    let main = packets
        .iter_mut()
        .find(|packet| &packet[48..64] == MAIN)
        .unwrap();
    main[64..72].copy_from_slice(&slice_size.to_le_bytes());
    let set_id = par2_rs::checksum::md5(&main[64..]);
    let mut out = Vec::new();
    for mut packet in packets {
        packet[32..48].copy_from_slice(&set_id);
        let digest = par2_rs::checksum::md5(&packet[32..]);
        packet[16..32].copy_from_slice(&digest);
        out.extend_from_slice(&packet);
    }
    out
}

#[test]
fn par_verify_from_a_pipe_refuses_a_slice_size_it_cannot_hold() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, _) = par2_set(root);
    let index = std::fs::read(root.join("set.par2")).unwrap();
    std::fs::create_dir(root.join("forged")).unwrap();
    // A slice of 2^62 bytes is nearly all padding: the set itself is refused.
    std::fs::write(
        root.join("forged/set.par2"),
        forge_slice_size(&index, 1 << 62),
    )
    .unwrap();
    let forged = through_pipes(
        root,
        &["par", "verify", "forged/set.par2", "--name", "first.bin"],
        first.clone(),
    );
    assert_eq!(
        forged.status.code(),
        Some(4),
        "stderr={}",
        String::from_utf8_lossy(&forged.stderr)
    );
    let message = String::from_utf8_lossy(&forged.stderr);
    assert!(
        message.contains("slice size 4611686018427387904"),
        "{message}"
    );
    assert!(message.contains("zero bytes"), "{message}");

    // A slice the budget can hold still verifies; one just past it does not.
    let budget = through_pipes(
        root,
        &[
            "--par3-memory-mib",
            "1",
            "par",
            "verify",
            "set.par2",
            "--name",
            "first.bin",
        ],
        first.clone(),
    );
    ok(&budget);
    std::fs::write(
        root.join("forged/set.par2"),
        forge_slice_size(&index, (1 << 20) + 4),
    )
    .unwrap();
    let over = through_pipes(
        root,
        &[
            "--par3-memory-mib",
            "1",
            "par",
            "verify",
            "forged/set.par2",
            "--name",
            "first.bin",
        ],
        first,
    );
    assert_eq!(over.status.code(), Some(1));
    let message = String::from_utf8_lossy(&over.stderr);
    assert!(message.contains("--par3-memory-mib"), "{message}");
}

#[test]
fn par_verify_from_a_pipe_ending_inside_a_slice_leaves_it_unverified_within_the_limit() {
    // One 1 MiB slice takes the whole of a 1 MiB limit, so the verifier has
    // nothing left to hold a slice the stream ended inside: that slice is
    // reported missing, not buffered beside the slice being read.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let data = sample(2 << 20, 29);
    std::fs::write(root.join("big.bin"), &data).unwrap();
    ok(&rarpar(
        root,
        &[
            "par",
            "create",
            "set.par2",
            "big.bin",
            "-s",
            "1048576",
            "--recovery-count",
            "1",
        ],
    ));
    let short = through_pipes(
        root,
        &[
            "--json",
            "--par3-memory-mib",
            "1",
            "par",
            "verify",
            "set.par2",
            "--name",
            "big.bin",
        ],
        data[..data.len() - 1].to_vec(),
    );
    assert_eq!(
        short.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&short.stderr)
    );
    let report = json(&short);
    assert_eq!(report["success"], false);
    assert_eq!(report["stream"]["bytes"], data.len() as u64 - 1);
    assert_eq!(report["stream"]["damaged_slices"], serde_json::json!([]));
    assert_eq!(report["stream"]["missing_slices"], 1);
}

#[test]
fn par_verify_from_a_pipe_refuses_what_it_cannot_do() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, _) = par2_set(root);
    let wrong = through_pipes(
        root,
        &["par", "verify", "set.par2", "--name", "third.bin"],
        first.clone(),
    );
    usage_error(&wrong, &["third.bin", "first.bin", "second.bin"]);
    let repair = through_pipes(
        root,
        &["par", "repair", "set.par2", "--name", "first.bin"],
        first.clone(),
    );
    usage_error(&repair, &["par repair"]);
    let repair_dash = through_pipes(root, &["par", "repair", "-"], first.clone());
    usage_error(&repair_dash, &["par repair"]);
    let set_on_stdin = through_pipes(root, &["par", "verify", "-"], first.clone());
    usage_error(&set_on_stdin, &["must be a path"]);
}

/// Rewrites every packet of a .par2 file as an untrusted writer could:
/// `edit` changes a packet in place or drops it (by returning false), and
/// every packet kept is re-signed so the file still parses.
fn rewrite_packets(par2: &[u8], mut edit: impl FnMut(&mut Vec<u8>) -> bool) -> Vec<u8> {
    const MAGIC: &[u8; 8] = b"PAR2\0PKT";
    let mut out = Vec::new();
    let mut at = 0;
    while at + 64 <= par2.len() {
        assert_eq!(&par2[at..at + 8], MAGIC);
        let len = u64::from_le_bytes(par2[at + 8..at + 16].try_into().unwrap()) as usize;
        let mut packet = par2[at..at + len].to_vec();
        at += len;
        if edit(&mut packet) {
            let digest = par2_rs::checksum::md5(&packet[32..]);
            packet[16..32].copy_from_slice(&digest);
            out.extend_from_slice(&packet);
        }
    }
    out
}

/// Every .par2 file in `directory`, rewritten by [`rewrite_packets`].
fn rewrite_set(directory: &Path, mut edit: impl FnMut(&mut Vec<u8>) -> bool) {
    for name in listing(directory) {
        if name.ends_with(".par2") {
            let path = directory.join(name);
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&path, rewrite_packets(&bytes, &mut edit)).unwrap();
        }
    }
}

/// A slice the index rejects but the standard MD5 and CRC32 accept is
/// intact: the index entry is what is wrong.
#[test]
fn par_verify_from_a_pipe_overrules_a_wrong_index_slice_digest() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, second) = par2_set(root);
    // The index body: a 44-byte header, two digests per file, then one
    // digest per slice in set order.
    let mut edited = 0;
    rewrite_set(root, |packet| {
        if &packet[48..64] == b"b3sumIDXv01\0\0\0\0\0" {
            packet[64 + 44 + 2 * 64] ^= 1;
            edited += 1;
        }
        true
    });
    assert!(edited > 0, "the set carries the index");

    let mut notices = 0;
    for (name, data) in [("first.bin", &first), ("second.bin", &second)] {
        let verified = through_pipes(
            root,
            &["--json", "par", "verify", "set.par2", "--name", name],
            data.clone(),
        );
        ok(&verified);
        let report = json(&verified);
        assert_eq!(report["success"], true);
        assert_eq!(report["stream"]["damaged_slices"], serde_json::json!([]));
        let plain = through_pipes(
            root,
            &["par", "verify", "set.par2", "--name", name],
            data.clone(),
        );
        ok(&plain);
        if String::from_utf8_lossy(&plain.stderr).contains("they count as intact") {
            notices += 1;
        }
    }
    assert_eq!(notices, 1, "one file holds the slice the index gets wrong");

    // Real damage in that file is still damage.
    for (name, data) in [("first.bin", &first), ("second.bin", &second)] {
        let mut damaged = data.clone();
        damaged[3] ^= 1;
        let verified = through_pipes(
            root,
            &["--json", "par", "verify", "set.par2", "--name", name],
            damaged,
        );
        assert_eq!(verified.status.code(), Some(1));
        assert_eq!(
            json(&verified)["stream"]["damaged_slices"],
            serde_json::json!([0])
        );
    }
}

/// Recovery rows the index open cannot reach still count: a damaged Creator
/// length hides the rows behind it from that open, and the standard scan
/// finds them.
#[test]
fn par_verify_from_a_pipe_counts_recovery_rows_the_standard_scan_finds() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, _) = par2_set(root);
    let volumes: Vec<String> = listing(root)
        .into_iter()
        .filter(|name| name.starts_with("set.vol"))
        .collect();
    assert_eq!(volumes.len(), 3, "{volumes:?}");
    let mut joined = std::fs::read(root.join(&volumes[0])).unwrap();
    joined.extend(std::fs::read(root.join(&volumes[1])).unwrap());
    std::fs::remove_file(root.join(&volumes[0])).unwrap();
    std::fs::remove_file(root.join(&volumes[1])).unwrap();
    let creators: Vec<usize> = joined
        .windows(16)
        .enumerate()
        .filter(|(_, kind)| *kind == b"PAR 2.0\0Creator\0")
        .map(|(at, _)| at - 48)
        .collect();
    assert_eq!(creators.len(), 2);
    let span = (creators[1] - creators[0]) as u64;
    joined[creators[0] + 8..creators[0] + 16].copy_from_slice(&span.to_le_bytes());
    std::fs::write(root.join("set.vol0+3.par2"), joined).unwrap();

    // Three damaged slices: more than the rows the index open reaches.
    let mut damaged = first.clone();
    for slice in [0, 2, 4] {
        damaged[slice * 65_536 + 9] ^= 1;
    }
    let verified = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        damaged,
    );
    assert_eq!(verified.status.code(), Some(1));
    let report = json(&verified);
    assert_eq!(
        report["stream"]["damaged_slices"],
        serde_json::json!([0, 2, 4])
    );
    assert_eq!(report["stream"]["repairable"], true);
}

#[test]
fn par_verify_from_a_pipe_allows_a_missing_working_directory() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, _) = par2_set(root);
    let index = std::fs::read(root.join("set.par2")).unwrap();
    for name in listing(root) {
        if name != "set.par2" {
            std::fs::remove_file(root.join(name)).unwrap();
        }
    }
    for deferred in [false, true] {
        if deferred {
            std::fs::write(root.join("metadata.bin"), &index).unwrap();
        }
        for placement in ["smart", "canonical"] {
            let verified = through_pipes(
                root,
                &[
                    "-C",
                    "absent",
                    "--par-placement",
                    placement,
                    "--json",
                    "par",
                    "verify",
                    "set.par2",
                    "--name",
                    "first.bin",
                ],
                first.clone(),
            );
            ok(&verified);
            assert_eq!(json(&verified)["success"], true);
            assert!(!root.join("absent").exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn par_verify_from_a_pipe_skips_unreadable_protected_non_volumes() {
    use std::os::unix::fs::PermissionsExt;
    for length in [32, 65] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let data = sample(length, 17);
        let source = root.join("short.bin");
        std::fs::write(&source, &data).unwrap();
        ok(&rarpar(
            root,
            &[
                "par",
                "create",
                "set.par2",
                "short.bin",
                "-s",
                "65536",
                "--recovery-count",
                "1",
            ],
        ));
        let unrelated = root.join("unrelated.bin");
        std::fs::write(&unrelated, b"too short for a PAR2 header").unwrap();
        for path in [&source, &unrelated] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let verified = through_pipes(
            root,
            &["--json", "par", "verify", "set.par2", "--name", "short.bin"],
            data,
        );
        for path in [&source, &unrelated] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        ok(&verified);
        assert_eq!(json(&verified)["success"], true);
    }
}

#[test]
fn par_verify_from_a_pipe_loads_metadata_from_deferred_volumes() {
    for missing in [
        Some(b"PAR 2.0\0FileDesc"),
        Some(b"PAR 2.0\0IFSC\0\0\0\0"),
        None,
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let (first, _) = par2_set(root);
        let index = std::fs::read(root.join("set.par2")).unwrap();
        let incomplete = rewrite_packets(&index, |packet| {
            missing.is_none_or(|kind| &packet[48..64] != kind)
        });
        assert_eq!(incomplete.len() < index.len(), missing.is_some());
        let mut hidden = index;
        for name in listing(root) {
            if name.ends_with(".par2") && name != "set.par2" {
                hidden.extend(std::fs::read(root.join(&name)).unwrap());
            }
            std::fs::remove_file(root.join(name)).unwrap();
        }
        std::fs::write(root.join("set.par2"), incomplete).unwrap();
        std::fs::write(root.join("metadata.bin"), hidden).unwrap();

        let args = ["--json", "par", "verify", "set.par2", "--name", "first.bin"];
        let verified = through_pipes(root, &args, first.clone());
        ok(&verified);
        assert_eq!(json(&verified)["stream"]["slice_checksums"], true);

        let mut damaged = first;
        damaged[70_000] ^= 1;
        let verified = through_pipes(root, &args, damaged);
        code_of(&verified, 1);
        let report = json(&verified);
        assert_eq!(report["stream"]["damaged_slices"], serde_json::json!([1]));
        assert_eq!(report["stream"]["recovery_blocks_available"], 4);
        assert_eq!(report["stream"]["repairable"], true);
    }
}

#[test]
fn par_verify_from_a_pipe_refuses_a_name_two_files_answer_to() {
    // PAR2 names that differ only in `\` and `/` are one file name once read,
    // so --name cannot say which file it means and must not pick one.
    const FILE_DESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir(root.join("dir")).unwrap();
    let (a, b) = (sample(100_000, 17), sample(100_000, 19));
    std::fs::write(root.join("dir/a.bin"), &a).unwrap();
    std::fs::write(root.join("dir/b.bin"), &b).unwrap();
    ok(&rarpar(
        root,
        &[
            "par",
            "create",
            "set.par2",
            "dir/a.bin",
            "dir/b.bin",
            "-s",
            "65536",
            "--recovery-count",
            "2",
        ],
    ));
    // The name follows the 56-byte head of a FileDesc body.
    let mut renamed = 0;
    rewrite_set(root, |packet| {
        if packet[48..64] == FILE_DESC[..] && packet[120..].starts_with(b"dir/b.bin") {
            packet[120..129].copy_from_slice(b"dir\\a.bin");
            renamed += 1;
        }
        true
    });
    assert!(renamed > 0);

    for data in [&a, &b] {
        let ambiguous = through_pipes(
            root,
            &["par", "verify", "set.par2", "--name", "dir/a.bin"],
            data.clone(),
        );
        usage_error(&ambiguous, &["2 files", "dir/a.bin", "dir\\\\a.bin"]);
    }
    // The PAR2 name as written still names one file.
    ok(&through_pipes(
        root,
        &["par", "verify", "set.par2", "--name", "dir\\a.bin"],
        b,
    ));
}

#[test]
fn par_verify_from_a_pipe_checks_a_file_without_slice_checksums_by_its_md5() {
    // A set may describe a file but carry no IFSC packet with its slice
    // checksums. The disk verifier then checks the file by its length and
    // whole-file MD5, and the stream is checked the same way.
    const IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (first, second) = par2_set(root);
    let mut dropped = 0;
    rewrite_set(root, |packet| {
        let keep = packet[48..64] != IFSC[..];
        dropped += usize::from(!keep);
        keep
    });
    assert!(dropped > 0);
    ok(&rarpar(root, &["par", "verify", "set.par2"]));
    std::fs::remove_file(root.join("first.bin")).unwrap();

    for (name, data) in [("first.bin", &first), ("second.bin", &second)] {
        let verified = through_pipes(
            root,
            &["--json", "par", "verify", "set.par2", "--name", name],
            data.clone(),
        );
        ok(&verified);
        let report = json(&verified);
        assert_eq!(report["success"], true);
        assert_eq!(report["stream"]["slice_checksums"], false);
        assert_eq!(report["stream"]["bytes"], data.len() as u64);
        assert_eq!(report["stream"]["trailing_bytes"], 0);
    }
    let text = through_pipes(
        root,
        &["par", "verify", "set.par2", "--name", "first.bin"],
        first.clone(),
    );
    ok(&text);
    assert!(String::from_utf8_lossy(&text.stdout).contains("whole-file MD5"));

    // One flipped byte fails the MD5. With no slice checksums to narrow it,
    // all 23 slices count as damaged, more than the 4 recovery blocks.
    let mut damaged = first.clone();
    damaged[700_000] ^= 1;
    let verified = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        damaged,
    );
    assert_eq!(verified.status.code(), Some(1));
    let report = json(&verified);
    assert_eq!(report["success"], false);
    assert_eq!(report["stream"]["slices"], 23);
    assert_eq!(report["stream"]["recovery_blocks_available"], 4);
    assert_eq!(report["stream"]["repairable"], false);

    // A short stream and a long one do not match either.
    let short = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        first[..1_000_000].to_vec(),
    );
    assert_eq!(short.status.code(), Some(1));
    assert_eq!(json(&short)["success"], false);
    let mut long = first.clone();
    long.extend_from_slice(b"extra");
    let long = through_pipes(
        root,
        &["--json", "par", "verify", "set.par2", "--name", "first.bin"],
        long,
    );
    assert_eq!(long.status.code(), Some(1));
    let report = json(&long);
    assert_eq!(report["success"], false);
    assert_eq!(report["stream"]["trailing_bytes"], 5);
}
