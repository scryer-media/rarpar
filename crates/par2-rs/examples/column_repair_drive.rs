//! Plan and run a column repair on a set held on disk.
//!
//! ```text
//! column_repair_drive <dir> <damage-file> <memory-limit> <threads> [--dry-run] [par2 files...]
//! ```
//!
//! - `<dir>`: the directory holding the data files, as the set names them.
//! - `<damage-file>`: one damage entry per line; blank lines and lines
//!   starting with `#` are skipped. A line is `<file-name> <offset> <length>`
//!   (a byte range), `<file-name> slice <index>` (a slice that failed its
//!   checksum) or `<file-name> missing`. The file name is the name the set
//!   gives the file and may contain spaces; the last fields are parsed from
//!   the right.
//! - `<memory-limit>`: bytes, with an optional `K`, `M` or `G` suffix (powers
//!   of 1024), or `none` for the crate default.
//! - `<threads>`: rayon threads for planning and repair; 0 for rayon's default.
//! - `--dry-run`: stop after planning.
//! - PAR2 files: every `*.par2` in `<dir>` when none are given.
//!
//! The tool damages nothing itself. It prints what the repair needs, the
//! recovery blocks held, the plan's shape, wall times and the outcome.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use par2_rs::{
    DamageMap, DiskFileAccess, FileId, Par2FileSet, RepairOptions, column_repair_need,
    execute_column_repair, plan_column_repair,
};

fn parse_limit(text: &str) -> Result<Option<usize>, String> {
    if text.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let (digits, shift) = match text.chars().last() {
        Some('k' | 'K') => (&text[..text.len() - 1], 10),
        Some('m' | 'M') => (&text[..text.len() - 1], 20),
        Some('g' | 'G') => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    let n: usize = digits
        .parse()
        .map_err(|_| format!("bad memory limit {text:?}"))?;
    Ok(Some(n << shift))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        return Err(
            "usage: column_repair_drive <dir> <damage-file> <memory-limit|none> <threads> [--dry-run] [par2 files...]"
                .into(),
        );
    }
    let dir = PathBuf::from(&args[0]);
    let damage_text = std::fs::read_to_string(&args[1]).map_err(|e| format!("{}: {e}", args[1]))?;
    let limit = parse_limit(&args[2])?;
    let threads: usize = args[3].parse().map_err(|_| "bad thread count")?;
    let mut dry_run = false;
    let mut par2_files: Vec<PathBuf> = Vec::new();
    for a in &args[4..] {
        if a == "--dry-run" {
            dry_run = true;
        } else {
            par2_files.push(PathBuf::from(a));
        }
    }
    if par2_files.is_empty() {
        for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("par2"))
            {
                par2_files.push(path);
            }
        }
        par2_files.sort();
    }
    if par2_files.is_empty() {
        return Err("no PAR2 files".into());
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| e.to_string())?;
    pool.install(|| -> Result<(), String> {
        let t = Instant::now();
        let set = Par2FileSet::from_paths(&par2_files).map_err(|e| e.to_string())?;
        println!(
            "set: {} PAR2 files, slice {} bytes, {} recovery files, {} recovery blocks held, loaded in {:.3}s",
            par2_files.len(),
            set.slice_size,
            set.recovery_file_ids.len(),
            set.recovery_slices.len(),
            t.elapsed().as_secs_f64()
        );
        let by_name: std::collections::HashMap<&str, FileId> = set
            .files
            .iter()
            .map(|(id, d)| (d.filename.as_str(), *id))
            .collect();

        let mut damage = DamageMap::new();
        let (mut ranges, mut slices, mut missing, mut range_bytes) = (0u64, 0u64, 0u64, 0u64);
        for (n, line) in damage_text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || format!("damage line {}: {line:?}", n + 1);
            let id = |name: &str| by_name.get(name).copied().ok_or_else(|| format!("damage line {}: no file {name:?} in the set", n + 1));
            if let Some((name, "missing")) = line.rsplit_once(char::is_whitespace) {
                damage.add_missing_file(id(name.trim_end())?);
                missing += 1;
                continue;
            }
            let mut parts = line.rsplitn(3, char::is_whitespace);
            let last = parts.next().ok_or_else(bad)?;
            let middle = parts.next().ok_or_else(bad)?;
            let name = parts.next().ok_or_else(bad)?.trim_end();
            if middle == "slice" {
                let index: u32 = last.parse().map_err(|_| bad())?;
                damage.add_slice(id(name)?, index);
                slices += 1;
            } else {
                let offset: u64 = middle.parse().map_err(|_| bad())?;
                let length: u64 = last.parse().map_err(|_| bad())?;
                damage.add_range(id(name)?, offset..offset + length);
                ranges += 1;
                range_bytes += length;
            }
        }
        println!(
            "damage: {ranges} ranges ({range_bytes} bytes), {slices} whole slices, {missing} missing files"
        );

        let t = Instant::now();
        let need = column_repair_need(&set, &damage).map_err(|e| format!("need: {e}"))?;
        println!(
            "need: {} recovery blocks, {} damaged slices, {} rebuilt bytes ({:.3}s)",
            need.recovery_blocks,
            need.damaged_slices,
            need.rebuilt_bytes,
            t.elapsed().as_secs_f64()
        );

        let t = Instant::now();
        let plan = plan_column_repair(&set, &damage, limit).map_err(|e| format!("plan: {e}"))?;
        println!(
            "plan: {} recovery blocks chosen, {} column groups, {} singular retries, memory {:?} bytes ({:.3}s)",
            plan.recovery_exponents().len(),
            plan.column_groups(),
            plan.singular_retries(),
            plan.memory_bytes(limit),
            t.elapsed().as_secs_f64()
        );
        if dry_run {
            println!("dry run: nothing executed");
            return Ok(());
        }

        let mut access = DiskFileAccess::new(dir.clone(), &set);
        let options = RepairOptions {
            memory_limit: limit,
            ..Default::default()
        };
        let t = Instant::now();
        let result = execute_column_repair(&plan, &set, &mut access, &options);
        let wall = t.elapsed().as_secs_f64();
        match result {
            Ok(o) => {
                println!("execute: Ok in {wall:.3}s");
                println!("  slices_rebuilt        {}", o.slices_rebuilt);
                println!("  bytes_written         {}", o.bytes_written);
                println!("  writes                {}", o.writes);
                println!("  source_slices_read    {}", o.source_slices_read);
                println!("  damaged_slices_reread {}", o.damaged_slices_reread);
                println!("  recovery_blocks_read  {}", o.recovery_blocks_read);
                println!("  batch_sources         {}", o.batch_sources);
                println!("  planned_memory_bytes  {}", o.planned_memory_bytes);
                Ok(())
            }
            Err(e) => Err(format!("execute failed after {wall:.3}s: {e}")),
        }
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
