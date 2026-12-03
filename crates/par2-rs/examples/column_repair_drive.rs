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
//! - `--batch-sources <n>`: cap the sources a read batch of the per-row
//!   accumulation holds (`ColumnRepairPlan::limit_batch_sources`).
//! - `--strategy <accumulate|transform|split-rows|split-columns>`: force how
//!   the syndromes are computed (`ColumnRepairPlan::force_strategy`).
//! - `--ordinary`: run ordinary repair instead, through the same counting
//!   file access, treating every slice with any reported damage as missing
//!   and checking each rebuilt slice as it is written.
//! - PAR2 files: every `*.par2` in `<dir>` when none are given.
//!
//! The tool damages nothing itself. It prints what the repair needs, the
//! recovery blocks held, the plan's shape, its cost estimates for column and
//! ordinary repair (`ColumnRepairPlan::cost_estimate`), wall times, the outcome and the
//! file operations the repair made through its [`FileAccess`].
//!
//! It also prints the process's peak resident memory at each stage. With
//! `COLUMN_REPAIR_DRIVE_HEAP` set it counts heap bytes live and their peak
//! as well, which slows allocation-heavy runs; with
//! `COLUMN_REPAIR_DRIVE_TRACE` set it prints every progress report.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

use par2_rs::verify::FileRangeReader;
use par2_rs::{
    ColumnRepairStrategy, DamageMap, DiskFileAccess, FileAccess, FileId, Par2FileSet,
    RepairOptions, column_repair_need, execute_column_repair, plan_column_repair,
};

/// The system allocator, counting the bytes live on the heap and their peak
/// while [`COUNTING`] is set. Counting adds shared atomic updates to every
/// allocation, so it is off unless `COLUMN_REPAIR_DRIVE_HEAP` is set.
struct CountingAlloc;

static COUNTING: AtomicBool = AtomicBool::new(false);
static HEAP_LIVE: AtomicI64 = AtomicI64::new(0);
static HEAP_PEAK: AtomicI64 = AtomicI64::new(0);

fn count(grow: i64) {
    if COUNTING.load(Ordering::Relaxed) {
        let live = HEAP_LIVE.fetch_add(grow, Ordering::Relaxed) + grow;
        HEAP_PEAK.fetch_max(live, Ordering::Relaxed);
    }
}

// SAFETY: every call is forwarded to the system allocator unchanged.
unsafe impl std::alloc::GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let ptr = unsafe { std::alloc::System.alloc(layout) };
        if !ptr.is_null() {
            count(layout.size() as i64);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        let ptr = unsafe { std::alloc::System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            count(layout.size() as i64);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { std::alloc::System.dealloc(ptr, layout) };
        count(-(layout.size() as i64));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new: usize) -> *mut u8 {
        let out = unsafe { std::alloc::System.realloc(ptr, layout, new) };
        if !out.is_null() {
            count(new as i64 - layout.size() as i64);
        }
        out
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Heap bytes live now and the peak since the last call, in MiB; resets the
/// peak to what is live. Bytes allocated before counting started and freed
/// after it count negative, so both are floored at zero.
fn heap_mark() -> (u64, u64) {
    let live = HEAP_LIVE.load(Ordering::Relaxed);
    let peak = HEAP_PEAK.swap(live, Ordering::Relaxed);
    (live.max(0) as u64 >> 20, peak.max(live).max(0) as u64 >> 20)
}

/// The process's peak resident set so far, in MiB.
#[cfg(unix)]
fn max_rss() -> String {
    // SAFETY: getrusage fills the zeroed struct it is given.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let raw = usage.ru_maxrss as u64;
    // Bytes on macOS, KiB elsewhere.
    let mib = if cfg!(target_os = "macos") {
        raw >> 20
    } else {
        raw >> 10
    };
    format!("{mib} MiB")
}

/// Peak resident set is read through `getrusage`, which only Unix has.
#[cfg(not(unix))]
fn max_rss() -> String {
    "unavailable".to_owned()
}

/// File operations made through the access: opens, read calls and bytes,
/// seeks, write calls and bytes.
#[derive(Default)]
struct Counts {
    opens: AtomicU64,
    reads: AtomicU64,
    read_bytes: AtomicU64,
    seeks: AtomicU64,
    writes: AtomicU64,
    write_bytes: AtomicU64,
}

impl Counts {
    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

struct CountingAccess {
    inner: DiskFileAccess,
    counts: Arc<Counts>,
}

struct CountingReader {
    inner: Box<dyn FileRangeReader>,
    counts: Arc<Counts>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        Counts::add(&self.counts.reads, 1);
        Counts::add(&self.counts.read_bytes, n as u64);
        Ok(n)
    }
}

impl Seek for CountingReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        Counts::add(&self.counts.seeks, 1);
        self.inner.seek(pos)
    }
}

impl FileAccess for CountingAccess {
    fn read_file_range(&self, id: &FileId, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let data = self.inner.read_file_range(id, offset, len)?;
        Counts::add(&self.counts.opens, 1);
        Counts::add(&self.counts.reads, 1);
        Counts::add(&self.counts.read_bytes, data.len() as u64);
        Ok(data)
    }

    fn read_file_range_into(&self, id: &FileId, offset: u64, dst: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_file_range_into(id, offset, dst)?;
        Counts::add(&self.counts.opens, 1);
        Counts::add(&self.counts.reads, 1);
        Counts::add(&self.counts.read_bytes, n as u64);
        Ok(n)
    }

    fn open_range_reader(&self, id: &FileId) -> io::Result<Option<Box<dyn FileRangeReader>>> {
        let reader = self.inner.open_range_reader(id)?;
        Counts::add(&self.counts.opens, 1);
        Ok(reader.map(|inner| {
            Box::new(CountingReader {
                inner,
                counts: Arc::clone(&self.counts),
            }) as Box<dyn FileRangeReader>
        }))
    }

    fn file_exists(&self, id: &FileId) -> bool {
        self.inner.file_exists(id)
    }

    fn file_length(&self, id: &FileId) -> Option<u64> {
        self.inner.file_length(id)
    }

    fn read_file(&self, id: &FileId) -> io::Result<Vec<u8>> {
        Counts::add(&self.counts.opens, 1);
        self.inner.read_file(id)
    }

    fn write_file_range(&mut self, id: &FileId, offset: u64, data: &[u8]) -> io::Result<()> {
        Counts::add(&self.counts.writes, 1);
        Counts::add(&self.counts.write_bytes, data.len() as u64);
        self.inner.write_file_range(id, offset, data)
    }
}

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
    let mut ordinary = false;
    let mut batch_sources: Option<usize> = None;
    let mut strategy: Option<ColumnRepairStrategy> = None;
    let mut par2_files: Vec<PathBuf> = Vec::new();
    let mut rest = args[4..].iter();
    while let Some(a) = rest.next() {
        if a == "--batch-sources" {
            let n = rest.next().ok_or("--batch-sources needs a count")?;
            batch_sources = Some(n.parse().map_err(|_| "bad --batch-sources")?);
        } else if a == "--strategy" {
            strategy = Some(match rest.next().map(String::as_str) {
                Some("accumulate") => ColumnRepairStrategy::Accumulate,
                Some("transform") => ColumnRepairStrategy::Transform,
                Some("split-rows") => ColumnRepairStrategy::SplitRows,
                Some("split-columns") => ColumnRepairStrategy::SplitColumns,
                _ => {
                    return Err(
                        "--strategy needs accumulate, transform, split-rows or split-columns"
                            .into(),
                    );
                }
            });
        } else if a == "--dry-run" {
            dry_run = true;
        } else if a == "--ordinary" {
            ordinary = true;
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
        println!("  max rss before loading the set: {}", max_rss());
        let t = Instant::now();
        let set = Par2FileSet::from_paths(&par2_files).map_err(|e| e.to_string())?;
        let (live, peak) = heap_mark();
        println!(
            "  heap after loading the set: live {live} MiB, peak {peak} MiB, max rss {}",
            max_rss()
        );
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
        // Slices with any reported damage, per file: what ordinary repair
        // treats as missing.
        let mut damaged: std::collections::HashMap<FileId, std::collections::BTreeSet<u64>> =
            std::collections::HashMap::new();
        let slice_count = |id: &FileId| set.file_description(id).map_or(0, |d| d.length.div_ceil(set.slice_size));
        let (mut ranges, mut slices, mut missing, mut range_bytes) = (0u64, 0u64, 0u64, 0u64);
        for (n, line) in damage_text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || format!("damage line {}: {line:?}", n + 1);
            let id = |name: &str| by_name.get(name).copied().ok_or_else(|| format!("damage line {}: no file {name:?} in the set", n + 1));
            if let Some((name, "missing")) = line.rsplit_once(char::is_whitespace) {
                let file = id(name.trim_end())?;
                damage.add_missing_file(file);
                damaged.entry(file).or_default().extend(0..slice_count(&file));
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
                damaged.entry(id(name)?).or_default().insert(u64::from(index));
                slices += 1;
            } else {
                let offset: u64 = middle.parse().map_err(|_| bad())?;
                let length: u64 = last.parse().map_err(|_| bad())?;
                damage.add_range(id(name)?, offset..offset + length);
                if length > 0 {
                    let first = offset / set.slice_size;
                    let last = (offset + length - 1) / set.slice_size;
                    damaged.entry(id(name)?).or_default().extend(first..=last);
                }
                ranges += 1;
                range_bytes += length;
            }
        }
        println!(
            "damage: {ranges} ranges ({range_bytes} bytes), {slices} whole slices, {missing} missing files"
        );

        if ordinary {
            return run_ordinary(&set, &dir, &damaged, limit);
        }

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
        let (before_plan, _) = heap_mark();
        let mut plan =
            plan_column_repair(&set, &damage, limit).map_err(|e| format!("plan: {e}"))?;
        if let Some(n) = batch_sources {
            plan.limit_batch_sources(n);
        }
        if strategy.is_some() {
            plan.force_strategy(strategy);
        }
        let (after_plan, plan_peak) = heap_mark();
        println!("  heap: {before_plan} MiB before planning, {after_plan} MiB after (peak {plan_peak} MiB)");
        println!(
            "plan: {} recovery blocks chosen, {} column groups, {} singular retries, memory {:?} bytes ({:.3}s)",
            plan.recovery_exponents().len(),
            plan.column_groups(),
            plan.singular_retries(),
            plan.memory_bytes(limit),
            t.elapsed().as_secs_f64()
        );
        let regions: Vec<String> = plan
            .regions(limit)
            .iter()
            .map(|r| {
                format!(
                    "{:?} rows {} syndrome_bytes {} folds {}",
                    r.method, r.rows, r.syndrome_bytes, r.folds
                )
            })
            .collect();
        println!(
            "hybrid: {:?}{} [{}]",
            plan.strategy(limit),
            if strategy.is_some() { " forced" } else { "" },
            regions.join("; ")
        );
        let estimate = plan.cost_estimate(limit);
        println!(
            "estimate: column {:?} folds ({:?} reads), ordinary {:?} folds ({:?} reads), {}",
            estimate.column,
            estimate.column_read_calls,
            estimate.ordinary,
            estimate.ordinary_read_calls,
            if estimate.ordinary_cheaper {
                "ordinary expected no dearer"
            } else {
                "column expected cheaper"
            }
        );
        if dry_run {
            println!("dry run: nothing executed");
            return Ok(());
        }

        let counts = Arc::new(Counts::default());
        let mut access = CountingAccess {
            inner: DiskFileAccess::new(dir.clone(), &set),
            counts: Arc::clone(&counts),
        };
        // Print when each stage first reports, from the start of execution.
        let t = Instant::now();
        let last_stage = std::sync::Mutex::new(None);
        // Every progress report, with heap and peak resident memory.
        let trace = std::env::var_os("COLUMN_REPAIR_DRIVE_TRACE").is_some();
        let progress: par2_rs::ProgressCallback = Arc::new(move |update: par2_rs::ProgressUpdate| {
            let mut last = last_stage.lock().unwrap();
            if trace {
                println!(
                    "    {:?} {}/{} at {:.3}s heap live {} MiB max rss {}",
                    update.stage,
                    update.current,
                    update.total,
                    t.elapsed().as_secs_f64(),
                    HEAP_LIVE.load(Ordering::Relaxed).max(0) >> 20,
                    max_rss()
                );
            }
            if *last != Some(update.stage) {
                let (live, peak) = heap_mark();
                println!(
                    "  stage {:?} at {:.3}s (heap live {live} MiB, peak before {peak} MiB, max rss {})",
                    update.stage,
                    t.elapsed().as_secs_f64(),
                    max_rss()
                );
                *last = Some(update.stage);
            }
        });
        let options = RepairOptions {
            memory_limit: limit,
            progress: Some(progress),
            ..Default::default()
        };
        let (live, peak) = heap_mark();
        println!("  heap before execute: live {live} MiB, peak so far {peak} MiB, max rss {}", max_rss());
        let result = execute_column_repair(&plan, &set, &mut access, &options);
        let wall = t.elapsed().as_secs_f64();
        let (live, peak) = heap_mark();
        println!("  heap after execute: live {live} MiB, peak in last stage {peak} MiB, max rss {}", max_rss());
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        println!(
            "io: opens {} reads {} read_bytes {} seeks {} writes {} write_bytes {}",
            load(&counts.opens),
            load(&counts.reads),
            load(&counts.read_bytes),
            load(&counts.seeks),
            load(&counts.writes),
            load(&counts.write_bytes)
        );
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

/// Ordinary repair of every slice with any reported damage, through the
/// counting access, each rebuilt slice checked as it is written.
fn run_ordinary(
    set: &Par2FileSet,
    dir: &std::path::Path,
    bad: &std::collections::HashMap<FileId, std::collections::BTreeSet<u64>>,
    limit: Option<usize>,
) -> Result<(), String> {
    use par2_rs::{
        FileStatus, FileVerification, RebuiltCheckMode, Repairability, VerificationResult,
        execute_repair_with_options, plan_repair_with_memory_limit,
    };
    let mut files = Vec::new();
    let mut missing = 0u32;
    for id in &set.recovery_file_ids {
        let desc = set
            .file_description(id)
            .ok_or("file without a description")?;
        let count = desc.length.div_ceil(set.slice_size) as usize;
        let mut valid = vec![true; count];
        let mut n = 0u32;
        if let Some(slices) = bad.get(id) {
            for &s in slices {
                if (s as usize) < count {
                    valid[s as usize] = false;
                    n += 1;
                }
            }
        }
        missing += n;
        files.push(FileVerification {
            file_id: *id,
            filename: desc.filename.clone(),
            status: if n == 0 {
                FileStatus::Complete
            } else {
                FileStatus::Damaged(n)
            },
            valid_slices: valid,
            missing_slice_count: n,
        });
    }
    let held = set.recovery_slices.len() as u32;
    let verification = VerificationResult {
        files,
        recovery_blocks_available: held,
        total_missing_blocks: missing,
        repairable: Repairability::Repairable {
            blocks_needed: missing,
            blocks_available: held,
        },
    };
    let t = Instant::now();
    let plan = plan_repair_with_memory_limit(set, &verification, limit)
        .map_err(|e| format!("ordinary plan: {e}"))?;
    println!(
        "ordinary plan: {} missing slices, {} recovery blocks ({:.3}s)",
        plan.missing_slices.len(),
        plan.recovery_exponents.len(),
        t.elapsed().as_secs_f64()
    );
    let counts = Arc::new(Counts::default());
    let mut access = CountingAccess {
        inner: DiskFileAccess::new(dir.to_path_buf(), set),
        counts: Arc::clone(&counts),
    };
    let options = RepairOptions {
        memory_limit: limit,
        rebuilt_check: RebuiltCheckMode::Standard,
        ..Default::default()
    };
    let t = Instant::now();
    let result = execute_repair_with_options(&plan, set, &mut access, &options);
    let wall = t.elapsed().as_secs_f64();
    let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
    println!(
        "io: opens {} reads {} read_bytes {} seeks {} writes {} write_bytes {}",
        load(&counts.opens),
        load(&counts.reads),
        load(&counts.read_bytes),
        load(&counts.seeks),
        load(&counts.writes),
        load(&counts.write_bytes)
    );
    result.map_err(|e| format!("ordinary execute failed after {wall:.3}s: {e}"))?;
    println!("execute: Ok in {wall:.3}s");
    Ok(())
}

fn main() -> ExitCode {
    if std::env::var_os("COLUMN_REPAIR_DRIVE_HEAP").is_some() {
        COUNTING.store(true, Ordering::Relaxed);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
