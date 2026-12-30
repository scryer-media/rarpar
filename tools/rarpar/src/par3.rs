use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use par3_rs::creation::{
    CreationCodec, CreationOptions, CreationPlan, CreationSource, Deduplication, VolumeLayout,
};
use par3_rs::ingest::{IncrementalSet, PacketScanner, ScanEvent};
use par3_rs::layout::{BlockLayout, ExtentKind};
use par3_rs::placement::{PlacementOptions, search_extent};
use par3_rs::runtime::{EngineError, ExecutionOptions, MemoryBudget};
use par3_rs::session::{Par3RepairSession, RepairStatus};
use par3_rs::source::{DiskSourceAccess, SourceAccess, SourceId};
use par3_rs::{InputSetId, ScanLimits};
use rarpar::cli::{
    Cli, Par3Args, Par3Codec, Par3Command, Par3CreateArgs, Par3Dedup, Par3RepairArgs, ParPlacement,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::discovery::ExecutedAction;
use crate::error::{EXIT_DATA_FAILURE, EXIT_SUCCESS, RarparError};
use crate::windows_name::reads_as_itself;

#[derive(Clone, Debug, Serialize)]
pub struct Par3Set {
    pub id: String,
    pub base_dir: PathBuf,
    pub paths: Vec<PathBuf>,
    pub protected_files: Vec<String>,
    pub metadata_complete: bool,
    #[serde(skip)]
    loaded: Option<Arc<LoadedSet>>,
}

impl Par3Set {
    pub fn member_paths(&self, working_dir: Option<&Path>) -> Result<Vec<PathBuf>, RarparError> {
        self.protected_files
            .iter()
            .map(|name| protected_path(working_dir.unwrap_or(&self.base_dir), name))
            .collect()
    }

    pub fn release_carriers(&mut self) {
        self.loaded = None;
    }
}

struct LoadedSet {
    id: InputSetId,
    packets: IncrementalSet,
    paths: Vec<PathBuf>,
    options: ExecutionOptions,
}

impl std::fmt::Debug for LoadedSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedSet")
            .field("id", &self.id)
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

pub fn execution_options(
    memory_mib: usize,
    workers: Option<usize>,
    max_lost: u64,
) -> Result<ExecutionOptions, RarparError> {
    let bytes = memory_mib
        .checked_mul(1 << 20)
        .ok_or_else(|| RarparError::Resource("PAR3 allocation budget overflow".into()))?;
    let mut options = ExecutionOptions::default();
    options.memory = MemoryBudget::new(bytes);
    options.retained_bytes = bytes.min(64 << 20);
    if let Some(workers) = workers {
        if workers == 0 {
            return Err(RarparError::Usage("--par3-workers must be positive".into()));
        }
        options.workers = workers;
    }
    options.max_cauchy_lost_blocks = max_lost;
    options.read_strategy = crate::medium::shape().par3();
    if bytes == 0 {
        return Err(RarparError::Resource(
            "PAR3 allocation budget is zero".into(),
        ));
    }
    Ok(options)
}

fn options(cli: &Cli) -> Result<ExecutionOptions, RarparError> {
    execution_options(
        cli.par3_memory_mib(),
        cli.par3_workers,
        cli.par3_max_lost_blocks,
    )
}

fn creation_options(cli: &Cli) -> Result<ExecutionOptions, RarparError> {
    execution_options(
        cli.par3_create_memory_mib(),
        cli.par3_workers,
        cli.par3_max_lost_blocks,
    )
}

pub fn is_carrier(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("par3"))
}

pub fn is_carrier_candidate(path: &Path) -> bool {
    if is_carrier(path) {
        return true;
    }
    #[cfg(test)]
    tests::SNIFFED.with(|sniffed| sniffed.borrow_mut().push(path.to_path_buf()));
    crate::discovery::read_prefix(path, par3_rs::MAGIC.len())
        .is_ok_and(|prefix| prefix == par3_rs::MAGIC)
}

fn carrier_options(
    options: &ExecutionOptions,
    carriers: usize,
) -> Result<ExecutionOptions, RarparError> {
    let mut options = options.clone();
    // Windows keeps immutable carrier handles with lazy packet payloads. Size
    // one shared collection budget before scanning, preserving execution headroom.
    options.open_handles = options
        .open_handles
        .checked_add(carriers)
        .ok_or_else(|| RarparError::Resource("PAR3 handle budget overflow".into()))?;
    options.handles = par3_rs::runtime::HandleBudget::new(options.open_handles);
    Ok(options)
}

/// Scan `paths` for PAR3 sets. With `defer`, recovery data is stepped over
/// and checked only when a repair or a damaged verification needs it (see
/// `verify_repair_loaded`); a strict verification hashes it in the scan.
fn scan(
    paths: &[PathBuf],
    options: &ExecutionOptions,
    defer: bool,
) -> Result<Vec<LoadedSet>, RarparError> {
    let mut disk = DiskSourceAccess::with_options(options.clone());
    for (index, path) in paths.iter().enumerate() {
        reject_symlinks(path)?;
        disk.insert(SourceId(index as u64), path.clone());
    }
    let access: Arc<dyn SourceAccess> = Arc::new(disk);
    let mut sets: BTreeMap<(InputSetId, PathBuf), LoadedSet> = BTreeMap::new();
    // Carriers share a directory or a few; resolve each one once.
    let mut directories: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for (index, path) in paths.iter().enumerate() {
        let directory = match directories.entry(parent(path)) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.get().clone(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let resolved = entry.key().canonicalize()?;
                entry.insert(resolved).clone()
            }
        };
        let mut scanner = PacketScanner::new(
            access.clone(),
            SourceId(index as u64),
            options.clone(),
            ScanLimits::default(),
        )?;
        if defer {
            scanner = scanner.defer_recovery_payloads();
        }
        loop {
            match scanner.poll()? {
                ScanEvent::Packet(packet) => {
                    let id = packet.input_set_id();
                    let key = (id, directory.clone());
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        sets.entry(key.clone())
                    {
                        entry.insert(LoadedSet {
                            id,
                            packets: IncrementalSet::new(id, options.clone())?,
                            paths: Vec::new(),
                            options: options.clone(),
                        });
                    }
                    let set = sets.get_mut(&key).expect("inserted set");
                    set.packets.merge(packet)?;
                    if set.paths.last() != Some(path) {
                        set.paths.push(path.clone());
                    }
                }
                ScanEvent::End => break,
                ScanEvent::NeedData { offset } => {
                    return Err(EngineError::Unavailable {
                        source_id: SourceId(index as u64),
                        offset,
                    }
                    .into());
                }
            }
        }
    }
    Ok(sets.into_values().collect())
}

pub fn discover_sets(
    paths: &[PathBuf],
    options: &ExecutionOptions,
) -> Result<Vec<Par3Set>, RarparError> {
    let options = carrier_options(options, paths.len())?;
    let mut result = Vec::new();
    let mut directories: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for path in paths {
        directories
            .entry(parent(path).canonicalize()?)
            .or_default()
            .push(path.clone());
    }
    // Identical sets in separate downloads still need independent repair.
    for paths in directories.into_values() {
        for set in scan(&paths, &options, true)? {
            let metadata = set.packets.metadata()?;
            let layout = metadata
                .as_ref()
                .map(|metadata| BlockLayout::new(metadata, &options))
                .transpose()?;
            result.push(Par3Set {
                id: set.id.to_string(),
                base_dir: parent(&set.paths[0]),
                paths: set.paths.clone(),
                protected_files: layout
                    .as_ref()
                    .map(|layout| {
                        layout
                            .files()
                            .iter()
                            .map(|file| file.path.clone())
                            .collect()
                    })
                    .unwrap_or_default(),
                metadata_complete: layout.is_some(),
                loaded: Some(Arc::new(set)),
            });
        }
    }
    Ok(result)
}

pub(crate) fn parent(path: &Path) -> PathBuf {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

/// `--fsync`: synchronize each file a PAR3 subcommand wrote, once it has
/// succeeded. par3-rs flushes its outputs but issues no storage barrier, so
/// this is the only one. Parent directories are not synchronized.
pub(crate) fn fsync_outputs<P: AsRef<Path>>(
    paths: impl IntoIterator<Item = P>,
) -> Result<(), RarparError> {
    for path in paths {
        let path = path.as_ref();
        // Windows flushes a file's buffers only through a handle with write
        // access; opening for write neither creates nor truncates it.
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|file| file.sync_all())
            .map_err(|error| {
                RarparError::Io(std::io::Error::new(
                    error.kind(),
                    format!("fsync {}: {error}", path.display()),
                ))
            })?;
    }
    Ok(())
}

pub(crate) fn reject_symlinks(path: &Path) -> Result<(), RarparError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(RarparError::Unsafe(format!(
                "symlink in PAR3 path: {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Whether a name a PAR3 set records is only plain components, so that joined
/// onto a directory it names something below it.
///
/// On Windows every component must also be one Windows opens as the file of
/// that name; see [`is_windows_component`].
pub(crate) fn is_plain_member_name(name: &str) -> bool {
    is_plain_member_name_for(name, &|part| {
        !cfg!(windows) || is_windows_component(part, &reads_as_itself)
    })
}

/// [`is_plain_member_name`], with the host's own rule for one component.
fn is_plain_member_name_for(name: &str, host_takes: &dyn Fn(&str) -> bool) -> bool {
    !name.is_empty()
        && !name.contains('\\')
        && Path::new(name).components().all(|component| {
            let Component::Normal(part) = component else {
                return false;
            };
            part.to_str().is_some_and(host_takes)
        })
}

/// Whether Windows takes `part` as one plain file name: no colon, which opens
/// an alternate data stream or another drive, no character it forbids in a
/// name, and `itself` says it is not read as a device or another file.
fn is_windows_component(part: &str, itself: &dyn Fn(&str) -> bool) -> bool {
    !part.contains(|c| c < ' ' || matches!(c, ':' | '?' | '*' | '"' | '<' | '>' | '|'))
        && itself(part)
}

fn protected_path(root: &Path, name: &str) -> Result<PathBuf, RarparError> {
    let path = Path::new(name);
    if !is_plain_member_name(name) {
        return Err(RarparError::Unsafe(format!(
            "unsafe PAR3 member path: {name}"
        )));
    }
    // The user chooses the root; every component supplied by PAR3 is untrusted.
    let mut joined = root.to_path_buf();
    for component in path.components() {
        joined.push(component);
        reject_symlinks(&joined)?;
    }
    Ok(joined)
}

fn validate_destinations(paths: &[PathBuf], probe_missing: bool) -> Result<(), RarparError> {
    let mut existing = BTreeSet::new();
    let mut probes: BTreeMap<PathBuf, tempfile::TempDir> = BTreeMap::new();
    for path in paths {
        let path = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()?.join(path)
        };
        if path.exists() {
            if !existing.insert(path.canonicalize()?) {
                return Err(RarparError::Unsafe(format!(
                    "PAR3 member paths alias on the target filesystem: {}",
                    path.display()
                )));
            }
            continue;
        }
        let mut ancestor = parent(&path);
        while !ancestor.exists() {
            ancestor = parent(&ancestor);
        }
        if !ancestor.is_dir() {
            return Err(RarparError::Unsafe(format!(
                "PAR3 member is nested under a file: {}",
                path.display()
            )));
        }
        if !probe_missing {
            continue;
        }
        let relative = path.strip_prefix(&ancestor).expect("ancestor prefix");
        let key = ancestor.canonicalize()?;
        if !probes.contains_key(&key) {
            probes.insert(key.clone(), tempfile::tempdir_in(&ancestor)?);
        }
        // Mirror missing names on the destination filesystem, letting its own
        // case folding, Unicode normalization and name rules detect aliases.
        let probe = probes[&key].path().join(relative);
        let result = std::fs::create_dir_all(parent(&probe)).and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)
                .map(drop)
        });
        if let Err(error) = result {
            return Err(RarparError::Unsafe(format!(
                "PAR3 member paths alias or cannot be represented on the target filesystem: {}: {error}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn collect_files(
    root: &Path,
    cli: &Cli,
    depth: usize,
    files: &mut BTreeSet<PathBuf>,
) -> Result<(), RarparError> {
    reject_symlinks(root)?;
    let meta = std::fs::metadata(root)?;
    if meta.is_file() {
        files.insert(root.to_path_buf());
        if files.len() > cli.max_files {
            return Err(RarparError::Resource(
                "PAR3 discovery exceeded --max-files".into(),
            ));
        }
    } else if meta.is_dir() {
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            // The entry's own type does not follow links, so a regular file
            // here needs no further stat of its path.
            let kind = entry.file_type()?;
            if kind.is_file() {
                files.insert(entry.path());
                if files.len() > cli.max_files {
                    return Err(RarparError::Resource(
                        "PAR3 discovery exceeded --max-files".into(),
                    ));
                }
            } else if kind.is_dir() && !cli.no_recursive && depth < cli.max_depth {
                collect_files(&entry.path(), cli, depth + 1, files)?;
            }
        }
    } else {
        return Err(RarparError::Unsafe(format!(
            "not a regular file or directory: {}",
            root.display()
        )));
    }
    Ok(())
}

fn load_selected(
    cli: &Cli,
    args: &Par3Args,
    options: &ExecutionOptions,
) -> Result<LoadedSet, RarparError> {
    reject_symlinks(&args.input)?;
    let input = args.input.canonicalize()?;
    let mut files = BTreeSet::new();
    if input.is_dir() {
        collect_files(&input, cli, 0, &mut files)?;
        files.retain(|path| is_carrier_candidate(path));
        let paths: Vec<_> = files.into_iter().collect();
        let options = carrier_options(options, paths.len())?;
        return select_loaded(scan(&paths, &options, !cli.strict)?, args, &input);
    }
    files.insert(input.clone());
    // Siblings are candidates only; authenticated identities select the set.
    // A `.par3` name is a candidate by name. Any other sibling may be a
    // renamed carrier and needs its magic read, except a file the named
    // carrier's set protects: that is data by definition, and sniffing it
    // cost an open and a read per data file before verification read it in
    // full. So the named carriers are scanned first, the remaining siblings
    // are sniffed, and only a sniffed carrier costs a scan of every candidate
    // together, as before.
    let mut unnamed = Vec::new();
    for entry in std::fs::read_dir(parent(&input))? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if is_carrier(&path) {
            files.insert(path);
            if files.len() > cli.max_files {
                return Err(RarparError::Resource(
                    "PAR3 discovery exceeded --max-files".into(),
                ));
            }
        } else if path != input {
            unnamed.push((entry.file_name(), path));
        }
    }
    let paths: Vec<_> = files.iter().cloned().collect();
    let named_options = carrier_options(options, paths.len())?;
    let named = scan(&paths, &named_options, !cli.strict)?;
    let protected = top_level_protected_names(&named);
    let mut renamed = false;
    for (name, path) in unnamed {
        if protected
            .as_ref()
            .is_some_and(|protected| protected.contains(name.as_os_str()))
            || !is_carrier_candidate(&path)
        {
            continue;
        }
        renamed = true;
        files.insert(path);
        if files.len() > cli.max_files {
            return Err(RarparError::Resource(
                "PAR3 discovery exceeded --max-files".into(),
            ));
        }
    }
    if !renamed {
        return select_loaded(named, args, &input);
    }
    drop(named);
    let paths: Vec<_> = files.into_iter().collect();
    let options = carrier_options(options, paths.len())?;
    select_loaded(scan(&paths, &options, !cli.strict)?, args, &input)
}

/// The names directly in the carriers' directory that the loaded sets protect,
/// or `None` when a set's file list is not known yet (its metadata is
/// incomplete), so every sibling must still be sniffed.
fn top_level_protected_names(sets: &[LoadedSet]) -> Option<BTreeSet<std::ffi::OsString>> {
    let mut names = BTreeSet::new();
    for set in sets {
        let metadata = set.packets.metadata().ok()??;
        names.extend(
            metadata
                .files()
                .iter()
                .map(par3_rs::Par3File::path)
                .filter(|path| !path.contains('/'))
                .map(std::ffi::OsString::from),
        );
    }
    Some(names)
}

fn select_loaded(
    mut sets: Vec<LoadedSet>,
    args: &Par3Args,
    input: &Path,
) -> Result<LoadedSet, RarparError> {
    sets.retain(|set| {
        args.set_id.as_ref().map_or_else(
            || input.is_dir() || set.paths.iter().any(|path| path == input),
            |id| set.id.to_string().eq_ignore_ascii_case(id),
        )
    });
    match sets.len() {
        0 => Err(RarparError::Data(
            "no authenticated PAR3 set matches the input and --set-id".into(),
        )),
        1 => Ok(sets.remove(0)),
        _ => Err(RarparError::Usage(format!(
            "multiple PAR3 sets or copies; select a carrier path or --set-id from: {}",
            sets.iter()
                .map(|set| set.id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

pub fn run_command(cli: &Cli, command: Par3Command) -> Result<u8, RarparError> {
    let result = match command {
        Par3Command::Inside(command) => return crate::par3_inside::run(cli, command),
        Par3Command::Create(args) => create(cli, &args),
        Par3Command::Verify(args) => verify_repair(cli, &args, false, false, false)
            .map(|outcome| (outcome.success, outcome.report)),
        Par3Command::Repair(Par3RepairArgs { set, backup, fsync }) => {
            verify_repair(cli, &set, true, backup, fsync)
                .map(|outcome| (outcome.success, outcome.report))
        }
        #[cfg(feature = "sevenz")]
        Par3Command::Archive(args) => crate::archive::run(cli, &args),
    };
    match result {
        Ok((success, report)) => {
            emit(cli, &report)?;
            Ok(if success {
                EXIT_SUCCESS
            } else {
                EXIT_DATA_FAILURE
            })
        }
        Err(error) => {
            if cli.json {
                let mut report = json!({"operation":"par3", "success":false, "error":error.to_string(), "exit_code":error.exit_code()});
                if let RarparError::Par3(EngineError::RepairInterrupted {
                    installed,
                    temporary,
                    ..
                }) = &error
                {
                    report["installed"] = json!(
                        installed
                            .iter()
                            .map(|file| json!({"path":file.path,"backup":file.backup}))
                            .collect::<Vec<_>>()
                    );
                    report["temporary"] = json!(temporary);
                }
                if let RarparError::Par3(EngineError::OutputInterrupted { installed, .. }) = &error
                {
                    report["installed"] = json!(installed);
                }
                emit(cli, &report)?;
            }
            Err(error)
        }
    }
}

/// The smallest whole number of rows holding `count` recovery blocks across
/// `cohorts`, in blocks.
fn whole_rows(count: u64, cohorts: u64) -> Result<u64, RarparError> {
    count
        .div_ceil(cohorts.max(1))
        .checked_mul(cohorts.max(1))
        .ok_or_else(|| RarparError::Resource("recovery count overflow".into()))
}

fn emit(cli: &Cli, report: &Value) -> Result<(), RarparError> {
    if cli.json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else if !cli.quiet {
        safe_println!(
            "{}: {}{}",
            report["operation"].as_str().unwrap_or("PAR3"),
            report["status"].as_str().unwrap_or("created"),
            if report["dry_run"] == true {
                " (dry run)"
            } else {
                ""
            }
        );
        if report["operation"] == "par3_archive" {
            if report["dry_run"] != true {
                safe_println!(
                    "  {}: {} member(s), {} bytes, {} protected",
                    report["archive"].as_str().unwrap_or_default(),
                    report["members"],
                    report["archive_bytes"],
                    report["protected_bytes"]
                );
                safe_println!(
                    "  {} block(s) of {} bytes, {} recovery block(s), {} set {}",
                    report["blocks"],
                    report["block_size"],
                    report["recovery_blocks"],
                    report["set_format"]
                        .as_str()
                        .unwrap_or("par3")
                        .to_uppercase(),
                    report["mode"].as_str().unwrap_or_default()
                );
            }
            for path in report["outputs"].as_array().into_iter().flatten() {
                safe_println!("  {}", path.as_str().unwrap_or_default());
            }
        } else if let Some(outputs) = report["outputs"].as_array() {
            safe_println!(
                "  {} block(s), {} cohort(s), {} scratch bytes",
                report["blocks"],
                report["cohorts"],
                report["scratch_bytes"]
            );
            match report["codec"].as_str() {
                Some("fft") => safe_println!(
                    "  FFT codec, capacity 2^{} per cohort, {} recovery block(s)",
                    report["capacity_log2"],
                    report["recovery_blocks"]
                ),
                Some(codec) => safe_println!(
                    "  {} codec, {} recovery block(s)",
                    if codec == "cauchy" { "Cauchy" } else { codec },
                    report["recovery_blocks"]
                ),
                None => {}
            }
            for (index, path) in outputs.iter().enumerate() {
                safe_println!(
                    "  {}: {} bytes",
                    path.as_str().unwrap_or_default(),
                    report["output_sizes"][index]
                );
            }
        }
        if let Some(files) = report["files"].as_array() {
            for file in files {
                safe_println!(
                    "  {}: {}, verified prefix {} bytes",
                    file["path"].as_str().unwrap_or_default(),
                    if file["complete"] == true {
                        "verified"
                    } else {
                        "damaged or unavailable"
                    },
                    file["verified_prefix"]
                );
            }
        }
        if let Some(unchecked) = report["unchecked_recovery_packets"]
            .as_u64()
            .filter(|count| *count != 0)
        {
            safe_println!(
                "  {unchecked} recovery packet(s) counted without hashing their data (--strict hashes them)"
            );
        }
        if let Some(needs) = report["requirements"].as_array() {
            for need in needs {
                safe_println!(
                    "  cohort {}: {} additional recovery packet(s) needed",
                    need["cohort"],
                    need["additional"]
                );
            }
        }
        if let Some(installed) = report["installed"].as_array() {
            for file in installed {
                safe_println!("  installed {}", file["path"].as_str().unwrap_or_default());
            }
        }
    }
    Ok(())
}

pub struct RepairOutcome {
    pub success: bool,
    pub report: Value,
    pub protected_paths: Vec<PathBuf>,
    /// The protected files the assessment left incomplete, as resolved for
    /// the repair; empty after a repair. `auto --dry-run` asks whether the
    /// PAR2 repairs before a reassessment rebuild them all.
    pub incomplete_paths: Vec<PathBuf>,
}

pub fn repair_set(cli: &Cli, set: &Par3Set) -> Result<RepairOutcome, RarparError> {
    let args = Par3Args {
        input: set.paths[0].clone(),
        search_dirs: Vec::new(),
        set_id: Some(set.id.clone()),
    };
    let loaded = set
        .loaded
        .as_ref()
        .ok_or(EngineError::InvalidState("PAR3 carriers already released"))?;
    // `auto` keeps no backup either, as `par3 repair` without --backup.
    verify_repair_loaded(cli, &args, true, false, false, loaded)
}

impl RepairOutcome {
    pub fn action(&self) -> ExecutedAction {
        ExecutedAction {
            set_id: self.report["set_id"].as_str().unwrap_or_default().into(),
            action: "par3_verify_repair".into(),
            success: self.success,
            message: self.report.to_string(),
            deferred_to: None,
        }
    }
}

fn verify_repair(
    cli: &Cli,
    args: &Par3Args,
    repair: bool,
    backup: bool,
    fsync: bool,
) -> Result<RepairOutcome, RarparError> {
    let options = options(cli)?;
    let loaded = load_selected(cli, args, &options)?;
    verify_repair_loaded(cli, args, repair, backup, fsync, &loaded)
}

/// Keep the original session and its verified extents when smart placement
/// registers additional sources after the first assessment.
struct PlacementSources(std::sync::RwLock<DiskSourceAccess>);

impl PlacementSources {
    fn registry(&self) -> std::sync::RwLockReadGuard<'_, DiskSourceAccess> {
        self.0.read().expect("source registry poisoned")
    }

    fn register_candidates(&self, paths: BTreeSet<PathBuf>, first: usize) -> Vec<SourceId> {
        let mut disk = self.0.write().expect("source registry poisoned");
        paths
            .into_iter()
            .filter(|path| !is_carrier(path))
            .enumerate()
            .map(|(index, path)| {
                let id = SourceId((first + index) as u64);
                disk.insert(id, path);
                id
            })
            .collect()
    }
}

impl SourceAccess for PlacementSources {
    fn snapshot(&self, id: SourceId) -> std::io::Result<Option<par3_rs::source::SourceSnapshot>> {
        self.registry().snapshot(id)
    }
    fn read_at(&self, id: SourceId, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.registry().read_at(id, offset, buf)
    }
    fn next_available(
        &self,
        id: SourceId,
        offset: u64,
    ) -> std::io::Result<Option<std::ops::Range<u64>>> {
        self.registry().next_available(id, offset)
    }
    fn open_sequential(
        &self,
        id: SourceId,
    ) -> std::io::Result<Option<Box<dyn std::io::Read + Send>>> {
        self.registry().open_sequential(id)
    }
    fn open_file(&self, id: SourceId) -> std::io::Result<Option<par3_rs::source::SourceFile>> {
        self.registry().open_file(id)
    }
    fn mount_kind(&self, id: SourceId) -> par3_rs::mount::MountKind {
        self.registry().mount_kind(id)
    }
    fn positioned_reads(&self, id: SourceId) -> bool {
        self.registry().positioned_reads(id)
    }
    fn advise(&self, id: SourceId, offset: u64, len: u64) -> std::io::Result<bool> {
        self.registry().advise(id, offset, len)
    }
    fn pin(
        &self,
        id: SourceId,
        options: &ExecutionOptions,
    ) -> std::io::Result<Option<Arc<dyn SourceAccess>>> {
        self.registry().pin(id, options)
    }
}

fn verify_repair_loaded(
    cli: &Cli,
    args: &Par3Args,
    repair: bool,
    backup: bool,
    fsync: bool,
    loaded: &LoadedSet,
) -> Result<RepairOutcome, RarparError> {
    // Discovery, every set, and any reassessment share cumulative budgets.
    let options = loaded.options.clone();
    let root = cli
        .working_dir
        .clone()
        .unwrap_or_else(|| parent(&loaded.paths[0]));
    reject_symlinks(&root)?;
    for directory in cli.search_dir.iter().chain(&args.search_dirs) {
        reject_symlinks(directory)?;
        // Opening the directory checks access without walking its entries.
        drop(std::fs::read_dir(directory)?);
    }
    let mut disk = DiskSourceAccess::with_options(options.clone());
    let mut bindings = Vec::new();
    let mut protected_paths = Vec::new();
    let metadata = loaded.packets.metadata()?;
    let layout = metadata
        .as_ref()
        .map(|set| BlockLayout::new(set, &options))
        .transpose()?;
    if let Some(layout) = &layout {
        if layout.files().len() > cli.max_files {
            return Err(RarparError::Resource(
                "PAR3 layout exceeded --max-files".into(),
            ));
        }
        let destinations: Vec<_> = layout
            .files()
            .iter()
            .map(|file| protected_path(&root, &file.path))
            .collect::<Result<_, _>>()?;
        if repair {
            validate_destinations(&destinations, !cli.dry_run)?;
        }
        for (file, path) in layout.files().iter().zip(destinations) {
            let id = SourceId(bindings.len() as u64);
            disk.insert(id, path.clone());
            protected_paths.push(path);
            bindings.push((file.path.clone(), id));
        }
    }
    drop(layout);
    drop(metadata);
    let access = Arc::new(PlacementSources(disk.into()));
    let mut session = Par3RepairSession::new(loaded.id, access.clone(), options.clone())?;
    // Every copy, so a damaged recovery packet falls back to a sound copy
    // in another carrier when the payloads are checked.
    for packet in loaded.packets.copies() {
        session.merge(packet.clone())?;
    }
    for (name, id) in bindings {
        session.bind_file(&name, id)?;
    }
    // Unless strict, the scan stepped over recovery data. Damage, which makes
    // the recovery count matter, checks all of it, as PAR2 verification does;
    // a strict scan hashed it already. Packets that fail are dropped before
    // the count is reported or a repair planned.
    if cli.strict || session.assess()?.status != RepairStatus::Complete {
        session.check_payloads()?;
    }
    let unchecked_recovery = session.unchecked_payloads();
    let mut assessment = session.assess()?;
    if cli.par_placement == ParPlacement::Smart
        && matches!(
            assessment.status,
            RepairStatus::NeedRecovery | RepairStatus::Unsupported
        )
    {
        let unresolved: Vec<_> = assessment
            .files
            .iter()
            .map(|f| f.unresolved.clone())
            .collect();
        let mut files = BTreeSet::new();
        if root.exists() {
            collect_files(&root, cli, 0, &mut files)?;
        }
        for directory in cli.search_dir.iter().chain(&args.search_dirs) {
            collect_files(directory, cli, 0, &mut files)?;
        }
        let candidates = access.register_candidates(files, protected_paths.len());
        let layout = session.layout()?.expect("assessed layout");
        let mut limits = PlacementOptions {
            max_candidates: cli.max_files,
            ..PlacementOptions::default()
        };
        for (file_index, file) in layout.files().iter().enumerate() {
            for (extent_index, extent) in file.extents.iter().enumerate() {
                if matches!(
                    extent.kind,
                    ExtentKind::Block {
                        fingerprint: Some(_),
                        rolling_hash: Some(_),
                        ..
                    }
                ) && unresolved[file_index]
                    .iter()
                    .any(|range| range.start < extent.range.end && extent.range.start < range.end)
                {
                    let found = search_extent(
                        &layout,
                        file_index,
                        extent_index,
                        access.as_ref(),
                        &candidates,
                        &limits,
                        &options,
                    )?;
                    limits.max_read_bytes = limits.max_read_bytes.saturating_sub(found.read_bytes);
                    if let Some(placement) = found.matches.into_iter().next() {
                        session.add_placement(placement)?;
                    }
                }
            }
        }
        // Only a search can change the verdict; an untouched set keeps it
        // rather than checking every source again.
        assessment = session.assess()?;
    }
    let mut success = assessment.status == RepairStatus::Complete;
    let ready = assessment.status == RepairStatus::Ready;
    let mut incomplete_paths: Vec<_> = protected_paths
        .iter()
        .zip(&assessment.files)
        .filter(|(_, file)| !file.complete)
        .map(|(path, _)| path.clone())
        .collect();
    let mut report = json!({
        "operation": if repair {"par3_repair"} else {"par3_verify"}, "set_id":loaded.id.to_string(),
        "status":format!("{:?}", assessment.status), "success":success, "dry_run":cli.dry_run,
        "files":assessment.files.iter().map(|file| json!({"path":file.path,"complete":file.complete,"verified_prefix":file.verified_prefix,"unresolved":file.unresolved})).collect::<Vec<_>>(),
        "lost_blocks":assessment.lost_blocks,
        "requirements":assessment.requirements.iter().map(|need| json!({"matrix":need.matrix.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),"cohort":need.cohort,"cohorts":need.cohorts,"recovery_indices":need.recovery_indices,"available":need.available,"additional":need.additional})).collect::<Vec<_>>(),
        "installed":[], "reconstructed_blocks":0,
        "recovery_checked": unchecked_recovery == 0, "unchecked_recovery_packets": unchecked_recovery
    });
    if let Some(resolution) = crate::medium::resolved() {
        report["read_strategy"] = resolution.json();
    }
    if repair {
        report["fsync"] = json!(fsync);
    }
    if repair && ready && !cli.dry_run {
        let result = session.repair(&root, backup)?;
        if fsync {
            fsync_outputs(result.installed.iter().map(|file| &file.path))?;
        }
        success = true;
        report["success"] = json!(true);
        report["status"] = json!("Repaired");
        report["installed"] = json!(
            result
                .installed
                .iter()
                .map(|file| json!({"path":file.path,"backup":file.backup}))
                .collect::<Vec<_>>()
        );
        report["reconstructed_blocks"] = json!(result.reconstructed_blocks);
        incomplete_paths.clear();
        report["initial_lost_blocks"] = report["lost_blocks"].take();
        report["initial_requirements"] = report["requirements"].take();
        report["lost_blocks"] = json!([]);
        report["requirements"] = json!([]);
        let layout = session.layout()?.expect("repaired layout");
        for (file, description) in report["files"]
            .as_array_mut()
            .expect("file report")
            .iter_mut()
            .zip(layout.files())
        {
            file["complete"] = json!(true);
            file["verified_prefix"] = json!(description.len);
            file["unresolved"] = json!([]);
        }
    }
    // A repair dry run succeeds when it can execute, while verify still reports damage.
    if repair && cli.dry_run && ready {
        session.validate_repair()?;
        success = true;
        report["success"] = json!(true);
    }
    Ok(RepairOutcome {
        success,
        report,
        protected_paths,
        incomplete_paths,
    })
}

/// The `par3 create` overwrite rule for a set written outside the planned
/// creator: under `--overwrite`, refuse when a set already named by `stem`
/// has authenticated carriers that `outputs` would not replace.
pub(crate) fn reject_obsolete_sibling_carriers(
    cli: &Cli,
    stem: &Path,
    outputs: &[PathBuf],
) -> Result<(), RarparError> {
    if !cli.overwrite {
        return Ok(());
    }
    // A previous set is found by the base its files are named by: the stem
    // without a carrier suffix in any case, as `par3_stream::sibling_paths`
    // names this set's files.
    let name = stem.file_name().unwrap_or_default().to_string_lossy();
    let base = crate::par3_stream::carrier_base(&name);
    let stem = if base.len() < name.len() {
        stem.with_file_name(base)
    } else {
        stem.to_path_buf()
    };
    reject_obsolete_carriers(cli, &stem, outputs, &options(cli)?)
}

fn reject_obsolete_carriers(
    cli: &Cli,
    stem: &Path,
    outputs: &[PathBuf],
    options: &ExecutionOptions,
) -> Result<(), RarparError> {
    let directory = parent(stem);
    if !directory.exists() {
        return Ok(());
    }
    let mut files = BTreeSet::new();
    let mut local = cli.clone();
    local.no_recursive = true;
    collect_files(&directory, &local, 0, &mut files)?;
    let candidates: Vec<_> = files
        .into_iter()
        .filter(|path| is_carrier_candidate(path))
        .collect();
    let stem_name = stem.file_name().unwrap_or_default().to_string_lossy();
    let intended: BTreeSet<_> = outputs
        .iter()
        .map(|path| {
            if path.exists() {
                path.canonicalize()
            } else {
                directory
                    .canonicalize()
                    .map(|root| root.join(path.file_name().unwrap_or_default()))
            }
        })
        .collect::<Result<_, _>>()?;
    let options = carrier_options(options, candidates.len())?;
    for set in scan(&candidates, &options, true)? {
        // Names select overwrite candidates only. Membership comes exclusively
        // from authenticated packets, including renamed copies of the old set.
        let selected = set.paths.iter().any(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            path.canonicalize()
                .is_ok_and(|path| intended.contains(&path))
                || name == format!("{stem_name}.par3")
                || (name.starts_with(&format!("{stem_name}.vol")) && is_carrier(path))
                || (name.starts_with(&format!("{stem_name}.part")) && is_carrier(path))
        });
        if selected {
            for path in &set.paths {
                if !intended.contains(&path.canonicalize()?) {
                    return Err(RarparError::Unsafe(format!(
                        "overwrite would leave an obsolete authenticated PAR3 carrier: {}; move the previous set aside or choose a new output directory",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn create(cli: &Cli, args: &Par3CreateArgs) -> Result<(bool, Value), RarparError> {
    // One file from standard input, `-`, or no file at all when it is piped.
    let stream = match args.files.as_slice() {
        [] => Some(crate::streams::input_or_stdin(None).map_err(|_| {
            RarparError::Usage(
                "no input files given and standard input is a terminal; give FILES or `-`".into(),
            )
        })?),
        [only] if crate::streams::is_stdio(only) => Some(only.clone()),
        files if files.iter().any(|file| crate::streams::is_stdio(file)) => {
            return Err(RarparError::Usage(
                "`-` reads one file from standard input and cannot be mixed with other inputs"
                    .into(),
            ));
        }
        _ => None,
    };
    if let Some(input) = stream {
        return crate::par3_pipe::create(cli, &input, args);
    }
    if args.name.is_some() {
        return Err(RarparError::Usage(
            "--name names a file read from standard input; give `-` as the input".into(),
        ));
    }
    let execution = creation_options(cli)?;
    if args.files.len() > cli.max_files {
        return Err(RarparError::Resource(
            "creation exceeded --max-files".into(),
        ));
    }
    let base = args.base_path.clone().unwrap_or(std::env::current_dir()?);
    reject_symlinks(&base)?;
    let base = base.canonicalize()?;
    let mut disk = DiskSourceAccess::with_options(execution.clone());
    let mut sources = Vec::new();
    let mut input_paths = BTreeSet::new();
    for path in &args.files {
        let path = if path.is_absolute() {
            path.clone()
        } else {
            base.join(path)
        };
        reject_symlinks(&path)?;
        let path = path.canonicalize()?;
        if !path.is_file() {
            return Err(RarparError::Usage(
                "creation inputs must be regular files".into(),
            ));
        }
        let relative = path.strip_prefix(&base).map_err(|_| {
            RarparError::Usage(format!(
                "input {} is outside --base-path {}",
                path.display(),
                base.display()
            ))
        })?;
        let name = relative
            .to_str()
            .ok_or_else(|| RarparError::Usage("PAR3 member names must be UTF-8".into()))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        protected_path(&base, &name)?;
        let id = SourceId(sources.len() as u64);
        disk.insert(id, path.clone());
        input_paths.insert(path);
        sources.push(CreationSource { name, source: id });
    }
    // An interleaved set is cut into rows, one recovery block per cohort, so
    // a count the operator states in blocks is taken as "at least this many"
    // and completed to the row that holds it.
    // Without --capacity-log2 the FFT geometry, cohorts included, is chosen
    // by the plan once it has counted the blocks; it completes the count to
    // whole rows itself and keeps the first index on a row.
    let cohorts = match (args.codec, args.capacity_log2) {
        (Par3Codec::Fft, Some(_)) => args.interleave.checked_add(1),
        (Par3Codec::Fft, None) | (Par3Codec::Cauchy, _) => Some(1),
    }
    .ok_or_else(|| RarparError::Usage("--interleave is too large".into()))?;
    // No carrier name can describe a partial row, so the engine refuses a
    // first index that starts inside one. Say which numbers are allowed
    // instead of letting that refusal surface as an engine-state failure.
    if !args.first_recovery.is_multiple_of(cohorts.max(1)) {
        return Err(RarparError::Usage(format!(
            "--first-recovery must be a multiple of the cohort count ({cohorts})"
        )));
    }
    let config = CreationOptions {
        execution: execution.clone(),
        block_size: args.block_size.unwrap_or(1_048_576),
        codec: match args.codec {
            Par3Codec::Cauchy => {
                if args.capacity_log2.is_some() || args.interleave != 0 {
                    return Err(RarparError::Usage(
                        "--capacity-log2 and --interleave require --codec fft".into(),
                    ));
                }
                CreationCodec::Cauchy
            }
            Par3Codec::Fft => match args.capacity_log2 {
                Some(capacity_log2) => CreationCodec::Fft {
                    capacity_log2,
                    interleave: args.interleave,
                },
                None if args.interleave != 0 => {
                    return Err(RarparError::Usage(
                        "--interleave requires --capacity-log2".into(),
                    ));
                }
                None => CreationCodec::FftAuto,
            },
        },
        first_recovery: args.first_recovery,
        recovery_count: if args.recovery_percent.is_some() {
            0
        } else {
            whole_rows(args.recovery_count.unwrap_or(1), cohorts)?
        },
        deduplication: match args.dedup {
            Par3Dedup::None => Deduplication::None,
            Par3Dedup::Aligned => Deduplication::Aligned,
            Par3Dedup::Sliding => Deduplication::Sliding,
        },
        store_data: args.data_packets,
        volumes: if let Some(blocks) = args.volume_blocks {
            VolumeLayout::Uniform(blocks)
        } else if let Some(bytes) = args.volume_bytes {
            VolumeLayout::SizeLimited(bytes)
        } else {
            VolumeLayout::Variable
        },
        ..CreationOptions::default()
    };
    let access: Arc<dyn SourceAccess> = Arc::new(disk);
    let fft = args.codec == Par3Codec::Fft;
    let plan = match args.recovery_percent {
        Some(percent) => {
            CreationPlan::build_with_recovery_percent(access, &sources, config, percent)
        }
        None => CreationPlan::build(access, &sources, config),
    }
    .map_err(|error| match error {
        // FFT is the default, so name the way to the other codec.
        EngineError::Unsupported(limit) if fft => {
            RarparError::Usage(format!("{limit}; pass --codec cauchy for a Cauchy set"))
        }
        error => error.into(),
    })?;
    let (codec, capacity_log2, interleave) = match plan.requirements().codec {
        CreationCodec::Fft {
            capacity_log2,
            interleave,
        } => ("fft", Some(capacity_log2), interleave),
        _ => ("cauchy", None, 0),
    };
    let output = cli.place_output(&args.output);
    let stem = if is_carrier(&output) {
        output.with_extension("")
    } else {
        output
    };
    reject_symlinks(&stem)?;
    let outputs: Vec<_> = plan.output_paths(&stem).collect();
    if cli.overwrite {
        reject_obsolete_carriers(cli, &stem, &outputs, &execution)?;
    }
    for output in &outputs {
        reject_symlinks(output)?;
        match std::fs::symlink_metadata(output) {
            Ok(meta) => {
                if !cli.overwrite
                    || !meta.is_file()
                    || input_paths.contains(&output.canonicalize()?)
                {
                    return Err(RarparError::Unsafe(format!(
                        "output exists or aliases an input: {}",
                        output.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let requirements = plan.requirements();
    let mut report = json!({"operation":"par3_create", "success":true,"dry_run":cli.dry_run,"set_id":plan.input_set_id().to_string(),"outputs":outputs,"output_sizes":requirements.output_sizes,"blocks":requirements.blocks,"source_bytes":requirements.source_bytes,"reused_blocks":requirements.reused_blocks,"scratch_bytes":requirements.scratch_bytes,"metadata_bytes":requirements.metadata_bytes,"cohorts":requirements.cohorts,"field_bytes":requirements.field.size,"codec":codec,"capacity_log2":capacity_log2,"interleave":interleave,"recovery_blocks":requirements.recovery_count,"fsync":args.fsync});
    if let Some(resolution) = crate::medium::resolved() {
        report["read_strategy"] = resolution.json();
    }
    if !cli.dry_run {
        let directory = parent(&stem);
        std::fs::create_dir_all(&directory)?;
        let stage = tempfile::tempdir_in(&directory)?;
        let stage_stem = stage.path().join(
            stem.file_name()
                .ok_or_else(|| RarparError::Usage("output must have a file name".into()))?,
        );
        let scratch = args.scratch_dir.as_deref().unwrap_or(stage.path());
        reject_symlinks(scratch)?;
        let staged = plan.execute(&stage_stem, scratch)?;
        let mut installed = Vec::new();
        for (source, destination) in staged.iter().zip(&outputs) {
            let result = if cli.overwrite {
                std::fs::rename(source, destination)
            } else {
                std::fs::hard_link(source, destination)
            };
            if let Err(cause) = result {
                return Err(EngineError::OutputInterrupted {
                    installed,
                    cause: Box::new(cause.into()),
                }
                .into());
            }
            installed.push(destination.clone());
        }
        if args.fsync {
            fsync_outputs(&installed)?;
        }
    }
    Ok((true, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use par3_rs::runtime::ScanWorkBudget;
    use par3_rs::source::MemorySourceAccess;

    thread_local! {
        /// The paths [`is_carrier_candidate`] read a magic from, on this thread.
        pub(super) static SNIFFED: std::cell::RefCell<Vec<PathBuf>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    #[test]
    fn member_names_that_are_not_plain_on_windows() {
        use crate::windows_name::fakes::{before_windows_11, windows_11};

        let before_11 = |name: &str| {
            is_plain_member_name_for(name, &|part| is_windows_component(part, &before_windows_11))
        };
        let on_11 = |name: &str| {
            is_plain_member_name_for(name, &|part| is_windows_component(part, &windows_11))
        };
        let elsewhere = |name: &str| is_plain_member_name_for(name, &|_| true);
        // 200 characters are 600 bytes, and a name Windows can hold.
        let long = "\u{672c}".repeat(200);
        // Not plain on any Windows.
        for name in [
            "a:b",
            "notes.txt:hidden",
            "C:notes.txt",
            "folder/notes.txt::$DATA",
            "what?.txt",
            "a*b",
            "a\"b",
            "<a>",
            "a|b",
            "a\u{1f}b",
            "NUL",
            "con",
            "com1",
            "COM\u{b9}",
            "folder/LPT9",
            "NUL/notes.txt",
            "notes.",
            "notes ",
            "folder./notes.txt",
            &format!("{long}:hidden"),
            &format!("{long}."),
        ] {
            assert!(!before_11(name), "{name:?}");
            assert!(!on_11(name), "{name:?}");
            // `Path` itself sees the drive in `C:notes.txt` on Windows.
            if cfg!(not(windows)) {
                assert!(elsewhere(name), "{name:?}");
            }
        }
        // Devices before Windows 11, ordinary files from it on.
        for name in [
            "aux.txt",
            "folder/Aux.txt",
            "PRN.tar.gz",
            "COM9.log",
            "lpt1.txt/notes.txt",
            &format!("NUL.{long}"),
        ] {
            assert!(!before_11(name), "{name:?}");
            assert!(on_11(name), "{name:?}");
            assert!(elsewhere(name), "{name:?}");
        }
        // Plain on no host.
        for name in ["", "/notes.txt", "../notes.txt", "a/../b", "a\\b", "."] {
            assert!(!before_11(name), "{name:?}");
            assert!(!on_11(name), "{name:?}");
            assert!(!elsewhere(name), "{name:?}");
        }
        // Plain on every host.
        for name in [
            "notes.txt",
            "folder/.hidden",
            "console.txt",
            "COM10",
            "a..b",
            &long,
        ] {
            assert!(before_11(name), "{name:?}");
            assert!(on_11(name), "{name:?}");
            assert!(elsewhere(name), "{name:?}");
            assert!(is_plain_member_name(name), "{name:?}");
        }
    }

    #[test]
    fn protected_path_applies_the_hosts_own_rule() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        assert_eq!(
            protected_path(&root, "folder/notes.txt").unwrap(),
            root.join("folder").join("notes.txt")
        );
        #[cfg(windows)]
        for name in ["notes.txt:hidden", "C:notes.txt", "NUL", "notes.", "notes "] {
            let error = protected_path(&root, name).unwrap_err();
            assert!(matches!(error, RarparError::Unsafe(_)), "{error}");
            assert!(
                error
                    .to_string()
                    .contains(&format!("unsafe PAR3 member path: {name}")),
                "{error}"
            );
        }
        #[cfg(not(windows))]
        for name in ["notes.txt:hidden", "nul.txt", "notes."] {
            assert_eq!(protected_path(&root, name).unwrap(), root.join(name));
        }
    }

    /// The placement wrapper passes on what the read strategies need: without
    /// it every `par3 verify` and `par3 repair` read one reader per file
    /// whatever `--read-strategy` said.
    #[test]
    fn placement_sources_offer_positioned_reads_and_advice() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("data.bin");
        std::fs::write(&path, vec![7u8; 64 << 10]).unwrap();
        let disk = || {
            let mut disk = DiskSourceAccess::with_options(ExecutionOptions::default());
            disk.insert(SourceId(0), path.clone());
            disk
        };
        let placed = PlacementSources(disk().into());
        assert_eq!(
            placed.positioned_reads(SourceId(0)),
            disk().positioned_reads(SourceId(0))
        );
        #[cfg(unix)]
        assert!(placed.positioned_reads(SourceId(0)));
        assert_eq!(
            placed.advise(SourceId(0), 0, 64 << 10).unwrap(),
            disk().advise(SourceId(0), 0, 64 << 10).unwrap()
        );
    }

    /// Selecting the set of a named carrier sniffed the magic of every sibling
    /// that is not named `.par3`, the set's own data files included, before
    /// verification read those files in full. A file the set protects is data
    /// and is no longer opened; an unrelated file still is, and a carrier
    /// renamed to such a name is still found.
    #[test]
    fn carrier_selection_does_not_sniff_the_files_the_set_protects() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mut access = MemorySourceAccess::default();
        let mut sources = Vec::new();
        for index in 0..3u64 {
            let name = format!("harbor-log-{index}.bin");
            let bytes = vec![0x41 + index as u8; 3000];
            std::fs::write(root.join(&name), &bytes).unwrap();
            access.insert(SourceId(index), 0, Arc::from(bytes));
            sources.push(CreationSource {
                name,
                source: SourceId(index),
            });
        }
        let plan = CreationPlan::build(
            Arc::new(access),
            &sources,
            CreationOptions {
                block_size: 512,
                recovery_count: 2,
                ..CreationOptions::default()
            },
        )
        .unwrap();
        let carriers = plan.execute(&root.join("harbor"), &root).unwrap();
        let index = root.join("harbor.par3");
        assert!(carriers.contains(&index), "{carriers:?}");
        std::fs::write(root.join("readme.txt"), b"unrelated").unwrap();
        let cli = Cli::try_parse_from(["rarpar", "auto", index.to_str().unwrap()]).unwrap();
        let args = Par3Args {
            input: index.clone(),
            search_dirs: Vec::new(),
            set_id: None,
        };
        let select = || {
            SNIFFED.with(|sniffed| sniffed.borrow_mut().clear());
            let loaded = load_selected(&cli, &args, &ExecutionOptions::default()).unwrap();
            let mut sniffed: Vec<String> = SNIFFED.with(|sniffed| {
                sniffed
                    .borrow()
                    .iter()
                    .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                    .collect()
            });
            sniffed.sort();
            let mut paths = loaded.paths.clone();
            paths.sort();
            (sniffed, paths)
        };

        let (sniffed, paths) = select();
        assert_eq!(sniffed, ["readme.txt"]);
        let mut expected = carriers.clone();
        expected.sort();
        assert_eq!(paths, expected);

        let moved = carriers.iter().find(|path| **path != index).unwrap();
        let relocated = root.join("relocated-carrier");
        std::fs::rename(moved, &relocated).unwrap();
        let (sniffed, paths) = select();
        assert_eq!(sniffed, ["readme.txt", "relocated-carrier"]);
        assert!(paths.contains(&relocated), "{paths:?}");
        assert_eq!(paths.len(), carriers.len());
    }

    #[test]
    fn shared_carrier_sets_repair_and_rediscover_without_rescanning() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mut carrier = Vec::new();
        for index in 0..16 {
            let mut access = MemorySourceAccess::default();
            access.insert(SourceId(0), 0, Arc::from(&b""[..]));
            let sources = [CreationSource {
                name: format!("empty{index}"),
                source: SourceId(0),
            }];
            let plan = CreationPlan::build(
                Arc::new(access),
                &sources,
                CreationOptions {
                    block_size: 256,
                    recovery_count: 0,
                    // A set of empty files has no block for an FFT matrix.
                    codec: CreationCodec::Cauchy,
                    ..CreationOptions::default()
                },
            )
            .unwrap();
            for path in plan
                .execute(&root.join(format!("set{index}")), root)
                .unwrap()
            {
                // Concatenate complete carrier output, without modifying packets.
                carrier.extend(std::fs::read(&path).unwrap());
                std::fs::remove_file(path).unwrap();
            }
        }
        let path = root.join("collection.par3");
        std::fs::write(&path, &carrier).unwrap();
        let mut options = ExecutionOptions::default();
        options.scan_work = ScanWorkBudget::new(4 * carrier.len() as u64);
        let sets = discover_sets(std::slice::from_ref(&path), &options).unwrap();
        assert_eq!(sets.len(), 16);
        let scanned = options.scan_work.used();
        let read_bytes = options.diagnostics.file_io().read_bytes;
        // The carrier is read once on every platform: a Windows snapshot
        // takes the file's identity and change time from its stamp instead
        // of hashing its contents, so it reads nothing.
        let expected_reads = carrier.len() as u64;
        assert_eq!(read_bytes, expected_reads);
        assert_eq!(scanned, expected_reads);
        let cli = Cli::try_parse_from(["rarpar", "auto", path.to_str().unwrap()]).unwrap();
        for set in &sets {
            assert_eq!(
                set.loaded.as_ref().unwrap().options.scan_work.used(),
                options.scan_work.used()
            );
            assert!(repair_set(&cli, set).unwrap().success);
        }
        assert_eq!(
            options.diagnostics.file_io().read_bytes,
            read_bytes,
            "repair must reuse discovery packets and budgets"
        );
        let report = crate::discovery::discover_reusing_par3(
            vec![path],
            &crate::discovery::DiscoveryOptions::from_cli(&cli),
            Some(sets),
        )
        .unwrap();
        assert_eq!(report.par3_sets.len(), 16);
        assert_eq!(options.diagnostics.file_io().read_bytes, read_bytes);
        #[cfg(unix)]
        assert_eq!(options.scan_work.used(), scanned);
        for index in 0..16 {
            assert!(root.join(format!("empty{index}")).is_file());
        }
        drop(report);
        assert_eq!(options.handles.used(), 0);
        assert_eq!(options.memory.used(), 0);
    }
}
