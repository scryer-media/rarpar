use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::discovery::{ExecutedAction, Par2Set};
use crate::error::{EXIT_DATA_FAILURE, EXIT_SUCCESS, RarparError};
use crate::report;
use crate::streams::{Input, input_or_stdin, is_stdio};
use par2_rs::{
    BlockSizing, CreationBackend, Par2CreatePlan, Par2Creator, Par2CreatorOptions, RecoveryAmount,
    StripePolicy, VolumeScheme,
};
use rarpar::cli::{
    Cli, ParArgs, ParCommand, ParCreateArgs, ParCreationBackend, ParPlacement, ParVolumeScheme,
};
use serde::Serialize;
use std::io::Read;
use tracing::info;

pub struct ParOutcome {
    pub set_id: String,
    pub success: bool,
    pub message: String,
    pub repaired: bool,
    pub recovery_blocks_needed: Option<u32>,
    /// Pin of the BLAKE3 index the flow verified with, as 64 lower-case hex
    /// digits; `None` on the standard PAR2 path.
    pub blake3_pin: Option<String>,
    /// The files a repair short of recovery data found damaged, missing or
    /// out of place, each under the directory the set resolves against;
    /// empty for any other outcome. `auto --dry-run` asks whether a PAR3
    /// repair before this one rebuilds them all.
    pub damaged_paths: Vec<PathBuf>,
}

#[derive(Serialize)]
struct ParCommandReport<'a> {
    schema_version: u8,
    command: &'a str,
    success: bool,
    repaired: bool,
    recovery_blocks_needed: Option<u32>,
    blake3_pin: Option<&'a str>,
    message: &'a str,
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    read_strategy: serde_json::Value,
}

impl ParOutcome {
    pub fn action(&self) -> ExecutedAction {
        ExecutedAction {
            set_id: self.set_id.clone(),
            action: "par_verify_repair".to_string(),
            success: self.success,
            message: self.message.clone(),
            deferred_to: None,
        }
    }
}

struct ResolvedPar2Input {
    recovery_checked: bool,
    set_id: String,
    par2_paths: Vec<PathBuf>,
    primary_dir: PathBuf,
    search_dirs: Vec<PathBuf>,
    placement: ParPlacement,
    /// The set as resolution already scanned it, so the flow does not read and
    /// hash every volume a second time. `None` when resolution could not
    /// parse it; the flow then scans again and reports why.
    scanned: Option<par2_rs::Par2FileSet>,
    /// Nonstandard sibling names, opened only if verification needs them.
    deferred_par2: Vec<PathBuf>,
    /// Whether a scan of `par2_paths` met this set's BLAKE3
    /// index: `Some(true)` for a valid copy, `Some(false)` for damaged copies
    /// only, `None` when it met none or did not run.
    blake3_index: Option<bool>,
}

pub fn run_command(cli: &Cli, command: ParCommand) -> Result<u8, RarparError> {
    let command = match command {
        ParCommand::Create(args) => return run_create(cli, args),
        ParCommand::Verify(args) => ParCommand::Verify(args),
        ParCommand::Repair(args) => ParCommand::Repair(args),
    };
    let (command_name, repair, args) = match command {
        ParCommand::Verify(args) => ("verify", false, args),
        ParCommand::Repair(args) => ("repair", true, args),
        ParCommand::Create(_) => unreachable!("create handled above"),
    };
    refuse_standard_input(repair, &args)?;
    if let Some(name) = &args.name {
        return verify_stream(cli, &args, name);
    }
    let mut resolved = resolve_input(cli, &args)?;
    let outcome = run_flow(
        &mut resolved,
        ParFlow::native(repair),
        cli.dry_run,
        cli.quiet || cli.json,
        cli.strict,
        args.experimental_blake3,
    )?;
    emit_command_outcome(cli, command_name, &outcome)?;
    Ok(if outcome.success {
        EXIT_SUCCESS
    } else {
        EXIT_DATA_FAILURE
    })
}

fn run_create(cli: &Cli, args: ParCreateArgs) -> Result<u8, RarparError> {
    // --base-path defaults to the parent of OUTPUT as typed, so input
    // discovery does not move when -o places the set elsewhere.
    let base_path = args.base_path.clone().unwrap_or_else(|| {
        args.output
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    });
    for input in &args.files {
        let candidate = if input.is_absolute() {
            input.clone()
        } else {
            base_path.join(input)
        };
        if !candidate.exists() {
            return Err(RarparError::MissingInput(input.clone()));
        }
        if !candidate.is_file() {
            return Err(RarparError::Usage(format!(
                "par create accepts explicit files only; input is not a regular file: {}",
                input.display()
            )));
        }
    }

    let memory_limit = args
        .memory_mib
        .map(|mib| {
            if mib == 0 {
                Err(RarparError::Usage(
                    "--memory-mib must be greater than zero".into(),
                ))
            } else {
                mib.checked_mul(1024 * 1024).ok_or_else(|| {
                    RarparError::Resource("--memory-mib exceeds the supported memory limit".into())
                })
            }
        })
        .transpose()?;
    let mut options = Par2CreatorOptions::with_output(
        cli.place_output(&args.output),
        Some(base_path),
        args.files.clone(),
    );
    options.read_strategy = crate::medium::shape().par2();
    options.block_sizing = match (args.block_size, args.block_count) {
        (Some(bytes), None) => BlockSizing::Bytes(bytes),
        (None, Some(count)) => BlockSizing::Count(count),
        (None, None) => BlockSizing::Auto,
        (Some(_), Some(_)) => unreachable!("clap rejects block-size and block-count together"),
    };
    options.recovery_amount = match (args.recovery_percent, args.recovery_count) {
        (Some(percent), None) => RecoveryAmount::Percent(percent),
        (None, Some(count)) => RecoveryAmount::Count(count),
        (None, None) => RecoveryAmount::default(),
        (Some(_), Some(_)) => {
            unreachable!("clap rejects recovery-percent and recovery-count together")
        }
    };
    options.first_exponent = args.first_exponent;
    options.volume_scheme = match args.volume_scheme {
        ParVolumeScheme::Variable => VolumeScheme::Variable,
        ParVolumeScheme::Uniform => VolumeScheme::Uniform,
        ParVolumeScheme::Limited => VolumeScheme::Limited,
    };
    options.volume_count = args.volume_count;
    options.memory_limit = memory_limit;
    if args.single_pass {
        options.stripe = StripePolicy::SinglePass;
    }
    options.backend = match args.backend {
        ParCreationBackend::Cpu => CreationBackend::Cpu,
        ParCreationBackend::Auto => CreationBackend::Auto,
    };
    options.overwrite = cli.overwrite;
    options.dry_run = cli.dry_run;

    let progress_latch = if !cli.json && !cli.quiet {
        let (callback, latch) = create_progress_callback();
        options.progress = Some(callback);
        Some(latch)
    } else {
        None
    };

    let creator = Par2Creator::new(options);
    let plan: Par2CreatePlan = creator.plan()?;
    report::emit_par_create_plan(cli, &plan)?;
    // The BLAKE3 index is written unless the caller turns it off. A set the
    // index format does not cover gets a standard recovery set.
    let (outcome, blake3_pin) = if !args.no_blake3 && creator.blake3_index_supported(&plan) {
        let (outcome, pin) = creator.create_blake3(&plan)?;
        (outcome, Some(pin))
    } else {
        (creator.create(&plan)?, None)
    };
    // The throttled callback never claims a phase is finished (no update is
    // identifiable as final); flush the latched truth once create returns.
    if let Some(latch) = progress_latch {
        latch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .print();
    }
    report::emit_par_create_outcome(cli, &plan, &outcome, blake3_pin)?;
    Ok(EXIT_SUCCESS)
}

struct ProgressLatch {
    last: Instant,
    stage: Option<par2_rs::ProgressStage>,
    phase: Option<par2_rs::ProgressPhase>,
    total: u32,
    current: u32,
    bytes: u64,
    printed: Option<PrintedLine>,
}

type PrintedLine = (
    par2_rs::ProgressStage,
    par2_rs::ProgressPhase,
    u32,
    u32,
    u64,
);

impl ProgressLatch {
    /// Print the latched state, unless it is exactly what was printed last.
    ///
    /// The same state reaches this twice at the end of an operation: the
    /// final update is throttle-sampled, then the caller flushes the latch
    /// once the operation returns (that flush is what makes the last line
    /// truthful when the sample is suppressed). Suppressing the repeat here
    /// keeps the tail line single without making the flush conditional on a
    /// race.
    fn print(&mut self) {
        let Some(stage) = self.stage else {
            return;
        };
        let phase = self.phase.unwrap_or_default();
        let current = self.current.saturating_add(1).min(self.total);
        let line = (stage, phase, current, self.total, self.bytes);
        if self.printed == Some(line) {
            return;
        }
        self.printed = Some(line);
        safe_eprintln!(
            "create {stage:?}: {current}/{} ({} bytes)",
            self.total,
            self.bytes
        );
    }
}

fn create_progress_callback() -> (par2_rs::ProgressCallback, Arc<Mutex<ProgressLatch>>) {
    let state = Arc::new(Mutex::new(ProgressLatch {
        last: Instant::now() - Duration::from_secs(1),
        stage: None,
        phase: None,
        total: 0,
        current: 0,
        bytes: 0,
        printed: None,
    }));
    let latch_handle = Arc::clone(&state);
    let callback: par2_rs::ProgressCallback = Arc::new(move |update| {
        let now = Instant::now();
        let mut latch = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The source scan delivers updates from concurrent hashers, so raw
        // updates are not monotonic. Latch to the maximum seen, and reset
        // the latch when the phase changes (each phase carries its own
        // total: file count while scanning, stripe count while encoding).
        // The phase is read from the update, not inferred from a change in
        // `total`: both creation phases report stage `Creating`, and their
        // totals coincide whenever the set has as many files as the encoder
        // has stripes, which used to swallow the whole encode phase.
        // No update is identifiable as a phase's last, so the outgoing
        // phase's true final values are flushed at the transition and the
        // operation's final values are flushed by the caller after create
        // returns; in between, prints are purely throttle-sampled.
        if latch.phase != Some(update.phase) || update.total != latch.total {
            if latch.total != 0 {
                latch.print();
            }
            latch.total = update.total;
            latch.current = 0;
            latch.bytes = 0;
        }
        latch.stage = Some(update.stage);
        latch.phase = Some(update.phase);
        latch.current = latch.current.max(update.current);
        latch.bytes = latch.bytes.max(update.bytes_processed);
        if now.duration_since(latch.last) < Duration::from_millis(250) {
            return;
        }
        latch.last = now;
        latch.print();
    });
    (callback, latch_handle)
}

fn emit_command_outcome(
    cli: &Cli,
    command: &'static str,
    outcome: &ParOutcome,
) -> Result<(), RarparError> {
    if cli.json {
        let report = ParCommandReport {
            schema_version: 1,
            command,
            success: outcome.success,
            repaired: outcome.repaired,
            recovery_blocks_needed: outcome.recovery_blocks_needed,
            blake3_pin: outcome.blake3_pin.as_deref(),
            message: &outcome.message,
            read_strategy: crate::medium::json(),
        };
        println!("{}", serde_json::to_string(&report)?);
    }
    Ok(())
}

/// par2cmdline's exit code for a command line it rejects.
const PAR2CMDLINE_INVALID_COMMAND_LINE: u8 = 3;

/// Accept a `par2 r [options] PARFILE WILDCARD` invocation directly.
///
/// The facade is consumer-side only and deliberately limited to repair mode:
/// creation stays with `rarpar par create`, and Rarpar's documented `par`
/// subcommands remain the general-purpose interface. A par2cmdline `c` or `v`
/// command line naming a `.par2` file, and a create-only switch given to `r`,
/// are refused with par2cmdline's invalid-command-line code.
pub fn dispatch_par2cmdline_compat(args: &[OsString]) -> Option<u8> {
    if let Some(message) = refused_par2cmdline_invocation(args) {
        safe_eprintln!("{message}");
        return Some(PAR2CMDLINE_INVALID_COMMAND_LINE);
    }
    let input = parse_par2cmdline_repair_input(args)?;
    let mut resolved = match resolve_compat_input(
        &input.par2_path,
        input.base_dir,
        input.wildcard,
        input.strict,
    ) {
        Ok(resolved) => resolved,
        Err(error) => {
            safe_eprintln!("rarpar: {error}");
            safe_println!("Repair Failed.");
            return Some(error.exit_code());
        }
    };

    match run_flow(
        &mut resolved,
        ParFlow::CompatRepair,
        false,
        true,
        input.strict,
        false,
    ) {
        Ok(outcome) => {
            emit_par2cmdline_outcome(&outcome);
            Some(if outcome.success {
                EXIT_SUCCESS
            } else {
                EXIT_DATA_FAILURE
            })
        }
        Err(error) => {
            safe_eprintln!("rarpar: {error}");
            safe_println!("Repair Failed.");
            Some(error.exit_code())
        }
    }
}

/// The refusal message for a par2cmdline command line the facade claims but
/// does not run, or `None` to let the command line through.
fn refused_par2cmdline_invocation(args: &[OsString]) -> Option<String> {
    let command = args.first()?.to_str()?.to_ascii_lowercase();
    let names_par2 = || {
        args[1..].iter().any(|arg| {
            Path::new(arg)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("par2"))
        })
    };
    match command.as_str() {
        "c" | "create" if names_par2() => {
            return Some(format!(
                "rarpar does not create PAR2 files through the par2cmdline facade ({command} is not supported); use `rarpar par create`."
            ));
        }
        "v" | "verify" if names_par2() => {
            return Some(format!(
                "rarpar does not verify through the par2cmdline facade ({command} is not supported); use `rarpar par verify`."
            ));
        }
        "r" if names_par2() => {}
        _ => return None,
    }
    // par2cmdline reads options up to the first argument that is not one,
    // and rejects the create-only switches when it is not creating.
    let mut options = args[1..].iter().map(|arg| arg.to_string_lossy());
    while let Some(option) = options.next() {
        let Some(switch) = option.strip_prefix('-') else {
            break;
        };
        let message = match switch.chars().next() {
            Some('b') => "Cannot specify block count unless creating.",
            Some('s') => "Cannot specify block size unless creating.",
            Some('r') => "Cannot specify redundancy unless creating.",
            Some('c') => "Cannot specify recovery block count unless creating.",
            Some('f') => "Cannot specify first block number unless creating.",
            Some('u') => "Cannot specify uniform files unless creating.",
            Some('l') => "Cannot specify limit files unless creating.",
            Some('n') => "Cannot specify recovery file count unless creating.",
            Some('R') => "Cannot specific Recursive unless creating.",
            Some('-') if switch == "-" => break,
            Some('B' | 'a') if switch.len() == 1 => {
                options.next();
                continue;
            }
            _ => continue,
        };
        return Some(message.to_owned());
    }
    None
}

struct Par2cmdlineRepairInput {
    par2_path: PathBuf,
    base_dir: Option<PathBuf>,
    wildcard: Option<PathBuf>,
    strict: bool,
}

fn parse_par2cmdline_repair_input(args: &[OsString]) -> Option<Par2cmdlineRepairInput> {
    if !args
        .first()
        .is_some_and(|arg| arg.eq_ignore_ascii_case("r"))
    {
        return None;
    }

    let mut strict = false;
    let mut base_dir = None;
    let mut par2_path = None;
    let mut wildcard = None;
    let mut iter = args.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        let text = arg.to_string_lossy();
        if text == "--strict" {
            strict = true;
        } else if text == "-B" {
            base_dir = iter.next().map(PathBuf::from);
        } else if let Some(path) = text.strip_prefix("-B").filter(|path| !path.is_empty()) {
            base_dir = Some(PathBuf::from(path));
        } else {
            let path = PathBuf::from(arg);
            if path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("par2"))
            {
                par2_path = Some(path);
            } else if par2_path.is_some() && wildcard.is_none() {
                wildcard = Some(path);
            }
        }
    }

    par2_path.map(|par2_path| Par2cmdlineRepairInput {
        par2_path,
        base_dir,
        wildcard,
        strict,
    })
}

fn resolve_compat_input(
    input: &Path,
    base_dir: Option<PathBuf>,
    wildcard: Option<PathBuf>,
    strict: bool,
) -> Result<ResolvedPar2Input, RarparError> {
    if !input.exists() {
        return Err(RarparError::MissingInput(input.to_path_buf()));
    }

    // As in `resolve_input`: metadata only, the recovery packets are checked
    // once the flow knows whether the index covers them.
    let (mut par2_paths, mut seed) = discover_compat_par2_paths(input, wildcard.as_deref())?;
    let mut deferred_par2 = take_deferred_paths(&mut seed);
    let (scanned, blake3_index) = if strict {
        scan_discovered_set_with_deferred(&mut par2_paths, seed, false, &mut deferred_par2)
    } else {
        scan_discovered_set_noting_index(&par2_paths, seed, false)
    };
    let set_id = scanned.as_ref().map_or_else(
        || format!("par2:{}", input.display()),
        |set| set.recovery_set_id.to_string(),
    );
    let primary_dir = base_dir.unwrap_or_else(|| {
        input
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    });

    Ok(ResolvedPar2Input {
        recovery_checked: false,
        set_id,
        par2_paths,
        primary_dir,
        search_dirs: Vec::new(),
        placement: ParPlacement::Smart,
        scanned,
        deferred_par2,
        blake3_index,
    })
}

fn emit_par2cmdline_outcome(outcome: &ParOutcome) {
    if outcome.success {
        if outcome.repaired {
            safe_println!("Repair is required");
            safe_println!("Repair is possible");
            safe_println!("Repair complete");
        } else {
            safe_println!("All files are correct");
        }
    } else if let Some(blocks) = outcome.recovery_blocks_needed {
        safe_println!("Repair is required.");
        safe_println!("You need {blocks} more recovery blocks to be able to repair.");
    } else {
        safe_println!("Repair Failed.");
    }
}

/// `auto`'s repair of `set`. Under `--dry-run` it verifies the set and
/// reports what the repair would do, or that it cannot, and writes nothing.
pub fn repair_set(cli: &Cli, set: &Par2Set) -> Result<ParOutcome, RarparError> {
    let mut resolved = ResolvedPar2Input {
        recovery_checked: false,
        set_id: set.id.clone(),
        par2_paths: set.paths.clone(),
        primary_dir: cli
            .working_dir
            .clone()
            .unwrap_or_else(|| set.base_dir.clone()),
        search_dirs: cli.search_dir.clone(),
        placement: cli.par_placement,
        scanned: set.reusable_packets(),
        deferred_par2: Vec::new(),
        blake3_index: None,
    };
    resolved.blake3_index = resolved.scanned.as_ref().and(set.blake3_index_seen());
    run_flow(
        &mut resolved,
        ParFlow::Repair,
        cli.dry_run,
        cli.quiet || cli.json,
        cli.strict || cli.delete_sources,
        false,
    )
}

#[derive(Clone, Copy, PartialEq)]
enum ParFlow {
    Verify,
    Repair,
    // Downloader clients depend on the par2cmdline stdout verdict for zero bad slices.
    CompatRepair,
}

impl ParFlow {
    fn native(repair: bool) -> Self {
        if repair { Self::Repair } else { Self::Verify }
    }
}

fn run_flow(
    resolved: &mut ResolvedPar2Input,
    flow: ParFlow,
    dry_run: bool,
    quiet: bool,
    strict: bool,
    experimental_blake3: bool,
) -> Result<ParOutcome, RarparError> {
    let started = std::time::Instant::now();
    let repair = flow != ParFlow::Verify;
    validate_directory_path(&resolved.primary_dir, "working directory")?;
    for dir in &resolved.search_dirs {
        validate_directory_path(dir, "search directory")?;
    }
    // A repair flow reads the same payload in its verify, accumulate, and
    // re-verify passes; hold one cache-retention scope across all of them
    // so each is served from page cache, and so is whatever reads the set
    // next. Verify-only flows keep the immediate-eviction discipline.
    let _cache_retention = repair.then(par2_rs::CacheEvictionDeferral::acquire);

    let load_started = std::time::Instant::now();
    let mut par2_set = match resolved.scanned.take() {
        Some(set) => set,
        None => match scan_paths_noting_index(&resolved.par2_paths, resolved.recovery_checked) {
            Ok((set, index)) => {
                resolved.blake3_index = index;
                set
            }
            Err(_) => authenticated_set(&resolved.par2_paths)?,
        },
    };
    // Metadata can itself be split across obfuscated volumes. Recover it
    // before interpreting absent descriptions/checksums as damaged data.
    if strict
        || par2_set.recovery_file_ids.iter().any(|id| {
            par2_set
                .file_description(id)
                .is_none_or(|desc| desc.length > 0 && par2_set.file_checksums(id).is_none())
        })
    {
        expand_deferred_volumes(resolved, &mut par2_set, &[])?;
        recover_missing_descriptions(resolved, &mut par2_set)?;
    }
    info!(
        elapsed_ms = load_started.elapsed().as_secs_f64() * 1_000.0,
        "PAR2 set loaded"
    );
    let mut options = par2_rs::verify::VerifyOptions::default();
    options.fast_verify = !strict;
    options.read_strategy = crate::medium::shape().par2();
    let verify_started = std::time::Instant::now();
    let mut accelerated = embedded_verifier(resolved, &mut par2_set, experimental_blake3, quiet)?;
    // Strict checks every recovery packet of the set. One whose exponent the
    // index has no digest for can be checked only by its MD5, so the whole
    // run takes the standard checks.
    if strict
        && let Some(verifier) = &accelerated
        && let Some(exponent) = verifier.uncovered_recovery_exponents().first()
    {
        if !quiet {
            safe_eprintln!(
                "rarpar: the BLAKE3 index has no digest for recovery block {exponent}; using standard PAR2 checks"
            );
        }
        accelerated = None;
    }
    // A reopen after deferred volumes are read accepts the same packet, so
    // the pin holds for the whole flow.
    let mut blake3_pin = accelerated.as_ref().map(|verifier| verifier.pin().to_hex());
    let blake3_verdict = accelerated
        .as_ref()
        .map(|verifier| verify_blake3(verifier, resolved, &par2_set, &options));
    let (mut verification, mut placement_plan) = match blake3_verdict {
        // The embedded check holds every source open at once; the standard
        // check does not, so it still runs under a descriptor limit the
        // embedded one exceeds.
        // An index that marks a slice damaged which the standard checksums
        // accept does not describe these files; nothing it says is used.
        // So does one whose full-file or 16 KiB digests contradict its slice
        // digests under strict verification.
        Some(Err(error)) if out_of_descriptors(&error) || index_disagrees(&error) => {
            if !quiet {
                if let RarparError::Par2(inner) = &error
                    && index_disagrees(&error)
                {
                    safe_eprintln!("rarpar: {inner}; using standard PAR2 checks");
                } else {
                    safe_eprintln!(
                        "rarpar: BLAKE3 verification ran out of file descriptors ({error}); using standard PAR2 checks"
                    );
                }
            }
            accelerated = None;
            blake3_pin = None;
            if strict {
                authenticate_recovery(resolved, &mut par2_set)?;
            }
            verify_set(resolved, &par2_set, &options)?
        }
        Some(verdict) => verdict?,
        None => {
            if strict {
                authenticate_recovery(resolved, &mut par2_set)?;
            }
            verify_set(resolved, &par2_set, &options)?
        }
    };
    if accelerated.is_some() && verification.needs_repair() {
        // Deferred volumes can hold recovery rows; read them only now.
        let complete: Vec<_> = verification
            .files
            .iter()
            .filter(|file| matches!(file.status, par2_rs::FileStatus::Complete))
            .map(|file| file.file_id)
            .collect();
        if expand_deferred_volumes(resolved, &mut par2_set, &complete)? {
            match par2_rs::Blake3Verifier::open_unpinned(&resolved.par2_paths, &par2_set) {
                Ok(verifier) => accelerated = Some(verifier),
                Err(error @ par2_rs::Par2Error::Io(_)) => return Err(error.into()),
                Err(error) => {
                    // As at the first open: the set the deferred volumes
                    // completed is checked again without the index.
                    if !quiet {
                        safe_eprintln!(
                            "rarpar: BLAKE3 index unavailable ({error}); using standard PAR2 checks"
                        );
                    }
                    accelerated = None;
                    blake3_pin = None;
                    if strict {
                        authenticate_recovery(resolved, &mut par2_set)?;
                    }
                    (verification, placement_plan) = verify_set(resolved, &par2_set, &options)?;
                }
            }
        }
    }
    // Before recovery rows are chosen, so they are chosen for what is still
    // missing once displaced slices count.
    let mut displaced = None;
    if accelerated.is_some() {
        displaced = find_displaced_slices(repair, resolved, &par2_set, &mut verification)?;
    }
    // A repair reads the authenticated rows from the parity files in place;
    // only as many rows as it needs are verified. Verify and dry-run report
    // every usable row and read none of them again. Strict checks every row
    // against its BLAKE3 digest even for clean sources, in place of the MD5
    // of every recovery packet the standard path computes.
    let mut verified_rows = None;
    let mut unindexed_rows = 0;
    if let Some(verifier) = &accelerated
        && (strict || verification.needs_repair())
    {
        if repair && !dry_run && verification.needs_repair() {
            if strict {
                verifier.visit_verified_row_exponents(usize::MAX, |_| Ok(()))?;
            }
            let (rows, _) = verifier.select_repair_rows(&mut par2_set, &mut verification)?;
            verified_rows = Some(rows);
        } else {
            par2_set.recovery_slices.clear();
            let row_len = par2_set.slice_size as usize;
            verifier.visit_verified_row_exponents(usize::MAX, |exponent| {
                let data = par2_rs::RecoverySliceData::provided(row_len);
                par2_set
                    .recovery_slices
                    .insert(exponent, par2_rs::RecoverySlice { exponent, data });
                Ok(())
            })?;
            verification.recovery_blocks_available = par2_set.recovery_block_count();
            verification.refresh_repairability();
        }
        if matches!(
            verification.repairable,
            par2_rs::Repairability::Insufficient { .. }
        ) {
            unindexed_rows = add_rows_from_standard_scan(
                verifier,
                &resolved.par2_paths,
                &mut par2_set,
                &mut verification,
                repair && !dry_run,
            );
        }
        resolved.recovery_checked = true;
    }
    // Recovery volumes added to the set after its index was written hold
    // rows the index has no digest for; only their packet MD5 checks them.
    // When the indexed rows cannot cover the damage, the whole run takes the
    // standard checks, which can use those rows, as strict does from the
    // start.
    if unindexed_rows > 0
        && matches!(
            verification.repairable,
            par2_rs::Repairability::Insufficient { .. }
        )
    {
        if !quiet {
            safe_eprintln!(
                "rarpar: the BLAKE3 index has no digest for {unindexed_rows} recovery block(s) the damage needs; using standard PAR2 checks"
            );
        }
        accelerated = None;
        blake3_pin = None;
        verified_rows = None;
        displaced = None;
        par2_set = authenticated_set(&resolved.par2_paths)?;
        (verification, placement_plan) = verify_set(resolved, &par2_set, &options)?;
    } else if accelerated.is_none()
        && verification
            .files
            .iter()
            .any(|file| !matches!(file.status, par2_rs::FileStatus::Complete))
    {
        let complete: Vec<_> = verification
            .files
            .iter()
            .filter(|file| matches!(file.status, par2_rs::FileStatus::Complete))
            .map(|file| file.file_id)
            .collect();
        let was_checked = resolved.recovery_checked;
        resolved.recovery_checked = true;
        let expanded = expand_deferred_volumes(resolved, &mut par2_set, &complete)?;
        let mut verify_again = expanded;
        if !was_checked && !expanded {
            let checked = authenticated_set(&resolved.par2_paths)?;
            verify_again = !same_source_metadata(&par2_set, &checked);
            par2_set = checked;
            if !verify_again {
                verification.recovery_blocks_available = par2_set.recovery_block_count();
                verification.refresh_repairability();
            }
        }
        if verify_again {
            (verification, placement_plan) = verify_set(resolved, &par2_set, &options)?;
        }
    }
    if accelerated.is_none() {
        displaced = find_displaced_slices(repair, resolved, &par2_set, &mut verification)?;
    }
    info!(
        elapsed_ms = verify_started.elapsed().as_secs_f64() * 1_000.0,
        "initial PAR2 verification complete"
    );
    if !quiet {
        print_context(
            if repair { "repair" } else { "verify" },
            resolved,
            &par2_set,
        );
        if let Some(pin) = &blake3_pin {
            safe_println!("blake3 pin: {pin}");
        }
        print_verification_report(
            &verification,
            placement_plan.as_ref(),
            &par2_set,
            resolved.recovery_checked,
        );
    }

    // On the BLAKE3 path a damaged file with no damaged slices is one longer
    // than described: repair truncates it, so it is not refused.
    if (strict || flow == ParFlow::Repair)
        && accelerated.is_none()
        && !matches!(
            &verification.repairable,
            par2_rs::Repairability::ResourceLimited { .. }
                | par2_rs::Repairability::IncompleteMetadata { .. }
        )
        && let Some(file) = verification.files.iter().find(|file| {
            matches!(file.status, par2_rs::FileStatus::Damaged(0))
                && displaced
                    .as_ref()
                    .is_none_or(|found| !found.contains_file(&file.file_id))
        })
    {
        return Err(RarparError::Data(format!(
            "{} failed PAR2 file-description validation but has no damaged slices to repair",
            file.filename
        )));
    }
    if !repair {
        if let par2_rs::Repairability::IncompleteMetadata { file_ids } = &verification.repairable {
            return Err(par2_rs::Par2Error::InsufficientCriticalData {
                reason: format!("missing File Description packets for {file_ids:?}"),
            }
            .into());
        }
        // A file past the verifier's limits was never read: it has no missing
        // blocks on record, and it is not verified either.
        if let par2_rs::Repairability::ResourceLimited { reason } = &verification.repairable {
            return Err(RarparError::Resource(reason.clone()));
        }
        let success = !verification.needs_repair();
        return Ok(ParOutcome {
            set_id: resolved.set_id.clone(),
            success,
            message: format!(
                "verify completed in {:.2?}: missing blocks={}",
                started.elapsed(),
                verification.total_missing_blocks
            ),
            repaired: false,
            recovery_blocks_needed: None,
            blake3_pin: blake3_pin.clone(),
            damaged_paths: Vec::new(),
        });
    }

    // A file whose only damage was displacement needs its slices moved into
    // place, and no recovery data.
    let truncate_only = (accelerated.is_some() || displaced.is_some())
        && matches!(verification.repairable, par2_rs::Repairability::NotNeeded)
        && verification.needs_repair();
    match &verification.repairable {
        par2_rs::Repairability::NotNeeded if truncate_only => {}
        par2_rs::Repairability::NotNeeded => {
            return Ok(ParOutcome {
                set_id: resolved.set_id.clone(),
                success: true,
                message: format!("no repair needed; completed in {:.2?}", started.elapsed()),
                repaired: false,
                recovery_blocks_needed: None,
                blake3_pin: blake3_pin.clone(),
                damaged_paths: Vec::new(),
            });
        }
        par2_rs::Repairability::Insufficient {
            blocks_needed,
            blocks_available,
            deficit,
        } => {
            return Ok(ParOutcome {
                set_id: resolved.set_id.clone(),
                success: false,
                message: format!(
                    "repair not possible: need {blocks_needed} blocks, have {blocks_available} (deficit {deficit})"
                ),
                repaired: false,
                recovery_blocks_needed: Some(*deficit),
                blake3_pin: blake3_pin.clone(),
                damaged_paths: verification
                    .files
                    .iter()
                    .filter(|file| !matches!(file.status, par2_rs::FileStatus::Complete))
                    .map(|file| resolved.primary_dir.join(&file.filename))
                    .collect(),
            });
        }
        par2_rs::Repairability::IncompleteMetadata { file_ids } => {
            return Err(par2_rs::Par2Error::InsufficientCriticalData {
                reason: format!("missing File Description packets for {file_ids:?}"),
            }
            .into());
        }
        par2_rs::Repairability::ResourceLimited { reason } => {
            return Err(RarparError::Resource(reason.clone()));
        }
        par2_rs::Repairability::Repairable { .. } => {}
    }

    let plan_started = std::time::Instant::now();
    let repair_plan = if truncate_only {
        None
    } else if let Some(rows) = &mut verified_rows {
        // Authenticates a further row only if the selected ones are singular.
        Some(rows.plan_repair(&mut par2_set, &mut verification)?.0)
    } else {
        Some(par2_rs::plan_repair(&par2_set, &verification)?)
    };
    let (slices, rows) = repair_plan.as_ref().map_or((0, 0), |plan| {
        (plan.missing_slices.len(), plan.recovery_exponents.len())
    });
    info!(
        elapsed_ms = plan_started.elapsed().as_secs_f64() * 1_000.0,
        "PAR2 repair plan complete"
    );
    if dry_run {
        if let Some(plan) = &placement_plan
            && (!plan.swaps.is_empty() || !plan.renames.is_empty())
            && !quiet
        {
            safe_println!(
                "dry-run: would normalize file placement for {} file(s)",
                plan.swaps.len() + plan.renames.len()
            );
        }
        if let Some(found) = &displaced
            && !quiet
        {
            safe_println!(
                "dry-run: would move {} displaced slice(s) into place",
                found.slice_count()
            );
        }
        if !quiet {
            safe_println!("dry-run: would repair {slices} slice(s) using {rows} recovery block(s)");
        }
        return Ok(ParOutcome {
            set_id: resolved.set_id.clone(),
            success: true,
            message: format!(
                "dry-run: would repair {slices} slice(s) using {rows} recovery block(s) in {:.2?}",
                started.elapsed()
            ),
            repaired: false,
            recovery_blocks_needed: None,
            blake3_pin: blake3_pin.clone(),
            damaged_paths: Vec::new(),
        });
    }

    if let Some(plan) = &placement_plan
        && (!plan.swaps.is_empty() || !plan.renames.is_empty())
    {
        let moved = par2_rs::apply_placement_plan(&resolved.primary_dir, plan)?;
        if !quiet {
            safe_println!("normalized file placement before repair: moved {moved} file(s)");
        }
    }

    let execute_started = std::time::Instant::now();
    // A realigned file is written at its described length, so a source that
    // grew is trimmed by the realignment; it counts with those trimmed below.
    let mut trimmed = 0;
    if let Some(found) = &displaced {
        trimmed = found
            .file_ids()
            .filter(|file_id| {
                par2_set.file_description(file_id).is_some_and(|desc| {
                    std::fs::symlink_metadata(resolved.primary_dir.join(&desc.filename))
                        .is_ok_and(|metadata| metadata.len() > desc.length)
                })
            })
            .count();
        found.realign()?;
        if !quiet {
            safe_println!(
                "moved {} displaced slice(s) into place",
                found.slice_count()
            );
        }
    }
    if !quiet {
        safe_println!("repairing {slices} slice(s) using {rows} recovery block(s)");
    }

    // Every slice the repair rebuilds is checked in memory as it is written:
    // its BLAKE3 slice digest alone when the set carries the index, otherwise
    // CRC32 and MD5 against its IFSC entry. A slice that fails stops the
    // repair. When a rebuilt slice fails its BLAKE3 digest, the same plan
    // runs again with the standard check, and the result is verified without
    // the index: the first attempt wrote only into missing slices.
    let mut index_disagreed = false;
    if let Some(repair_plan) = &repair_plan {
        let standard_options = par2_rs::RepairOptions {
            rebuilt_check: par2_rs::RebuiltCheckMode::Standard,
            ..par2_rs::RepairOptions::default()
        };
        let indexed_options = accelerated.as_ref().map(|verifier| par2_rs::RepairOptions {
            rebuilt_check: par2_rs::RebuiltCheckMode::Blake3(verifier.index().clone()),
            ..par2_rs::RepairOptions::default()
        });
        let mut repair_access: Box<dyn par2_rs::FileAccess> =
            build_repair_access(resolved, &par2_set, placement_plan.as_ref());
        let mut run = |options: &par2_rs::RepairOptions| match &verified_rows {
            Some(rows) => par2_rs::execute_repair_with_options(
                repair_plan,
                &par2_set,
                &mut rows.access(&mut *repair_access),
                options,
            ),
            None => par2_rs::execute_repair_with_options(
                repair_plan,
                &par2_set,
                &mut *repair_access,
                options,
            ),
        };
        match run(indexed_options.as_ref().unwrap_or(&standard_options)) {
            Ok(()) => {}
            Err(par2_rs::Par2Error::RebuiltSliceCheckFailed {
                filename,
                slice,
                check: par2_rs::RebuiltSliceCheck::Blake3,
            }) => {
                if !quiet {
                    safe_eprintln!(
                        "rarpar: BLAKE3 check of rebuilt slice {slice} of {filename} failed; repeating the repair with standard PAR2 checks"
                    );
                }
                // The index rejected bytes the standard checks then accept:
                // like the other rejections, it and its pin are dropped.
                index_disagreed = true;
                blake3_pin = None;
                run(&standard_options)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    // Files whose damage was all rebuilt, and so checked as it was written,
    // need no read back: a displaced file was also moved, and with search
    // directories a slice may have been verified outside the primary
    // directory, so those are read as before.
    let rebuilt_checked: std::collections::HashSet<par2_rs::FileId> = match &repair_plan {
        Some(plan) if resolved.search_dirs.is_empty() => {
            rebuilt_checked_files(plan, &par2_set, &verification, displaced.as_ref())
        }
        _ => std::collections::HashSet::new(),
    };
    // Slice repair writes inside the described length only, so a source that
    // grew keeps its extra bytes until it is trimmed here. Without the trim
    // the check below reads it as still damaged.
    // With no slices to rebuild nothing has written the primary directory
    // yet, so a source found only in a search directory is copied into place
    // at its described length; the search copy is left as it is.
    if repair_plan.is_none() && !resolved.search_dirs.is_empty() {
        let copied = copy_described_prefix_into_place(resolved, &par2_set, &verification)?;
        if copied > 0 && !quiet {
            safe_println!("copied {copied} file(s) into place at their described length");
        }
    }
    let truncated =
        trimmed + truncate_to_described(&resolved.primary_dir, &par2_set, &verification)?;
    if truncated > 0 && !quiet {
        safe_println!("truncated {truncated} file(s) to their described length");
    }
    info!(
        elapsed_ms = execute_started.elapsed().as_secs_f64() * 1_000.0,
        "PAR2 repair execution complete"
    );

    let post_verify_started = std::time::Instant::now();
    // When the index rejects a repaired file, the verdict is taken again
    // from the standard checksums: an index whose full-file digest disagrees
    // with its own slice digests would otherwise fail a correct repair.
    let mut index_rejected: Option<(String, par2_rs::VerificationResult)> = None;
    let final_verification = match &accelerated {
        Some(verifier) if !index_disagreed => {
            if let Some(found) = &displaced {
                found.mark_unchecked(&mut verification);
            }
            let before_checks = verification.clone();
            for file in &mut verification.files {
                if matches!(file.status, par2_rs::FileStatus::Complete) {
                    continue;
                }
                // With search directories a file may have been verified
                // outside the primary directory, so its valid slices there
                // say nothing about the primary file: read all of it.
                // Strict reads every repaired file in full against its
                // full-file digest, as it reads it for its MD5 without the
                // index.
                let matches = if strict {
                    verifier.verify_file(&file.file_id, &resolved.primary_dir, &options)?
                } else if rebuilt_checked.contains(&file.file_id) {
                    verifier
                        .verify_rebuilt_file(file, &resolved.primary_dir)?
                        .matches
                } else if resolved.search_dirs.is_empty() {
                    verifier
                        .verify_repaired_file(file, &resolved.primary_dir, &options)?
                        .matches
                } else {
                    verifier.verify_file(&file.file_id, &resolved.primary_dir, &options)?
                };
                if !matches {
                    index_rejected = Some((file.filename.clone(), before_checks));
                    break;
                }
                file.status = par2_rs::FileStatus::Complete;
                file.valid_slices.fill(true);
                file.missing_slice_count = 0;
            }
            verification.total_missing_blocks = 0;
            verification.refresh_repairability();
            verification
        }
        _ => {
            let mut repaired: std::collections::HashSet<_> = repair_plan
                .iter()
                .flat_map(|plan| plan.missing_slices.iter().map(|(file_id, _)| *file_id))
                .collect();
            if let Some(found) = &displaced {
                repaired.extend(found.file_ids());
            }
            // Strict verification also checks each file's whole-file MD5,
            // which the per-slice MD5s cannot give, so it reads every
            // repaired file back. After the index disagreed with a rebuilt
            // slice, the slices it called valid are not trusted either, so
            // every repaired file is read back and checked.
            if !strict && !index_disagreed {
                repaired.retain(|file_id| !rebuilt_checked.contains(file_id));
                mark_rebuilt_complete(&mut verification, &rebuilt_checked, resolved, &par2_set)?;
            }
            verify_after_repair(resolved, &par2_set, &verification, &repaired, &options)?
        }
    };
    let (final_verification, blake3_pin) = match index_rejected {
        None => (final_verification, blake3_pin),
        Some((filename, before_checks)) => {
            if !quiet {
                safe_eprintln!(
                    "rarpar: BLAKE3 check of repaired file {filename} failed; verifying the repair with standard PAR2 checks"
                );
            }
            // Every file that was not complete before the repair is read
            // back in full; the index and its pin are dropped.
            let repaired: std::collections::HashSet<_> = before_checks
                .files
                .iter()
                .filter(|file| !matches!(file.status, par2_rs::FileStatus::Complete))
                .map(|file| file.file_id)
                .collect();
            let checked =
                verify_after_repair(resolved, &par2_set, &before_checks, &repaired, &options)?;
            (checked, None)
        }
    };
    info!(
        elapsed_ms = post_verify_started.elapsed().as_secs_f64() * 1_000.0,
        "post-repair PAR2 verification complete"
    );
    if !quiet {
        print_verification_report(&final_verification, None, &par2_set, true);
    }
    let success = !final_verification.needs_repair();
    Ok(ParOutcome {
        set_id: resolved.set_id.clone(),
        success,
        message: format!(
            "repair completed in {:.2?}: missing blocks={}",
            started.elapsed(),
            final_verification.total_missing_blocks
        ),
        repaired: success,
        recovery_blocks_needed: None,
        blake3_pin,
        damaged_paths: Vec::new(),
    })
}

fn resolve_input(cli: &Cli, args: &ParArgs) -> Result<ResolvedPar2Input, RarparError> {
    if !args.input.exists() {
        return Err(RarparError::MissingInput(args.input.clone()));
    }

    let (mut par2_paths, mut seed) = if args.input.is_dir() {
        (collect_par2_paths_from_dir(&args.input)?, None)
    } else {
        let (paths, seed) = discover_matching_par2_paths(&args.input, false)?;
        (paths, Some(seed))
    };
    let mut deferred_par2 = take_deferred_paths(&mut seed);
    // Strict flows load the deferred siblings before verifying; load them in
    // the discovery scan rather than scanning the whole set again. The scan
    // reads metadata only: strict checks the recovery packets later, by
    // their BLAKE3 digests when the set has a valid index and by their MD5
    // otherwise.
    let (scanned, blake3_index) = if cli.strict {
        scan_discovered_set_with_deferred(&mut par2_paths, seed, false, &mut deferred_par2)
    } else {
        scan_discovered_set_noting_index(&par2_paths, seed, false)
    };
    let set_id = scanned.as_ref().map_or_else(
        || format!("par2:{}", args.input.display()),
        |set| set.recovery_set_id.to_string(),
    );

    let primary_dir = cli.working_dir.clone().unwrap_or_else(|| {
        if args.input.is_dir() {
            args.input.clone()
        } else {
            args.input
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        }
    });
    let mut search_dirs = cli.search_dir.clone();
    search_dirs.extend(args.search_dirs.clone());
    search_dirs.sort();
    search_dirs.dedup();

    Ok(ResolvedPar2Input {
        recovery_checked: false,
        set_id,
        par2_paths,
        primary_dir,
        search_dirs,
        placement: cli.par_placement,
        scanned,
        deferred_par2,
        blake3_index,
    })
}

/// `par verify --name` reads one protected file from standard input; every
/// other input is a path. Repair rewrites files in place, so it never reads a
/// stream.
fn refuse_standard_input(repair: bool, args: &ParArgs) -> Result<(), RarparError> {
    let dash = is_stdio(&args.input) || args.search_dirs.iter().any(|dir| is_stdio(dir));
    if repair && (dash || args.name.is_some()) {
        return Err(RarparError::Usage(
            "par repair works on files on disk and does not read standard input; save the stream to a file and repair that".into(),
        ));
    }
    if is_stdio(&args.input) {
        return Err(RarparError::Usage(
            "the PAR2 set must be a path; to verify a protected file from standard input, give the set and --name NAME".into(),
        ));
    }
    if dash {
        return Err(RarparError::Usage(
            "a search directory cannot be `-`; to verify a protected file from standard input, give --name NAME".into(),
        ));
    }
    Ok(())
}

/// Bytes held to verify a stream one slice at a time, checked before any is
/// allocated. The Main packet's slice size is untrusted, so a slice must fit
/// the `--par3-memory-mib` budget (the only memory flag `par verify` honours)
/// and the file must have no more slices than par2-rs addresses per file;
/// either failure is an unusable set (exit 1), not an abort.
fn stream_slice_bytes(
    slice_size: u64,
    length: u64,
    budget_mib: usize,
) -> Result<usize, RarparError> {
    const MAX_SLICES_PER_FILE: u64 = 32_768;
    let budget = (budget_mib as u64).saturating_mul(1 << 20);
    if slice_size == 0 || !slice_size.is_multiple_of(4) {
        return Err(RarparError::Data(format!(
            "the PAR2 set declares {slice_size}-byte slices; PAR2 slices are a non-zero multiple of 4 bytes"
        )));
    }
    if slice_size > budget {
        return Err(RarparError::Data(format!(
            "the PAR2 set declares {slice_size}-byte slices; verifying a stream holds one slice, more than --par3-memory-mib allows ({budget_mib} MiB)"
        )));
    }
    if length.div_ceil(slice_size) > MAX_SLICES_PER_FILE {
        return Err(RarparError::Data(format!(
            "the PAR2 set gives the file {} slices of {slice_size} bytes; a PAR2 file has at most {MAX_SLICES_PER_FILE}",
            length.div_ceil(slice_size)
        )));
    }
    usize::try_from(slice_size)
        .map_err(|_| RarparError::Data(format!("{slice_size}-byte slices are too large")))
}

/// The budget of the session a stream is verified with. The slice buffer is charged
/// against `--par3-memory-mib` first ([`stream_slice_bytes`]); the session
/// may hold boundary bytes only in what that leaves, so the two together
/// stay within the limit. Whole slices take nothing from its budget.
fn stream_budget(budget_mib: usize, slice: usize) -> par2_rs::VerificationMemoryBudget {
    let limit = budget_mib.saturating_mul(1 << 20);
    par2_rs::VerificationMemoryBudget::new(limit.saturating_sub(slice))
}

#[cfg(test)]
fn stream_session(budget_mib: usize, slice: usize) -> par2_rs::VerificationSession {
    par2_rs::VerificationSession::with_memory_budget(stream_budget(budget_mib, slice))
}

/// Hands the session `data`, the stream's bytes of the file from `offset`,
/// read into a buffer of one `slice`. A whole slice, or the file's shorter
/// last one, is checked at once. Bytes that end inside a slice mean the
/// stream ended there: that slice stays unverified, and the session is not
/// given its bytes to hold for a rest that will not arrive.
fn feed_slice(
    session: &mut par2_rs::VerificationSession,
    file_id: &par2_rs::FileId,
    offset: u64,
    expected: u64,
    data: &[u8],
    slice: usize,
) -> Result<(), RarparError> {
    if data.len() < slice && offset.saturating_add(data.len() as u64) < expected {
        return Ok(());
    }
    match session.feed_range(file_id, offset, data).disposition() {
        par2_rs::FeedDisposition::Verified | par2_rs::FeedDisposition::Duplicate => Ok(()),
        other => Err(RarparError::Data(format!(
            "the verifier did not settle the slice at offset {offset}: {other:?}"
        ))),
    }
}

fn recover_missing_descriptions(
    resolved: &mut ResolvedPar2Input,
    set: &mut par2_rs::Par2FileSet,
) -> Result<(), RarparError> {
    if !resolved.recovery_checked
        && set
            .recovery_file_ids
            .iter()
            .any(|id| set.file_description(id).is_none())
    {
        *set = authenticated_set(&resolved.par2_paths)?;
        resolved.recovery_checked = true;
    }
    Ok(())
}

/// Verifies the protected file `name` from standard input in one forward
/// pass: each slice is checked as soon as its bytes have arrived, and only
/// one slice is held at a time.
fn verify_stream(cli: &Cli, args: &ParArgs, name: &str) -> Result<u8, RarparError> {
    let input = input_or_stdin(None).map_err(|_| {
        RarparError::Usage(
            "--name reads the protected file from standard input, which is a terminal".into(),
        )
    })?;
    let mut resolved = resolve_input(cli, args)?;
    let mut set = match resolved.scanned.take() {
        Some(set) => set,
        None => scan_paths(&resolved.par2_paths, resolved.recovery_checked)
            .or_else(|_| authenticated_set(&resolved.par2_paths))?,
    };
    // The stream cannot be reread if deferred metadata changes its checksums.
    // Load all volumes before choosing its file and counting recovery blocks.
    expand_deferred_volumes(&mut resolved, &mut set, &[])?;
    recover_missing_descriptions(&mut resolved, &mut set)?;
    // Names that differ only in `\` and `/` read as one file name, and a
    // malformed set can repeat a name, so every file answering to NAME counts.
    let mut matches: Vec<par2_rs::FileId> = set
        .recovery_file_ids
        .iter()
        .copied()
        .filter(|id| {
            set.file_description(id)
                .is_some_and(|desc| desc.filename == name || desc.par2_name == name)
        })
        .collect();
    matches.sort_unstable();
    matches.dedup();
    let file_id = match matches.as_slice() {
        [file_id] => *file_id,
        [] => {
            let mut names: Vec<&str> = set
                .recovery_file_ids
                .iter()
                .filter_map(|id| set.file_description(id))
                .map(|desc| desc.par2_name.as_str())
                .collect();
            names.sort_unstable();
            return Err(RarparError::Usage(format!(
                "the PAR2 set protects no file named {name:?}; it protects: {}",
                names.join(", ")
            )));
        }
        several => {
            let mut names: Vec<String> = several
                .iter()
                .filter_map(|id| set.file_description(id))
                .map(|desc| format!("{:?}", desc.par2_name))
                .collect();
            names.sort_unstable();
            return Err(RarparError::Usage(format!(
                "{} files in the PAR2 set are named {name:?} (PAR2 names {}); --name cannot tell them apart",
                several.len(),
                names.join(", ")
            )));
        }
    };
    let expected = set.file_description(&file_id).map_or(0, |desc| desc.length);
    let slice_size = set.slice_size;
    let slice = stream_slice_bytes(slice_size, expected, cli.par3_memory_mib())?;

    let mut verifier = embedded_verifier(
        &mut resolved,
        &mut set,
        args.experimental_blake3,
        cli.quiet || cli.json,
    )?;
    // As on disk: strict checks every recovery packet, so an index without a
    // digest for one leaves the stream to the standard checks.
    if cli.strict
        && let Some(exponent) = verifier
            .as_ref()
            .and_then(|verifier| verifier.uncovered_recovery_exponents().first())
    {
        if !cli.quiet && !cli.json {
            safe_eprintln!(
                "rarpar: the BLAKE3 index has no digest for recovery block {exponent}; using standard PAR2 checks"
            );
        }
        verifier = None;
    }
    // Strict checks the file against every digest the index holds for it:
    // each slice, the full-file digest and the 16 KiB digest. As on disk, an
    // index whose full-file digest contradicts its slice digests is dropped
    // before any byte is read, and the stream takes the standard checks.
    if cli.strict
        && verifier.as_ref().is_some_and(|verifier| {
            verifier
                .index()
                .file_check(&file_id)
                .is_some_and(|check| !check.full_digest_consistent())
        })
    {
        if !cli.quiet && !cli.json {
            safe_eprintln!(
                "rarpar: the BLAKE3 index's full-file digest of {name} contradicts its slice digests; using standard PAR2 checks"
            );
        }
        verifier = None;
    }
    let mut file_check = if cli.strict {
        verifier
            .as_ref()
            .and_then(|verifier| verifier.index().file_check(&file_id))
    } else {
        None
    };
    let digests = verifier.as_ref().and_then(|v| v.file_digests(&file_id));
    let indexed = digests.is_some();
    let mut blake3_damaged = Vec::new();
    // The session verifies against the set already loaded above rather than
    // a second scan of every volume.
    let mut session = par2_rs::VerificationSession::with_par2_set(
        set,
        par2_rs::VerificationSessionOptions::new()
            .with_memory_budget(stream_budget(cli.par3_memory_mib(), slice)),
    );
    let set = std::sync::Arc::clone(
        session
            .par2_set()
            .expect("a session built over a set holds that set"),
    );

    // A set may describe the file without slice checksums (no IFSC packet,
    // as in a truncated set). The disk verifier then checks the file by its
    // length and whole-file MD5, and so does the stream.
    let by_md5 = set
        .file_checksums(&file_id)
        .is_none_or(|sums| sums.len() as u64 != expected.div_ceil(slice_size.max(1)));
    // Strict with the index computes no MD5: the index's full-file and 16 KiB
    // digests take the place of the description's.
    let mut whole_file = if file_check.is_some() {
        None
    } else {
        (by_md5 || cli.strict).then(par2_rs::FileHashState::new)
    };
    // Strict also hashes the first 16 KiB with MD5 when it has the index: an
    // index whose 16 KiB digest contradicts slices that match shows only once
    // the bytes are read, and the description's digest then decides, as the
    // disk verifier's fallback does.
    let mut prefix_hash = cli.strict.then(par2_rs::FileHashState::new);

    // A slice the index rejects is checked against its standard MD5 and
    // CRC32 while it is still in the buffer: when those accept it, the index
    // is what is wrong, as the disk verifier concludes.
    let standard_accepts = |index: usize, bytes: &[u8]| {
        !by_md5
            && set
                .file_checksums(&file_id)
                .and_then(|sums| sums.get(index))
                .is_some_and(|sum| {
                    par2_rs::verify::check_slices(&[bytes], std::slice::from_ref(sum), slice_size)
                        [0]
                })
    };
    let mut index_overruled = Vec::new();

    let mut source = Input::open(&input)?.into_reader();
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(slice).map_err(|_| {
        RarparError::Resource(format!(
            "cannot allocate one {slice_size}-byte slice to verify the stream"
        ))
    })?;
    buffer.resize(slice, 0);
    let (mut received, mut trailing) = (0u64, 0u64);
    loop {
        // Fill one slice, so every feed is a whole slice the session checks
        // at once instead of buffering.
        let mut filled = 0;
        while filled < buffer.len() {
            match source.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        if filled == 0 {
            break;
        }
        let within = expected.saturating_sub(received).min(filled as u64) as usize;
        trailing += (filled - within) as u64;
        if within > 0 {
            if let Some(prefix) = &mut prefix_hash {
                prefix.update(&buffer[..within.min(16384u64.saturating_sub(received) as usize)]);
            }
            if let Some(hash) = &mut whole_file {
                hash.update(&buffer[..within]);
            }
            let index = (received / slice_size.max(1)) as usize;
            let whole = within as u64 == (expected - received).min(slice_size);
            if let Some(check) = &mut file_check {
                // Each feed is one slice, so a completed slice is this one.
                if check.update(&buffer[..within]) > 0
                    && check.slice_verdicts().last() == Some(&false)
                    && standard_accepts(index, &buffer[..within])
                {
                    index_overruled.push(index);
                }
            } else if let (Some(verifier), Some(_)) = (&verifier, digests) {
                if whole && !verifier.slice_matches(&file_id, index, &buffer[..within]) {
                    if standard_accepts(index, &buffer[..within]) {
                        index_overruled.push(index);
                    } else {
                        blake3_damaged.push(index);
                    }
                }
            } else if !by_md5 {
                feed_slice(
                    &mut session,
                    &file_id,
                    received,
                    expected,
                    &buffer[..within],
                    buffer.len(),
                )?;
            }
            received += within as u64;
        }
        if filled < buffer.len() {
            break;
        }
    }

    // The slices a repair would rebuild: the damaged and missing ones, or,
    // with no slice checksums to narrow a mismatch, all of them.
    let desc = set
        .file_description(&file_id)
        .expect("selected description");
    let mut full_matches = whole_file.is_none_or(|hash| hash.finalize() == desc.hash_full);
    let mut prefix_matches = prefix_hash.is_none_or(|hash| hash.finalize() == desc.hash_16k);
    if let Some(check) = file_check {
        let verdict = check.finish();
        // Slices the stream delivered whole; one it ended inside counts as
        // missing, as below.
        let fed = if received == expected {
            verdict.valid_slices.len()
        } else {
            (received / slice_size) as usize
        };
        blake3_damaged.extend(
            verdict.valid_slices[..fed]
                .iter()
                .enumerate()
                .filter(|(index, valid)| !**valid && !index_overruled.contains(index))
                .map(|(index, _)| index),
        );
        full_matches = verdict.full_matches;
        // Slices that hold the first 16 KiB all match, yet the index's
        // 16 KiB digest does not: the index contradicts itself there, and
        // the description's MD5 decides.
        let prefix_slices = (16384u64.min(expected)).div_ceil(slice_size.max(1)) as usize;
        let prefix_intact = verdict.valid_slices[..prefix_slices.min(verdict.valid_slices.len())]
            .iter()
            .enumerate()
            .all(|(index, valid)| *valid || index_overruled.contains(&index));
        if !verdict.prefix_matches && prefix_intact && prefix_matches {
            if !cli.quiet && !cli.json {
                safe_eprintln!(
                    "rarpar: the BLAKE3 index's first-16-KiB digest of {name} contradicts its slice digests; using the standard PAR2 digest"
                );
            }
        } else {
            prefix_matches = verdict.prefix_matches;
        }
    }
    if let Some(first) = index_overruled.first()
        && !cli.quiet
        && !cli.json
    {
        safe_eprintln!(
            "rarpar: the BLAKE3 index rejects slice {first} of {name}, which matches its standard MD5 and CRC32 ({} such slice(s)); they count as intact",
            index_overruled.len()
        );
    }
    let (slices, damaged, missing, verified, needed) = if let Some(digests) = digests {
        let missing = if received == expected {
            0
        } else {
            digests.len() - (received / slice_size) as usize
        };
        let needed = blake3_damaged.len() + missing;
        (digests.len(), blake3_damaged, missing, needed == 0, needed)
    } else if by_md5 {
        let matched = received == expected && full_matches;
        let slices = set.slice_count_for_file(expected) as usize;
        let needed = if matched { 0 } else { slices };
        (slices, Vec::new(), 0, matched, needed)
    } else {
        let verification = session
            .verification_result()
            .ok_or_else(|| RarparError::Data("the PAR2 set has no usable metadata".into()))?;
        let file = verification
            .files
            .iter()
            .find(|file| file.file_id == file_id)
            .ok_or_else(|| RarparError::Data(format!("the set has no slices for {name}")))?;
        // Slices the stream delivered whole; one it ended inside counts
        // as missing.
        let fed_slices = if received >= expected {
            file.valid_slices.len()
        } else {
            (received / slice_size.max(1)) as usize
        };
        let damaged: Vec<usize> = file
            .valid_slices
            .iter()
            .enumerate()
            .take(fed_slices)
            .filter(|(_, valid)| !**valid)
            .map(|(index, _)| index)
            .collect();
        let missing = file.valid_slices.len().saturating_sub(fed_slices);
        let bad = damaged.len() + missing;
        (file.valid_slices.len(), damaged, missing, bad == 0, bad)
    };
    let strict_match = full_matches && prefix_matches;
    let success = verified && trailing == 0 && strict_match;
    // Strict counts every recovery block: by its BLAKE3 digest with the
    // index, by its packet MD5 without it.
    let available = if let Some(verifier) = &verifier {
        if success && !cli.strict {
            None
        } else {
            let mut found = std::collections::HashSet::new();
            verifier.visit_verified_row_exponents(usize::MAX, |exponent| {
                found.insert(exponent);
                Ok(())
            })?;
            // As on disk: when the index open recovered too few rows, the
            // rows the standard scan finds count too, each checked against
            // its BLAKE3 digest.
            // Without strict, rows the index has no digest for count by
            // their packet MD5, as the standard checks count them.
            let mut added = 0;
            if found.len() < needed {
                let unindexed = rows_from_standard_scan(
                    verifier,
                    &resolved.par2_paths,
                    &set,
                    |exponent| found.contains(&exponent),
                    |_, _| {
                        added += 1;
                        true
                    },
                );
                if !cli.strict {
                    added += unindexed;
                }
            }
            Some(found.len() + added)
        }
    } else if !success || cli.strict {
        let checked = authenticated_set(&resolved.par2_paths)?;
        if !same_source_metadata(&set, &checked) {
            return Err(RarparError::Data(
                "PAR2 source metadata changed during stream verification".into(),
            ));
        }
        Some(checked.recovery_block_count() as usize)
    } else {
        None
    };
    let available_text = available.map_or_else(|| "unchecked".into(), |n| n.to_string());
    let message = if verified && !strict_match && indexed {
        format!("{name}: BLAKE3 index full-file or 16 KiB digest mismatch")
    } else if verified && !strict_match {
        format!("{name}: file description MD5 mismatch")
    } else if success && by_md5 {
        format!(
            "{name}: verified from standard input by its whole-file MD5 (the set has no slice checksums)"
        )
    } else if success {
        format!("{name}: all {slices} slice(s) verified from standard input")
    } else if by_md5 && verified {
        format!("{name}: matches its whole-file MD5 but runs {trailing} byte(s) past its length")
    } else if by_md5 {
        format!(
            "{name}: does not match its whole-file MD5 ({received} of {expected} bytes, {trailing} byte(s) past its length); with no slice checksums in the set, all {slices} slice(s) count as damaged; {available_text} recovery block(s) available"
        )
    } else {
        format!(
            "{name}: {} damaged slice(s), {missing} missing, {trailing} byte(s) past its length; {available_text} recovery block(s) available",
            damaged.len()
        )
    };
    if cli.json {
        let report = serde_json::json!({"schema_version":1,"command":"verify","success":success,
            "repaired":false,"recovery_blocks_needed":serde_json::Value::Null,"message":message,
            "stream":{"name":name,"bytes":received + trailing,"expected_bytes":expected,
                "slice_size":slice_size,"slices":slices,"slice_checksums":!by_md5,
                "damaged_slices":damaged,"missing_slices":missing,"trailing_bytes":trailing,
                "recovery_blocks_available":available,
                "repairable":(needed == 0 || available.is_some_and(|n| needed <= n)) && trailing == 0}});
        println!("{}", serde_json::to_string(&report)?);
    } else if !cli.quiet {
        safe_println!("rarpar par verify (standard input as {name})");
        if by_md5 {
            safe_println!(
                "  {} of {expected} bytes, checked by the whole-file MD5",
                received + trailing
            );
        } else {
            safe_println!(
                "  {} of {expected} bytes, {slices} slice(s) of {slice_size} bytes",
                received + trailing
            );
        }
        if !damaged.is_empty() {
            let list: Vec<String> = damaged.iter().map(usize::to_string).collect();
            safe_println!("  damaged slices: {}", list.join(", "));
        }
        safe_println!("{message}");
    }
    Ok(if success {
        EXIT_SUCCESS
    } else {
        EXIT_DATA_FAILURE
    })
}

fn validate_directory_path(path: &Path, label: &str) -> Result<(), RarparError> {
    if path.exists() && !path.is_dir() {
        return Err(RarparError::Usage(format!(
            "{label} is not a directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn collect_par2_paths_from_dir(dir: &Path) -> Result<Vec<PathBuf>, RarparError> {
    let mut par2_paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() && is_ext(&entry.path(), "par2") {
            par2_paths.push(entry.path());
        }
    }
    par2_paths.sort();
    if par2_paths.is_empty() {
        return Err(RarparError::Data(format!(
            "no .par2 files found in {}",
            dir.display()
        )));
    }
    Ok(par2_paths)
}

/// The parse of the named `.par2` that volume discovery makes, with that
/// file's spelling in the discovered path list (`None` when the list does not
/// hold it).
type SeedParse = (
    Option<PathBuf>,
    par2_rs::par2_set::Par2FileSetScanner,
    Vec<PathBuf>,
);

fn take_deferred_paths(seed: &mut Option<SeedParse>) -> Vec<PathBuf> {
    seed.as_mut()
        .map(|seed| std::mem::take(&mut seed.2))
        .unwrap_or_default()
}

/// The discovered paths, and the seed parse when discovery made one, so the
/// caller can build the full set without parsing the seed file again.
type DiscoveredPar2Paths = (Vec<PathBuf>, Option<SeedParse>);

fn discover_compat_par2_paths(
    input: &Path,
    wildcard: Option<&Path>,
) -> Result<DiscoveredPar2Paths, RarparError> {
    let Some(wildcard) = wildcard else {
        let (paths, seed) = discover_matching_par2_paths(input, false)?;
        return Ok((paths, Some(seed)));
    };
    let parent = wildcard
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pattern = wildcard
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    let mut par2_paths = std::fs::read_dir(parent)?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            (entry.file_type().ok()?.is_file()
                && is_ext(&path, "par2")
                && wildcard_match(&pattern, &entry.file_name().to_string_lossy()))
            .then_some(path)
        })
        .collect::<Vec<_>>();
    par2_paths.sort();
    if par2_paths.is_empty() {
        let (paths, seed) = discover_matching_par2_paths(input, false)?;
        return Ok((paths, Some(seed)));
    }
    Ok((par2_paths, None))
}

/// Finish discovery's unfinished seed scan with the other volumes. One
/// builder and budget see every packet; the named input is never rescanned.
#[cfg(test)]
fn scan_discovered_set(
    paths: &[PathBuf],
    seed: Option<SeedParse>,
    authenticate: bool,
) -> Option<par2_rs::Par2FileSet> {
    scan_discovered_set_noting_index(paths, seed, authenticate).0
}

/// The discovered set, and what its scan met of the BLAKE3
/// index packet of the set.
fn scan_discovered_set_noting_index(
    paths: &[PathBuf],
    seed: Option<SeedParse>,
    authenticate: bool,
) -> (Option<par2_rs::Par2FileSet>, Option<bool>) {
    if let Some((Some(seed_path), mut scan, _)) = seed {
        for path in paths.iter().filter(|path| **path != seed_path) {
            if scan.scan_path(path).is_err() {
                return (None, None);
            }
        }
        let index = saw_blake3_index(&scan);
        return match scan.finish() {
            Ok(set) => (Some(set), index),
            Err(_) => (None, None),
        };
    }
    match scan_paths_noting_index(paths, authenticate) {
        Ok((set, index)) => (Some(set), index),
        Err(_) => (None, None),
    }
}

/// [`scan_discovered_set_noting_index`] for a flow that loads every deferred
/// sibling before verifying (`--strict`): the siblings that carry this set's
/// header join the same scan and `paths`, and leave `deferred`, so
/// [`expand_deferred_volumes`] finds nothing left to add and no volume is
/// hashed twice. A sibling is judged exactly as that function judges it
/// against the volumes scanned so far. When a sibling cannot be checked,
/// `deferred` is left whole for that function to report.
fn scan_discovered_set_with_deferred(
    paths: &mut Vec<PathBuf>,
    seed: Option<SeedParse>,
    authenticate: bool,
    deferred: &mut Vec<PathBuf>,
) -> (Option<par2_rs::Par2FileSet>, Option<bool>) {
    let (seed_path, mut scan) = match seed {
        Some((Some(seed_path), scan, _)) => (seed_path, scan),
        seed => return scan_discovered_set_noting_index(paths, seed, authenticate),
    };
    for path in paths.iter().filter(|path| **path != seed_path) {
        if scan.scan_path(path).is_err() {
            return (None, None);
        }
    }
    if let Some(set_id) = scan.recovery_set_id() {
        let described: Vec<(String, u64)> = scan
            .file_descriptions()
            .map(|desc| (desc.filename.clone(), desc.length))
            .collect();
        let protected = described
            .iter()
            .map(|(name, length)| (name.as_str(), *length))
            .collect();
        let found: Result<Vec<PathBuf>, RarparError> = deferred
            .iter()
            .filter_map(|path| {
                match is_protected_non_volume(path, &protected)
                    .and_then(|skip| Ok(!skip && has_recovery_set_header(path, set_id)?))
                {
                    Ok(true) => Some(Ok(path.clone())),
                    Ok(false) => None,
                    Err(error) => Some(Err(error)),
                }
            })
            .collect();
        if let Ok(found) = found {
            deferred.clear();
            for path in &found {
                if scan.scan_path(path).is_err() {
                    return (None, None);
                }
            }
            paths.extend(found);
            paths.sort();
            paths.dedup();
        }
    }
    let index = saw_blake3_index(&scan);
    match scan.finish() {
        Ok(set) => (Some(set), index),
        Err(_) => (None, None),
    }
}

/// The standard scan already validates unknown packets' MD5; this only asks
/// whether it met this set's BLAKE3 index: `Some(true)` for a
/// valid copy, `Some(false)` for damaged copies only.
fn saw_blake3_index(scan: &par2_rs::par2_set::Par2FileSetScanner) -> Option<bool> {
    scan.recovery_set_id()
        .and_then(|id| scan.saw_packet_type(id, par2_rs::Blake3Verifier::PACKET_TYPE))
}

/// [`scan_paths`], also reporting what the scanned volumes held of the
/// BLAKE3 index packet of the set.
pub(crate) fn scan_paths_noting_index(
    paths: &[PathBuf],
    authenticate: bool,
) -> par2_rs::Result<(par2_rs::Par2FileSet, Option<bool>)> {
    let mut scan = scanner(authenticate);
    for path in paths {
        scan.scan_path(path)?;
    }
    let index = saw_blake3_index(&scan);
    Ok((scan.finish()?, index))
}

#[cfg(test)]
thread_local! {
    /// Scans on this thread that check recovery packets by their MD5.
    static AUTHENTICATED_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Count a scan that checks recovery packets by their MD5; tests use it to
/// see which flows read the recovery payloads that way.
fn note_authenticated_scan() {
    #[cfg(test)]
    AUTHENTICATED_SCANS.with(|scans| scans.set(scans.get() + 1));
}

/// The full set, every packet checked by its MD5.
fn authenticated_set(paths: &[PathBuf]) -> par2_rs::Result<par2_rs::Par2FileSet> {
    note_authenticated_scan();
    par2_rs::Par2FileSet::from_paths(paths)
}

fn scanner(authenticate: bool) -> par2_rs::par2_set::Par2FileSetScanner {
    use par2_rs::par2_set::Par2FileSetScanner;
    if authenticate {
        note_authenticated_scan();
        Par2FileSetScanner::new(Default::default())
    } else {
        Par2FileSetScanner::metadata_only(Default::default())
    }
}

pub(crate) fn scan_paths(
    paths: &[PathBuf],
    authenticate: bool,
) -> par2_rs::Result<par2_rs::Par2FileSet> {
    scan_paths_noting_index(paths, authenticate).map(|(set, _)| set)
}

fn discover_matching_par2_paths(
    input: &Path,
    authenticate: bool,
) -> Result<(Vec<PathBuf>, SeedParse), RarparError> {
    let mut seed_scan = scanner(authenticate);
    seed_scan.scan_path(input)?;
    if !authenticate && seed_scan.recovery_set_id().is_none() {
        // A damaged recovery header can cover a valid metadata packet.
        seed_scan = scanner(true);
        seed_scan.scan_path(input)?;
    }
    let set_id = seed_scan
        .recovery_set_id()
        .ok_or(par2_rs::Par2Error::NoMainPacket)?;
    // Only metadata is needed to discover siblings. Do not finalize the
    // builder here: it may hold IFSCs described by another volume.
    let protected = seed_scan
        .file_descriptions()
        .map(|desc| (desc.filename.as_str(), desc.length))
        .collect();
    let parent = input
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (mut par2_paths, deferred) =
        identify_set_volume_paths(parent, set_id, protected, Some(input))?;
    if par2_paths.is_empty() {
        par2_paths.push(input.to_path_buf());
    }
    par2_paths.sort();
    par2_paths.dedup();
    // Discovery lists the input under the directory it scanned, which need
    // not be the caller's spelling (`./set.par2` for `set.par2`).
    let listed = input.file_name().map(|name| parent.join(name));
    let seed_path = [listed.as_deref(), Some(input)]
        .into_iter()
        .flatten()
        .find(|candidate| par2_paths.iter().any(|path| path == candidate))
        .map(Path::to_path_buf);
    Ok((par2_paths, (seed_path, seed_scan, deferred)))
}

/// [`par2_rs::identify_par2_files`] without opening the files the seed set
/// protects at lengths no PAR2 volume can have, as
/// [`par2_rs::identify_par2_files_for_set`] does. Any other sibling may be a
/// renamed volume and has its first header read: a file at a protected name
/// and its recorded length is skipped unread only when that length is under
/// a packet header or not a multiple of 4, which spares an open and a read
/// per such data file before verification reads it in full.
#[cfg(test)]
fn identify_set_volumes(
    dir: &Path,
    seed: &par2_rs::Par2FileSet,
) -> Result<Vec<PathBuf>, RarparError> {
    let protected = seed
        .files
        .values()
        .map(|description| (description.filename.as_str(), description.length))
        .collect();
    identify_set_volume_paths(dir, seed.recovery_set_id, protected, None).map(|(paths, _)| paths)
}

fn is_protected_non_volume(
    path: &Path,
    protected: &std::collections::HashMap<&str, u64>,
) -> Result<bool, RarparError> {
    let Some(&length) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| protected.get(name))
    else {
        return Ok(false);
    };
    if length >= 64 && length.is_multiple_of(4) {
        return Ok(false);
    }
    Ok(std::fs::metadata(path)?.len() == length)
}

fn identify_set_volume_paths(
    dir: &Path,
    set_id: par2_rs::RecoverySetId,
    protected: std::collections::HashMap<&str, u64>,
    scanned_input: Option<&Path>,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), RarparError> {
    let mut matches = Vec::new();
    let mut deferred = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with(".swap.")
            || name.starts_with(".chunk.")
            || name.starts_with(".weaver-par2-repair")
            || name.contains(".weaver-par2-backup.")
        {
            continue;
        }
        let path = entry.path();
        if scanned_input.is_some_and(|input| input.file_name() == path.file_name()) {
            matches.push(path);
            continue;
        }
        // The entry's type does not follow links; a link still counts when it
        // names a regular file, as `Path::is_file` decides.
        let kind = entry.file_type()?;
        if !(kind.is_file() || (kind.is_symlink() && path.is_file())) {
            continue;
        }
        // The fast pass uses turbo's name.*.par2 shape. Other siblings,
        // including data at its expected name and length, are deferred until
        // verification establishes whether their bytes could be needed.
        if let Some(input) = scanned_input {
            let expected_data = protected
                .get(name)
                .is_some_and(|&length| std::fs::metadata(&path).is_ok_and(|m| m.len() == length));
            if expected_data || !recovery_volume_name_matches(input, name) {
                deferred.push(path);
                continue;
            }
        }
        // Every PAR2 packet is at least a header long and a multiple of 4
        // bytes, so a whole volume is too: a protected file at a length no
        // volume can have is skipped unread, and any other is sniffed, since
        // an obfuscated volume can sit at a missing file's name and length.
        if is_protected_non_volume(&path, &protected)? {
            continue;
        }
        if has_recovery_set_header(&path, set_id)? {
            matches.push(path);
        }
    }
    Ok((matches, deferred))
}

fn has_recovery_set_header(
    path: &Path,
    set_id: par2_rs::RecoverySetId,
) -> Result<bool, RarparError> {
    let mut header = [0u8; 64];
    if std::fs::metadata(path)?.len() < header.len() as u64 {
        return Ok(false);
    }
    match std::fs::File::open(path)?.read_exact(&mut header) {
        Ok(()) => Ok(par2_rs::PacketHeader::parse(&header, 0)
            .is_ok_and(|header| header.recovery_set_id == set_id)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Match name.*.par2, also when the named input is itself name.volN+M.par2.
fn recovery_volume_name_matches(input: &Path, name: &str) -> bool {
    let Some(stem) = input.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    let base = stem
        .rsplit_once(".vol")
        .filter(|(_, suffix)| {
            suffix.split_once('+').is_some_and(|(a, b)| {
                !a.is_empty()
                    && !b.is_empty()
                    && a.bytes().all(|b| b.is_ascii_digit())
                    && b.bytes().all(|b| b.is_ascii_digit())
            })
        })
        .map_or(stem, |(base, _)| base);
    name.get(..base.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(base))
        && name.get(base.len()..).is_some_and(|rest| {
            rest.len() > 6
                && rest.starts_with('.')
                && rest
                    .get(rest.len() - 5..)
                    .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".par2"))
        })
}

/// Only incomplete files can hide recovery data at an expected data name.
/// If no new volume is found, verification is not repeated. A found volume
/// is parsed with the existing paths under one combined scan budget.
fn expand_deferred_volumes(
    resolved: &mut ResolvedPar2Input,
    set: &mut par2_rs::Par2FileSet,
    complete: &[par2_rs::FileId],
) -> Result<bool, RarparError> {
    if resolved.deferred_par2.is_empty() {
        return Ok(false);
    }
    let complete_names: std::collections::HashSet<_> = complete
        .iter()
        .filter_map(|id| set.file_description(id))
        .map(|desc| desc.filename.as_str())
        .collect();
    // Canonicalization only supports skipping already verified canonical data.
    // A missing working directory is valid and cannot identify such a file.
    let primary = if resolved.placement == ParPlacement::Canonical && !complete_names.is_empty() {
        std::fs::canonicalize(&resolved.primary_dir).ok()
    } else {
        None
    };
    let protected = set
        .files
        .values()
        .map(|desc| (desc.filename.as_str(), desc.length))
        .collect();
    let mut added = false;
    for path in std::mem::take(&mut resolved.deferred_par2) {
        if is_protected_non_volume(&path, &protected)? {
            continue;
        }
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| complete_names.contains(name))
            && primary.as_ref().is_some_and(|primary| {
                path.parent()
                    .and_then(|dir| std::fs::canonicalize(dir).ok())
                    .as_ref()
                    == Some(primary)
            })
        {
            continue;
        }
        if has_recovery_set_header(&path, set.recovery_set_id)? {
            resolved.par2_paths.push(path);
            added = true;
        }
    }
    if added {
        resolved.par2_paths.sort();
        resolved.par2_paths.dedup();
        let (scanned, index) =
            scan_paths_noting_index(&resolved.par2_paths, resolved.recovery_checked)?;
        *set = scanned;
        resolved.blake3_index = resolved.blake3_index.max(index);
    }
    Ok(added)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let mut remainder = text;
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    if !remainder.starts_with(first) {
        return false;
    }
    remainder = &remainder[first.len()..];
    for part in parts {
        if part.is_empty() {
            continue;
        }
        let Some(index) = remainder.find(part) else {
            return false;
        };
        remainder = &remainder[index + part.len()..];
    }
    pattern.ends_with('*') || remainder.is_empty()
}

// A full scan can discover metadata behind a damaged recovery header, or a
// volume may have changed. Reuse a source check only against the same inputs.
fn same_source_metadata(a: &par2_rs::Par2FileSet, b: &par2_rs::Par2FileSet) -> bool {
    a.recovery_set_id == b.recovery_set_id
        && a.slice_size == b.slice_size
        && a.recovery_file_ids == b.recovery_file_ids
        && a.non_recovery_file_ids == b.non_recovery_file_ids
        && a.files == b.files
        && a.slice_checksums == b.slice_checksums
}

fn embedded_verifier(
    resolved: &mut ResolvedPar2Input,
    set: &mut par2_rs::Par2FileSet,
    requested: bool,
    quiet: bool,
) -> Result<Option<par2_rs::Blake3Verifier>, RarparError> {
    // Strict flows use the index too: it then checks every source byte,
    // every file's full-file and 16 KiB digests, and every recovery block.
    // Create writes the index into the index file and every recovery volume,
    // and the standard scan of the discovered volumes already notes each
    // copy it meets, so a set without one costs nothing more here. When only
    // damaged copies were met, or the flag asks for BLAKE3 without a copy in
    // sight, the deferred volumes are read too: a set written with the index
    // in its index file alone may hold it there. Recovery rows in deferred
    // volumes are otherwise added only when verification finds damage.
    match resolved.blake3_index {
        Some(true) => {}
        None if !requested => return Ok(None),
        _ => {
            expand_deferred_volumes(resolved, set, &[])?;
        }
    }
    match par2_rs::Blake3Verifier::open_unpinned(&resolved.par2_paths, set) {
        Ok(verifier) => Ok(Some(verifier)),
        Err(error @ par2_rs::Par2Error::Io(_)) => Err(error.into()),
        Err(error) => {
            if !quiet {
                safe_eprintln!(
                    "rarpar: BLAKE3 index unavailable ({error}); using standard PAR2 checks"
                );
            }
            Ok(None)
        }
    }
}

/// Whether `error` is the BLAKE3 index marking a slice damaged that the
/// standard checksums accept, or, under strict verification, a file's
/// full-file or 16 KiB digest contradicting the index's slice digests.
fn index_disagrees(error: &RarparError) -> bool {
    matches!(
        error,
        RarparError::Par2(
            par2_rs::Par2Error::Blake3IndexDisagreement { .. }
                | par2_rs::Par2Error::Blake3IndexInconsistent { .. }
        )
    )
}

/// Make the set's recovery packets the ones their MD5 accepts, scanning the
/// volumes again when the scans so far read metadata only. Strict
/// verification on the standard path checks every recovery packet this way.
fn authenticate_recovery(
    resolved: &mut ResolvedPar2Input,
    set: &mut par2_rs::Par2FileSet,
) -> Result<(), RarparError> {
    if !resolved.recovery_checked {
        let (checked, index) = scan_paths_noting_index(&resolved.par2_paths, true)?;
        resolved.blake3_index = resolved.blake3_index.max(index);
        *set = checked;
        resolved.recovery_checked = true;
    }
    Ok(())
}

/// Whether `error` is the process or the system running out of file
/// descriptors.
fn out_of_descriptors(error: &RarparError) -> bool {
    let io = match error {
        RarparError::Io(io) | RarparError::Par2(par2_rs::Par2Error::Io(io)) => io,
        _ => return false,
    };
    // ENFILE and EMFILE carry these numbers on Linux, macOS and the BSDs;
    // Windows reports ERROR_TOO_MANY_OPEN_FILES.
    #[cfg(unix)]
    let codes = [23, 24];
    #[cfg(windows)]
    let codes = [4];
    #[cfg(not(any(unix, windows)))]
    let codes: [i32; 0] = [];
    io.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// When the BLAKE3 path ends with too few recovery rows, add the rows the
/// standard scan finds and the index authenticates.
///
/// The BLAKE3 open steps over packets it does not use by their stated
/// length, so a damaged length there can hide an intact recovery packet
/// that the standard scan, which checks each packet's MD5 and searches for
/// the next packet when one fails, still finds. Each added row is read once
/// and checked against its index digest; the repair reads it again from its
/// parity file. With `enough_for_repair` the search stops once the set has
/// a row for every missing slice; otherwise every usable row is counted, as
/// verification reports them. Nothing is added when the scan fails.
///
/// Returns the number of rows the scan authenticated by their packet MD5
/// that the index has no digest for, as [`rows_from_standard_scan`] does.
fn add_rows_from_standard_scan(
    verifier: &par2_rs::Blake3Verifier,
    paths: &[PathBuf],
    set: &mut par2_rs::Par2FileSet,
    verification: &mut par2_rs::VerificationResult,
    enough_for_repair: bool,
) -> usize {
    let needed = verification.total_missing_blocks as usize;
    let mut rows = Vec::new();
    let mut have = set.recovery_slices.len();
    let mut unindexed = 0;
    if !(enough_for_repair && have >= needed) {
        unindexed = rows_from_standard_scan(
            verifier,
            paths,
            set,
            |exponent| set.recovery_slices.contains_key(&exponent),
            |exponent, slice| {
                rows.push((exponent, slice));
                have += 1;
                !(enough_for_repair && have >= needed)
            },
        );
    }
    set.recovery_slices.extend(rows);
    verification.recovery_blocks_available = set.recovery_block_count();
    verification.refresh_repairability();
    unindexed
}

/// Scan the parity files with the standard packet scanner and hand `each`
/// every recovery row that `known` does not already hold and that matches
/// its BLAKE3 digest in the index. `each` returns whether to go on.
///
/// Returns the number of rows, not in `known`, that the scan authenticated
/// by their packet MD5 and that the index has no digest for, such as rows
/// of recovery volumes added to the set after its index was written. They
/// are not handed to `each`; only the standard checks can use them.
fn rows_from_standard_scan(
    verifier: &par2_rs::Blake3Verifier,
    paths: &[PathBuf],
    set: &par2_rs::Par2FileSet,
    known: impl Fn(u32) -> bool,
    mut each: impl FnMut(u32, par2_rs::RecoverySlice) -> bool,
) -> usize {
    let Ok(scanned) = authenticated_set(paths) else {
        return 0;
    };
    if scanned.recovery_set_id != set.recovery_set_id || scanned.slice_size != set.slice_size {
        return 0;
    }
    let mut payload = Vec::new();
    let mut unindexed = 0;
    for (exponent, slice) in scanned.recovery_slices {
        if known(exponent) {
            continue;
        }
        let Some(mut check) = verifier.index().recovery_check(exponent) else {
            unindexed += 1;
            continue;
        };
        payload.resize(slice.data.len(), 0);
        if slice.data.read_range_padded(0, &mut payload).is_err() {
            continue;
        }
        check.update(&payload);
        if check.matches() && !each(exponent, slice) {
            break;
        }
    }
    unindexed
}

/// [`verify_set`] on the BLAKE3 path: the same placement policy, with files
/// matched and verified by the embedded digests.
fn verify_blake3(
    verifier: &par2_rs::Blake3Verifier,
    resolved: &ResolvedPar2Input,
    set: &par2_rs::Par2FileSet,
    options: &par2_rs::VerifyOptions,
) -> Result<(par2_rs::VerificationResult, Option<par2_rs::PlacementPlan>), RarparError> {
    if resolved.placement == ParPlacement::Smart && resolved.search_dirs.is_empty() {
        let placement_plan = verifier.scan_placement(set, &resolved.primary_dir, options)?;
        if !placement_plan.conflicts.is_empty() {
            return Err(RarparError::Data(format!(
                "placement scan found ambiguous matches: {}",
                format_conflict_filenames(&placement_plan, set)
            )));
        }
        let verification =
            verifier.verify_placement(set, &resolved.primary_dir, &placement_plan, options)?;
        Ok((verification, Some(placement_plan)))
    } else if resolved.search_dirs.is_empty() {
        let verification = verifier.verify_directory(set, &resolved.primary_dir, options)?;
        Ok((verification, None))
    } else {
        let access = par2_rs::MultiDirectoryFileAccess::new(
            resolved.primary_dir.clone(),
            resolved.search_dirs.clone(),
            set,
        );
        Ok((verifier.verify(set, &access, options)?, None))
    }
}

/// Truncate each damaged regular file in `dir` that is longer than its
/// description. Repair rewrites slices inside the described length, and the
/// post-repair check requires the described length.
fn truncate_to_described(
    dir: &Path,
    set: &par2_rs::Par2FileSet,
    verification: &par2_rs::VerificationResult,
) -> Result<usize, RarparError> {
    let mut truncated = 0;
    for file in &verification.files {
        if matches!(file.status, par2_rs::FileStatus::Complete) {
            continue;
        }
        let Some(desc) = set.file_description(&file.file_id) else {
            continue;
        };
        // Checked and truncated through one handle opened inside `dir`
        // without following a link, as repair output is written.
        if par2_rs::truncate_within_base(dir, &dir.join(&desc.filename), desc.length)? {
            truncated += 1;
        }
    }
    Ok(truncated)
}

/// Copy each source that needs no slices rebuilt and is absent from the
/// primary directory out of the first search directory that holds it,
/// stopping at its described length. Returns how many files were copied.
fn copy_described_prefix_into_place(
    resolved: &ResolvedPar2Input,
    set: &par2_rs::Par2FileSet,
    verification: &par2_rs::VerificationResult,
) -> Result<usize, RarparError> {
    use par2_rs::FileAccess;
    use std::io::Read;

    let mut primary = par2_rs::DiskFileAccess::new(resolved.primary_dir.clone(), set);
    let mut copied = 0;
    for file in &verification.files {
        if matches!(file.status, par2_rs::FileStatus::Complete)
            || file.missing_slice_count != 0
            || primary.file_exists(&file.file_id)
        {
            continue;
        }
        let Some(desc) = set.file_description(&file.file_id) else {
            continue;
        };
        let Some(mut reader) = resolved
            .search_dirs
            .iter()
            .map(|dir| par2_rs::DiskFileAccess::new(dir.clone(), set))
            .find(|access| access.file_exists(&file.file_id))
            .map(|access| access.open_sequential_reader(&file.file_id))
            .transpose()?
            .flatten()
        else {
            continue;
        };
        let mut buffer = vec![0u8; (desc.length.min(4 << 20) as usize).max(1)];
        let mut offset = 0u64;
        while offset < desc.length {
            let want = (desc.length - offset).min(buffer.len() as u64) as usize;
            let read = match reader.read(&mut buffer[..want]) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            primary.write_file_range(&file.file_id, offset, &buffer[..read])?;
            offset += read as u64;
        }
        if desc.length == 0 {
            primary.write_file_range(&file.file_id, 0, &[])?;
        }
        copied += 1;
    }
    Ok(copied)
}

fn verify_set(
    resolved: &ResolvedPar2Input,
    par2_set: &par2_rs::Par2FileSet,
    options: &par2_rs::verify::VerifyOptions,
) -> Result<(par2_rs::VerificationResult, Option<par2_rs::PlacementPlan>), RarparError> {
    if resolved.placement == ParPlacement::Smart && resolved.search_dirs.is_empty() {
        let placement_plan = par2_rs::scan_placement(&resolved.primary_dir, par2_set)?;
        if !placement_plan.conflicts.is_empty() {
            return Err(RarparError::Data(format!(
                "placement scan found ambiguous matches: {}",
                format_conflict_filenames(&placement_plan, par2_set)
            )));
        }
        let access = par2_rs::PlacementFileAccess::from_plan(
            resolved.primary_dir.clone(),
            par2_set,
            &placement_plan,
        );
        // Initial discovery verification is independent per expected file. Use the
        // library's equivalent file-parallel verifier; repair stays content-grounded.
        let verification = par2_rs::verify::verify_selected_file_ids_parallel_with_options(
            par2_set,
            &access,
            &par2_set.recovery_file_ids,
            options,
        );
        Ok((verification, Some(placement_plan)))
    } else {
        let access = par2_rs::MultiDirectoryFileAccess::new(
            resolved.primary_dir.clone(),
            resolved.search_dirs.clone(),
            par2_set,
        );
        // Canonical placement has the same independent-file verification shape.
        let verification = par2_rs::verify::verify_selected_file_ids_parallel_with_options(
            par2_set,
            &access,
            &par2_set.recovery_file_ids,
            options,
        );
        Ok((verification, None))
    }
}

/// For a repair, find slices that damaged files hold intact at another offset,
/// as bytes inserted or deleted earlier in a file leave them, and count them
/// as present. Only files with damaged slices are read, and only where their
/// intact slices leave bytes unexplained, so a clean set costs nothing.
/// Search directories leave a file's location open, so the search is skipped
/// there.
fn find_displaced_slices(
    repair: bool,
    resolved: &ResolvedPar2Input,
    par2_set: &par2_rs::Par2FileSet,
    verification: &mut par2_rs::VerificationResult,
) -> Result<Option<par2_rs::DisplacedSlices>, RarparError> {
    if !repair
        || !resolved.search_dirs.is_empty()
        || !verification
            .files
            .iter()
            .any(|file| matches!(file.status, par2_rs::FileStatus::Damaged(bad) if bad > 0))
    {
        return Ok(None);
    }
    let found =
        par2_rs::locate_displaced_slices(par2_set, &resolved.primary_dir, verification, None)?;
    if found.is_empty() {
        return Ok(None);
    }
    found.mark_available(verification);
    Ok(Some(found))
}

/// Files whose every invalid slice the repair plan rebuilt, so that each was
/// checked against its IFSC entry as it was written: the file has a complete
/// IFSC table and was not displaced (realignment moves bytes outside the
/// repair's writes).
fn rebuilt_checked_files(
    plan: &par2_rs::RepairPlan,
    par2_set: &par2_rs::Par2FileSet,
    verification: &par2_rs::VerificationResult,
    displaced: Option<&par2_rs::DisplacedSlices>,
) -> std::collections::HashSet<par2_rs::FileId> {
    let rebuilt: std::collections::HashSet<(par2_rs::FileId, u32)> =
        plan.missing_slices.iter().copied().collect();
    let displaced: std::collections::HashSet<par2_rs::FileId> = displaced
        .map(|found| found.file_ids().collect())
        .unwrap_or_default();
    verification
        .files
        .iter()
        .filter(|file| {
            !displaced.contains(&file.file_id)
                && file.missing_slice_count > 0
                && par2_set
                    .file_checksums(&file.file_id)
                    .is_some_and(|checksums| checksums.len() == file.valid_slices.len())
                && file
                    .valid_slices
                    .iter()
                    .enumerate()
                    .all(|(index, &valid)| valid || rebuilt.contains(&(file.file_id, index as u32)))
        })
        .map(|file| file.file_id)
        .collect()
}

/// Mark the files in `rebuilt` complete without reading them back: each
/// rebuilt slice was checked in memory as it was written, and the file must
/// now be a regular file of its described length. The check saw the bytes
/// handed to the writer, not the bytes on disk.
fn mark_rebuilt_complete(
    verification: &mut par2_rs::VerificationResult,
    rebuilt: &std::collections::HashSet<par2_rs::FileId>,
    resolved: &ResolvedPar2Input,
    par2_set: &par2_rs::Par2FileSet,
) -> Result<(), RarparError> {
    for file in &mut verification.files {
        if !rebuilt.contains(&file.file_id) {
            continue;
        }
        let Some(desc) = par2_set.file_description(&file.file_id) else {
            continue;
        };
        let metadata = std::fs::symlink_metadata(resolved.primary_dir.join(&desc.filename))?;
        if !metadata.is_file() || metadata.len() != desc.length {
            return Err(RarparError::Data(format!(
                "repaired file {} does not have its described length",
                file.filename
            )));
        }
        file.status = par2_rs::FileStatus::Complete;
        file.valid_slices.fill(true);
        file.missing_slice_count = 0;
    }
    Ok(())
}

fn verify_after_repair(
    resolved: &ResolvedPar2Input,
    par2_set: &par2_rs::Par2FileSet,
    initial: &par2_rs::VerificationResult,
    repaired: &std::collections::HashSet<par2_rs::FileId>,
    options: &par2_rs::verify::VerifyOptions,
) -> Result<par2_rs::VerificationResult, RarparError> {
    let repaired_file_ids: Vec<_> = par2_set
        .recovery_file_ids
        .iter()
        .filter(|file_id| repaired.contains(file_id))
        .copied()
        .collect();
    if resolved.search_dirs.is_empty() {
        let access = par2_rs::DiskFileAccess::new(resolved.primary_dir.clone(), par2_set);
        let updated = par2_rs::verify::verify_selected_file_ids_parallel_with_options(
            par2_set,
            &access,
            &repaired_file_ids,
            options,
        );
        Ok(par2_rs::verify::merge_verification_results(
            par2_set, initial, updated,
        ))
    } else {
        let access = par2_rs::MultiDirectoryFileAccess::new(
            resolved.primary_dir.clone(),
            resolved.search_dirs.clone(),
            par2_set,
        );
        let updated = par2_rs::verify::verify_selected_file_ids_parallel_with_options(
            par2_set,
            &access,
            &repaired_file_ids,
            options,
        );
        Ok(par2_rs::verify::merge_verification_results(
            par2_set, initial, updated,
        ))
    }
}

fn build_repair_access(
    resolved: &ResolvedPar2Input,
    par2_set: &par2_rs::Par2FileSet,
    placement_plan: Option<&par2_rs::PlacementPlan>,
) -> Box<dyn par2_rs::FileAccess> {
    if resolved.search_dirs.is_empty() {
        if let Some(plan) = placement_plan
            && plan.swaps.is_empty()
            && plan.renames.is_empty()
        {
            return Box::new(par2_rs::PlacementFileAccess::from_plan(
                resolved.primary_dir.clone(),
                par2_set,
                plan,
            ));
        }
        Box::new(par2_rs::DiskFileAccess::new(
            resolved.primary_dir.clone(),
            par2_set,
        ))
    } else {
        Box::new(par2_rs::MultiDirectoryFileAccess::new(
            resolved.primary_dir.clone(),
            resolved.search_dirs.clone(),
            par2_set,
        ))
    }
}

fn print_context(action: &str, resolved: &ResolvedPar2Input, par2_set: &par2_rs::Par2FileSet) {
    safe_println!("rarpar par {action}");
    safe_println!("par2 files: {}", resolved.par2_paths.len());
    safe_println!("working dir: {}", resolved.primary_dir.display());
    if !resolved.search_dirs.is_empty() {
        safe_println!("search dirs: {}", resolved.search_dirs.len());
    }
    safe_println!(
        "par2 set: files={}, slice_size={}, recovery_blocks={}",
        par2_set.files.len(),
        par2_set.slice_size,
        if resolved.recovery_checked {
            par2_set.recovery_block_count().to_string()
        } else {
            "unchecked".into()
        }
    );
}

fn print_verification_report(
    verification: &par2_rs::VerificationResult,
    placement_plan: Option<&par2_rs::PlacementPlan>,
    par2_set: &par2_rs::Par2FileSet,
    recovery_checked: bool,
) {
    if let Some(plan) = placement_plan {
        safe_println!(
            "placement: exact={}, renames={}, swaps={}, unresolved={}, conflicts={}",
            plan.exact.len(),
            plan.renames.len(),
            plan.swaps.len(),
            plan.unresolved.len(),
            plan.conflicts.len()
        );
    }

    let mut complete = 0usize;
    let mut damaged = 0usize;
    let mut missing = 0usize;
    for file in &verification.files {
        match &file.status {
            par2_rs::FileStatus::Complete => complete += 1,
            par2_rs::FileStatus::Damaged(bad_slices) => {
                damaged += 1;
                safe_println!("  damaged: {} ({} bad slice(s))", file.filename, bad_slices);
            }
            par2_rs::FileStatus::Missing => {
                missing += 1;
                safe_println!(
                    "  missing: {} ({} slice(s))",
                    file.filename,
                    file.missing_slice_count
                );
            }
            par2_rs::FileStatus::Renamed(path) => {
                safe_println!("  renamed: {} -> {}", file.filename, path.display());
            }
        }
    }

    safe_println!(
        "summary: {} complete, {} damaged, {} missing",
        complete,
        damaged,
        missing
    );
    safe_println!(
        "missing blocks: {}, recovery blocks available: {}",
        verification.total_missing_blocks,
        if recovery_checked {
            verification.recovery_blocks_available.to_string()
        } else {
            "unchecked".into()
        }
    );
    match &verification.repairable {
        par2_rs::Repairability::NotNeeded => safe_println!("repairability: not needed"),
        par2_rs::Repairability::Repairable {
            blocks_needed,
            blocks_available,
        } => safe_println!(
            "repairability: repairable (need {}, have {})",
            blocks_needed,
            blocks_available
        ),
        par2_rs::Repairability::Insufficient {
            blocks_needed,
            blocks_available,
            deficit,
        } => safe_println!(
            "repairability: insufficient (need {}, have {}, deficit {})",
            blocks_needed,
            blocks_available,
            deficit
        ),
        par2_rs::Repairability::IncompleteMetadata { file_ids } => {
            safe_println!(
                "repairability: incomplete metadata (missing descriptions: {file_ids:?})"
            );
        }
        par2_rs::Repairability::ResourceLimited { reason } => {
            safe_println!("repairability: resource-limited ({reason})")
        }
    }

    let _ = par2_set;
}

fn format_conflict_filenames(
    placement_plan: &par2_rs::PlacementPlan,
    par2_set: &par2_rs::Par2FileSet,
) -> String {
    let names: Vec<String> = placement_plan
        .conflicts
        .iter()
        .filter_map(|file_id| par2_set.file_description(file_id))
        .map(|desc| desc.filename.clone())
        .collect();
    if names.is_empty() {
        format!("{} file id(s)", placement_plan.conflicts.len())
    } else {
        names.join(", ")
    }
}

fn is_ext(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(args: &[&str]) -> Option<String> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        refused_par2cmdline_invocation(&args)
    }

    #[test]
    fn par2cmdline_facade_refuses_the_create_side() {
        assert!(
            refused(&["c", "set.par2", "a"])
                .unwrap()
                .contains("(c is not supported)")
        );
        assert!(
            refused(&["create", "-r10", "set.par2", "a"])
                .unwrap()
                .contains("(create is not supported)")
        );
        assert!(
            refused(&["v", "set.par2"])
                .unwrap()
                .contains("(v is not supported)")
        );
        assert!(
            refused(&["verify", "set.par2"])
                .unwrap()
                .contains("(verify is not supported)")
        );
        assert_eq!(
            refused(&["r", "-q", "-s100", "set.par2"]).as_deref(),
            Some("Cannot specify block size unless creating.")
        );
        assert_eq!(
            refused(&["r", "-B", "-r", "-n2", "set.par2"]).as_deref(),
            Some("Cannot specify recovery file count unless creating."),
            "a bare -B takes the next argument as its path"
        );
    }

    #[test]
    fn par2cmdline_facade_keeps_the_repair_options() {
        for args in [
            &["r", "set.par2"][..],
            &[
                "r", "-N", "-p", "-q", "-m512", "-t4", "-B", "base", "set.par2", "*",
            ],
            &["r", "-v", "-v", "set.par2"],
            // Options end at the first non-option, and at `--`.
            &["r", "set.par2", "-s100"],
            &["r", "--", "-s100", "set.par2"],
        ] {
            assert_eq!(refused(args), None, "{args:?}");
        }
        // Without a PAR2 argument the command line is not par2cmdline's.
        assert_eq!(refused(&["c", "archive.rar", "file"]), None);
        assert_eq!(refused(&["v", "archive.rar"]), None);
    }

    /// A small PAR2 set in `dir`: three protected files and recovery volumes.
    fn create_small_set(dir: &Path) -> (Vec<PathBuf>, par2_rs::Par2CreateOutcome) {
        create_small_set_of(dir, 3000)
    }

    /// As [`create_small_set`], with protected files of `length` bytes.
    fn create_small_set_of(
        dir: &Path,
        length: usize,
    ) -> (Vec<PathBuf>, par2_rs::Par2CreateOutcome) {
        create_small_set_with(dir, length, false)
    }

    /// As [`create_small_set_of`], with the BLAKE3 index when `index` is set.
    fn create_small_set_with(
        dir: &Path,
        length: usize,
        index: bool,
    ) -> (Vec<PathBuf>, par2_rs::Par2CreateOutcome) {
        let mut sources = Vec::new();
        for (index, name) in [
            "orchard-notes.part1.bin",
            "orchard-notes.part2.bin",
            "orchard-notes.part3.bin",
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.join(name);
            std::fs::write(&path, vec![0x31 + index as u8; length]).unwrap();
            sources.push(path);
        }
        let mut options = Par2CreatorOptions::with_output(
            dir.join("orchard-notes.par2"),
            Some(dir.to_path_buf()),
            sources.clone(),
        );
        options.block_sizing = BlockSizing::Bytes(512);
        options.recovery_amount = RecoveryAmount::Count(6);
        let creator = Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        let outcome = if index {
            creator.create_blake3(&plan).unwrap().0
        } else {
            creator.create(&plan).unwrap()
        };
        assert!(
            outcome.volume_paths.len() >= 2,
            "{:?}",
            outcome.volume_paths
        );
        (sources, outcome)
    }

    /// When the named `.par2` is the set's only file, discovery's parse of it
    /// is the full set: the file is not opened again (it is unreadable here
    /// by then).
    #[cfg(unix)]
    #[test]
    fn a_lone_named_par2_is_not_parsed_twice() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let (_, outcome) = create_small_set(temp.path());
        for volume in &outcome.volume_paths {
            std::fs::remove_file(volume).unwrap();
        }
        let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true).unwrap();
        assert_eq!(paths, std::slice::from_ref(&outcome.main_path));
        let reference = par2_rs::Par2FileSet::from_paths(&paths).unwrap();

        std::fs::set_permissions(&outcome.main_path, std::fs::Permissions::from_mode(0o000))
            .unwrap();
        if std::fs::File::open(&outcome.main_path).is_ok() {
            return;
        }
        let set =
            scan_discovered_set(&paths, Some(seed), true).expect("built without the named file");
        assert_eq!(set.recovery_set_id, reference.recovery_set_id);
        assert_eq!(set.slice_checksums.len(), reference.slice_checksums.len());
    }

    #[test]
    fn named_par2_with_siblings_is_not_reopened() {
        let temp = tempfile::tempdir().unwrap();
        let (_, outcome) = create_small_set(temp.path());
        let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true).unwrap();
        let expected = par2_rs::Par2FileSet::from_paths(&paths).unwrap();
        std::fs::remove_file(&outcome.main_path).unwrap();
        let actual = scan_discovered_set(&paths, Some(seed), true).expect("seed already scanned");
        assert_eq!(actual.recovery_set_id, expected.recovery_set_id);
        assert_eq!(actual.slice_checksums, expected.slice_checksums);
        assert_eq!(actual.recovery_slices.len(), expected.recovery_slices.len());
    }

    /// The whole packets of a PAR2 file whose type passes `keep`, in order.
    fn packets_of(path: &Path, keep: impl Fn(&par2_rs::PacketType) -> bool) -> Vec<u8> {
        let bytes = std::fs::read(path).unwrap();
        let mut out = Vec::new();
        let mut offset = 0;
        while offset + 64 <= bytes.len() {
            let header = par2_rs::PacketHeader::parse(&bytes[offset..offset + 64], 0).unwrap();
            let end = offset + header.length as usize;
            if keep(&header.packet_type) {
                out.extend_from_slice(&bytes[offset..end]);
            }
            offset = end;
        }
        out
    }

    /// Metadata split across files (the named `.par2` holds the file
    /// descriptions, a volume holds their slice checksums) is all kept: the
    /// checksums are not dropped for lack of a description in their own file.
    #[test]
    fn slice_checksums_described_in_the_named_par2_are_kept() {
        use par2_rs::PacketType;
        let temp = tempfile::tempdir().unwrap();
        let (_, outcome) = create_small_set(temp.path());
        let index = packets_of(&outcome.main_path, |kind| {
            matches!(kind, PacketType::Main | PacketType::FileDescription)
        });
        let checksums = packets_of(&outcome.main_path, |kind| {
            matches!(kind, PacketType::Main | PacketType::InputFileSliceChecksum)
        });
        let (kept, removed) = outcome.volume_paths.split_first().unwrap();
        let mut volume = checksums;
        volume.extend(packets_of(kept, |kind| {
            matches!(kind, PacketType::RecoverySlice)
        }));
        for path in removed {
            std::fs::remove_file(path).unwrap();
        }
        std::fs::write(&outcome.main_path, index).unwrap();
        std::fs::write(kept, volume).unwrap();

        let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true).unwrap();
        assert_eq!(paths.len(), 2, "{paths:?}");
        let set = scan_discovered_set(&paths, Some(seed), true).unwrap();
        assert_eq!(set.files.len(), 3);
        assert_eq!(set.slice_checksums.len(), 3);
        assert!(!set.recovery_slices.is_empty());
    }

    #[test]
    fn seed_ifsc_is_kept_until_a_sibling_describes_it() {
        use par2_rs::PacketType;
        let temp = tempfile::tempdir().unwrap();
        let (_, outcome) = create_small_set(temp.path());
        let index = packets_of(&outcome.main_path, |kind| {
            matches!(kind, PacketType::Main | PacketType::InputFileSliceChecksum)
        });
        let descriptions = packets_of(&outcome.main_path, |kind| {
            matches!(kind, PacketType::Main | PacketType::FileDescription)
        });
        let (kept, removed) = outcome.volume_paths.split_first().unwrap();
        let mut volume = descriptions;
        volume.extend(packets_of(kept, |kind| {
            matches!(kind, PacketType::RecoverySlice)
        }));
        for path in removed {
            std::fs::remove_file(path).unwrap();
        }
        std::fs::write(&outcome.main_path, index).unwrap();
        std::fs::write(kept, volume).unwrap();
        let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true).unwrap();
        let actual = scan_discovered_set(&paths, Some(seed), true).unwrap();
        assert_eq!(actual.files.len(), 3);
        assert_eq!(actual.slice_checksums.len(), 3);
        assert!(!actual.recovery_slices.is_empty());
    }

    /// Volume discovery used to open and read the first 64 bytes of every
    /// sibling, the set's own data files included, before verification read
    /// those files in full. A protected file at its recorded length that no
    /// PAR2 volume can have (not a multiple of 4) is data and is not opened
    /// at all: one made unreadable here would fail the sniff. A renamed
    /// volume under an unprotected name is still found.
    #[cfg(unix)]
    #[test]
    fn volume_discovery_does_not_open_protected_files_no_volume_could_be() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let (sources, outcome) = create_small_set_of(temp.path(), 3001);

        let relocated = &outcome.volume_paths[0];
        std::fs::rename(relocated, temp.path().join("relocated-volume")).unwrap();
        let mut expected: Vec<String> = outcome
            .output_paths
            .iter()
            .filter(|path| *path != relocated)
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .chain(["relocated-volume".to_owned()])
            .collect();
        expected.sort();

        let seed =
            par2_rs::Par2FileSet::from_paths(std::slice::from_ref(&outcome.main_path)).unwrap();
        let data = &sources[2];
        std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process that can read it anyway proves nothing either way.
        if std::fs::File::open(data).is_ok() {
            return;
        }

        let mut found: Vec<String> = identify_set_volumes(temp.path(), &seed)
            .expect("discovery never touches the unreadable data file")
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        found.sort();
        assert_eq!(found, expected);
    }

    /// A volume renamed onto a missing protected file's name is still a
    /// volume: a protected name at another length than recorded is sniffed.
    #[test]
    fn a_volume_under_a_missing_protected_name_is_found() {
        let temp = tempfile::tempdir().unwrap();
        let (sources, outcome) = create_small_set(temp.path());
        let renamed = &sources[1];
        let volume = &outcome.volume_paths[0];
        std::fs::rename(volume, renamed).unwrap();
        assert_ne!(std::fs::metadata(renamed).unwrap().len(), 3000);

        let seed =
            par2_rs::Par2FileSet::from_paths(std::slice::from_ref(&outcome.main_path)).unwrap();
        let found = identify_set_volumes(temp.path(), &seed).unwrap();
        assert!(found.contains(renamed), "{found:?}");
    }

    /// An obfuscated volume at a missing protected file's name and exactly
    /// its recorded length is still a volume: a length a PAR2 file can have
    /// is never skipped unread.
    #[test]
    fn a_volume_at_a_missing_protected_name_and_length_is_found() {
        let temp = tempfile::tempdir().unwrap();
        let (sources, outcome) = create_small_set(temp.path());
        let renamed = &sources[1];
        let recorded = std::fs::metadata(renamed).unwrap().len();
        let volume = &outcome.volume_paths[0];
        let mut bytes = std::fs::read(volume).unwrap();
        assert!(bytes.len() as u64 <= recorded, "{} bytes", bytes.len());
        // Trailing zeros after the packets, to the recorded length.
        bytes.resize(recorded as usize, 0);
        std::fs::remove_file(volume).unwrap();
        std::fs::write(renamed, &bytes).unwrap();

        let seed =
            par2_rs::Par2FileSet::from_paths(std::slice::from_ref(&outcome.main_path)).unwrap();
        let found = identify_set_volumes(temp.path(), &seed).unwrap();
        assert!(found.contains(renamed), "{found:?}");
    }

    #[test]
    fn deferred_discovery_finds_volume_at_protected_name_and_length() {
        let temp = tempfile::tempdir().unwrap();
        let (sources, outcome) = create_small_set(temp.path());
        let renamed = &outcome
            .main_path
            .parent()
            .unwrap()
            .join(sources[1].file_name().unwrap());
        let volume = &outcome.volume_paths[0];
        let mut bytes = std::fs::read(volume).unwrap();
        bytes.resize(3000, 0);
        std::fs::remove_file(volume).unwrap();
        std::fs::write(renamed, bytes).unwrap();
        let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true).unwrap();
        assert!(!paths.contains(renamed));
        let mut seed = Some(seed);
        let deferred_par2 = take_deferred_paths(&mut seed);
        assert!(
            deferred_par2.contains(renamed),
            "renamed={renamed:?}, deferred={deferred_par2:?}"
        );
        let scanned = scan_discovered_set(&paths, seed, true);
        let mut resolved = ResolvedPar2Input {
            recovery_checked: true,
            set_id: "test".into(),
            par2_paths: paths,
            primary_dir: temp.path().into(),
            search_dirs: Vec::new(),
            placement: ParPlacement::Canonical,
            scanned,
            deferred_par2,
            blake3_index: None,
        };
        let _ = run_flow(&mut resolved, ParFlow::Verify, false, true, false, false).unwrap();
        assert!(resolved.par2_paths.contains(renamed));
    }

    #[test]
    fn strict_discovery_scans_a_renamed_volume_once_with_the_set() {
        let temp = tempfile::tempdir().unwrap();
        let (_, outcome) = create_small_set(temp.path());
        // Discovery spells every sibling under the main volume's directory,
        // which the create resolved (`/private/var` for `/var` on macOS).
        let renamed = &outcome.main_path.parent().unwrap().join("renamed.par2");
        std::fs::rename(&outcome.volume_paths[0], renamed).unwrap();
        let discover = || {
            let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true).unwrap();
            let mut seed = Some(seed);
            let deferred = take_deferred_paths(&mut seed);
            assert!(deferred.contains(renamed), "deferred={deferred:?}");
            (paths, seed, deferred)
        };

        // The two-pass shape: discovery's scan, then the strict expansion.
        let (paths, seed, deferred_par2) = discover();
        let scanned = scan_discovered_set(&paths, seed, true);
        let mut resolved = ResolvedPar2Input {
            recovery_checked: true,
            set_id: "test".into(),
            par2_paths: paths,
            primary_dir: temp.path().into(),
            search_dirs: Vec::new(),
            placement: ParPlacement::Canonical,
            scanned: None,
            deferred_par2,
            blake3_index: None,
        };
        let mut expanded = scanned.unwrap();
        assert!(expand_deferred_volumes(&mut resolved, &mut expanded, &[]).unwrap());

        let (mut paths, seed, mut deferred) = discover();
        let once = scan_discovered_set_with_deferred(&mut paths, seed, true, &mut deferred)
            .0
            .unwrap();
        assert!(deferred.is_empty());
        assert_eq!(paths, resolved.par2_paths);
        assert_eq!(once.recovery_block_count(), expanded.recovery_block_count());
        assert_eq!(once.recovery_slices.len(), expanded.recovery_slices.len());
        assert_eq!(once.files.len(), expanded.files.len());
    }

    /// The strict flow over a set as `par verify --strict` resolves it, with
    /// the number of scans that checked recovery packets by their MD5.
    fn strict_verify(main: &Path, dir: &Path) -> (ParOutcome, usize) {
        AUTHENTICATED_SCANS.with(|scans| scans.set(0));
        let (mut paths, seed) = discover_matching_par2_paths(main, false).unwrap();
        let mut seed = Some(seed);
        let mut deferred_par2 = take_deferred_paths(&mut seed);
        let (scanned, blake3_index) =
            scan_discovered_set_with_deferred(&mut paths, seed, false, &mut deferred_par2);
        let mut resolved = ResolvedPar2Input {
            recovery_checked: false,
            set_id: "test".into(),
            par2_paths: paths,
            primary_dir: dir.into(),
            search_dirs: Vec::new(),
            placement: ParPlacement::Canonical,
            scanned,
            deferred_par2,
            blake3_index,
        };
        let outcome = run_flow(&mut resolved, ParFlow::Verify, false, true, true, false).unwrap();
        (outcome, AUTHENTICATED_SCANS.with(|scans| scans.get()))
    }

    /// With a valid BLAKE3 index, strict verification checks every recovery
    /// block against the index's digest and no scan checks a recovery packet
    /// by its MD5, whether the payloads are clean or one has a flipped byte.
    /// Without the index the same flow checks them by MD5.
    #[test]
    fn strict_with_the_index_checks_no_recovery_packet_by_md5() {
        for index in [true, false] {
            for flip in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let (_, made) = create_small_set_with(temp.path(), 3000, index);
                if flip {
                    let volume = &made.volume_paths[0];
                    let mut bytes = std::fs::read(volume).unwrap();
                    let header = par2_rs::PacketHeader::parse(&bytes[..64], 0).unwrap();
                    assert_eq!(header.packet_type, par2_rs::PacketType::RecoverySlice);
                    bytes[header.length as usize - 1] ^= 0x10;
                    std::fs::write(volume, bytes).unwrap();
                }
                let (outcome, scans) = strict_verify(&made.main_path, temp.path());
                assert!(outcome.success, "index={index} flip={flip}");
                assert_eq!(outcome.blake3_pin.is_some(), index, "flip={flip}");
                if index {
                    assert_eq!(scans, 0, "flip={flip}");
                } else {
                    assert!(scans > 0, "flip={flip}");
                }
            }
        }
    }

    #[test]
    fn recovery_volume_names_follow_turbo_shape() {
        for input in ["set.par2", "set.vol001+03.par2"] {
            assert!(recovery_volume_name_matches(
                Path::new(input),
                "set.vol002+03.par2"
            ));
            assert!(recovery_volume_name_matches(
                Path::new(input),
                "set.other.PAR2"
            ));
            for sibling in [
                "set.rar",
                "set.par2",
                "other.vol1+2.par2",
                "setx.vol1+2.par2",
            ] {
                assert!(!recovery_volume_name_matches(Path::new(input), sibling));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn fast_discovery_defers_divisible_by_four_sources_and_unrelated_siblings() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let (sources, outcome) = create_small_set_of(temp.path(), 4096);
        let unrelated = temp.path().join("unrelated.bin");
        std::fs::write(&unrelated, vec![0u8; 4096]).unwrap();
        for path in sources.iter().chain([&unrelated]) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let (paths, seed) = discover_matching_par2_paths(&outcome.main_path, true)
            .expect("fast discovery opens no source or unrelated sibling");
        assert_eq!(paths.len(), outcome.output_paths.len());
        assert_eq!(seed.2.len(), sources.len() + 1);
        // Restore permissions so cleanup works even on restrictive hosts.
        for path in sources.iter().chain([&unrelated]) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// A stream that ends inside a slice leaves that slice unverified and
    /// hands the session none of its bytes. The session's budget is only what
    /// the slice buffer leaves of `--par3-memory-mib`: a 1 MiB slice under a
    /// 1 MiB limit leaves it nothing, where a default session would hold the
    /// partial slice in a 64 MiB budget of its own, beside the buffer.
    #[test]
    fn a_stream_ending_inside_a_slice_holds_nothing_past_the_memory_limit() {
        const MIB: usize = 1 << 20;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("pebble.bin");
        let data: Vec<u8> = (0..2 * MIB).map(|at| (at % 251) as u8).collect();
        std::fs::write(&source, &data).unwrap();
        let mut options = Par2CreatorOptions::with_output(
            temp.path().join("pebble.par2"),
            Some(temp.path().to_path_buf()),
            vec![source],
        );
        options.block_sizing = BlockSizing::Bytes(1 << 20);
        options.recovery_amount = RecoveryAmount::Count(1);
        let creator = Par2Creator::new(options);
        let outcome = creator.create(&creator.plan().unwrap()).unwrap();
        let set =
            par2_rs::Par2FileSet::from_paths(std::slice::from_ref(&outcome.main_path)).unwrap();
        let file_id = set.recovery_file_ids[0];
        let expected = data.len() as u64;
        let slice = stream_slice_bytes(set.slice_size, expected, 1).unwrap();
        assert_eq!(slice, MIB);

        let mut session = stream_session(1, slice);
        for path in &outcome.output_paths {
            let packets: Vec<_> = par2_rs::scan_packets_from_path_with_set_ids(path)
                .unwrap()
                .into_iter()
                .map(|scanned| scanned.packet)
                .collect();
            session.add_par2_data(&packets);
        }
        // The stream ends one byte short of the file.
        for (index, piece) in data[..data.len() - 1].chunks(slice).enumerate() {
            let offset = (index * slice) as u64;
            feed_slice(&mut session, &file_id, offset, expected, piece, slice).unwrap();
        }
        assert_eq!(session.memory_budget().buffered_bytes(), 0);
        assert_eq!(session.memory_budget().max_buffered_bytes(), 0);
        let result = session.verification_result().unwrap();
        let file = result
            .files
            .iter()
            .find(|file| file.file_id == file_id)
            .unwrap();
        assert_eq!(file.valid_slices, [true, false]);
        // With room to spare, the session's budget is that room.
        assert_eq!(
            stream_session(4, slice)
                .memory_budget()
                .max_buffered_bytes(),
            3 * MIB
        );
    }
}
