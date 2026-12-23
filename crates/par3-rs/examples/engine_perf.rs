//! Stage-level native benchmark driver, not a supported CLI.
//!
//! Arguments: OP DATA CARRIERS OUTPUT WORKERS MEMORY_MIB [CODEC BLOCK RECOVERY INTERLEAVE].
//! OP is create, scan, verify, assess, reassess, repair, column, placement, or
//! inside; assess accepts whatever status the assessment finds. `column`
//! repairs the damage named in PAR3_BENCH_DAMAGE (`NAME:START-END;...`) in
//! place in DATA, without an assessment, and prints the plan's estimate. Inputs are explicitly
//! generated `.bin` files in DATA; carriers are `.par3` files in CARRIERS.
//! `inside` embeds PAR3 in the one `.zip`/`.7z` archive in DATA, with CARRIERS
//! as its scratch directory and the result written into OUTPUT.
//! Timing excludes directory discovery. Each invocation is one fresh process.
//! The engine issues no storage barriers, so there is no durability policy
//! to select.
//! PAR3_BENCH_CREATOR replaces the Creator packet text of `create`.
//! PAR3_BENCH_FORM selects what `create` is given and writes to; unset is a
//! source provider and `execute`. `path` and `positioned` give `from_inputs`
//! paths or open files and `execute`, `forward` files it reads once; `output` and `memory` give it paths and
//! write local files through `execute_to`, spooling in OUTPUT or in memory;
//! `sink` gives it paths and appends every carrier to one file.
//! PAR3_BENCH_WHOLE_FILE_FIRST=0 makes disk verification hash extents and the
//! whole file in one pass instead of the whole file first; `1` or unset keeps
//! the default. The selected order is recorded in metrics.
//! PAR3_BENCH_FFT_DECODER=matrix or full forces that FFT repair decoder;
//! `auto` or unset keeps the default. The decoder and the additive transforms
//! the run performed are recorded in metrics (the matrix decoder runs none).
//! PAR3_BENCH_READ_STRATEGY=sequential, positioned or prefetch selects the
//! read strategy; unset keeps the default (positioned). Metrics record the
//! readahead advice calls.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use par3_rs::ScanLimits;
use par3_rs::creation::{
    CarrierSink, CreationCodec, CreationInput, CreationOptions, CreationPlan, CreationScratch,
    CreationSource, LocalFiles,
};
use par3_rs::fft::FftDecoder;
use par3_rs::ingest::{PacketScanner, ScanEvent};
use par3_rs::placement::{PlacementOptions, search_extent};
use par3_rs::runtime::{
    EngineResult, ExecutionOptions, IoSnapshot, MemoryBudget, ReadStrategy, Stage,
};
use par3_rs::session::{Par3RepairSession, RepairStatus};
use par3_rs::source::{DiskSourceAccess, SourceAccess, SourceId, SourceSnapshot};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Snapshots the engine asked of the disk registry, directly or through
/// `next_available`; pinned carrier views answer theirs from memory.
static SNAPSHOTS: AtomicU64 = AtomicU64::new(0);

/// The disk registry, counting its snapshots.
struct Counted(DiskSourceAccess);

impl SourceAccess for Counted {
    fn pin(
        &self,
        source: SourceId,
        options: &ExecutionOptions,
    ) -> std::io::Result<Option<Arc<dyn SourceAccess>>> {
        self.0.pin(source, options)
    }
    fn snapshot(&self, source: SourceId) -> std::io::Result<Option<SourceSnapshot>> {
        SNAPSHOTS.fetch_add(1, Ordering::Relaxed);
        self.0.snapshot(source)
    }
    fn read_at(&self, source: SourceId, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        self.0.read_at(source, offset, out)
    }
    fn next_available(
        &self,
        source: SourceId,
        offset: u64,
    ) -> std::io::Result<Option<std::ops::Range<u64>>> {
        SNAPSHOTS.fetch_add(1, Ordering::Relaxed);
        self.0.next_available(source, offset)
    }
    fn open_sequential(
        &self,
        source: SourceId,
    ) -> std::io::Result<Option<Box<dyn std::io::Read + Send>>> {
        self.0.open_sequential(source)
    }
    fn positioned_reads(&self, source: SourceId) -> bool {
        self.0.positioned_reads(source)
    }
    fn advise(&self, source: SourceId, offset: u64, len: u64) -> std::io::Result<bool> {
        self.0.advise(source, offset, len)
    }
    fn open_file(&self, source: SourceId) -> std::io::Result<Option<par3_rs::source::SourceFile>> {
        self.0.open_file(source)
    }
    fn mount_kind(&self, source: SourceId) -> par3_rs::mount::MountKind {
        self.0.mount_kind(source)
    }
}

/// What `create` is given and writes to; see PAR3_BENCH_FORM.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Provider,
    Path,
    Positioned,
    Forward,
    Output,
    Memory,
    Sink,
}

impl Form {
    fn from_env() -> Result<Self> {
        Ok(match std::env::var("PAR3_BENCH_FORM").as_deref() {
            Err(std::env::VarError::NotPresent) => Self::Provider,
            Ok("path") => Self::Path,
            Ok("positioned") => Self::Positioned,
            Ok("forward") => Self::Forward,
            Ok("output") => Self::Output,
            Ok("memory") => Self::Memory,
            Ok("sink") => Self::Sink,
            _ => return Err("invalid PAR3_BENCH_FORM".into()),
        })
    }
}

/// Every carrier appended to one file.
struct Append(std::fs::File);

impl CarrierSink for Append {
    fn begin(&mut self, _name: &str, _len: u64) -> EngineResult<()> {
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> EngineResult<()> {
        Ok(std::io::Write::write_all(&mut self.0, bytes)?)
    }
    fn finish(&mut self) -> EngineResult<()> {
        Ok(())
    }
}

fn files(directory: &Path, extension: &str) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == extension) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn metric(name: &str, started: Instant, before: IoSnapshot, options: &ExecutionOptions) {
    let after = options.diagnostics.source_io();
    println!(
        "{{\"stage\":\"{name}\",\"seconds\":{:.9},\"source_read_bytes\":{},\"source_read_calls\":{},\"reserved_peak\":{},\"handle_peak\":{},\"file_opens\":{},\"snapshots\":{},\"advice_calls\":{}}}",
        started.elapsed().as_secs_f64(),
        after.read_bytes - before.read_bytes,
        after.read_calls - before.read_calls,
        options.memory.peak(),
        options.handles.peak(),
        options.diagnostics.file_opens(),
        SNAPSHOTS.load(Ordering::Relaxed),
        options.diagnostics.source_advice(),
    );
}

/// Column repair of the damage in `PAR3_BENCH_DAMAGE`, written in place into
/// the files in DATA. No assessment runs: the damage is given.
fn column_repair(
    session: &mut Par3RepairSession,
    data: &Path,
    sources: &[CreationSource],
    options: &ExecutionOptions,
) -> Result<()> {
    use par3_rs::session::DamageMap;
    use std::io::{Seek, SeekFrom, Write};

    let spec = std::env::var("PAR3_BENCH_DAMAGE").map_err(|_| "column needs PAR3_BENCH_DAMAGE")?;
    let mut damage = DamageMap::new();
    for item in spec.split(';').filter(|item| !item.is_empty()) {
        let (name, range) = item.split_once(':').ok_or("damage is NAME:START-END")?;
        let (start, end) = range.split_once('-').ok_or("damage is NAME:START-END")?;
        let source = sources
            .iter()
            .find(|source| source.name == name)
            .ok_or("damage names an unknown file")?
            .source;
        damage.add_range(source, start.parse()?..end.parse()?);
    }
    let before = options.diagnostics.source_io();
    let start = Instant::now();
    let plan = session.plan_column_repair(&damage)?;
    metric("column_plan", start, before, options);
    let cost = plan.cost_estimate();
    println!(
        "{{\"need\":{},\"damaged_blocks\":{},\"windows\":{},\"rebuilt_bytes\":{},\"estimate_column\":{},\"estimate_ordinary\":{},\"ordinary_is_cheaper\":{}}}",
        plan.need().need(),
        plan.damaged_blocks(),
        plan.windows(),
        plan.rebuilt_bytes(),
        cost.column(),
        cost.ordinary(),
        cost.ordinary_is_cheaper()
    );
    let mut files = std::collections::HashMap::new();
    let (mut writes, mut written) = (0u64, 0u64);
    let before = options.diagnostics.source_io();
    let start = Instant::now();
    session.execute_column_repair(&plan, &mut |source, offset, bytes| {
        let file = match files.entry(source) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let name = &sources[source.0 as usize].name;
                entry.insert(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(data.join(name))?,
                )
            }
        };
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(bytes)?;
        writes += 1;
        written += bytes.len() as u64;
        Ok(())
    })?;
    metric("column_repair", start, before, options);
    println!(
        "{{\"column_writes\":{writes},\"column_written_bytes\":{written},\"column_opens\":{}}}",
        files.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 6 {
        return Err(
            "expected OP DATA CARRIERS OUTPUT WORKERS MEMORY_MIB [CODEC BLOCK RECOVERY INTERLEAVE]"
                .into(),
        );
    }
    let operation = args[0].as_str();
    let data = Path::new(&args[1]);
    let carriers = Path::new(&args[2]);
    let output = Path::new(&args[3]);
    let mut options = ExecutionOptions::default();
    options.workers = args[4].parse()?;
    if let Ok(bytes) = std::env::var("PAR3_BENCH_STRIPE_BYTES") {
        options.stripe_bytes = bytes.parse()?;
    }
    options.memory = MemoryBudget::new(args[5].parse::<usize>()? * (1 << 20));
    options.retained_bytes = options.retained_bytes.min(options.memory.limit() / 2);
    options.disk_verify_whole_first = match std::env::var("PAR3_BENCH_WHOLE_FILE_FIRST").as_deref()
    {
        Err(std::env::VarError::NotPresent) => None,
        Ok("1") => Some(true),
        Ok("0") => Some(false),
        _ => return Err("invalid PAR3_BENCH_WHOLE_FILE_FIRST".into()),
    };
    options.fft_decoder = match std::env::var("PAR3_BENCH_FFT_DECODER").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("auto") => FftDecoder::Auto,
        Ok("matrix") => FftDecoder::Matrix,
        Ok("full") => FftDecoder::Full,
        _ => return Err("invalid PAR3_BENCH_FFT_DECODER".into()),
    };
    options.read_strategy = match std::env::var("PAR3_BENCH_READ_STRATEGY").as_deref() {
        Err(std::env::VarError::NotPresent) => options.read_strategy,
        Ok("sequential") => ReadStrategy::Sequential,
        Ok("positioned") => ReadStrategy::positioned(),
        Ok("prefetch") => ReadStrategy::prefetch(),
        _ => return Err("invalid PAR3_BENCH_READ_STRATEGY".into()),
    };
    let mut access = DiskSourceAccess::with_options(options.clone());
    let mut sources = Vec::new();
    for (index, path) in files(data, "bin")?.into_iter().enumerate() {
        let id = SourceId(index as u64);
        sources.push(CreationSource {
            name: path
                .file_name()
                .ok_or("missing filename")?
                .to_str()
                .ok_or("non-UTF8 filename")?
                .to_owned(),
            source: id,
        });
        access.insert(id, path);
    }
    if operation == "inside" {
        // DATA holds one `.zip` or `.7z` archive; CARRIERS is the scratch
        // directory and OUTPUT receives the archive with PAR3 inside it.
        if args.len() != 10 || args[6] != "cauchy" {
            return Err("inside needs cauchy BLOCK RECOVERY INTERLEAVE".into());
        }
        let mut archives = files(data, "zip")?;
        archives.extend(files(data, "7z")?);
        let [archive] = archives.as_slice() else {
            return Err("inside needs exactly one archive".into());
        };
        let name = archive
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("non-UTF8 filename")?
            .to_owned();
        let mut access = DiskSourceAccess::with_options(options.clone());
        access.insert(SourceId(0), archive.clone());
        let access = Arc::new(Counted(access));
        let settings = CreationOptions {
            block_size: args[7].parse()?,
            recovery_count: args[8].parse()?,
            codec: CreationCodec::Cauchy,
            execution: options.clone(),
            ..CreationOptions::default()
        };
        let before = options.diagnostics.source_io();
        let start = Instant::now();
        let plan = par3_rs::inside::InsertionPlan::build(
            access,
            SourceId(0),
            &name,
            settings,
            &par3_rs::inside::ContainerLimits::default(),
        )?;
        metric("inside_plan", start, before, &options);
        let before = options.diagnostics.source_io();
        let start = Instant::now();
        plan.execute(&output.join(&name), carriers)?;
        metric("inside", start, before, &options);
        println!("{{\"output_bytes\":{}}}", plan.requirements().output_bytes);
    } else if sources.is_empty() {
        return Err("no benchmark inputs".into());
    } else if operation == "create" {
        if args.len() != 10 {
            return Err("creation needs CODEC BLOCK RECOVERY INTERLEAVE".into());
        }
        let recovery_count: u64 = args[8].parse()?;
        let interleave: u64 = args[9].parse()?;
        let capacity = recovery_count.div_ceil(interleave + 1).next_power_of_two();
        let codec = match args[6].as_str() {
            "cauchy" => CreationCodec::Cauchy,
            "fft" => CreationCodec::Fft {
                capacity_log2: capacity.ilog2() as i8,
                interleave,
            },
            _ => return Err("unknown codec".into()),
        };
        // PAR3_BENCH_CREATOR replaces the Creator packet text, so a set can
        // be compared byte for byte with another tool's output.
        let creator = match std::env::var("PAR3_BENCH_CREATOR") {
            Ok(text) => text,
            Err(std::env::VarError::NotPresent) => CreationOptions::default().creator,
            Err(_) => return Err("invalid PAR3_BENCH_CREATOR".into()),
        };
        let settings = CreationOptions {
            block_size: args[7].parse()?,
            recovery_count,
            codec,
            creator,
            execution: options.clone(),
            ..CreationOptions::default()
        };
        let form = Form::from_env()?;
        let inputs = || -> Result<Vec<CreationInput>> {
            sources
                .iter()
                .map(|source| {
                    let path = data.join(&source.name);
                    let name = &source.name;
                    Ok(match form {
                        Form::Positioned => {
                            CreationInput::positioned(name, std::fs::File::open(path)?)
                        }
                        Form::Forward => {
                            let file = std::fs::File::open(path)?;
                            CreationInput::forward(name, file.metadata()?.len(), file)
                        }
                        _ => CreationInput::path(name, path),
                    })
                })
                .collect()
        };
        let access = Arc::new(Counted(access));
        let before = options.diagnostics.source_io();
        let start = Instant::now();
        let plan = match form {
            Form::Provider => CreationPlan::build(access, &sources, settings)?,
            _ => CreationPlan::from_inputs(inputs()?, settings)?,
        };
        metric("plan", start, before, &options);
        let requirements = plan.requirements();
        println!(
            "{{\"blocks\":{},\"source_bytes\":{},\"scratch_bytes\":{},\"cohorts\":{},\"field\":\"{:?}\"}}",
            requirements.blocks,
            requirements.source_bytes,
            requirements.scratch_bytes,
            requirements.cohorts,
            requirements.field
        );
        let before = options.diagnostics.source_io();
        let start = Instant::now();
        let written = match form {
            Form::Provider | Form::Path | Form::Positioned | Form::Forward => {
                plan.execute(&carriers.join("set"), output)?.len()
            }
            Form::Output | Form::Memory => {
                let scratch = if form == Form::Memory {
                    CreationScratch::Memory
                } else {
                    CreationScratch::Directory(output)
                };
                plan.execute_to("set", &LocalFiles::new(carriers), scratch)?
                    .len()
            }
            Form::Sink => {
                let mut sink = Append(std::fs::File::create_new(carriers.join("set.stream"))?);
                plan.write_carriers("set", &mut sink, CreationScratch::Directory(output))?;
                requirements.output_sizes.len()
            }
        };
        metric("create", start, before, &options);
        println!("{{\"carriers\":{written}}}");
    } else {
        let paths = files(carriers, "par3")?;
        let mut carrier_ids = Vec::new();
        for (index, path) in paths.into_iter().enumerate() {
            let id = SourceId(sources.len() as u64 + index as u64);
            access.insert(id, path);
            carrier_ids.push(id);
        }
        let access = Arc::new(Counted(access));
        let before = options.diagnostics.source_io();
        let start = Instant::now();
        let mut session = None;
        let mut packets = 0;
        for id in carrier_ids {
            let mut scanner =
                PacketScanner::new(access.clone(), id, options.clone(), ScanLimits::default())?;
            loop {
                match scanner.poll()? {
                    ScanEvent::Packet(packet) => {
                        packets += 1;
                        if operation != "scan" {
                            if session.is_none() {
                                session = Some(Par3RepairSession::new(
                                    packet.input_set_id(),
                                    access.clone(),
                                    options.clone(),
                                )?);
                            }
                            session.as_mut().ok_or("missing session")?.merge(packet)?;
                        }
                    }
                    ScanEvent::End => break,
                    ScanEvent::NeedData { .. } => return Err("incomplete benchmark carrier".into()),
                }
            }
        }
        metric(
            if operation == "scan" {
                "scan"
            } else {
                "ingest"
            },
            start,
            before,
            &options,
        );
        println!("{{\"packets\":{packets}}}");
        if operation == "scan" {
            return Ok(());
        }
        let mut session = session.ok_or("no authenticated packets")?;
        for source in &sources {
            session.bind_file(&source.name, source.source)?;
        }
        if operation == "placement" {
            let layout = session.layout()?.ok_or("incomplete metadata")?;
            let before = options.diagnostics.source_io();
            let start = Instant::now();
            // Search the last full extent so the candidate scan traverses a file.
            let file = &layout.files()[0];
            let extent = file
                .extents
                .iter()
                .rposition(|e| e.range.end - e.range.start == layout.block_size())
                .ok_or("no full extent")?;
            let report = search_extent(
                &layout,
                0,
                extent,
                access.as_ref(),
                &[sources[0].source],
                &PlacementOptions::default(),
                &options,
            )?;
            metric("placement", start, before, &options);
            if report.matches.is_empty() {
                return Err("benchmark placement did not find the expected extent".into());
            }
            println!(
                "{{\"matches\":{},\"placement_read_bytes\":{}}}",
                report.matches.len(),
                report.read_bytes
            );
        } else if operation == "column" {
            column_repair(&mut session, data, &sources, &options)?;
        } else {
            let before = options.diagnostics.source_io();
            let start = Instant::now();
            let assessment = session.assess()?;
            let status = assessment.status;
            let lost = assessment.lost_blocks.len();
            metric("assess", start, before, &options);
            println!("{{\"status\":\"{status:?}\",\"lost_blocks\":{}}}", lost);
            if operation == "reassess" {
                let before = options.diagnostics.source_io();
                let start = Instant::now();
                for _ in 0..100 {
                    session.assess()?;
                }
                metric("reassess_100", start, before, &options);
                if options.diagnostics.source_io().read_bytes != before.read_bytes {
                    return Err("unchanged reassessment reread sources".into());
                }
            }
            match operation {
                "verify" | "reassess" if status == RepairStatus::Complete => {}
                "assess" => {}
                "repair" if status == RepairStatus::Ready => {
                    let before = options.diagnostics.source_io();
                    let start = Instant::now();
                    let report = session.repair(output, false).inspect_err(|_| {
                        let io = options.diagnostics.file_io();
                        eprintln!(
                            "{{\"failed_repair_seconds\":{:.3},\"file_read_bytes\":{},\"file_read_calls\":{},\"file_write_bytes\":{},\"file_opens\":{},\"snapshots\":{},\"scan_work_used\":{}}}",
                            start.elapsed().as_secs_f64(),
                            io.read_bytes,
                            io.read_calls,
                            io.write_bytes,
                            options.diagnostics.file_opens(),
                            SNAPSHOTS.load(Ordering::Relaxed),
                            options.scan_work.used()
                        );
                    })?;
                    metric("repair", start, before, &options);
                    println!(
                        "{{\"installed\":{},\"reconstructed_blocks\":{}}}",
                        report.installed.len(),
                        report.reconstructed_blocks
                    );
                }
                _ => return Err("unexpected operation or readiness".into()),
            }
        }
    }
    for stage in [
        Stage::Container,
        Stage::Scan,
        Stage::Metadata,
        Stage::Verify,
        Stage::Assess,
        Stage::Placement,
        Stage::Create,
        Stage::Encode,
        Stage::Decode,
        Stage::Repair,
    ] {
        let snapshot = options.diagnostics.stage(stage);
        println!(
            "{{\"internal_stage\":\"{stage:?}\",\"seconds\":{:.9},\"calls\":{}}}",
            snapshot.elapsed.as_secs_f64(),
            snapshot.calls
        );
    }
    let io = options.diagnostics.file_io();
    println!(
        "{{\"file_read_bytes\":{},\"file_read_calls\":{},\"file_write_bytes\":{},\"file_write_calls\":{},\"file_opens\":{},\"file_clones\":{},\"file_in_place\":{},\"snapshots\":{},\"scan_work_used\":{},\"memory_limit\":{},\"workers\":{}}}",
        io.read_bytes,
        io.read_calls,
        io.write_bytes,
        io.write_calls,
        options.diagnostics.file_opens(),
        options.diagnostics.file_clones(),
        options.diagnostics.file_in_place_repairs(),
        SNAPSHOTS.load(Ordering::Relaxed),
        options.scan_work.used(),
        options.memory.limit(),
        options.workers
    );
    // The verification order that ran and the mount kinds that chose it;
    // `whole_file_first` and `mount_kind` appear when every file agreed.
    let order = options.diagnostics.verify_order();
    let mut line = format!(
        "{{\"mount_local\":{},\"mount_remote\":{},\"mount_unknown\":{},\"verify_whole_first\":{},\"verify_single_pass\":{}",
        order.local, order.remote, order.unknown, order.whole_first, order.single_pass
    );
    match (order.whole_first, order.single_pass) {
        (0, 0) => {}
        (_, 0) => line.push_str(",\"whole_file_first\":true"),
        (0, _) => line.push_str(",\"whole_file_first\":false"),
        _ => {}
    }
    for (name, count) in [
        ("local", order.local),
        ("remote", order.remote),
        ("unknown", order.unknown),
    ] {
        if count != 0 && count == order.local + order.remote + order.unknown {
            line.push_str(&format!(",\"mount_kind\":\"{name}\""));
        }
    }
    println!("{line}}}");
    let source = options.diagnostics.source_io();
    let admission = options.diagnostics.admission();
    println!(
        "{{\"file_read_calls\":{},\"file_write_calls\":{},\"source_read_calls\":{},\"stripe_bytes\":{},\"stripe_buffers\":{},\"stripe_narrowed\":{},\"stripe_passes\":{}}}",
        io.read_calls,
        io.write_calls,
        source.read_calls,
        admission.stripe_bytes,
        admission.stripe_buffers,
        options.diagnostics.waits().stripe_narrowed,
        options.diagnostics.amplification().stripe_passes,
    );
    println!(
        "{{\"fft_decoder\":\"{:?}\",\"fft_transform_calls\":{}}}",
        options.fft_decoder,
        options.diagnostics.codec().transform_calls
    );
    Ok(())
}
