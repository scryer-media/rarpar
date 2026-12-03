package par3bench

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/scryer-media/rarpar/bench/rarpar-bench/internal/bench"
	"github.com/scryer-media/rarpar/bench/rarpar-bench/internal/procmeasure"
)

const (
	// ResultsSchema names the results.json layout. v2 dropped the v1
	// durability fields: every rarpar row runs buffered (see
	// Results.BufferedArgs), so no row records a durability mode. v3 split
	// the rarpar repair rows in two: rarpar-wN repairs in place and keeps no
	// backup, rarpar-wN-backup keeps a numbered `.1` backup of every file it
	// repairs, as the reference does (see Results.BackupArgs). A v2
	// rarpar-wN repair row kept that backup. v4 added the PAR2 rows
	// (par2-rs, par2cmdline-turbo) on the sets that ask for them (Config.PAR2)
	// and each set's posting shape; a v3 file reads the same, with no PAR2 rows.
	ResultsSchema   = "rarpar-par3-bench-v4"
	resultsSchemaV3 = "rarpar-par3-bench-v3"

	OpCreate        = "create"
	OpVerify        = "verify"
	OpVerifyDamaged = "verify-damaged"
	OpRepair        = "repair"

	ToolReference = "reference"
	ToolCandidate = "rarpar"
	// ToolPAR2 is rarpar's PAR2 engine (`rarpar par`) and ToolPAR2Turbo is
	// par2cmdline-turbo (only with Options.PAR2Turbo). Each is one row, named
	// as its tool, at the tool's default thread count, on the sets that ask
	// for PAR2 rows (Config.PAR2).
	ToolPAR2      = "par2-rs"
	ToolPAR2Turbo = "par2cmdline-turbo"

	// StatusOK, StatusFailed and StatusDNF are the run statuses. DNF ("did not
	// finish") is only ever given to the reference: a reference that exits
	// non-zero, times out, or writes no or truncated carriers is recorded and
	// the matrix carries on. It never fails the run or skips a rarpar row.
	StatusOK     = "ok"
	StatusFailed = "failed"
	StatusDNF    = "dnf"

	// FailureMissingRSS marks a run whose process exited but whose peak RSS
	// the harness did not capture. It is a harness bug, so it fails the run
	// for either tool and is never turned into a reference DNF.
	FailureMissingRSS = procmeasure.FailureMissingRSS

	// DefaultTimeout bounds every timed process ("per row": a row that hits it
	// is finished, see StatusDNF). Set C Cauchy on the reference otherwise
	// runs for hours.
	DefaultTimeout = 20 * time.Minute

	carrierName = "set.par3"
	par2Name    = "set.par2"
)

// isPAR2Tool reports whether a row is one of the PAR2 rows.
func isPAR2Tool(tool string) bool { return tool == ToolPAR2 || tool == ToolPAR2Turbo }

// KnownOps lists every operation in run order.
var KnownOps = []string{OpCreate, OpVerify, OpVerifyDamaged, OpRepair}

// DefaultOps is what a run measures unless told otherwise.
var DefaultOps = []string{OpCreate, OpVerify, OpRepair}

// KernelVariant is an optional extra candidate row: the same binary with an
// environment override, typically a kernel pin. Variants are data, not code:
// the harness does not know which variables a given rarpar build honours, and
// a variable the build ignores simply reproduces the default row.
type KernelVariant struct {
	Name string   `json:"name"`
	Env  []string `json:"env"`
}

// ParseKernelVariant reads "name:VAR=value[,VAR=value...]".
func ParseKernelVariant(text string) (KernelVariant, error) {
	name, assignments, found := strings.Cut(text, ":")
	if !found || name == "" || assignments == "" {
		return KernelVariant{}, fmt.Errorf("kernel variant %q: want name:VAR=value[,VAR=value]", text)
	}
	if strings.ContainsAny(name, " /\\") {
		return KernelVariant{}, fmt.Errorf("kernel variant name %q may not contain spaces or slashes", name)
	}
	variant := KernelVariant{Name: name}
	for _, assignment := range strings.Split(assignments, ",") {
		key, _, ok := strings.Cut(assignment, "=")
		if !ok || key == "" {
			return KernelVariant{}, fmt.Errorf("kernel variant %q: %q is not VAR=value", text, assignment)
		}
		variant.Env = append(variant.Env, assignment)
	}
	return variant, nil
}

// Options configures one suite run.
type Options struct {
	Reference string
	Candidate string
	// PAR2Turbo is par2cmdline-turbo; empty leaves its PAR2 row out.
	PAR2Turbo      string
	EnginePerf     string
	Work           string
	Out            string
	Profile        Profile
	Ops            []string
	Warmups        int
	Repeats        int
	Workers        []int
	PinCPUs        string
	KernelVariants []KernelVariant
	IOCount        bool
	MachineLabel   string
	CandidateArgs  []string
	// EnginePerfMemoryMiB is engine_perf's memory budget (the CLI default is 256).
	EnginePerfMemoryMiB int
	KeepStages          bool
	// Timeout bounds every timed process (default DefaultTimeout).
	Timeout time.Duration
	// ReferenceTimeout bounds every reference process (default: Timeout).
	ReferenceTimeout time.Duration
	// Targets are the storage locations every row runs on, interleaved.
	// Empty means one unnamed target at Work.
	Targets []Target
	// Rows selects the timed row kinds (KnownRowKinds). Empty means the
	// reference and rarpar, plus engine when EngineWorkers is set.
	Rows []string
	// EngineWorkers adds timed engine_perf rows (needs EnginePerf), one per
	// worker count; EngineVariants adds env-variant rows of them, as
	// KernelVariants does for rarpar.
	EngineWorkers  []int
	EngineVariants []KernelVariant
	// DropCaches drops the page cache before every timed run (Linux, root).
	DropCaches bool
	// Perf asks for the untimed Linux perf pass after each op's timed runs
	// (see PerfOptions); the zero value runs none.
	Perf PerfOptions
	Log  io.Writer
}

// Variant is one benchmarked tool configuration.
type Variant struct {
	Name    string   `json:"name"`
	Tool    string   `json:"tool"`
	Workers int      `json:"workers,omitempty"`
	Kernel  string   `json:"kernel,omitempty"`
	Env     []string `json:"env,omitempty"`
	// Backup marks a rarpar repair row that keeps a numbered backup
	// (`<file>.1`) of every file it repairs, as par3cmdline always does:
	// the row that is like for like with the reference on bytes written. It
	// runs repair only, and its name ends in "-backup". Every other rarpar
	// row repairs in place and keeps no backup (see Results.BackupArgs).
	Backup bool `json:"backup,omitempty"`
	// Target is the storage target the row runs on; its name is the
	// suffix after "@" in Name. Empty for a run with one unnamed target.
	Target string `json:"target,omitempty"`
}

// RunsOp reports whether the row runs op at all: a backup row runs repair
// only, every other row runs every op.
func (v Variant) RunsOp(op string) bool {
	return !v.Backup || op == OpRepair
}

// dirName is the variant's short stage-directory name. Stage paths are kept
// short on purpose: see ReferencePathBudget.
func (v Variant) dirName() string {
	switch v.Tool {
	case ToolReference:
		return "ref"
	case ToolPAR2:
		return "p2"
	case ToolPAR2Turbo:
		return "p2t"
	}
	name, _, _ := strings.Cut(v.Name, "@")
	return strings.TrimPrefix(name, "rarpar-")
}

// Variants expands the reference, then per worker count a rarpar row and its
// backup row, then one row per kernel variant and worker count. The rarpar
// row (rarpar-wN) runs every op; its repair is the candidate's in-place
// default, which keeps no backup. The backup row (rarpar-wN-backup) runs
// repair only and keeps a numbered `.1` backup of every file it repairs, as
// the reference always does, so it is the row that is like for like with
// the reference on bytes written (see probeBackup). Kernel rows repair in
// place. Every rarpar row runs buffered: durability is the caller's concern,
// not PAR3's, so the bench measures the plain buffered command and never
// passes --fsync (see probeBuffered).
func Variants(workers []int, kernels []KernelVariant) []Variant {
	variants := []Variant{{Name: "reference", Tool: ToolReference}}
	for _, count := range workers {
		variants = append(variants,
			Variant{Name: fmt.Sprintf("rarpar-w%d", count), Tool: ToolCandidate, Workers: count},
			Variant{Name: fmt.Sprintf("rarpar-w%d-backup", count), Tool: ToolCandidate, Workers: count, Backup: true})
	}
	for _, kernel := range kernels {
		for _, count := range workers {
			variants = append(variants, Variant{
				Name: fmt.Sprintf("rarpar-w%d-%s", count, kernel.Name), Tool: ToolCandidate,
				Workers: count, Kernel: kernel.Name, Env: kernel.Env,
			})
		}
	}
	return variants
}

// PAR2Rows are the PAR2 rows; they run only on the sets that ask for them
// (Config.PAR2).
func PAR2Rows() []Variant {
	return []Variant{{Name: ToolPAR2, Tool: ToolPAR2}, {Name: ToolPAR2Turbo, Tool: ToolPAR2Turbo}}
}

// EngineRows lists the timed engine_perf rows: one per worker count, then one
// per env variant, named like the rarpar rows. They run buffered too (see
// engineCommand).
func EngineRows(workers []int, variants []KernelVariant) []Variant {
	var rows []Variant
	for _, count := range workers {
		rows = append(rows, Variant{Name: fmt.Sprintf("engine-w%d", count), Tool: ToolEngine, Workers: count})
	}
	for _, variant := range variants {
		for _, count := range workers {
			rows = append(rows, Variant{Name: fmt.Sprintf("engine-w%d-%s", count, variant.Name), Tool: ToolEngine,
				Workers: count, Kernel: variant.Name, Env: variant.Env})
		}
	}
	return rows
}

// MatrixRows is every timed row of a run: the CLI rows, the PAR2 rows and
// the engine rows, filtered to the selected kinds, then once per named target
// ("NAME@TARGET"). No kinds selects every kind but the PAR2 rows, which run
// only when named.
func MatrixRows(workers []int, kernels []KernelVariant,
	engineWorkers []int, engineVariants []KernelVariant, kinds []string, targets []Target) []Variant {
	all := append(append(Variants(workers, kernels), PAR2Rows()...), EngineRows(engineWorkers, engineVariants)...)
	var rows []Variant
	for _, row := range all {
		if (len(kinds) == 0 && !isPAR2Tool(row.Tool)) || contains(kinds, row.Tool) {
			rows = append(rows, row)
		}
	}
	if len(targets) == 0 || (len(targets) == 1 && targets[0].Name == "") {
		return rows
	}
	var expanded []Variant
	for _, target := range targets {
		for _, row := range rows {
			row.Name += "@" + target.Name
			row.Target = target.Name
			expanded = append(expanded, row)
		}
	}
	return expanded
}

// ValidatePinCPUs accepts an empty value, one CPU "N", or an inclusive range
// "N-M". That is the form both pinning paths apply as given (Linux taskset,
// the Windows affinity mask), so a value either takes effect or is refused
// here; a list such as "0,2" would be honoured by taskset and silently
// dropped by the Windows mask while the results still claimed a pin.
func ValidatePinCPUs(pin string) error {
	if pin == "" {
		return nil
	}
	low, high, ranged := strings.Cut(pin, "-")
	if !ranged {
		high = low
	}
	first, err1 := strconv.Atoi(low)
	last, err2 := strconv.Atoi(high)
	if err1 != nil || err2 != nil || first < 0 || last < first {
		return fmt.Errorf("--pin-cpus %q: want one CPU N or an inclusive range N-M", pin)
	}
	if last >= 64 {
		return fmt.Errorf("--pin-cpus %q: CPUs above 63 cannot be pinned (the Windows affinity mask is 64 bits)", pin)
	}
	return nil
}

// CheckVariantNames refuses a matrix with two rows of the same name, such as
// "--workers 1,1" or a kernel variant listed twice: their runs would merge
// into one row and every repeat count and median would be wrong.
func CheckVariantNames(variants []Variant) error {
	seen := map[string]bool{}
	for _, variant := range variants {
		if seen[variant.Name] {
			if name, _, _ := strings.Cut(variant.Name, "@"); strings.HasSuffix(name, "-backup") {
				return fmt.Errorf("row %q appears twice in the matrix; a kernel variant may not be named \"backup\": rarpar-wN-backup is the repair row that keeps backups", variant.Name)
			}
			return fmt.Errorf("row %q appears twice in the matrix; list each worker count and kernel variant once", variant.Name)
		}
		seen[variant.Name] = true
	}
	return nil
}

// RowsByOp lists, per operation, the row names a matrix produces. Every row
// runs every operation except a backup row, which runs repair only; a
// PAR-inside set narrows them when it runs (see carrierRuns), and so does a
// candidate that cannot repair in place (see probeBackup).
func RowsByOp(variants []Variant, ops []string) map[string][]string {
	rows := map[string][]string{}
	for _, op := range ops {
		for _, variant := range variants {
			if variant.RunsOp(op) {
				rows[op] = append(rows[op], variant.Name)
			}
		}
	}
	return rows
}

// Binary identifies an executable the run used.
type Binary struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Version string `json:"version,omitempty"`
}

// RepairCheck is the post-repair comparison against the original inputs.
type RepairCheck struct {
	Match      bool     `json:"match"`
	Mismatched []string `json:"mismatched,omitempty"`
	ExtraFiles []string `json:"extra_files,omitempty"`
	// Backups lists the ExtraFiles that are numbered backups of a protected
	// file (`<name>.<n>`): the damaged originals the repair kept.
	Backups []string `json:"backups,omitempty"`
}

// RunRecord is one process run.
type RunRecord struct {
	Config  string `json:"config"`
	Op      string `json:"op"`
	Variant string `json:"variant"`
	Tool    string `json:"tool"`
	Workers int    `json:"workers,omitempty"`
	Kernel  string `json:"kernel,omitempty"`
	// Canonical marks the untimed reference create that seeds the canonical
	// carriers. It is only recorded when it did not finish (StatusDNF).
	Canonical bool   `json:"canonical,omitempty"`
	Warmup    bool   `json:"warmup"`
	Repeat    int    `json:"repeat"`
	Position  int    `json:"position"`
	Command   string `json:"command"`
	// Target and Storage say where the run's bytes lived; NFS is the NFS
	// client's counters moved during the run (only on an NFS target),
	// Engine the engine's own disk-work counters (engine rows only), and
	// LoadAverage the 1-minute load average of the machine the harness ran
	// on, sampled just before the run.
	Target      string          `json:"target,omitempty"`
	Storage     *Storage        `json:"storage,omitempty"`
	NFS         *NFSStats       `json:"nfs,omitempty"`
	Engine      *EngineCounters `json:"engine,omitempty"`
	LoadAverage float64         `json:"load_average,omitempty"`
	DropCaches  bool            `json:"drop_caches,omitempty"`
	Measurement
	// Status is "ok", "failed" or "dnf" (reference only). A reference run is
	// "failed" when it ran but contradicted itself or the harness
	// (reference-nondeterministic, repair-mismatch, start-failed,
	// harness-missing-rss); those fail the run.
	Status     string `json:"status"`
	Failure    string `json:"failure,omitempty"`
	Error      string `json:"error,omitempty"`
	StderrTail string `json:"stderr_tail,omitempty"`
	// StderrLine is the last non-empty line the process printed (stderr,
	// else stdout), recorded for every run that did not finish cleanly.
	StderrLine string       `json:"stderr_line,omitempty"`
	Identity   *Identity    `json:"identity,omitempty"`
	Repair     *RepairCheck `json:"repair,omitempty"`
}

// IOCountRecord is one untimed strace pass.
type IOCountRecord struct {
	Config  string   `json:"config"`
	Op      string   `json:"op"`
	Variant string   `json:"variant"`
	Counts  IOCounts `json:"counts"`
	Error   string   `json:"error,omitempty"`
}

// EnginePerfRecord is one untimed engine_perf stage-breakdown pass.
type EnginePerfRecord struct {
	Config      string            `json:"config"`
	Op          string            `json:"op"`
	Workers     int               `json:"workers"`
	WallSeconds float64           `json:"wall_seconds"`
	Lines       []json.RawMessage `json:"lines"`
	Error       string            `json:"error,omitempty"`
}

// ConfigSummary is a configuration plus its derived sizes.
type ConfigSummary struct {
	Config
	DatasetBytes int64 `json:"dataset_bytes"`
	InputBlocks  int64 `json:"input_blocks"`
	CapacityLog2 int   `json:"capacity_log2,omitempty"`
	// CanonicalSource is the tool whose create produced the carriers every
	// verify and repair read: "reference" normally, "rarpar" when the
	// reference's seed create did not finish. PAR2CanonicalSource is the
	// tool whose untimed create wrote the PAR2 set every PAR2 verify and
	// repair read: par2cmdline-turbo when the run has it, else par2-rs.
	CanonicalSource     string `json:"canonical_source,omitempty"`
	PAR2CanonicalSource string `json:"par2_canonical_source,omitempty"`
	// The shape, recorded so rows can be joined with other suites' rows of
	// the same payload bytes, block size and lost blocks: LostBlocks is the
	// damage's block count, PAR2SourceBlocks the blocks PAR2 would need at
	// this block size (it packs no tails), and PAR2Equivalent whether PAR2
	// can express the shape at all (at most 32768 source and recovery
	// blocks, and no carrier: PAR2 has no PAR-inside).
	LostBlocks       int   `json:"lost_blocks"`
	PAR2SourceBlocks int64 `json:"par2_source_blocks,omitempty"`
	PAR2Equivalent   bool  `json:"par2_equivalent"`
	// MeasuredRepeats is the measured runs per row after MaxRepeats.
	MeasuredRepeats int `json:"measured_repeats"`
	// CarrierBytes and CarrierSHA256 describe the protected carrier after
	// the reference's insert (carrier sets only).
	CarrierBytes  int64  `json:"carrier_bytes,omitempty"`
	CarrierSHA256 string `json:"carrier_sha256,omitempty"`
}

// fillShape records the join keys for a configuration whose block size and
// recovery count are known.
func (s *ConfigSummary) fillShape(dataset Dataset) {
	s.LostBlocks = s.Damage.LostBlocks()
	if s.Carrier != "" {
		s.PAR2Equivalent = false
		return
	}
	s.InputBlocks = InputBlocks(dataset, s.BlockSize)
	s.PAR2SourceBlocks = par2SourceBlocks(dataset, s.BlockSize)
	s.PAR2Equivalent = s.PAR2SourceBlocks <= par2MaxSourceBlocks && s.Recovery <= par2MaxRecoveryBlocks
}

// measuredRepeats is the run's repeats, capped by the set's MaxRepeats.
func measuredRepeats(config Config, repeats int) int {
	if config.MaxRepeats > 0 && config.MaxRepeats < repeats {
		return config.MaxRepeats
	}
	return repeats
}

// Results is the evidence document a run writes.
type Results struct {
	Schema         string          `json:"schema"`
	StartedUTC     string          `json:"started_utc"`
	FinishedUTC    string          `json:"finished_utc"`
	Machine        bench.Machine   `json:"machine"`
	Profile        string          `json:"profile"`
	Ops            []string        `json:"ops"`
	Warmups        int             `json:"warmups"`
	Repeats        int             `json:"repeats"`
	Workers        []int           `json:"workers"`
	PinCPUs        string          `json:"pin_cpus,omitempty"`
	PinApplied     bool            `json:"pin_applied"`
	KernelVariants []KernelVariant `json:"kernel_variants,omitempty"`
	CandidateArgs  []string        `json:"candidate_args,omitempty"`
	// BufferedArgs records, per writing op, the arguments that make a
	// `rarpar par3 <op>` row buffered on this candidate, probed from its
	// --help: none from rarpar 0.7.0, which is buffered when run plain, and
	// `--buffered` before it. An op in BufferedUnsupported has no buffered
	// mode (`par3 repair` before 0.7.0): its rows run the plain command and
	// Notes say so. The bench never passes --fsync.
	BufferedArgs        map[string][]string `json:"buffered_args,omitempty"`
	BufferedUnsupported []string            `json:"buffered_unsupported,omitempty"`
	// BackupArgs records, per rarpar row that runs repair, the arguments
	// that select its repair mode on this candidate, probed from `par3
	// repair --help` (see backupArgsFromHelp). A rarpar-wN row (and every
	// kernel row) repairs in place and keeps no backup: nothing on a
	// candidate that lists --backup, `--no-backup` on one that lists only
	// --no-backup (0.7.0 and earlier). A rarpar-wN-backup row keeps a
	// numbered `.1` backup of every file it repairs, as the reference does:
	// `--backup`, or nothing on a candidate whose plain repair keeps one.
	// InPlaceUnsupported records a candidate whose help lists neither
	// switch: only its backup rows run repair, with the plain command, and
	// Notes say so.
	BackupArgs         map[string][]string `json:"backup_args,omitempty"`
	InPlaceUnsupported bool                `json:"in_place_unsupported,omitempty"`
	// TimeoutSeconds / ReferenceTimeoutSeconds bound each timed process.
	TimeoutSeconds          float64   `json:"timeout_seconds,omitempty"`
	ReferenceTimeoutSeconds float64   `json:"reference_timeout_seconds,omitempty"`
	Reference               Binary    `json:"reference"`
	Candidate               Binary    `json:"candidate"`
	PAR2Turbo               *Binary   `json:"par2cmdline_turbo,omitempty"`
	EnginePerf              *Binary   `json:"engine_perf,omitempty"`
	Variants                []Variant `json:"variants"`
	// Targets describes each storage target's mount; DropCaches records
	// that every timed run started with an empty page cache.
	Targets        []Storage          `json:"targets,omitempty"`
	DropCaches     bool               `json:"drop_caches,omitempty"`
	Rows           []string           `json:"rows,omitempty"`
	EngineWorkers  []int              `json:"engine_workers,omitempty"`
	EngineVariants []KernelVariant    `json:"engine_variants,omitempty"`
	Configs        []ConfigSummary    `json:"configs"`
	Runs           []RunRecord        `json:"runs"`
	IOCounts       []IOCountRecord    `json:"io_counts,omitempty"`
	EnginePerfRuns []EnginePerfRecord `json:"engine_perf_runs,omitempty"`
	// Perf is the untimed Linux perf pass that was asked for, and PerfRuns
	// its runs (see PerfOptions).
	Perf     *PerfPass `json:"perf,omitempty"`
	PerfRuns []PerfRun `json:"perf_runs,omitempty"`
	Notes    []string  `json:"notes,omitempty"`
	// DNF lists every reference row that did not finish. DNF rows do not
	// change Status.
	DNF      []string `json:"dnf,omitempty"`
	Status   string   `json:"status"`
	Failures []string `json:"failures,omitempty"`
	// RSSSummary is every rarpar row's peak RSS against its scenario's
	// reference, worst (lowest) reference/rarpar ratio first (see RSSSummary).
	RSSSummary []procmeasure.RSSScenario `json:"rss_summary,omitempty"`
}

type runner struct {
	options  Options
	results  *Results
	journal  *os.File
	guards   map[string]Binary
	failures []string
	// finished marks config/op/variant rows that already ended in DNF; their
	// remaining runs are skipped.
	finished map[string]bool
	// storage describes options.Targets, index for index.
	storage []Storage
}

// targetState is one target's directories for the configuration being run.
type targetState struct {
	storage   Storage
	dataDir   string
	canonical string
	stageRoot string
	// damaged holds a damaged copy of the dataset that read-only damaged
	// stages hard-link from, so they need no private copy per run.
	damaged string
	// par2 holds the PAR2 set the PAR2 rows' verify and repair read.
	par2 string
}

func (r *runner) logf(format string, args ...any) {
	if r.options.Log != nil {
		fmt.Fprintf(r.options.Log, "par3: "+format+"\n", args...)
	}
}

// RunSuite executes the suite and writes results.json, runs.jsonl and
// report.md under options.Out. It returns the results even when some runs
// failed; the error is reserved for a run that could not proceed at all.
func RunSuite(ctx context.Context, options Options) (*Results, error) {
	if err := validateOptions(&options); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(options.Out, 0o755); err != nil {
		return nil, err
	}
	journal, err := os.Create(filepath.Join(options.Out, "runs.jsonl"))
	if err != nil {
		return nil, err
	}
	defer journal.Close()

	results := &Results{
		Schema:         ResultsSchema,
		StartedUTC:     time.Now().UTC().Format(time.RFC3339),
		Machine:        CollectMachine(ctx, options.MachineLabel),
		Profile:        options.Profile.Name,
		Ops:            options.Ops,
		Warmups:        options.Warmups,
		Repeats:        options.Repeats,
		Workers:        options.Workers,
		PinCPUs:        options.PinCPUs,
		KernelVariants: options.KernelVariants,
		CandidateArgs:  options.CandidateArgs,
		Variants: MatrixRows(options.Workers, options.KernelVariants,
			options.EngineWorkers, options.EngineVariants, options.Rows, options.Targets),
		DropCaches:     options.DropCaches,
		Rows:           options.Rows,
		EngineWorkers:  options.EngineWorkers,
		EngineVariants: options.EngineVariants,
		BufferedArgs:   map[string][]string{},

		TimeoutSeconds:          options.Timeout.Seconds(),
		ReferenceTimeoutSeconds: options.ReferenceTimeout.Seconds(),
	}
	r := &runner{options: options, results: results, journal: journal, guards: map[string]Binary{}, finished: map[string]bool{}}
	for i, target := range options.Targets {
		if err := os.MkdirAll(target.Work, 0o755); err != nil {
			return nil, err
		}
		storage := DescribeStorage(target)
		r.storage = append(r.storage, storage)
		results.Targets = append(results.Targets, storage)
		r.logf("target %q: %s at %s (%s) %s", target.Name, storage.StorageLabel(), storage.MountPoint, storage.Source, storage.NFSOptions)
		if i > 0 && !contains(options.Rows, ToolReference) {
			// Only the first target's work path seeds the canonical set.
			continue
		}
		for _, warning := range referencePathWarnings(options.Profile, target.Work) {
			r.logf("WARNING: %s", warning)
			results.Notes = append(results.Notes, "work path: "+warning)
		}
	}
	if options.PinCPUs != "" {
		results.PinApplied = PinSupported()
		if !results.PinApplied {
			results.Notes = append(results.Notes, fmt.Sprintf("--pin-cpus %s requested but this host cannot pin processes (%s); runs are unpinned", options.PinCPUs, runtime.GOOS))
		}
	}
	if results.Reference, err = r.identify(ctx, options.Reference, "-V"); err != nil {
		return nil, err
	}
	if results.Candidate, err = r.identify(ctx, options.Candidate, "--version"); err != nil {
		return nil, err
	}
	if options.PAR2Turbo != "" {
		binary, err := r.identify(ctx, options.PAR2Turbo, "-V")
		if err != nil {
			return nil, err
		}
		results.PAR2Turbo = &binary
	}
	if options.EnginePerf != "" {
		binary, err := r.identify(ctx, options.EnginePerf, "")
		if err != nil {
			return nil, err
		}
		results.EnginePerf = &binary
	}
	if len(options.KernelVariants) > 0 {
		results.Notes = append(results.Notes, "kernel variants only change the environment; a rarpar build that does not read those variables reproduces its default row")
	}
	if options.IOCount {
		if ok, why := IOCountSupported(); !ok {
			results.Notes = append(results.Notes, "--iocount skipped: "+why)
			r.options.IOCount = false
		}
	}
	if err := r.startPerf(ctx); err != nil {
		return nil, err
	}
	if err := r.probeBuffered(ctx); err != nil {
		return nil, err
	}
	if err := r.probeBackup(ctx); err != nil {
		return nil, err
	}

	for _, config := range options.Profile.Configs {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		dataset, _ := options.Profile.Dataset(config.Dataset)
		summary := ConfigSummary{Config: config, DatasetBytes: dataset.TotalBytes(), MeasuredRepeats: measuredRepeats(config, options.Repeats)}
		summary.fillShape(dataset)
		if config.Codec == "fft" {
			summary.CapacityLog2 = config.CapacityLog2()
		}
		if summary.MeasuredRepeats < options.Repeats {
			results.Notes = append(results.Notes, fmt.Sprintf("%s: measured runs capped at %d (of %d) by the profile, to keep a slow host inside its session cap", config.ID, summary.MeasuredRepeats, options.Repeats))
		}
		results.Configs = append(results.Configs, summary)
		if err := r.runConfig(ctx, config, dataset, &results.Configs[len(results.Configs)-1]); err != nil {
			r.failures = append(r.failures, fmt.Sprintf("%s: %v", config.ID, err))
			r.logf("%s: %v", config.ID, err)
			var quarantined *quarantineError
			if errors.As(err, &quarantined) {
				break
			}
		}
	}
	if err := r.finishPerf(); err != nil {
		results.Notes = append(results.Notes, "perf pass: "+err.Error())
	}
	results.FinishedUTC = time.Now().UTC().Format(time.RFC3339)
	results.Failures = r.failures
	results.Status = StatusOK
	if len(r.failures) > 0 {
		results.Status = StatusFailed
	}
	results.RSSSummary = RSSSummary(results)
	if err := writeJSONFile(filepath.Join(options.Out, "results.json"), results); err != nil {
		return results, err
	}
	report := RenderReport(results)
	if err := os.WriteFile(filepath.Join(options.Out, "report.md"), []byte(report), 0o644); err != nil {
		return results, err
	}
	return results, nil
}

// CheckOps refuses an unknown operation and an operation named twice. A
// repeated operation would run its whole matrix twice under the same keys and
// merge both passes into one summary.
func CheckOps(ops []string) error {
	seen := make(map[string]bool, len(ops))
	for _, op := range ops {
		if !contains(KnownOps, op) {
			return fmt.Errorf("unknown op %q (known: %s)", op, strings.Join(KnownOps, ", "))
		}
		if seen[op] {
			return fmt.Errorf("op %q is listed more than once", op)
		}
		seen[op] = true
	}
	return nil
}

func validateOptions(options *Options) error {
	if options.Reference == "" || options.Candidate == "" {
		return errors.New("--reference and --candidate are required")
	}
	if (options.Work == "" && len(options.Targets) == 0) || options.Out == "" {
		return errors.New("--work (or --target) and --out are required")
	}
	if len(options.Ops) == 0 {
		options.Ops = DefaultOps
	}
	if err := CheckOps(options.Ops); err != nil {
		return err
	}
	if len(options.Workers) == 0 {
		options.Workers = []int{1, 8}
	}
	for _, workers := range options.Workers {
		if workers < 1 {
			return fmt.Errorf("worker count %d must be at least 1", workers)
		}
	}
	if options.Repeats < 1 {
		return errors.New("--repeats must be at least 1")
	}
	if options.Warmups < 0 {
		return errors.New("--warmups cannot be negative")
	}
	if options.EnginePerfMemoryMiB == 0 {
		options.EnginePerfMemoryMiB = 256
	}
	if options.Timeout < 0 || options.ReferenceTimeout < 0 {
		return errors.New("timeouts cannot be negative")
	}
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.ReferenceTimeout == 0 {
		options.ReferenceTimeout = options.Timeout
	}
	if err := options.Profile.Validate(); err != nil {
		return err
	}
	if err := ValidatePinCPUs(options.PinCPUs); err != nil {
		return err
	}
	if len(options.Rows) == 0 {
		options.Rows = []string{ToolReference, ToolCandidate, ToolPAR2}
		if options.PAR2Turbo != "" {
			options.Rows = append(options.Rows, ToolPAR2Turbo)
		}
		if len(options.EngineWorkers) > 0 {
			options.Rows = append(options.Rows, ToolEngine)
		}
	}
	for _, kind := range options.Rows {
		if !contains(KnownRowKinds, kind) {
			return fmt.Errorf("unknown row kind %q (known: %s)", kind, strings.Join(KnownRowKinds, ", "))
		}
	}
	if contains(options.Rows, ToolPAR2Turbo) && options.PAR2Turbo == "" {
		return errors.New("the par2cmdline-turbo row needs --par2")
	}
	if contains(options.Rows, ToolEngine) {
		if options.EnginePerf == "" || len(options.EngineWorkers) == 0 {
			return errors.New("engine rows need --engine-perf and --engine-workers")
		}
		for _, workers := range options.EngineWorkers {
			if workers < 1 {
				return fmt.Errorf("engine worker count %d must be at least 1", workers)
			}
		}
	}
	if len(options.Targets) == 0 {
		options.Targets = []Target{{Work: options.Work}}
	}
	names := map[string]bool{}
	for i := range options.Targets {
		target := &options.Targets[i]
		if len(options.Targets) > 1 && target.Name == "" {
			return errors.New("every target of a multi-target run needs a name")
		}
		if names[target.Name] {
			return fmt.Errorf("target %q listed twice", target.Name)
		}
		names[target.Name] = true
		if target.Work == "" {
			return fmt.Errorf("target %q has no work directory", target.Name)
		}
		absolute, err := filepath.Abs(target.Work)
		if err != nil {
			return err
		}
		target.Work = absolute
	}
	if options.Work == "" {
		options.Work = options.Targets[0].Work
	}
	if options.DropCaches {
		if ok, why := DropCachesSupported(); !ok {
			return errors.New("--drop-caches: " + why)
		}
	}
	rows := MatrixRows(options.Workers, options.KernelVariants,
		options.EngineWorkers, options.EngineVariants, options.Rows, options.Targets)
	if len(rows) == 0 {
		return errors.New("the selected row kinds leave no row to run")
	}
	if err := CheckVariantNames(rows); err != nil {
		return err
	}
	for _, path := range []*string{&options.Reference, &options.Candidate, &options.PAR2Turbo, &options.EnginePerf, &options.Work, &options.Out} {
		if *path == "" {
			continue
		}
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = absolute
	}
	for _, path := range []string{options.Reference, options.Candidate, options.PAR2Turbo, options.EnginePerf} {
		if path == "" {
			continue
		}
		if info, err := os.Stat(path); err != nil {
			return fmt.Errorf("binary %s: %w", path, err)
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("binary %s is not a regular file", path)
		}
	}
	return validatePerf(options)
}

// probeBuffered finds, from each writing op's own --help, the arguments that
// make `rarpar par3 <op>` buffered on this candidate (see
// bufferedArgsFromHelp) and records them in Results.BufferedArgs. An op with
// no buffered mode keeps the plain command; Results.BufferedUnsupported and
// a note say so.
func (r *runner) probeBuffered(ctx context.Context) error {
	for _, op := range []string{OpCreate, OpRepair} {
		if !contains(r.options.Ops, op) {
			continue
		}
		result, err := opHelp(ctx, r.options.Candidate, op, "--fsync/--buffered")
		if result.Failure == "binary-quarantined" {
			return r.quarantined(ctx, r.options.Candidate, "refused to start: "+fmt.Sprint(result.Err))
		}
		if err != nil {
			return err
		}
		if args, ok := bufferedArgsFromHelp(result.Stdout + result.Stderr); ok {
			r.results.BufferedArgs[op] = args
			continue
		}
		r.results.BufferedUnsupported = append(r.results.BufferedUnsupported, op)
		note := noBufferedModeNote(op)
		r.results.Notes = append(r.results.Notes, note)
		r.logf("%s", note)
	}
	return nil
}

// opHelp runs `candidate par3 <op> --help` for a flag probe; flags names the
// switches it looks for, for the error. A help screen that did not print
// says nothing about the flags, so a failed probe is an error rather than a
// guess that could run every row durable, or every repair row in the wrong
// backup mode.
func opHelp(ctx context.Context, candidate, op, flags string) (Result, error) {
	result := Run(ctx, Command{Path: candidate, Args: []string{"par3", op, "--help"}, Timeout: 30 * time.Second})
	if result.Failure != "" || result.ExitCode != 0 {
		return result, fmt.Errorf("probing `%s par3 %s --help` for %s failed (%s, exit %d): %s",
			candidate, op, flags, firstNonEmpty(result.Failure, "exit"), result.ExitCode, lastLine(result))
	}
	return result, nil
}

// probeBackup finds, from `rarpar par3 repair --help`, the arguments that
// select each rarpar repair row's mode on this candidate (see
// backupArgsFromHelp) and records them per row in Results.BackupArgs. A
// candidate whose help lists neither --backup nor --no-backup cannot be told
// to repair in place, so only its backup rows run repair, with the plain
// command; Results.InPlaceUnsupported and a note say so. Each repair run's
// backups are then checked against its row's mode (see backupProblem).
func (r *runner) probeBackup(ctx context.Context) error {
	if !contains(r.options.Ops, OpRepair) {
		return nil
	}
	result, err := opHelp(ctx, r.options.Candidate, OpRepair, "--backup/--no-backup")
	if result.Failure == "binary-quarantined" {
		return r.quarantined(ctx, r.options.Candidate, "refused to start: "+fmt.Sprint(result.Err))
	}
	if err != nil {
		return err
	}
	inPlace, backup, inPlaceOK := backupArgsFromHelp(result.Stdout + result.Stderr)
	if r.results.BackupArgs == nil {
		r.results.BackupArgs = map[string][]string{}
	}
	for _, variant := range r.results.Variants {
		switch {
		case variant.Tool != ToolCandidate:
		case variant.Backup:
			r.results.BackupArgs[variant.Name] = backup
		case inPlaceOK:
			r.results.BackupArgs[variant.Name] = inPlace
		}
	}
	if !inPlaceOK {
		r.results.InPlaceUnsupported = true
		note := noInPlaceRepairNote()
		r.results.Notes = append(r.results.Notes, note)
		r.logf("%s", note)
	}
	return nil
}

// backupArgsFromHelp reads a `rarpar par3 repair --help` screen and returns
// the arguments for an in-place row and for a backup row, and false for the
// in-place row when the help lists neither switch. A screen listing
// --backup (releases after 0.7.0, which repair in place by default) gives
// the backup row `--backup` and the in-place row nothing. One listing
// --no-backup instead (0.7.0 and earlier, which keep numbered backups by
// default) gives the in-place row `--no-backup` and the backup row nothing.
// One listing both gives each row its own switch. One listing neither can
// only run the plain command, on the backup rows alone.
func backupArgsFromHelp(help string) (inPlace, backup []string, inPlaceOK bool) {
	listsBackup, listsNoBackup := helpListsFlag(help, "--backup"), helpListsFlag(help, "--no-backup")
	switch {
	case listsBackup && listsNoBackup:
		return []string{"--no-backup"}, []string{"--backup"}, true
	case listsBackup:
		return []string{}, []string{"--backup"}, true
	case listsNoBackup:
		return []string{"--no-backup"}, []string{}, true
	default:
		return nil, []string{}, false
	}
}

// noInPlaceRepairNote is the results note for a candidate whose repair
// --help lists neither --backup nor --no-backup.
func noInPlaceRepairNote() string {
	return "`rarpar par3 repair --help` on this candidate lists neither --backup nor --no-backup, so it cannot be told to repair in place: only the rarpar-wN-backup rows ran repair, with the plain command, and each run had to leave a numbered backup; the in-place rarpar repair rows (rarpar-wN and kernel variants) did not run"
}

// bufferedArgsFromHelp reads a `rarpar par3 <op> --help` screen and returns
// the arguments that make the op buffered, or false when it has no buffered
// mode. A screen listing --buffered (rarpar 0.6.x and earlier, durable by
// default) takes it. One listing only --fsync (0.7.0 and later) is buffered
// when run plain, so it takes nothing: the bench never passes --fsync. One
// listing neither (`par3 repair` before 0.7.0) can only run the plain
// command, which syncs.
func bufferedArgsFromHelp(help string) ([]string, bool) {
	switch {
	case helpListsFlag(help, "--buffered"):
		return []string{"--buffered"}, true
	case helpListsFlag(help, "--fsync"):
		return []string{}, true
	default:
		return nil, false
	}
}

// noBufferedModeNote is the results note for an op whose --help lists
// neither --fsync nor --buffered.
func noBufferedModeNote(op string) string {
	return fmt.Sprintf("`rarpar par3 %s --help` on this candidate lists neither --fsync nor --buffered, so it has no buffered %s mode and every %s runs the plain command", op, op, op)
}

// helpListsFlag matches flag as a whole token of a help screen, so
// "--buffered-io" or "--no-buffered" does not count as "--buffered", and
// "--fsync-dirs" would not count as "--fsync".
func helpListsFlag(help, flag string) bool {
	for _, token := range strings.FieldsFunc(help, func(c rune) bool {
		return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == '[' || c == ']' || c == '=' || c == '|' || c == '<' || c == '(' || c == ')'
	}) {
		if token == flag {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (r *runner) timeoutFor(tool string) time.Duration {
	if tool == ToolReference {
		return r.options.ReferenceTimeout
	}
	return r.options.Timeout
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// quarantineError stops the run: a binary that vanished or changed under the
// harness (on Windows, almost always Defender) invalidates every later row.
type quarantineError struct{ message string }

func (e *quarantineError) Error() string { return e.message }

func (r *runner) identify(ctx context.Context, path, versionFlag string) (Binary, error) {
	digest, _, err := hashFile(path)
	if err != nil {
		return Binary{}, fmt.Errorf("binary %s: %w", path, err)
	}
	binary := Binary{Path: path, SHA256: digest}
	if versionFlag != "" {
		result := Run(ctx, Command{Path: path, Args: []string{versionFlag}, Timeout: 30 * time.Second})
		if result.Failure == "binary-quarantined" {
			return Binary{}, r.quarantined(ctx, path, "refused to start: "+fmt.Sprint(result.Err))
		}
		binary.Version = strings.TrimSpace(firstLine(result.Stdout + result.Stderr))
		if problem := versionProbeProblem(result, binary.Version); problem != "" {
			// A binary that cannot answer its version probe is not the tool
			// the run names; every row it ran would be a DNF or a failure
			// that says nothing about the tool.
			return Binary{}, fmt.Errorf("binary %s: version probe %s %s", path, versionFlag, problem)
		}
	}
	r.guards[path] = binary
	return binary, nil
}

// versionProbeProblem says why a version probe does not identify a binary,
// or "" when it exited 0 and printed a version.
func versionProbeProblem(result Result, version string) string {
	switch {
	case result.Failure != "":
		return fmt.Sprintf("failed (%s: %v)", result.Failure, result.Err)
	case result.ExitCode != 0:
		return fmt.Sprintf("exited %d: %s", result.ExitCode, lastLine(result))
	case version == "":
		return "exited 0 but printed no version"
	}
	return ""
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	return line
}

// checkBinaries re-hashes every binary before each operation batch. A binary
// that disappeared or changed is reported, never worked around.
func (r *runner) checkBinaries(ctx context.Context) error {
	for path, want := range r.guards {
		digest, _, err := hashFile(path)
		switch {
		case err != nil:
			return r.quarantined(ctx, path, fmt.Sprintf("is no longer readable (%v)", err))
		case digest != want.SHA256:
			return r.quarantined(ctx, path, fmt.Sprintf("changed on disk (sha256 %s, started as %s)", digest, want.SHA256))
		}
	}
	return nil
}

func (r *runner) quarantined(ctx context.Context, path, what string) error {
	message := fmt.Sprintf("binary %s %s", path, what)
	if runtime.GOOS == "windows" {
		message += "; this is the signature of an antivirus quarantine (Windows Defender). The harness does not evade it: restore or allow the binary and rerun"
		if evidence := defenderEvidence(ctx); evidence != "" {
			evidencePath := filepath.Join(r.options.Out, "defender-detections.json")
			if os.WriteFile(evidencePath, []byte(evidence), 0o644) == nil {
				message += "; recent detections saved to " + evidencePath
			}
		}
	}
	r.results.Notes = append(r.results.Notes, message)
	return &quarantineError{message: message}
}

// defenderEvidence reads (never changes) Defender's recent detections.
func defenderEvidence(ctx context.Context) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	result := Run(ctx, Command{
		Path:    "powershell",
		Args:    []string{"-NoProfile", "-NonInteractive", "-Command", "Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 20 | ConvertTo-Json -Depth 4"},
		Timeout: 60 * time.Second,
	})
	if result.Failure != "" {
		return ""
	}
	return result.Stdout
}

func (r *runner) record(record RunRecord) {
	r.results.Runs = append(r.results.Runs, record)
	if data, err := json.Marshal(record); err == nil {
		r.journal.Write(append(data, '\n'))
	}
	phase := "measure"
	if record.Warmup {
		phase = "warmup"
	}
	extra := ""
	if record.Identity != nil {
		extra = " carriers=" + record.Identity.Verdict()
	}
	if record.Repair != nil {
		extra = fmt.Sprintf(" repaired=%t backups=%d", record.Repair.Match, len(record.Repair.Backups))
	}
	if record.Canonical {
		phase = "canonical-seed"
	}
	if record.Status != StatusOK && record.Failure != "" {
		extra += " " + record.Failure
	}
	r.logf("%s %s %s %s#%d %.3fs user=%.3fs sys=%.3fs rss=%dMiB exit=%d %s%s",
		record.Config, record.Op, record.Variant, phase, record.Repeat, record.WallSeconds,
		record.UserSeconds, record.SysSeconds, record.MaxRSSBytes>>20, record.ExitCode, record.Status, extra)
}

func (r *runner) runConfig(ctx context.Context, config Config, dataset Dataset, summary *ConfigSummary) error {
	if err := r.checkBinaries(ctx); err != nil {
		return err
	}
	states := map[string]*targetState{}
	var first *targetState
	var manifest DatasetManifest
	for i, target := range r.options.Targets {
		state := &targetState{
			storage:   r.storage[i],
			dataDir:   filepath.Join(target.Work, "data", dataset.ID),
			canonical: filepath.Join(target.Work, "k", config.ID),
			stageRoot: filepath.Join(target.Work, "s", config.ID),
			par2:      filepath.Join(target.Work, "k2", config.ID),
		}
		var err error
		if manifest, err = EnsureDataset(state.dataDir, dataset, r.logf); err != nil {
			return fmt.Errorf("dataset %s on target %q: %w", dataset.ID, target.Name, err)
		}
		if err := os.RemoveAll(state.stageRoot); err != nil {
			return err
		}
		if !r.options.KeepStages {
			defer os.RemoveAll(state.stageRoot)
		}
		states[target.Name] = state
		if first == nil {
			first = state
		}
	}

	// The canonical carriers: one untimed reference create on the first
	// target, copied to the others. Every identity check compares against it,
	// and every verify and repair, ours included, reads it, so both tools
	// always work from the same recovery set on every target. A PAR-inside
	// set's canonical carrier is the reference's insert into the ZIP.
	var canonicalSet CarrierSet
	var source string
	var err error
	if config.Carrier != "" {
		if config, manifest, err = r.seedCarrier(ctx, config, dataset, first, summary); err != nil {
			return err
		}
		source = ToolReference
	} else if canonicalSet, source, err = r.seedCanonical(ctx, config, dataset, first.dataDir, first.canonical); err != nil {
		return err
	}
	summary.CanonicalSource = source
	par2Seeded := r.par2Seeded(config)
	if par2Seeded {
		if summary.PAR2CanonicalSource, err = r.seedPAR2(ctx, config, dataset, first); err != nil {
			return err
		}
	}
	for _, state := range states {
		if par2Seeded {
			defer os.RemoveAll(state.par2)
		}
		if state == first {
			continue
		}
		if err := copyDir(first.canonical, state.canonical); err != nil {
			return fmt.Errorf("copying the canonical carriers: %w", err)
		}
		if par2Seeded {
			if err := copyDir(first.par2, state.par2); err != nil {
				return fmt.Errorf("copying the PAR2 set: %w", err)
			}
		}
	}
	if contains(r.options.Ops, OpVerifyDamaged) && config.Carrier == "" {
		for _, state := range states {
			state.damaged = filepath.Join(filepath.Dir(filepath.Dir(state.canonical)), "x", config.ID)
			if err := resetDir(state.damaged); err != nil {
				return err
			}
			for _, file := range dataset.Files {
				if err := copyFile(filepath.Join(state.dataDir, file.Name), filepath.Join(state.damaged, file.Name)); err != nil {
					return err
				}
			}
			if err := ApplyDamage(state.damaged, dataset, config.BlockSize, config.Damage); err != nil {
				return err
			}
			defer os.RemoveAll(state.damaged)
		}
	}

	var failed []string
	runs := r.options.Warmups + measuredRepeats(config, r.options.Repeats)
	for _, op := range r.options.Ops {
		if err := r.checkBinaries(ctx); err != nil {
			return err
		}
		if config.Carrier != "" && (op == OpCreate || op == OpVerifyDamaged) {
			// The reference's insert writes into the carrier and rarpar has
			// no insert, so there is no create pair to time. A damaged
			// verify is skipped too: both tools answer through par3cmdline's
			// exit codes there, which do not report damage.
			continue
		}
		var variants []Variant
		for _, variant := range r.results.Variants {
			if r.rowRuns(config, variant, op) {
				variants = append(variants, variant)
			}
		}
		for run := 0; run < runs; run++ {
			order := orderFor(variants, run)
			for position, variant := range order {
				key := rowKey(config.ID, op, variant.Name)
				if r.finished[key] {
					continue
				}
				record, err := r.runOne(ctx, op, config, dataset, manifest, states[variant.Target], canonicalSet, source, variant)
				if err != nil {
					return err
				}
				record.Warmup = run < r.options.Warmups
				record.Repeat = run
				if !record.Warmup {
					record.Repeat = run - r.options.Warmups
				}
				record.Position = position
				if settleRow(&record) {
					r.finished[key] = true
				}
				r.record(record)
				switch record.Status {
				case StatusDNF:
					r.noteDNF(record, runs-run-1)
				case StatusFailed:
					failed = append(failed, fmt.Sprintf("%s/%s/%s: %s", config.ID, op, variant.Name, record.Status))
				}
			}
		}
		// The untimed passes run once, on the first target.
		if r.options.IOCount && config.Carrier == "" {
			for _, variant := range variants {
				if variant.Tool != ToolEngine && !isPAR2Tool(variant.Tool) && variant.Target == r.options.Targets[0].Name {
					r.countIO(ctx, op, config, dataset, manifest, first.dataDir, first.canonical, first.stageRoot, variant)
				}
			}
		}
		r.perfPass(ctx, op, config, dataset, first, variants)
		if r.options.EnginePerf != "" && !contains(r.options.Rows, ToolEngine) && config.Carrier == "" {
			for _, workers := range r.options.Workers {
				r.enginePerf(ctx, op, config, dataset, first.dataDir, first.canonical, first.stageRoot, workers)
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d run(s) failed: %s", len(failed), strings.Join(dedupe(failed), "; "))
	}
	return nil
}

// copyDir copies every regular file of source into a fresh destination.
func copyDir(source, destination string) error {
	if err := resetDir(destination); err != nil {
		return err
	}
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		if err := copyFile(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func rowKey(config, op, variant string) string { return config + "/" + op + "/" + variant }

// seedCanonical writes the canonical carriers with the reference. When the
// reference does not finish, the seed is recorded as the reference create
// row's DNF and rarpar writes the canonical carriers instead, so every rarpar
// row still runs; identity verdicts are then unavailable for the set.
func (r *runner) seedCanonical(ctx context.Context, config Config, dataset Dataset, dataDir, canonical string) (CarrierSet, string, error) {
	if err := resetDir(canonical); err != nil {
		return CarrierSet{}, "", err
	}
	reference := Variant{Name: "reference", Tool: ToolReference}
	command := r.createCommand(config, dataset, dataDir, canonical, reference)
	seed := Run(ctx, command)
	if seed.Failure == "binary-quarantined" {
		return CarrierSet{}, "", r.quarantined(ctx, r.options.Reference, "refused to start")
	}
	failure, detail := referenceCreateProblem(seed, canonical, config)
	if failure == "" {
		set, err := ReadCarrierSet(canonical)
		return set, ToolReference, err
	}
	if err := ctx.Err(); err != nil {
		return CarrierSet{}, "", err
	}
	if !IsDNFFailure(failure) {
		return CarrierSet{}, "", fmt.Errorf("%s: the reference's canonical create failed (%s): %s %s", config.ID, failure, detail, lastLine(seed))
	}
	record := RunRecord{
		Config: config.ID, Op: OpCreate, Variant: reference.Name, Tool: ToolReference, Canonical: true, Warmup: true,
		Command: command.Describe(), Measurement: seed.Measurement, Status: StatusDNF, Failure: failure, Error: detail,
		StderrTail: seed.Stderr, StderrLine: lastLine(seed),
	}
	r.record(record)
	if contains(r.options.Ops, OpCreate) {
		// The timed reference create would repeat the same failure (or the
		// same timeout); its row is this DNF.
		for _, variant := range r.results.Variants {
			if variant.Tool == ToolReference {
				r.finished[rowKey(config.ID, OpCreate, variant.Name)] = true
			}
		}
	}
	r.noteDNF(record, -1)

	workers := 1
	for _, count := range r.options.Workers {
		if count > workers {
			workers = count
		}
	}
	fallback := Variant{Name: "rarpar-canonical", Tool: ToolCandidate, Workers: workers}
	if err := resetDir(canonical); err != nil {
		return CarrierSet{}, "", err
	}
	result := Run(ctx, r.createCommand(config, dataset, dataDir, canonical, fallback))
	if result.Failure != "" || result.ExitCode != 0 {
		if result.Failure == "binary-quarantined" {
			return CarrierSet{}, "", r.quarantined(ctx, r.options.Candidate, "refused to start")
		}
		return CarrierSet{}, "", fmt.Errorf("the reference did not finish the canonical create and rarpar's fallback create failed too (exit %d %s): %s",
			result.ExitCode, result.Failure, lastLine(result))
	}
	set, failure, detail := createOutputProblem(canonical, config)
	if failure != "" {
		return CarrierSet{}, "", fmt.Errorf("rarpar's fallback canonical create (%s): %s", failure, detail)
	}
	r.results.Notes = append(r.results.Notes, fmt.Sprintf("%s: the reference did not finish the canonical create, so rarpar (%d workers) wrote the carriers every verify and repair read; create identity verdicts are unavailable for this set", config.ID, workers))
	return set, ToolCandidate, nil
}

// settleRow applies the row rules to one finished run and reports whether
// its row is over. A reference that did not finish (IsDNFFailure) becomes
// DNF: recorded once, the row stops, and nothing about it fails the run. A
// rarpar run past its timeout stays failed and its row stops too, since every
// remaining run would only time out again.
func settleRow(record *RunRecord) bool {
	if record.Status == StatusOK {
		return false
	}
	if record.Tool == ToolReference && IsDNFFailure(record.Failure) {
		record.Status = StatusDNF
		return true
	}
	if record.Tool == ToolEngine && record.Failure == FailureEngineNotBuffered {
		// The build decides it, so every remaining run would fail the same
		// way.
		return true
	}
	return (record.Tool == ToolCandidate || isPAR2Tool(record.Tool)) && record.Failure == "timeout"
}

// IsDNFFailure reports whether a reference failure class means "did not
// finish": it timed out, was killed, exited non-zero, or left missing, short
// or unreadable carriers. Every other class (start-failed,
// reference-nondeterministic, repair-mismatch, harness-missing-rss) means the
// reference or the harness misbehaved, and that fails the run.
func IsDNFFailure(failure string) bool {
	switch failure {
	case "timeout", "signal", "no-carriers", "truncated-carriers", "unreadable-carriers":
		return true
	}
	return strings.HasPrefix(failure, "exit-")
}

// referenceCreateProblem classifies a reference create that did not finish:
// a failed or timed-out process, a non-zero exit, or carriers that are
// missing, unreadable or short of the requested recovery blocks.
func referenceCreateProblem(result Result, dir string, config Config) (string, string) {
	if result.Failure != "" {
		return result.Failure, fmt.Sprint(result.Err)
	}
	if result.ExitCode != 0 {
		return fmt.Sprintf("exit-%d", result.ExitCode), ""
	}
	_, failure, detail := createOutputProblem(dir, config)
	return failure, detail
}

// createOutputProblem reads a create's carrier directory and classifies it:
// unreadable, empty, or short of the requested recovery blocks. The failure
// is "" when the set is whole.
func createOutputProblem(dir string, config Config) (CarrierSet, string, string) {
	set, err := ReadCarrierSet(dir)
	if err != nil {
		return set, "unreadable-carriers", err.Error()
	}
	if len(set.Files) == 0 {
		return set, "no-carriers", "the create exited 0 but wrote no .par3 files"
	}
	if got := int64(len(set.recovery)); got != config.Recovery {
		return set, "truncated-carriers", fmt.Sprintf("%d of %d recovery blocks present", got, config.Recovery)
	}
	return set, "", ""
}

// noteDNF lists a DNF row in the results and the log.
func (r *runner) noteDNF(record RunRecord, skipped int) {
	text := fmt.Sprintf("%s/%s/%s: DNF %s", record.Config, record.Op, record.Variant, describeDNF(record))
	if record.Canonical {
		text += " (canonical seed create)"
	}
	if skipped > 0 {
		text += fmt.Sprintf("; its %d remaining run(s) skipped", skipped)
	}
	r.results.DNF = append(r.results.DNF, text)
	r.logf("%s", text)
}

// describeDNF is "exit 6: <stderr line>", "timeout after 20m0s", and so on.
func describeDNF(record RunRecord) string {
	var text string
	switch {
	case record.Failure == "timeout":
		text = "timeout after " + time.Duration(record.WallSeconds*float64(time.Second)).Round(time.Millisecond).String()
	case strings.HasPrefix(record.Failure, "exit-"):
		text = "exit " + strings.TrimPrefix(record.Failure, "exit-")
	default:
		text = fmt.Sprintf("%s (exit %d)", record.Failure, record.ExitCode)
	}
	if record.Error != "" && record.Failure != "timeout" {
		text += " (" + record.Error + ")"
	}
	if record.StderrLine != "" {
		text += ": " + record.StderrLine
	}
	return text
}

// lastLine is the last non-empty output line: stderr first, else stdout.
func lastLine(result Result) string {
	for _, text := range []string{result.Stderr, result.Stdout} {
		lines := strings.Split(strings.TrimSpace(text), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if line := strings.TrimSpace(lines[i]); line != "" {
				return line
			}
		}
	}
	return ""
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

// orderFor alternates the variant order every repeat so neither tool always
// runs on a cache the other just warmed.
func orderFor(variants []Variant, run int) []Variant {
	order := append([]Variant(nil), variants...)
	if run%2 == 1 {
		for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
			order[i], order[j] = order[j], order[i]
		}
	}
	return order
}

func (r *runner) createCommand(config Config, dataset Dataset, dataDir, outDir string, variant Variant) Command {
	names := make([]string, 0, len(dataset.Files))
	for _, file := range dataset.Files {
		names = append(names, file.Name)
	}
	block, count := strconv.FormatInt(config.BlockSize, 10), strconv.FormatInt(config.Recovery, 10)
	switch variant.Tool {
	case ToolPAR2:
		args := append(r.par2Globals(), "par", "create", "--base-path", dataDir, "--block-size", block,
			"--recovery-count", count, filepath.Join(outDir, par2Name))
		args = append(args, names...)
		return Command{Path: r.options.Candidate, Args: args, Dir: dataDir, PinCPUs: r.pin(), Timeout: r.timeoutFor(variant.Tool)}
	case ToolPAR2Turbo:
		args := append([]string{"c", "-q", "-s" + block, "-c" + count, "-B" + dataDir, filepath.Join(outDir, par2Name)}, names...)
		return Command{Path: r.options.PAR2Turbo, Args: args, Dir: dataDir, PinCPUs: r.pin(), Timeout: r.timeoutFor(variant.Tool)}
	}
	output := filepath.Join(outDir, carrierName)
	if variant.Tool == ToolReference {
		args := []string{"c", "-q", "-s" + strconv.FormatInt(config.BlockSize, 10), "-c" + strconv.FormatInt(config.Recovery, 10)}
		if config.Codec == "fft" {
			args = append(args, "-e8")
		}
		args = append(args, "-B"+dataDir, output)
		args = append(args, names...)
		return Command{Path: r.options.Reference, Args: args, Dir: dataDir, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolReference)}
	}
	args := append(r.candidateGlobals(variant), "par3", "create", output)
	args = append(args, names...)
	args = append(args, "--base-path", dataDir,
		"-s", strconv.FormatInt(config.BlockSize, 10),
		"-c", strconv.FormatInt(config.Recovery, 10))
	// Name the codec either way: FFT is the default from rarpar 0.11.0, Cauchy before it.
	if config.Codec == "fft" {
		args = append(args, "--codec", "fft", "--capacity-log2", strconv.Itoa(config.CapacityLog2()))
	} else {
		args = append(args, "--codec", "cauchy")
	}
	args = append(args, r.bufferedArgs(OpCreate)...)
	return Command{Path: r.options.Candidate, Args: args, Dir: dataDir, Env: variant.Env, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolCandidate)}
}

// bufferedArgs is what makes a rarpar op buffered on this candidate: nothing
// on 0.7.0 and later, `--buffered` where an older candidate's --help lists
// it, and nothing for an op with no buffered mode (see probeBuffered).
func (r *runner) bufferedArgs(op string) []string {
	if r.results == nil {
		return nil
	}
	return r.results.BufferedArgs[op]
}

func (r *runner) candidateGlobals(variant Variant) []string {
	args := []string{"--quiet", "--par3-workers", strconv.Itoa(variant.Workers)}
	return append(args, r.options.CandidateArgs...)
}

// par2Globals are the global arguments of a par2-rs row: rarpar's, with
// every --candidate-arg, and no PAR3 worker count.
func (r *runner) par2Globals() []string {
	return append([]string{"--quiet"}, r.options.CandidateArgs...)
}

func (r *runner) pin() string {
	if r.results.PinApplied {
		return r.options.PinCPUs
	}
	return ""
}

func (r *runner) checkCommand(op string, stage string, variant Variant, config Config) Command {
	if config.Carrier != "" {
		// PAR-inside: par3cmdline's verify-itself and repair-itself on the
		// carrier. rarpar runs the same command line through its shipped
		// par3cmdline-compatible front end, which has no worker switch and
		// no buffered mode (its self-repair syncs the rebuilt carrier).
		letters := "vs"
		if op == OpRepair {
			letters = "rs"
		}
		args := []string{letters, "-q", carrierZIPName}
		if variant.Tool == ToolReference {
			return Command{Path: r.options.Reference, Args: args, Dir: stage, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolReference)}
		}
		return Command{Path: r.options.Candidate, Args: args, Dir: stage, Env: variant.Env, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolCandidate)}
	}
	sub, letter := "verify", "v"
	if op == OpRepair {
		sub, letter = "repair", "r"
	}
	switch variant.Tool {
	case ToolReference:
		return Command{Path: r.options.Reference, Args: []string{letter, "-q", carrierName}, Dir: stage, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolReference)}
	case ToolPAR2:
		args := append(r.par2Globals(), "par", sub, filepath.Join(stage, par2Name))
		return Command{Path: r.options.Candidate, Args: args, Dir: stage, PinCPUs: r.pin(), Timeout: r.timeoutFor(variant.Tool)}
	case ToolPAR2Turbo:
		return Command{Path: r.options.PAR2Turbo, Args: []string{letter, "-q", par2Name}, Dir: stage, PinCPUs: r.pin(), Timeout: r.timeoutFor(variant.Tool)}
	}
	args := append(r.candidateGlobals(variant), "par3", sub, carrierName)
	if op == OpRepair {
		args = append(args, r.bufferedArgs(OpRepair)...)
		args = append(args, r.backupArgs(variant)...)
	}
	return Command{Path: r.options.Candidate, Args: args, Dir: stage, Env: variant.Env, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolCandidate)}
}

// backupArgs selects a rarpar repair row's backup mode on this candidate
// (see Results.BackupArgs).
func (r *runner) backupArgs(variant Variant) []string {
	if r.results == nil {
		return nil
	}
	return r.results.BackupArgs[variant.Name]
}

// stage lays out a verify or repair directory: inputs (linked when the op
// cannot write, private copies when it can or when damage is applied) and
// the canonical carriers.
func stage(dir string, dataset Dataset, dataDir, canonical string, config Config, op string) error {
	return stageFrom(dir, dataset, dataDir, canonical, config, op, "")
}

// stageFrom is stage with an optional pre-damaged copy of the inputs: a
// verify-damaged stage then hard-links them instead of copying and damaging
// a private copy per run, since nothing writes to them.
func stageFrom(dir string, dataset Dataset, dataDir, canonical string, config Config, op, damaged string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if config.Carrier != "" {
		return stageCarrier(dir, canonical, config, op)
	}
	inputs := dataDir
	if op == OpVerifyDamaged && damaged != "" {
		inputs = damaged
	}
	private := op == OpRepair || (op == OpVerifyDamaged && damaged == "")
	for _, file := range dataset.Files {
		source, destination := filepath.Join(inputs, file.Name), filepath.Join(dir, file.Name)
		var err error
		if private {
			err = copyFile(source, destination)
		} else {
			err = linkOrCopy(source, destination)
		}
		if err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(canonical)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		source, destination := filepath.Join(canonical, entry.Name()), filepath.Join(dir, entry.Name())
		if op == OpRepair {
			err = copyFile(source, destination)
		} else {
			err = linkOrCopy(source, destination)
		}
		if err != nil {
			return err
		}
	}
	if op == OpRepair || (op == OpVerifyDamaged && damaged == "") {
		return ApplyDamage(dir, dataset, config.BlockSize, config.Damage)
	}
	return nil
}

func (r *runner) runOne(ctx context.Context, op string, config Config, dataset Dataset, manifest DatasetManifest,
	state *targetState, canonicalSet CarrierSet, canonicalSource string, variant Variant) (RunRecord, error) {
	storage := state.storage
	record := RunRecord{Config: config.ID, Op: op, Variant: variant.Name, Tool: variant.Tool, Workers: variant.Workers, Kernel: variant.Kernel,
		Target: variant.Target, Storage: &storage, DropCaches: r.options.DropCaches}
	dir := filepath.Join(state.stageRoot, op+"-"+variant.dirName())
	if !r.options.KeepStages {
		// One stage at a time: a large set staged once per row and op would
		// otherwise hold many private copies of its inputs at once.
		defer os.RemoveAll(dir)
		defer os.RemoveAll(dir + "-spool")
	}
	var command Command
	if op == OpCreate {
		if err := resetDir(dir); err != nil {
			return record, err
		}
		if variant.Tool == ToolEngine {
			if err := resetDir(dir + "-spool"); err != nil {
				return record, err
			}
			command = r.engineCommand(op, config, state.dataDir, dir, variant)
		} else {
			command = r.createCommand(config, dataset, state.dataDir, dir, variant)
		}
	} else {
		canonical := state.canonical
		if isPAR2Tool(variant.Tool) {
			canonical = state.par2
		}
		if err := stageFrom(dir, dataset, state.dataDir, canonical, config, op, state.damaged); err != nil {
			return record, err
		}
		if variant.Tool == ToolEngine {
			command = r.engineCommand(op, config, state.dataDir, dir, variant)
		} else {
			command = r.checkCommand(op, dir, variant, config)
		}
	}
	record.Command = command.Describe()
	if r.options.DropCaches {
		if err := DropCaches(); err != nil {
			return record, fmt.Errorf("--drop-caches: %w", err)
		}
	}
	record.LoadAverage = LoadAverage()
	var nfsBefore NFSStats
	watchNFS := false
	if storage.IsNFS() {
		nfsBefore, watchNFS = readNFSStats(storage.MountPoint)
	}
	result := Run(ctx, command)
	if watchNFS {
		if after, ok := readNFSStats(storage.MountPoint); ok {
			delta := after.Sub(nfsBefore)
			record.NFS = &delta
		}
	}
	record.Measurement = result.Measurement
	record.Status = StatusOK
	if variant.Tool == ToolEngine {
		if counters, ok := ParseEngineOutput(result.Stdout); ok {
			record.Engine = &counters
		}
	}
	if result.Failure != "" {
		record.Status = StatusFailed
		record.Failure = result.Failure
		record.Error = fmt.Sprint(result.Err)
		record.StderrTail = result.Stderr
		record.StderrLine = lastLine(result)
		if result.Failure == "binary-quarantined" {
			return record, r.quarantined(ctx, command.Path, "refused to start: "+fmt.Sprint(result.Err))
		}
		if result.Failure == "timeout" && ctx.Err() != nil {
			// The whole run was cancelled, not this row.
			return record, ctx.Err()
		}
		return record, nil
	}
	accepted := exitAccepted(op, variant.Tool, result.ExitCode)
	if variant.Tool == ToolEngine && record.Engine == nil && accepted {
		// engine_perf prints its totals last; without them the op did not
		// complete as the row claims.
		accepted = false
	}
	if !accepted {
		record.Status = StatusFailed
		record.Failure = fmt.Sprintf("exit-%d", result.ExitCode)
		record.StderrTail = result.Stderr
		record.StderrLine = lastLine(result)
		return record, nil
	}
	if result.MaxRSSBytes <= 0 {
		// Peak RSS is a required field of every row. A process that ran to
		// exit without one means the harness failed to measure it.
		record.Status = StatusFailed
		record.Failure = FailureMissingRSS
		record.Error = "the process exited but the harness recorded no peak RSS (expected " + procmeasure.DescribeRSSSource(procmeasure.NativeRSSSource) + ")"
		return record, nil
	}
	if variant.Tool == ToolEngine {
		// An engine row is reported as buffered, as every rarpar row is; a
		// build whose output shows it synced, or cannot show it did not, is
		// not the row the report names.
		if problem := EngineSyncProblem(op, result.Stdout); problem != "" {
			record.Status = StatusFailed
			record.Failure = FailureEngineNotBuffered
			record.Error = problem
			return record, nil
		}
	}
	if isPAR2Tool(variant.Tool) {
		// A PAR2 row writes and reads a PAR2 set, so none of the PAR3
		// carrier checks apply: its create must leave a set, its repair must
		// hash back to the inputs. What a repair leaves beside the files
		// (par2cmdline-turbo keeps a numbered .1, par2-rs repairs in place)
		// is recorded, not enforced.
		switch op {
		case OpCreate:
			if problem := par2OutputProblem(dir); problem != "" {
				record.Status, record.Failure, record.Error = StatusFailed, "no-par2-set", problem
				record.StderrTail, record.StderrLine = result.Stderr, lastLine(result)
			}
		case OpRepair:
			check, err := checkRepair(dir, manifest, state.par2)
			if err != nil {
				return record, err
			}
			record.Repair = &check
			if !check.Match {
				record.Status, record.Failure = StatusFailed, "repair-mismatch"
				record.StderrTail, record.StderrLine = result.Stderr, lastLine(result)
			}
		}
		return record, nil
	}
	switch op {
	case OpCreate:
		if variant.Tool == ToolReference {
			if failure, detail := referenceCreateProblem(result, dir, config); failure != "" {
				record.Status = StatusFailed
				record.Failure = failure
				record.Error = detail
				record.StderrLine = lastLine(result)
				return record, nil
			}
		}
		// Every tool's create must leave the whole set it was asked for: a
		// candidate that exits 0 with no or short carriers did not create,
		// whatever verify and repair (which read the canonical set) report.
		set, failure, detail := createOutputProblem(dir, config)
		if failure != "" {
			record.Status = StatusFailed
			record.Failure = failure
			record.Error = detail
			record.StderrTail = result.Stderr
			record.StderrLine = lastLine(result)
			return record, nil
		}
		if canonicalSource != ToolReference {
			// No reference set to compare against.
			break
		}
		identity := CompareCarriers(canonicalSet, set)
		record.Identity = &identity
		if variant.Tool == ToolReference && !identity.Bytes {
			// The reference must reproduce itself; if it does not, nothing
			// compared against it means anything.
			record.Status = StatusFailed
			record.Failure = "reference-nondeterministic"
		}
	case OpRepair:
		check, err := checkRepair(dir, manifest, state.canonical)
		if err != nil {
			return record, err
		}
		record.Repair = &check
		if !check.Match {
			record.Status = StatusFailed
			record.Failure = "repair-mismatch"
			record.StderrTail = result.Stderr
			record.StderrLine = lastLine(result)
			break
		}
		if variant.Tool == ToolCandidate && config.Carrier == "" {
			if problem := backupProblem(variant.Backup, check); problem != "" {
				record.Status = StatusFailed
				record.Failure = "backup-mismatch"
				record.Error = problem
			}
		}
	}
	return record, nil
}

// backupProblem checks that a rarpar repair left what its row's mode
// promises: a backup row at least one numbered backup of a file it repaired,
// an in-place row none. It returns "" when it did. A row that broke its
// mode is not the row the report names (like for like with the reference,
// or in place), so it fails.
func backupProblem(backup bool, check RepairCheck) string {
	switch {
	case backup && len(check.Backups) == 0:
		return "a backup row left no numbered backup of the files it repaired"
	case !backup && len(check.Backups) > 0:
		return "an in-place row left numbered backups: " + strings.Join(check.Backups, ", ")
	}
	return ""
}

// exitAccepted reports whether a tool's run of op exited with the status of a
// completed operation: 0, except for a damaged verify, whose status is the
// tool's verdict on the damage.
func exitAccepted(op, tool string, exitCode int) bool {
	if op == OpVerifyDamaged && tool != ToolEngine {
		return damagedVerifyAccepted(tool, exitCode)
	}
	return exitCode == 0
}

// damagedVerifyAccepted reports whether a verify of a damaged tree exited
// with the status that tool gives for damage it detected. par3cmdline exits 0
// from verify whatever it finds; rarpar exits 1 when the set is not intact,
// so a rarpar verify exiting 0 here reported damaged inputs as healthy.
func damagedVerifyAccepted(tool string, exitCode int) bool {
	switch tool {
	case ToolReference:
		return exitCode == 0
	case ToolCandidate:
		return exitCode == 1
	}
	return false
}

// checkRepair hashes every protected file after a repair and lists what else
// the tool left in the directory (backups, temporaries).
func checkRepair(dir string, manifest DatasetManifest, canonical string) (RepairCheck, error) {
	check := RepairCheck{Match: true}
	expected := map[string]bool{}
	for _, digest := range manifest.SHA256 {
		expected[digest.Name] = true
		got, size, err := hashFile(filepath.Join(dir, digest.Name))
		if err != nil || got != digest.SHA256 || size != digest.Size {
			check.Match = false
			check.Mismatched = append(check.Mismatched, digest.Name)
		}
	}
	carriers, err := os.ReadDir(canonical)
	if err != nil {
		return check, err
	}
	for _, entry := range carriers {
		expected[entry.Name()] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return check, err
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			check.ExtraFiles = append(check.ExtraFiles, entry.Name())
		}
	}
	check.Backups = numberedBackups(check.ExtraFiles, manifest)
	return check, nil
}

// numberedBackups picks the names that are numbered backups of a protected
// file, `<name>.<n>`, the way par3cmdline and rarpar keep the damaged
// original of a file they repair.
func numberedBackups(names []string, manifest DatasetManifest) []string {
	protected := map[string]bool{}
	for _, digest := range manifest.SHA256 {
		protected[digest.Name] = true
	}
	var backups []string
	for _, name := range names {
		dot := strings.LastIndexByte(name, '.')
		if dot <= 0 || dot == len(name)-1 || !protected[name[:dot]] {
			continue
		}
		if _, err := strconv.ParseUint(name[dot+1:], 10, 32); err == nil {
			backups = append(backups, name)
		}
	}
	return backups
}

func (r *runner) countIO(ctx context.Context, op string, config Config, dataset Dataset, manifest DatasetManifest,
	dataDir, canonical, stageRoot string, variant Variant) {
	record := IOCountRecord{Config: config.ID, Op: op, Variant: variant.Name}
	dir := filepath.Join(stageRoot, "io-"+op+"-"+variant.dirName())
	var command Command
	if op == OpCreate {
		if err := resetDir(dir); err != nil {
			record.Error = err.Error()
		}
		command = r.createCommand(config, dataset, dataDir, dir, variant)
	} else {
		if err := stage(dir, dataset, dataDir, canonical, config, op); err != nil {
			record.Error = err.Error()
		}
		command = r.checkCommand(op, dir, variant, config)
	}
	if record.Error == "" {
		counts, err := CountIO(ctx, command, stageRoot, func(exitCode int) bool {
			return exitAccepted(op, variant.Tool, exitCode)
		})
		if err != nil {
			record.Error = err.Error()
		}
		record.Counts = counts
	}
	r.results.IOCounts = append(r.results.IOCounts, record)
	r.logf("%s %s %s iocount reads=%d writes=%d opens=%d stats=%d syncs=%d %s",
		config.ID, op, variant.Name, record.Counts.Reads, record.Counts.Writes, record.Counts.Opens,
		record.Counts.Stats, record.Counts.Syncs, record.Error)
	_ = os.RemoveAll(dir)
}

func resetDir(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o755)
}

// enginePerf runs the par3-rs engine_perf example once, untimed, for its
// per-stage JSON lines. It drives the library directly, so it explains where
// the CLI's time goes; it is never the headline number. It runs buffered, as
// the rarpar rows do (see engineBufferedEnv).
func (r *runner) enginePerf(ctx context.Context, op string, config Config, dataset Dataset,
	dataDir, canonical, stageRoot string, workers int) {
	if op == OpVerifyDamaged {
		return
	}
	record := EnginePerfRecord{Config: config.ID, Op: op, Workers: workers}
	memory := strconv.Itoa(r.options.EnginePerfMemoryMiB)
	base := filepath.Join(stageRoot, fmt.Sprintf("engine-perf-%s-w%d", op, workers))
	env := engineBufferedEnv(op)
	carriers, output, damaged := filepath.Join(base, "carriers"), filepath.Join(base, "output"), filepath.Join(base, "data")
	var args []string
	var setupErr error
	switch op {
	case OpCreate:
		setupErr = errors.Join(resetDir(carriers), resetDir(output))
		args = []string{"create", dataDir, carriers, output, strconv.Itoa(workers), memory,
			config.Codec, strconv.FormatInt(config.BlockSize, 10), strconv.FormatInt(config.Recovery, 10), "0"}
	case OpVerify:
		setupErr = resetDir(output)
		args = []string{"verify", dataDir, canonical, output, strconv.Itoa(workers), memory}
	case OpRepair:
		setupErr = errors.Join(resetDir(output), resetDir(damaged))
		if setupErr == nil {
			for _, file := range dataset.Files {
				if err := copyFile(filepath.Join(dataDir, file.Name), filepath.Join(damaged, file.Name)); err != nil {
					setupErr = err
					break
				}
			}
		}
		if setupErr == nil {
			setupErr = ApplyDamage(damaged, dataset, config.BlockSize, config.Damage)
		}
		args = []string{"repair", damaged, canonical, output, strconv.Itoa(workers), memory}
	}
	if setupErr != nil {
		record.Error = setupErr.Error()
	} else {
		result := Run(ctx, Command{Path: r.options.EnginePerf, Args: args, Env: env, PinCPUs: r.pin(), Timeout: r.options.Timeout})
		record.WallSeconds = result.WallSeconds
		scanner := bufio.NewScanner(strings.NewReader(result.Stdout))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if json.Valid([]byte(line)) && strings.HasPrefix(line, "{") {
				record.Lines = append(record.Lines, json.RawMessage(line))
			}
		}
		if result.Failure != "" || result.ExitCode != 0 {
			record.Error = fmt.Sprintf("exit %d %s: %s", result.ExitCode, result.Failure, firstLine(result.Stderr))
		} else if problem := EngineSyncProblem(op, result.Stdout); problem != "" {
			// The stage breakdown is kept, flagged: it is not the buffered
			// run the report describes.
			record.Error = problem
		}
	}
	r.results.EnginePerfRuns = append(r.results.EnginePerfRuns, record)
	r.logf("%s %s engine_perf w%d %.3fs lines=%d %s", config.ID, op, workers, record.WallSeconds, len(record.Lines), record.Error)
	_ = os.RemoveAll(base)
}

func writeJSONFile(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// ReadResults loads a results.json.
func ReadResults(path string) (*Results, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var results Results
	if err := json.Unmarshal(data, &results); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if results.Schema != ResultsSchema && results.Schema != resultsSchemaV3 {
		hint := ""
		switch results.Schema {
		case "rarpar-par3-bench-v1":
			// A v1 rarpar-wN row may be a durable run; this harness would
			// report it as buffered.
			hint = "; a v1 file predates buffered-only rows, so read it with the harness that wrote it"
		case "rarpar-par3-bench-v2":
			// A v2 rarpar-wN repair row kept numbered backups; this harness
			// would report it as the in-place row.
			hint = "; a v2 file predates the in-place and -backup repair rows (its rarpar-wN repair rows kept a numbered backup), so read it with the harness that wrote it"
		}
		return nil, fmt.Errorf("%s: schema %q, want %q%s", path, results.Schema, ResultsSchema, hint)
	}
	if err := ValidateResults(&results); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &results, nil
}

// ValidateResults enforces the required per-row fields. max_rss_bytes is
// required: every run whose status is "ok" must carry a positive peak RSS, and
// a results file with one that does not is invalid.
func ValidateResults(results *Results) error {
	var bad []string
	for _, run := range results.Runs {
		if run.Status == StatusOK && run.MaxRSSBytes <= 0 {
			bad = append(bad, fmt.Sprintf("%s/%s/%s repeat %d", run.Config, run.Op, run.Variant, run.Repeat))
		}
	}
	if len(bad) > 0 {
		shown := bad
		if len(shown) > 5 {
			shown = append(shown[:5:5], fmt.Sprintf("… %d more", len(bad)-5))
		}
		return fmt.Errorf("%d ok run(s) lack the required max_rss_bytes: %s", len(bad), strings.Join(shown, ", "))
	}
	return nil
}

// CollectMachine extends the shared host description with a usable CPU name
// on Linux and Windows, where `sysctl machdep.cpu.brand_string` does not exist.
func CollectMachine(ctx context.Context, label string) bench.Machine {
	machine := bench.CollectMachine(ctx, label, "")
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "model name" {
					machine.CPU = strings.TrimSpace(value)
					break
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		if name := os.Getenv("PROCESSOR_IDENTIFIER"); name != "" {
			machine.CPU = name
		}
		machine.Kernel = "windows"
	}
	if _, err := exec.LookPath("uname"); err != nil && machine.Kernel == "" {
		machine.Kernel = runtime.GOOS
	}
	return machine
}

// rowRuns reports whether a row runs op on a configuration: a backup row
// runs repair only (Variant.RunsOp); a PAR-inside set narrows the rows
// (carrierRuns); and on a candidate that cannot repair in place
// (Results.InPlaceUnsupported) only the backup rows run a plain set's
// repair.
func (r *runner) rowRuns(config Config, variant Variant, op string) bool {
	if isPAR2Tool(variant.Tool) {
		return config.PAR2 && config.Carrier == "" && (op == OpCreate || op == OpVerify || op == OpRepair)
	}
	if !variant.RunsOp(op) || !r.carrierRuns(config, variant) {
		return false
	}
	inPlaceRepair := op == OpRepair && variant.Tool == ToolCandidate && !variant.Backup && config.Carrier == ""
	return !(inPlaceRepair && r.results.InPlaceUnsupported)
}

// carrierRuns reports whether a variant runs on a configuration. Every
// variant runs on a plain set. On a PAR-inside carrier rarpar runs through
// its par3cmdline-compatible front end, which takes no worker count, has no
// buffered mode and no backup switch (its `rs` keeps the damaged carrier as
// a numbered `.1`, as the reference does), so only one rarpar row runs
// there: the row at the most workers, with no kernel override and not the
// backup row. Engine rows do not run.
func (r *runner) carrierRuns(config Config, variant Variant) bool {
	if config.Carrier == "" || variant.Tool == ToolReference {
		return true
	}
	if variant.Tool != ToolCandidate || variant.Kernel != "" || variant.Backup {
		return false
	}
	most := 0
	for _, workers := range r.options.Workers {
		if workers > most {
			most = workers
		}
	}
	return variant.Workers == most
}

// seedCarrier builds the original ZIP from the dataset, has the reference
// insert its PAR3 region into a copy (untimed), and reads the block size and
// recovery count the reference chose. The canonical carrier is that inserted
// ZIP; every verify and repair, ours included, starts from a copy of it, and
// a repair passes only when the carrier hashes back to it. A reference that
// cannot insert fails the set: rarpar has no ZIP insert to fall back on.
func (r *runner) seedCarrier(ctx context.Context, config Config, dataset Dataset, first *targetState, summary *ConfigSummary) (Config, DatasetManifest, error) {
	if err := resetDir(first.canonical); err != nil {
		return config, DatasetManifest{}, err
	}
	carrier := filepath.Join(first.canonical, carrierZIPName)
	original, err := BuildCarrierZIP(carrier, first.dataDir, dataset)
	if err != nil {
		return config, DatasetManifest{}, fmt.Errorf("%s: building the original ZIP: %w", config.ID, err)
	}
	originalDigest, _, err := hashFile(carrier)
	if err != nil {
		return config, DatasetManifest{}, err
	}
	command := Command{Path: r.options.Reference, Args: []string{"i", "-q", "-r" + strconv.Itoa(config.InsertRedundancy), carrierZIPName},
		Dir: first.canonical, PinCPUs: r.pin(), Timeout: r.timeoutFor(ToolReference)}
	result := Run(ctx, command)
	if result.Failure == "binary-quarantined" {
		return config, DatasetManifest{}, r.quarantined(ctx, r.options.Reference, "refused to start")
	}
	if result.Failure != "" || result.ExitCode != 0 {
		return config, DatasetManifest{}, fmt.Errorf("%s: the reference's PAR-inside insert failed (exit %d %s): %s", config.ID, result.ExitCode, result.Failure, lastLine(result))
	}
	embedded, err := scanEmbedded(carrier)
	if err != nil {
		return config, DatasetManifest{}, fmt.Errorf("%s: after the reference's insert: %w", config.ID, err)
	}
	if embedded.FirstPacket < original {
		return config, DatasetManifest{}, fmt.Errorf("%s: the inserted PAR3 region starts at %d, inside the %d original ZIP bytes", config.ID, embedded.FirstPacket, original)
	}
	digest, size, err := hashFile(carrier)
	if err != nil {
		return config, DatasetManifest{}, err
	}
	config.BlockSize = embedded.BlockSize
	config.Recovery = embedded.Recovery
	config.CarrierOriginalBytes = original
	if lost := int64(config.Damage.LostBlocks()); lost > config.Recovery {
		return config, DatasetManifest{}, fmt.Errorf("%s: damage loses %d blocks but the reference's insert wrote only %d recovery blocks", config.ID, lost, config.Recovery)
	}
	damage := carrierDamageDataset(original)
	if blocks := (damage.Files[0].Size) / config.BlockSize; int64(config.Damage.LostBlocks()) > blocks {
		return config, DatasetManifest{}, fmt.Errorf("%s: damage wants %d blocks of the %d-block original ZIP", config.ID, config.Damage.LostBlocks(), blocks)
	}
	summary.Config = config
	summary.InputBlocks = (original + config.BlockSize - 1) / config.BlockSize
	summary.CarrierBytes = size
	summary.CarrierSHA256 = digest
	summary.ExpectedField = embedded.Field
	summary.fillShape(dataset)
	summary.CanonicalSource = ToolReference
	r.results.Notes = append(r.results.Notes, fmt.Sprintf("%s: original ZIP %d bytes (sha256 %s); the reference's insert (-r%d, untimed, %.3fs) chose %d-byte blocks, %d input and %d recovery blocks (%s), carrier %d bytes; create is not timed for a carrier, and rarpar runs one row through its par3cmdline-compatible front end (vs/rs), which has no buffered mode: its repair syncs the rebuilt carrier, and it keeps the damaged carrier as a numbered .1 backup, as the reference does, so that row is like for like with the reference on bytes written (it has no -backup twin)",
		config.ID, original, short(originalDigest), config.InsertRedundancy, result.WallSeconds, config.BlockSize, summary.InputBlocks, config.Recovery, embedded.Field, size))
	manifest := DatasetManifest{Generator: generatorVersion, Dataset: Dataset{ID: config.ID, Files: []FileSpec{{Name: carrierZIPName, Size: size}}},
		SHA256: []FileDigest{{Name: carrierZIPName, Size: size, SHA256: digest}}}
	return config, manifest, nil
}

// stageCarrier lays out a PAR-inside stage: a private copy of the canonical
// carrier for anything that writes or is damaged, a link otherwise, with the
// damage confined to the original ZIP bytes.
func stageCarrier(dir, canonical string, config Config, op string) error {
	source, destination := filepath.Join(canonical, carrierZIPName), filepath.Join(dir, carrierZIPName)
	if op == OpVerify {
		return linkOrCopy(source, destination)
	}
	if err := copyFile(source, destination); err != nil {
		return err
	}
	return ApplyDamage(dir, carrierDamageDataset(config.CarrierOriginalBytes), config.BlockSize, config.Damage)
}

// par2Seeded reports whether any PAR2 row reads the seeded PAR2 set: a PAR2
// row runs on the set and verify or repair is selected. A PAR2 create row
// writes its own set, and no PAR2 row runs verify-damaged.
func (r *runner) par2Seeded(config Config) bool {
	if !config.PAR2 || config.Carrier != "" || !(contains(r.options.Ops, OpVerify) || contains(r.options.Ops, OpRepair)) {
		return false
	}
	for _, variant := range r.results.Variants {
		if isPAR2Tool(variant.Tool) {
			return true
		}
	}
	return false
}

// seedPAR2 writes, untimed, the PAR2 set every PAR2 verify and repair reads,
// as the reference's untimed create seeds the PAR3 carriers: both PAR2 rows
// then work from the same recovery set. par2cmdline-turbo writes it when the
// run has it, else par2-rs. It returns the tool that wrote it.
func (r *runner) seedPAR2(ctx context.Context, config Config, dataset Dataset, first *targetState) (string, error) {
	seed := Variant{Name: ToolPAR2, Tool: ToolPAR2}
	if r.options.PAR2Turbo != "" {
		seed = Variant{Name: ToolPAR2Turbo, Tool: ToolPAR2Turbo}
	}
	if err := resetDir(first.par2); err != nil {
		return "", err
	}
	command := r.createCommand(config, dataset, first.dataDir, first.par2, seed)
	result := Run(ctx, command)
	if result.Failure == "binary-quarantined" {
		return "", r.quarantined(ctx, command.Path, "refused to start")
	}
	if result.Failure != "" || result.ExitCode != 0 {
		return "", fmt.Errorf("the untimed %s create of the PAR2 set failed (exit %d %s): %s", seed.Tool, result.ExitCode, result.Failure, lastLine(result))
	}
	if problem := par2OutputProblem(first.par2); problem != "" {
		return "", fmt.Errorf("the untimed %s create of the PAR2 set: %s", seed.Tool, problem)
	}
	return seed.Tool, nil
}

// par2OutputProblem says why a PAR2 create's directory holds no set, or ""
// when it has its index file and at least one recovery volume.
func par2OutputProblem(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err.Error()
	}
	var index, volumes int
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == par2Name:
			index++
		case strings.HasSuffix(name, ".par2") && strings.Contains(name, ".vol"):
			volumes++
		}
	}
	if index == 0 || volumes == 0 {
		return fmt.Sprintf("the create exited 0 but left %d index and %d recovery files", index, volumes)
	}
	return ""
}
