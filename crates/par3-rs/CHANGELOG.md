# Changelog

## 0.9.8

- `DiskSourceAccess::insert_file` registers a file the caller already has
  open, and `DiskSourceAccess::insert_opener` a source by the function that
  opens it. Neither is looked up by path.
- `verify_open_file`, `verify_set_files`, `plan_repair_files` and
  `repair_set_files` read the files of a set through handles the caller
  opens. `repair_set_files` still writes under the directory it is given.
- `scan_packets_from_file` and `scan_packets_from_file_with_limits` scan an
  already open `.par3` file.

## 0.9.7

- The carrier spool a PAR-inside repair writes in its scratch folder is
  created owner-only.

## 0.9.6

- `SetLimits::max_expansion_bytes` (default 1 GiB) bounds what the public set
  constructors expand per set; passing it returns
  `Par3Error::ScanLimitExceeded`.
- Repair probes names that differ only by case or normalization once per
  name, not once per pair, and checks for cancellation between probes.
- Repair walks only the windows of a block that an output needs, and the
  layout index finds a span's contested ranges by bisection.
- PAR-inside repair no longer writes a declared gap and refuses one that
  exceeds the larger of 1 GiB and the protected bytes. Recovery packets of
  an embedded set are counted where they are present.
- Repair opens a parent folder without following a link.
- Repaired files, and the outputs of PAR-inside insert, remove, repair and
  self-repair, are staged owner-only and take the permission bits of the
  file they replace.

- `verify_set` does not open a file whose name the host would not read as
  plain components under the base directory (on Windows, a drive prefix such
  as `C:notes.txt`, any other name with `:`, or a name the running Windows
  version would open as a device or as another file, such as `NUL` or a name
  ending in a dot or a space). It reports the file as
  `FileVerdict::Unverifiable` and still checks the others. `repair_set`
  returns `Par3Error::UnrepairableSet` for such a set.

## 0.9.5

- Use `crc-turbo` 2.0 for PAR3 and embedded archive checksums.

## 0.9.4

- Add `creation::CreationInput` and `CreationPlan::from_inputs`: protect files
  by path (`path`), or anything readable at an offset (`positioned`,
  `positioned_with_len`) through the new `ReadAt` trait, which `File`, `[u8]`
  and `Vec<u8>` implement. No source provider has to be written, and the set
  is the same bytes. `from_inputs_with_directories` also takes directories and
  a recovery percentage. `CreationInput::forward` takes a stream of a known
  length that can only be read once: `from_inputs` then hashes and encodes
  the whole set in one pass and the plan holds the recovery data, within the
  memory budget. A budget too small for it, deduplication and stored data are
  refused before any stream is read.
- Add `CreationPlan::execute_to`: write the set to a `CreationOutput`, one
  file at a time and front to back. The output is committed when every file is
  finished and no source has changed, and aborted otherwise. `LocalFiles` is
  the output for a folder.
- Add `CreationPlan::write_carriers`: write every carrier, one after another,
  to a `CarrierSink`, such as an archive or a socket.
- Add `CreationScratch`: recovery rows wait in a folder, as before, or only in
  memory. Memory that does not fit the budget is refused before the encode.
  `CreationPlan::memory_requirements_to` states what each needs.
- Add `CreationPlan::output_names`: the output names for a stem that is not a
  path.
- `EngineError` gains `ForwardSourceEnded`, `ForwardSourceRanLong`,
  `ForwardSourceUnsupported` and `OutputsCommitted`.

## 0.9.3

- Add `evidence::ExtentHashing` and `StreamingVerifier::accept`: a file's
  extents hashed on any thread, in any order, with no lock, and accepted on
  the thread that owns the verifier. `ExtentHashing::hash` returns a
  `HashedExtents` that holds no copy of the bytes. For bytes accepted once,
  extent verdicts are those `feed` gives the same bytes; parts of an extent
  are held under the memory budget as pending fragments are. Bytes accepted
  again over an extent are what the file now holds there: covering it whole
  replaces its verdict, and a part of a ruled extent sets it back to
  `Unknown`, counted in `dropped_frontiers`, until it is covered again. Evidence sealed after `accept` has no
  whole-file result.
- Add `StreamingVerifier::forget`: bytes placed at a range without being
  hashed. Every protected extent the range overlaps goes back to `Unknown`
  and loses its held parts, each one that had a verdict or held parts is
  counted in `dropped_frontiers`, and the whole-file result ends.
- Add `StreamingVerifier::verdicts`: the extent verdicts so far, without
  `finish`.
- Requires blake3-scryer-media 0.1.2.

## 0.9.2

- The grouped matrix decode batching applies on 32-bit x86.
- The crate's tests compile and pass on 32-bit targets.
- Raise the crc-turbo requirement to 1.13, whose CRC-32 uses the CRC32 and
  PMULL instructions on 32-bit ARM.
- Counts and sizes that do not fit `usize` on the target are refused, not
  truncated: `BlockLayout::new` refuses extent counts whose sum does not
  fit, and creation refuses a CRC filter too large to allocate, both with
  `EngineError::ResourceLimit`; derived carrier execution refuses FFT
  recovery rows past `usize` with `EngineError::InvalidState`.
- A derived carrier's manifest cost saturates instead of wrapping, so an
  oversized one is refused against `retained_bytes`.
- Creation reads a block size of 4 GiB and more at its full width when it
  sizes the Cauchy encoding stripe.

## 0.9.1

- Add `CreationPlan::build_with_directories`, which also describes the
  directories it is given, so a set can record empty directories.
- Add `CreationPlan::memory_requirements`, returning the new `CreationMemory`
  (`retained_bytes`, `peak_bytes`, `minimum_bytes`), and
  `minimum_creation_memory`, which states the smallest memory limit for a set
  from its counts alone (the new `CreationShape`), before any source is read.
- Add `MetadataCopies` and `CreationPlan::set_metadata_copies`. `Reference`,
  the default, writes the same bytes as before; `Once` writes one copy of the
  metadata in each recovery file.
- Add `CreationPlan::peak_disk_bytes`. Execution writes the recovery files
  last-first and gives spool space back as each is staged, so the peak on
  disk is lower than before; the installed files are unchanged.
- A creation plan charges the memory it measures: 24 bytes for each input
  block without deduplication, where it charged 1,024, and 24 bytes for each
  recovery block. Sets of more than about 65,000 input blocks no longer need
  a raised `retained_bytes` limit. Limits too small for a set are still
  refused before any work starts.
- A cancel that arrives after `CreationPlan::execute` has installed its first
  output is no longer honoured: the call completes with every output
  installed. A cancel before that returns as before and leaves no output or
  temporary file.
- Creation reports progress while it hashes sources and while it writes
  recovery files.

## 0.9.0

### Changed

- Verification reads a source of 8 MiB or more inside a worker pool in the
  shape `ExecutionOptions::read_strategy` names, a new `ReadStrategy`:
  `Positioned { readers }`, the default with every worker, where workers take
  adjacent 1 MiB windows from a shared queue in file order, read each with a
  positioned read and hash it; `Prefetch { readers, ahead }`, the same windows
  with readahead advice in file order up to `ahead` bytes (64 MiB by default)
  in front of them, for rotating disks; and `Sequential`, the single reader
  verification used before. The engine never inspects the storage; the
  caller picks. Every shape issues the same reads and gives the same
  evidence. Sources that cannot take several readers (under 8 MiB, outside a
  pool, an access without the new `SourceAccess::positioned_reads`, a budget
  with room for fewer than two readers' window buffers and the hashes of the
  windows queued for them, or Prefetch on an access that
  gives no advice through the new `SourceAccess::advise`) keep the single
  reader. `DiskSourceAccess` reports positioned reads while it caches read
  handles and advises with `posix_fadvise(WILLNEED)` on Linux and
  `fcntl(F_RDADVISE)` on macOS, and opens nothing for advice on other
  targets, so Prefetch there reads as `Sequential` does, with the same
  opens. A source whose first advice fails with an error is read
  sequentially too, rather than failing verification or creation. The
  single reader's list of the blocks a read holds whole, which the pool
  hashes side by side, is charged to the memory budget too; when it does not
  fit, that read is hashed serially.
  `ExecutionDiagnostics::source_advice` counts the advice given, one system
  call per window per pass. A source pinned on
  Windows reads at offsets without a lock and keeps the registry's read
  shape, the PAR-inside archive and host views read as the file under them
  does, and `MemorySourceAccess` reports positioned reads. The crate now
  denies `unsafe_code` on every target instead of forbidding it outside
  Windows, macOS and Linux, so the read-advice call can carry a scoped
  `allow`.
- `CreationPlan`'s hash pass reads in the same shape, through
  `CreationOptions::execution.read_strategy`, for the sources it hashes on a
  pool (8 MiB or more, outside sliding deduplication). Under `Positioned` and
  `Prefetch`, up to `readers` pool workers issue the sequential reader's reads,
  at the same offsets and sizes and in file order, at their offsets straight
  into the hash pass's buffers, while the pool hashes the previous buffer;
  `Prefetch` gives one advice per read in file order. No buffer is added, and
  no forward reader is opened: the reads go through the provider's cached
  handle, which execution reuses. Created sets are byte-identical under every
  shape, and a source that changes during the pass is still reported. The
  same fallbacks as verification keep the single reader, as does a budget
  with no room for the list of a buffer's reads, which takes one entry per
  read and is charged to the memory budget. PAR-inside and
  embedded insertion plans read the same way. `create::create` is unchanged.
  The `engine_perf` example takes the shape from `PAR3_BENCH_READ_STRATEGY`,
  records advice calls, and its counting provider now forwards
  `positioned_reads` and `advise`, which it had left at their defaults.

- Block fingerprints are hashed with the new `blake3-scryer-media` crate, which
  `par2-rs` shares: on AArch64 a block of 16 KiB or more uses its wide NEON
  kernel when hashed on one thread. Fingerprints are unchanged.
- Parallel BLAKE3 hashing uses every worker the caller allows, where it was
  capped at four, and runs on the `blake3-scryer-media` kernel: an update of
  1 MiB or more is cut into aligned subtrees, an even share per pool thread,
  hashed side by side and merged. Verification and creation read into a pair
  of 8 MiB buffers when the memory budget has room to spare, still issuing
  1 MiB reads, so read counts are unchanged. On an 18-core Apple silicon host
  a dry-run creation of a 20 GiB file used about 10% less CPU and a creation
  about 8% less; peak memory rises by up to 16 MiB. Fingerprints and created
  sets are unchanged.
- The default memory budget is sized from the host instead of a fixed
  256 MiB, the way `par2-rs` sizes its own: `ExecutionOptions::default`
  takes an eighth of the memory the host gives the process (its cgroup limit
  when that is smaller), between 128 MiB and 512 MiB, and
  `CreationOptions::default` takes `ExecutionOptions::for_creation`, an
  eighth of it and at least 256 MiB, at most 1 GiB on 32-bit targets (a
  32-bit target on a host with more than 32 GiB gets that 1 GiB, not the
  floor). A host
  with 4 GiB or more verifies and repairs within 512 MiB; one whose memory
  cannot be read gets 128 MiB and 256 MiB. Host memory comes from the new
  `hostmem-scryer-media` crate.
- FFT repair selects its decoder per cohort. The direct matrix handles up to
  24 losses. Where the matrix cannot retain its multiplication maps and
  full-width FFT scratch fits, a cohort switches to full FFT earlier: from 16
  losses at any stripe width when the maps exceed 8 MiB, and at any loss
  count for GF16 stripes wider than 64 KiB.
  The light-loss worker cap, `max(3, 2 + largest_cohort_loss / 2)`, applies
  only when every damaged cohort takes the matrix decoder; a repair that
  takes full FFT keeps the caller's worker limit. A light cohort whose budget
  refuses the matrix decoder's plan or banks decodes through full FFT instead
  of stopping with `EngineError::ResourceLimit`. The matrix decoder builds and
  charges no multiplication maps for supplied recovery rows beyond the loss
  count; it reads them after the surviving inputs.
- Verifying a large source in a worker pool reads the next span while the
  current one is hashed, and the per-block pass that follows a whole-file
  mismatch hashes the blocks of each span side by side instead of on one
  thread. The second read buffer, up to four blocks or 8 MiB wide, is taken
  only from spare memory budget; without it verification reads one 1 MiB
  span at a time as before. Read sizes, counts and offsets are unchanged.
- FFT creation reads the input stripes of each chunk side by side on the
  codec's workers instead of one after another on the calling thread, so the
  latency of the strided source reads overlaps. The reads, their sizes and
  offsets are unchanged. Positioned disk reads that miss the handle cache at
  the same moment now open the source once instead of once per reader.
- The creation hash pass reads each source in 1 MiB sequential reads that
  run across block boundaries, the read size verification uses, instead of
  one 64 KiB read at a time within each block. A 20 GiB source at 716,800-byte
  blocks takes 20,480 reads instead of 329,553. Fingerprints, carriers and
  the order of reads are unchanged, with or without a worker pool; a budget
  without room for the larger buffer keeps 64 KiB reads.
- `PacketScanner` checks its carrier's generation when it is created,
  before it returns `NeedData` or `End`, and before it offers again a packet
  a budget refused: about two checks per carrier on a whole scan, where it
  checked after every read-ahead refill. Packets are returned between checks,
  each authenticated by its own hash or, deferred, marked unchecked; a
  carrier that changes during the scan still ends it in
  `EngineError::SourceChanged` instead of `End`, and every payload is checked
  against the generation again before it is read. The generation itself is
  unchanged. A scan stopped by failed hashing work reports a changed carrier
  as `SourceChanged`.

### Fixed

- `FftCodec::decode_with` on a single-input geometry hands every supplied
  recovery row to the consumer, as its documentation and the other decoders
  do; it consumed only the first. The extra rows are read after the
  surviving inputs and only when a consumer is given.
- `CreationOptions::default()` now creates FFT sets: its codec is the new
  `CreationCodec::FftAuto`, which is also `CreationCodec::default()`. The
  plan picks the smallest FFT geometry that holds the requested recovery:
  one cohort whenever the inputs plus a power-of-two capacity fit in 65,536,
  otherwise the fewest interleaved cohorts that do, with the recovery count
  completed to whole rows. A request no FFT geometry holds (no input blocks,
  or more than 32,768 recovery blocks per input block) is refused with
  `EngineError::Unsupported`. Set `codec: CreationCodec::Cauchy` for a Cauchy
  set; `create::create` still writes Cauchy sets.
- `InsertionPlan::build` and `embedded::insert_set` still require Cauchy, so
  their callers now set `codec: CreationCodec::Cauchy` instead of relying on
  the default.
- The error for an FFT capacity exponent outside 0 to 15 now says so
  (`FFT capacity exponent outside 0..=15`).

### Added

- `StreamingVerifier::set_pool_hashing` and `pool_hashing`: off by default;
  on, `feed` hashes on the Rayon pool the calling thread is in. A piece of at
  least `POOL_HASH_BYTES` (1 MiB, newly public) that holds whole blocks hashes
  the whole-file hash beside those blocks; a piece of at least
  `POOL_HASH_BYTES` per pool thread is also split across the pool; smaller
  pieces stay on the calling thread. The list of whole blocks a piece holds is
  charged to the budget as `SourceScratch`, and a piece whose list the budget
  refuses is hashed on the calling thread. Evidence is identical either way.
- A `read_pattern` example, a storage probe for Linux and macOS: it reads one
  file once in 1 MiB reads from one reader, from several readers taking
  adjacent windows in order, from several readers at far-apart positions, or
  from readers behind a readahead hint, optionally hashing with BLAKE3, and
  reports wall and CPU time, read calls, hint calls, page-cache residency
  before the read and, on Linux, per-device `/proc/diskstats` deltas.
- Column repair for damage the caller can name by byte range.
  `Par3RepairSession::column_repair_need` reports, per cohort, the recovery
  blocks a `session::DamageMap` needs: the most blocks damaged at any one
  column, which can be fewer than the damaged blocks.
  `plan_column_repair` picks the matrix, the recovery rows and the column
  windows, and `ColumnRepairPlan::cost_estimate` prices the repair against
  ordinary repair (bytes read, read calls, field multiplications).
  `execute_column_repair` decodes only the damaged columns, Cauchy or FFT,
  GF(2⁸) or GF(2¹⁶), checks every extent the map names against its
  fingerprint, or an inline extent against the bytes the metadata carries,
  as the writes will leave it, and only then hands each damaged range to a
  writer callback once. Damage the map misses inside a named extent, even
  where the decode rebuilt it (a merged window, a field symbol, a Data
  packet) or in an inline extent, or in a column a named
  extent is rebuilt from, returns the new `EngineError::DamageNotCovered`
  with nothing written; extents the map does not name are not examined, so
  success does not mean the set is intact. A source shorter than recorded
  is damaged from its end on; one longer is not truncated. A writer error
  leaves the ranges already handed over written. A plan made before a file
  was bound or rebound is refused with `EngineError::InvalidState`. The repair is charged to
  the session's memory budget: the rebuilt bytes, the extent buffer, each
  window's decode buffers and, for a Cauchy window, the coefficient inverse
  and its bookkeeping as ordinary repair charges them, so a budget too tight
  for them refuses the repair. The `engine_perf` example gains a `column` operation
  reading `PAR3_BENCH_DAMAGE`.
- `runtime::default_memory_bytes` and `runtime::default_creation_memory_bytes`,
  the host-derived default budgets, their bounds as `runtime::DEFAULT_*`
  constants, and `ExecutionOptions::for_creation`.
- `PacketScanner::defer_recovery_payloads` steps over the data of each
  Recovery Data packet whose header length is exactly the one its set's block
  size implies, once the scan has authenticated that set's Start packet and
  when the packet is followed by the carrier's end or another packet's magic,
  instead of reading and hashing it. Such a payload is admitted unchecked:
  `PayloadRef::is_checked` reports it, repair still authenticates it before
  use (a damaged one it picks refuses the repair rather than falling back to
  another row), and `IncrementalSet::check_payloads` and
  `Par3RepairSession::check_payloads` hash every unchecked payload and drop
  the ones that fail, as a scan without deferral would have refused them.
  An unchecked payload that arrives again from another carrier or offset is
  kept beside the first copy, and the check falls back to it when the first
  copy fails. `IncrementalSet::packets` yields one copy of each packet; the
  new `IncrementalSet::copies` yields the kept copies as well, so a set
  carried into a `Par3RepairSession` keeps its fallbacks.
  `unchecked_payloads` counts the payloads still unchecked. Other packets are
  hashed as before.
- `ExecutionOptions::fft_decoder` and `fft::FftDecoder`: `Auto`, the
  default, keeps the per-cohort selection; `Matrix` or `Full` forces one FFT
  repair decoder at every loss count. A forced matrix decoder whose budget is
  refused returns `EngineError::ResourceLimit` instead of falling back. The
  `engine_perf` example reads `PAR3_BENCH_FFT_DECODER`.
- `creation::fft_geometry_for`, the geometry `FftAuto` resolves to, and
  `FFT_MAX_COHORT_CAPACITY`.
- `CreationRequirements::codec` (the codec the set is written with, never
  `FftAuto`) and `CreationRequirements::recovery_count`.

## 0.8.6

- The minimum supported Rust version is 1.94, down from 1.100.1.

- Use reedsolomon-rs 0.6.0.

## 0.8.5

- The minimum supported Rust version is 1.100.1.

- Percentage-based creation can resolve recovery counts from the source plan used for encoding.

- Use reedsolomon-rs 0.5.0 with the renamed `RARPAR_` kernel controls.

## 0.8.4

No API changes.

### Fixed

- Staging an inside-archive output (insert, strip, and the copy that
  installs a repaired host across filesystems) writes through the handle the
  exclusive create opened. It created the staging file, closed it and
  reopened it by name, so a name swapped for a symlink in between, by
  another process writing to the output folder, redirected the write. One
  open fewer per staged file; names, modes and bytes are unchanged. A macOS
  clone is still made by name and opened once, as before.
- `SelfRepairPlan::execute` reopens its staged archive for the carrier
  without following a symlink at the name on macOS and Linux, so one swapped
  in by another process fails the repair instead of taking the carrier.
- Requires `reedsolomon-rs` 0.4.12, whose tiled matrix inversion and split
  encode scatter check their slice lengths in release builds.

## 0.8.3

No API changes.

### Fixed

- Repair works on `wasm32-unknown-emscripten`. Finding a destination's
  parent directory duplicated the root directory's handle, which the
  standard library cannot do on any wasm32 target, so every repair there
  failed with "operation not supported on this platform". The root is
  borrowed instead, on every target but WASI, which has its own path: one
  fewer handle duplicated per destination, nothing else changes.
- The crate compiles for `wasm32-unknown-unknown`. It depended on
  `cap-std` on every target but WASI, and `cap-std` does not build for a
  target with no operating system. That target now takes the path WASI
  takes, which needs only the standard library. It has no filesystem, so
  every call that opens a file returns the standard library's error there.

### Tested

- CI runs the verify, repair and create harness on `wasm32-wasip2` (as a
  component, under wasmtime) and on `wasm32-unknown-emscripten` (under
  Node), beside `wasm32-wasip1`.
- CI compile-checks the crate for `wasm32-unknown-unknown`, with and
  without `wasm-simd`.

## 0.8.2

### Fixed

- A repair session no longer does work the size of a declared block when it
  admits a Data packet. The check read and hashed every byte of each
  described tail the layout places in the block, and compared two Data
  packets for one block over the whole block, zero-filling whatever a trimmed
  packet did not store. The lengths come from the Start and File packets, so
  a few hundred bytes of hash-valid packets declaring a block near 2^64 kept
  `Par3RepairSession::assess` hashing zeros without end. Now only stored
  bytes are read. The zero padding of one tail is refused past 1 GiB with a
  resource-limit error, the bound `DataPacket::matches_checksum` already
  uses, and what is hashed is charged to `ExecutionOptions::scan_work`. Two
  Data packets for one block are compared over the bytes they store. Honest
  sets admit the same packets as before.

## 0.8.1

- The PAR3 rolling hash (CRC-64/GO-ISO) and the PAR-inside CRC-32 come from
  `crc-turbo` 1.11, the maintained fork of `crc-fast`, in place of
  `crc-fast` 1.10. Hashes are unchanged.

## 0.8.0

Breaking: par3-rs no longer knows RAR. PAR-inside for RAR moved to `rarpar`,
which frames each carrier as a RAR5 service record through `unrar-rs`.

- Removed `inside::rar5` (`Rar5Layout`, `Rar5Placement`, `Rar5Set`,
  `prepare_hosts`, `inspect` and the rest), the experimental `inside::rar4`,
  and `RarCipher`. ZIP, ZIP64 and 7z `inside` are unchanged.
- **Experimental:** new `embedded` module, container-blind embedded carrier
  sets. The caller describes each host file (`EmbeddedHost`: path, recorded
  name, and the split the carrier goes at) and implements the container side:
  `InsertFraming` writes the host bytes around each carrier and the framing
  in front of it, and `CarrierFraming` says which framing lengths fit, rebuilds
  the framing bytes on repair (or answers that it cannot, when it lacks a key)
  and hints where a file's carrier and volume number are. The crate plans one
  set over the hosts (`Placement::{Spread, Last, Independent}`,
  `placement_counts`), writes, verifies, repairs and removes, with the staging,
  authentication and all-or-nothing installation the RAR5 code had.
  `insert_set`, `open`, `EmbeddedSet::{needs_repair, repair, removable,
  remove}`. `Placement` and the `EmbeddedInserted` and `EmbeddedRepaired`
  reports are `#[non_exhaustive]`. The carrier layout is not part of the PAR3 specification and may
  change; carriers written by this version may not verify with a later one.
- An opened host reports `carrier_intact` (every carrier packet at its slot)
  and `framing_intact` (`None` when the caller could not rebuild its framing);
  `region_intact()` combines them. Damaged framing is rebuilt by repair.

## 0.7.1

- A repair that keeps a backup (`RepairOptions::with_backup(true)`, or
  `backup: true` to `Par3RepairSession::repair`) no longer renames the
  rebuilt file over the damaged one. The damaged file moves to the first free
  `<name>.N`, claimed with a hard link and then released (a rename into a
  name found free where the filesystem has no hard links), and the rebuilt
  file moves into the name it vacated. On ext4 a rename over an existing file
  writes the whole new file back to disk inside the rename, so a kept backup
  used to cost a full flush of the rebuilt file before the repair returned.
  If the rebuilt file cannot be moved, the damaged file goes back under its
  name. Both repair paths (`Par3RepairSession` and the one-shot repair) now
  share this one install, so the one-shot repair also refuses a destination
  that is not a regular file, as the session already did.
- The backup name and the vacated name are claimed with a no-replace rename:
  `renameat2(RENAME_NOREPLACE)` on Linux and `renameatx_np(RENAME_EXCL)` on
  macOS. Elsewhere, and where the filesystem refuses the flag, the name is
  checked free just before the rename. A file another process creates at
  either name during the repair now fails the install with `AlreadyExists`
  instead of being replaced; a file appearing at the backup name moves the
  backup on to the next number.
- The in-place repair helpers are compiled only on macOS and Linux, where
  in-place repair runs, so Windows builds have no dead-code warnings. No
  behaviour change.

## 0.7.0

Breaking: repair keeps no backup of a damaged file by default.

- `RepairOptions::default()` now has `backup` off: the rebuilt file is
  renamed over the damaged one, and the damaged bytes are not kept. Nothing
  else is ever deleted. `RepairOptions::with_backup(true)`, or `backup: true`
  to `Par3RepairSession::repair`, keeps the damaged file as `<name>.1`, or
  the next free number, as before.
- A repair output that can be neither cloned nor patched in place is now
  staged by first copying the extents its source holds intact, front to
  back, adjacent extents as one run: on Linux one `copy_file_range` call per
  run where the source and the stage allow it, elsewhere a buffered read and
  write of 1 MiB at a time. The repair then writes only the rest. Before, the
  walk wrote every extent of the output, and a walk in stripes narrower than
  a block wrote each one in as many pieces as it took passes. The source is
  checked against its verified snapshot after the copy and again before
  installation. The copy reads the intact bytes once more than before; when
  the budget cannot spare the 1 MiB buffer the copy is skipped and the walk
  writes everything, as before. A backup-on repair stages this way and then
  renames the stage into place over the numbered backup.
- Rebuilt extents that a walk in stripes narrower than a block would write
  in pieces are gathered in memory per output and written whole once the
  walk is over, in offset order, adjacent extents together in writes of at
  most 1 MiB. The gathering is charged to the memory budget and takes only
  what the walk's stripe bank leaves beyond the session's slack and the
  proof's frontiers, so it never narrows the stripe and never forces a read
  back; an extent that does not fit is written as it arrives. In-place
  repair gathers the same way. Clone staging is unchanged.
- `ExecutionDiagnostics::file_copies` counts the outputs staged by that
  copy. On Linux one in-kernel copy counts in `file_io` as one read and one
  write of the bytes it moved.
- Unsafe code now also covers the Linux `copy_file_range` call, in the same
  module as the clone calls.

## 0.6.1

- On Windows, the immutable view `DiskSourceAccess::pin` opens for a packet
  carrier shares delete access (`FILE_SHARE_READ | FILE_SHARE_DELETE`)
  instead of read access alone. Writers are still refused for the view's
  lifetime, and a rename or delete leaves the bytes the view reads unchanged;
  what this allows is moving or replacing the carrier while a session that
  scanned it is alive. Before, PAR-inside self-repair of a damaged ZIP
  carrier through `rarpar rs` failed with a sharing violation (os error 32)
  at the rename of the damaged carrier to `.1`, because the session's own
  view of the carrier held it. Other platforms were not affected.

## 0.6.0

Breaking: par3-rs no longer issues storage barriers. Buffered output is the
only mode.

- No creation, insertion, carrier-reconstruction or repair path calls
  `sync_all`, `sync_data` or any other fsync any more. Every output is still
  flushed from application buffers and authenticated before it is installed,
  but acknowledged output can be lost after a crash. A caller that needs
  durability syncs the output paths a call returns (and their parent
  directories, if it wants the installation renames to survive a crash)
  after the call. This reverses the 0.4.x default of one sync per staged
  output before installation, including the sync of a destination-local copy
  on a cross-filesystem repair install and of the staged output in
  PAR-inside insertion, self-repair and removal.
- Removed: `creation::CreationDurability`, `CreationPlan::execute_with_durability`,
  `inside::InsertionPlan::execute_with_durability`,
  `session_repair::RepairDurability` and
  `Par3RepairSession::repair_with_durability`. `CreationPlan::execute`,
  `InsertionPlan::execute` and `Par3RepairSession::repair` are the only
  entries and behave as the removed `Buffered` policy did.
- Removed the `durability` argument of `inside::rar5::insert_set` and of the
  experimental `inside::rar4::insert_set`.
- Removed `runtime::ExecutionDiagnostics::file_sync`, which counted the
  barriers; with none issued it had nothing to count. The `engine_perf`
  example drops `PAR3_BENCH_CREATE_DURABILITY`,
  `PAR3_BENCH_REPAIR_DURABILITY`, its `Sync` stage line and its
  `file_syncs` field.

## 0.5.2

- **Experimental**, outside the supported scope and absent from the README and
  crate docs: `inside::rar4` inserts, verifies, repairs and removes a PAR3
  carrier in RAR4 archives as a `NEWSUB` service block named `PAR3`, and in
  RAR5 archives whose headers are encrypted (`-hp`), given the password. The
  RAR4 end block's data CRC is kept valid by free bytes in the new block, so
  removal restores the original byte for byte. `rarpar`'s
  `examples/rar_inside_exp.rs` drives it. Readers tested against the layout:
  unrar 7.23, rar 6.24 and 4.20 output, 7-Zip 26.01, libarchive 3.8.7 and
  rarpar 0.6.1. The module's layout and API may change or be dropped without
  notice; it is not a RAR writer and does not touch member data.

## 0.5.1

- Relicensed from GPL-3.0-or-later to Apache-2.0. Releases up to 0.5.0 stay
  under GPL-3.0-or-later. The `reedsolomon-rs` requirement moves to 0.4.10,
  its first Apache-2.0 release.
- FFT decode keeps two banks of `capacity` rows instead of a work area the
  width of the transform domain. With workers, on a direct lane over a domain
  wider than twice the capacity, a third bank lets the next fill overlap the
  current transform. This is now the only FFT decode. On the 4096 × 16 KiB
  repair with 4 losses, the charged peak falls from 137.9 MB to 15.8 MB, and
  FFT repair is 1.2 to 1.9 times faster on the measured x86-64 and ARM64
  hosts. Output is unchanged.
- FFT transforms use the four-step split (leaf 2^6) only where it measured
  faster. A codec takes it when the CPU reports `AuthenticAMD` and the
  linear-map kernel resolves to AVX2. Within such a codec, a transform of
  `n` points over rows of `row_bytes` takes it when `n > 1` and either:
  - it runs in the worker pool and `n > 64`, or
  - it runs on the calling thread and `row_bytes >= 16 KiB`.

  Every other CPU and transform keeps the existing transform. Output is the
  same either way.
- The hidden `ExecutionOptions::fft_fused_decode` field is gone, with the
  decode it selected. It was `#[doc(hidden)]` and outside the documented API,
  so this is not a breaking change under it; code that set the field no
  longer compiles.
- No FFT transform is pruned any more, so
  `CodecSnapshot::butterflies_skipped` is always zero. The field stays.
- The FFT experiments behind these choices, including the lanes that were
  dropped, are recorded in [PERFORMANCE.md](PERFORMANCE.md#fft-decode-and-transform-experiments-2026-10).

## 0.5.0

- **Experimental:** `inside::rar5` adds PAR-inside for RAR5 archives and RAR5
  volume sets made by RARLAB rar. The region layout is not part of the PAR3
  specification yet; it may change before it is stable, and regions written
  by this version may not verify with a later one.
  - `inspect` walks a RAR5 archive's block headers (no member is
    decompressed), refuses RAR4, non-RAR input and unknown trailing data, and
    finds an existing region.
  - `prepare_hosts`, `placement_counts` and `insert_set` write one input set
    across every volume, with a region per volume in the `Trailing`, `Service`
    or `Block` layout and recovery packets placed by `Spread`, `Last` or
    `Independent`. Each File's chunks are the bytes before the region, one
    unprotected chunk for the region, and the bytes after it.
  - `open` finds a set's volumes by recorded name, recovery indices, volume
    number or stem change, and returns `Rar5Set`, whose `repair` rebuilds
    data and regions byte-exactly and whose `remove` writes the originals
    back, checked against the File hash.
- **Breaking:** `carrier::CarrierRestoration` gains `Derived`, for a carrier
  rebuilt from a derived packet order with regenerated recovery packets.
- RAR5 PAR-inside (`inside::rar5`) fixes:
  - A name suffix shared by a recorded and an actual host name is compared on
    character boundaries; names ending in different characters that share a
    final UTF-8 byte no longer panic.
  - `Rar5Set::repair` derives every carrier before it writes any rebuilt
    host, so a lost volume and damage in another are repaired together.
  - A host is bound by name only to a file carrying its own set's packets (or
    none from another set), so sets in different directories whose hosts
    share a name each bind their own file.
  - `prepare_hosts` refuses header-encrypted volume families (several hosts,
    or a `.partN.rar` name): their volume numbers and end flags are
    encrypted, so a family missing its last parts could not be told from a
    complete one.
  - `prepare_hosts` returns `EngineError::InvalidState` for an empty host
    list instead of panicking, as `insert_set` does.
  - `prepare_hosts` records the revision it inspected, and `insert_set`
    refuses a host that changed since, instead of using stale framing
    offsets.
  - `insert_set` refuses a nonzero `first_recovery`: the region records no
    recovery-index base.
  - `placement_counts` returns `EngineResult<Vec<u64>>` and refuses
    `Rar5Placement::Independent`, which is one `insert_set` per host.
  - New `Rar5Set::removable`: the checks `Rar5Set::remove` makes, without
    writing anything.
  - A rebuilt host staged on another filesystem than its destination is
    installed by a copy beside the destination, compared byte for byte, then
    linked in; it no longer fails with a cross-device link error.
  - `open` indexes a host's packets by offset once and checks each expected
    region slot with a lookup, so verify, repair and remove over a region of
    tens of thousands of small recovery packets are no longer quadratic.
  - `open` refuses a set whose Start packet records a block size too large
    for a Recovery Data packet length (`EngineError::Unsupported`) instead
    of wrapping that length to zero and aborting on a division by zero.
  - `open` looks up a recorded host name beside the given files only when it
    is one safe file name, so an absolute name or one with `..` no longer
    reaches a file outside their directories. New `validate_host_name`
    makes that check.
  - `open` derives the renamed-stem lookups from each candidate and the
    recorded names sharing its `.partN.` (or final extension) tail, keeping
    each distinct stem change once, so a large volume set no longer holds a
    mapping for every candidate and recorded name pair.
  - `open` lists the sets it finds with a hash set and indexes each file's
    packets by set, so a carrier holding packets of many sets is no longer
    rescanned per packet or once per set.
  - `open` binds a missing volume by volume number only to a file that does
    not carry only another set's packets, as binding by name does, so a
    same-length volume of another set given in the same call is never taken
    as this set's host.
  - `open` refuses a set whose Root packet names no file
    (`EngineError::Unsupported`) instead of panicking.
  - `prepare_hosts` refuses a host name that `validate_host_name` refuses
    (`EngineError::UnsafePath`), before reading the host, so insertion no
    longer records a name that repair and removal then refuse.
  - `Rar5Set::remove` checks every destination before writing any, and a
    failed removal deletes the outputs it already linked in, so an existing
    later destination no longer leaves earlier stripped hosts behind.
  - A service header whose name length runs past the header, up to
    `u64::MAX`, is refused with `EngineError::Unsupported` instead of
    overflowing the slice bound and panicking.
  - `open` refuses an authenticated Recovery Data packet whose index puts a
    host's recovery range past `u64::MAX` (`EngineError::Unsupported`)
    instead of panicking in a debug build or wrapping and misbinding hosts in
    a release one.
  - `open` releases the packets and memory reservations of its discovery
    scan before rescanning through the final provider, so a set whose
    packets need a bit over half the memory budget is no longer refused for
    holding two packet inventories at once.
  - `open` binds a host by name to a file carrying no packets only in a
    directory that holds a file carrying the set's own packets, so when one
    call spans several directories a missing volume is never bound to an
    unrelated same-named archive beside another set.
  - `insert_set` finishes and verifies every host before linking any into
    its output, and a failed link removes the outputs linked before it, so a
    failed multi-host insertion leaves no final output behind and can be
    retried.
  - `Rar5Set::repair` verifies every rebuilt host before installing any, and
    a failed install removes the destinations this call installed before
    it, as `Rar5Set::remove` does, so a failed repair can be retried.
- A derived carrier (`CarrierPlan::derived`) looks up its available Recovery
  Data packets in one pass over the payloads instead of one pass per
  recovery index, so regenerating a region of a set with tens of thousands
  of recovery packets no longer costs a quadratic number of comparisons.
- New `session_repair::create_directory(base, relative)`: creates a protected
  directory one component at a time relative to an open handle on `base`,
  refusing symbolic links, for repairs that only need an empty directory.
- `ExecutionOptions` gains a hidden, bench-only `disk_verify_whole_first`
  switch. `Some(false)` makes disk verification hash a file's extents and the
  whole file side by side in one pass instead of trying the whole file first,
  and `Some(true)` forces whole file first; the default (`None`) picks by
  mount kind, below. The `engine_perf` example exposes it as
  `PAR3_BENCH_WHOLE_FILE_FIRST=0|1` so both orders can be measured on any
  mount.
- Source verification (`evidence::verify_source`, and through it session
  verification and repair assessment, on both the whole-file and the extent
  pass) and the packet scanner (`ingest::PacketScanner`) now read a source
  front to back in reads of up to a mebibyte, never more than the source,
  instead of 64 KiB. The read size no longer depends on the block size or on
  whether the hash runs in parallel; a file verified beside others in a batch
  was read 64 KiB at a time. On a network mount, whose client reads ahead far
  less than a local disk, each small read became a small request on the wire
  (a Linux NFS client fetched such a walk 128 KiB at a time). The larger
  buffers are charged to the memory budget as before (a mebibyte per file
  verified at once, and per scanner); a budget without room for them falls
  back to the old 64 KiB, and a caller that narrows `stripe_bytes` below
  64 KiB still reads at that stripe. A scanner fill is charged to
  `scan_work` for what it asks and refunded what a short read did not
  return beyond one stripe, so a whole scan still costs its bytes and a poll
  that finds nothing one stripe. Evidence is unchanged.
  The scanner checks the source's generation once per refill rather than at
  the top of every poll; a refill whose read fails rechecks it before
  returning, so a carrier that disappears or is rewritten under the scanner
  reports `SourceChanged`, not the provider's I/O error.
- New `mount` module: `MountKind { Local, Remote, Unknown }` and
  `SourceAccess::mount_kind` (default `Unknown`). `DiskSourceAccess` probes
  each source directory once (`statfs` `f_type` on Linux: NFS and SMB/CIFS
  are remote, FUSE is unknown; `f_fstypename` on macOS: `nfs`, `smbfs`,
  `afpfs` and `webdav` are remote; `GetDriveTypeW` on Windows: a remote drive
  is remote) and caches the answer. Disk verification now hashes a file on a
  remote mount whole and by extent side by side in one pass, so a damaged
  file is not fetched over the network a second time; local and unknown
  mounts keep whole file first, which hashes an intact file once. A forced
  `disk_verify_whole_first` wins over the mount kind, and a wrapper that
  forwards `open_file` should forward `mount_kind` too.
  `ExecutionDiagnostics::verify_order` reports the order that ran and the
  mount kinds behind it, and `engine_perf` prints them. Evidence is
  unchanged.
- Repair no longer reads every selected recovery and data packet twice, once
  to reauthenticate it and again to use it, when one stripe covers the block.
  The codec's own read of the whole payload is hashed, together with the
  header and identity fields authenticated at admission, and its bytes are
  used only once the packet's hash matches. A mismatch refuses the repair
  with the same `PacketHashMismatch`, charges `failed_hash_bytes` and
  `rejected_packets` as before, and removes the outputs it had staged.
  Payloads the codec never reads are still authenticated before anything is
  installed. A stripe narrower than the block, configured or narrowed by the
  budget, authenticates every payload in its own pass before the walk, as
  before, through the stripe buffer when the budget refuses that pass its
  own. Apple M5 Max, ten 30 MiB files in 64 KiB blocks with 328 lost: file
  reads 702.2 → 680.6 MB in 11,047 → 10,391 calls, opens 54 → 45, snapshot
  checks 2,751 → 2,423 (Cauchy); 709.7 → 688.2 MB in 11,163 → 10,507 calls,
  opens 57 → 48 (FFT). Wall and CPU are unchanged at one and eight workers
  with a warm cache; on AMD Zen 4 (EPYC 9R14, eight cores) the same counts
  fall by the same amounts, Cauchy wall 2.21 → 2.20 s at one worker and
  0.46 → 0.44 s at eight, FFT 0.91 → 0.90 s and 0.61 → 0.59 s, CPU
  unchanged. Repairs in 1 MiB blocks at the default 64 KiB stripe read
  exactly what they did.
- The changed-carrier sweep before each assessment asks each carrier for its
  snapshot once instead of once per recovery payload it holds, so a carrier
  of many recovery blocks costs one stat per assessment rather than one per
  block.
- `CreationPlan` reads each source once instead of twice when every source,
  beside the plan itself, fits under `ExecutionOptions::retained_bytes` and the
  memory budget grants it: the hash pass keeps the bytes it read, charged to
  `MemoryCategory::Caches`, and the encode and data volumes use them. The kept
  bytes are released once the encode has run, or earlier if the encode or the
  recovery rows need the room. The snapshot checks around execution are
  unchanged, and the carriers are byte-identical to a two-pass create. Over
  that ceiling the encode reads every source again, as before.
- A Cauchy repair whose stripe is narrower than the block (the default
  64 KiB stripe under larger blocks) no longer reads every selected recovery
  and data packet twice, once to authenticate it and again a stripe at a time.
  Each payload the budget has room for, beyond a stripe of slack after the
  codec's own reservations, is read whole once, authenticated over that read
  and held, charged to `MemoryCategory::CodecScratch`, until the walk ends;
  its stripes come from memory. Payloads are now authenticated just before
  the walk rather than before the outputs are staged; a mismatch still
  refuses with `PacketHashMismatch`, charges `failed_hash_bytes` and
  `rejected_packets` as before, and removes the staged outputs. Payloads the
  budget cannot hold, and every FFT repair, read as before.

## 0.4.5

- **Behaviour change:** the streaming creation engine (`creation::CreationPlan`)
  now derives the InputSetID the way the reference does — and the way
  `create::create` already did, through the same code — from each file's full
  name, size, hash and chunk layout, the directory names, and the Start packet
  body. It previously digested the block size, field and File packets, so sets
  it writes now carry a different InputSetID than before for the same inputs.
- **Behaviour change:** streaming-engine recovery and data volumes now repeat
  the metadata the way the reference does: after one full copy up front, every
  packet but the Creator packet is written `floor(log2(n))` more times, one
  packet at a time and cycling through them, spread between the volume's `n`
  rows (or data blocks). A volume previously held a single copy.
  `CreationRequirements::output_sizes` counts the copies, and a
  `VolumeLayout::SizeLimited` carrier still fits its limit with them included.
  The index file and embedded (PAR-inside) carriers keep one copy. Directory
  and Root packets now list their children sorted by packet hash, and Directory
  packets are written in the reference's order.
  The carrier authenticator proves each repeated copy by comparing it with
  the copy of that packet it hashed first, instead of hashing and parsing it
  again; the copies still go out through the same buffered writes.
- **Behaviour change:** the streaming engine stores, packs and shares packets
  as the reference does. Inputs are stored longest file tail (size modulo
  block size) first, then largest file, then by name, whatever order the
  sources are listed in; the order comes from the source sizes, so it costs no
  extra I/O. Embedded (PAR-inside) carriers keep their listed order. Without
  deduplication a tail is packed behind the first earlier tail, in placement
  order, that is still the last in its block and has room, rather than only
  behind the latest; with aligned or sliding deduplication it goes into the
  first block, by block index, with room, as the reference's `-d1` and `-d2`
  place it. File and Directory
  packets with identical contents, such as empty files of one name in two
  directories, are written once and listed by every parent. With these, the
  engine writes `par3cmdline`'s bytes for the reference's default creation
  (no `-C` comment, which is the only way the reference writes a Comment
  packet) over single files, multi-file sets and directory trees, verified for
  Cauchy and FFT (interleaved too) recovery volumes, at every deduplication
  mode. Data volumes still store a tail block whole, where the reference cuts
  its Data packet to the bytes in use, and an interleaved set's data volumes
  count blocks singly where the reference counts rows of cohort blocks.
- **Behaviour change:** a streaming-engine FFT set now records no Galois field
  in its Start packet when it carries a single recovery block, as the
  reference does, whatever capacity its matrix reserves. It previously
  recorded GF(2^8) or GF(2^16) unless the capacity was one, and recorded no
  field for a capacity-one set without recovery blocks, where the reference
  records the geometry's field. (The reference also records none for a
  requested capacity of one with no recovery blocks, which these options
  cannot express.) Only a capacity of one makes that block the
  XOR of the inputs; under a wider capacity it is still the first transform
  parity of that capacity, computed in the field the geometry implies.
- Verification and repair now accept an FFT set that records no Galois field
  whatever capacity its matrix reserves, such as the reference's
  `par3 c -c1 -cm4`. They previously refused every such set but the
  capacity-one one as an unsupported field.
- `engine_perf` takes `PAR3_BENCH_CREATOR` to replace the Creator packet text.
- The sliding-window placement scan rolls its CRC-64 with a shift-only byte
  step and a four-byte lookahead over contiguous stripe slices, seeds the first
  window with `crc-fast`, and confirms a hit from the bytes already in the scan
  buffer instead of re-reading them. Placement runs about seven times faster
  with identical matches; `PlacementReport::read_bytes` no longer counts
  confirmation bytes served from memory.
- Disk sources keep a small cache of open read handles behind the shared handle
  budget and read with positioned I/O; repair stages hold one write handle per
  output per pass. A heavy repair opens files tens of times instead of tens of
  thousands. Idle cached handles yield their leases to other openers, a
  replaced file is detected at the next snapshot, and WASI keeps opening per
  read. `ExecutionDiagnostics::file_opens()` counts opens.
- Windows source identity comes from the opened handle: the volume serial and
  128-bit file ID (`FILE_ID_INFO`, with the 64-bit index as the fallback) and
  the NTFS change time stand in for the Unix device/inode pair and ctime. A
  source snapshot on Windows is now a zero-byte metadata query instead of a
  re-hash of the file, and the identity, handle-budget and snapshot tests that
  were Unix-only run on Windows. The read-handle cache applies on volumes with
  POSIX unlink/rename (NTFS on Windows 10 1809 and later); FAT, exFAT and SMB
  keep their snapshots without the cache, since a handle held open there
  would leave a deleted source pending deletion and refuse renames over it. A
  1 GiB repair that previously rescanned the source on every snapshot and gave
  up after minutes completes in seconds with identical output; create runs
  3.2× and verify 6.2× faster (Windows NTFS, release, median of 3).
  Filesystems without a change time (FAT, some SMB shares) fall back to the
  previous content snapshot.
- Refusals for source generation hashing now name
  `"cumulative scanning work (source generation hashes)"` instead of
  `"cumulative scanning work"`; scanner refusals keep the old name.
- Sources are snapshot-checked once per read-ahead refill in the scanner and
  once per stripe pass in creation, carrier regeneration and repair, always
  after the last read a write depends on and before that write, instead of
  before and after every read. A file changed mid-operation still ends in
  `SourceChanged` with nothing installed; the change surfaces at the next
  write or pass end rather than the next read.
- Budget-narrowed stripes round down to a whole multiple of the compilation
  target's page: 16 KiB on Apple targets (4 KiB when 16 KiB does not fit),
  4 KiB everywhere else, so stripe reads and writes stay page-aligned without
  issuing more, smaller transfers on 4 KiB-page hosts. Budget-constrained FFT
  repair wall time roughly halves on Apple hosts and improves by about a
  quarter on x86 Linux; the 64 KiB default and user-chosen stripe sizes are
  unchanged.
- Disk verification hashes a file as a whole first and hashes its extents
  only when that hash does not prove the file intact. An intact file is read
  and hashed once (about half the CPU, 1.9× faster on one worker); a damaged
  file, or one whose length cannot match, is read a second time for its
  extents, with one extra open. Verdicts are unchanged for any set whose
  packets agree with each other; the streaming verifier still computes both
  hashes in one pass.
- Cauchy creation encodes recovery rows on the worker pool when the rows per
  pass carry at least 1 MiB of work per worker. Output is byte-identical for
  every worker count and no read is added.
- Cauchy creation and repair fold up to 16 source stripes into each
  recovery or syndrome row per fork/join through grouped multiply-accumulate
  kernels, and the repair solve is grouped the same way. Resident recovery
  rows accumulate in contiguous stripe buffers and are copied home once per
  pass, so a pass no longer walks slices a block apart. The extra stripes are
  taken only from budget left over after the pass, the pool and a stripe of
  slack, and fall back to the one-stripe walk without them. The encode's
  scratch rises by at most fifteen stripes plus the staged rows, and a group
  of stripes can admit more pool workers than one stripe did, each charged as
  worker stacks: 10 rows of 256 KiB blocks at eight workers peak at 7.00 MB
  rather than 2.80 MB, 2.62 MB of it worker stacks that were not admitted
  before, still inside the budget. Repair's scratch rises by fifteen stripes.
  Output bytes and every I/O count are unchanged. 1 GiB, 100 rows, GF(2^16):
  create 24.5% fewer cycles at one worker and 2.3× faster at eight; repair
  2.2× faster at eight workers with 42% of the CPU. GF(2^8) gains are much
  smaller (create 2% fewer cycles at one worker, 1.6× at eight; repair 1.5×
  at eight). Where the host's grouped kernel is slower than its single-source
  one (`reedsolomon_rs::gf_simd::input_batch_width() < 2`: AVX-512 without
  GFNI measured at 0.70× of the one-source walk, AVX2 without GFNI at 0.9×),
  the staged stripes still cut the I/O walks but fold source by source. The
  GFNI byte-plane batch kernels in reedsolomon-rs 0.4.8 take 1 GiB, 100 rows,
  GF(2^16) create at one worker from 2.56 to 2.10 s of codec time on Zen 4
  and 2.63 to 2.42 s on Sapphire Rapids, 3.82 to 3.61 s on an AVX2 Alder
  Lake; bytes identical.
- GF(2^8) batches go through `reedsolomon_rs::gf8::mul_acc_input_batch`, the
  grouped kernel of reedsolomon-rs 0.4.8, instead of folding each source
  through the one-source kernel over 8 KiB tiles of the destination; hosts
  without a grouped kernel keep the tile walk. 1 GiB, 100 rows, 8 MiB
  blocks, GF(2^8) create at one worker, codec seconds: Sapphire Rapids 3.62
  to 1.87, Zen 4 3.27 to 2.03, Alder Lake 3.65 to 2.33 (GFNI AVX2), Apple
  M-series 2.33 to 2.17; bytes identical.
- GF(2^8) batches take each factor's plan from `gf8::MulPlan::cached` instead
  of building sixteen plans per stripe, and pick up the 512-bit shuffle
  kernels of reedsolomon-rs 0.4.8 on AVX512BW hosts without GFNI. 1 GiB,
  100 rows, GF(2^8) Cauchy on Skylake-SP: create 8.24 to 6.21 s at one
  worker and 4.70 to 3.75 s at four, repair 4.72 to 3.77 s and 3.15 to
  2.78 s; Zen 4 and Sapphire Rapids within noise; bytes identical.
- With a worker pool, Cauchy repair reads and scatters the next group of
  surviving stripes while the workers fold the previous one, and adds the
  recovery rows to their syndromes in parallel. The second set of stripes is
  taken only from spare budget beyond the slack; reads, writes and
  source-change checks keep their order and counts on the calling thread,
  and one worker runs the unchanged alternating walk. Decode on 1 GiB with
  50 lost blocks: 1.06 → 0.62 s at four workers, flat CPU.
- On that overlapped walk the workers also write the group they fold to the
  staged outputs and hash it for the staged proof, so the calling thread only
  reads: the writes take turns on the output handles while the hashing runs
  in parallel outside the proof's lock. The lost blocks are still written in
  order after each solve. The outputs are held open ahead of such a walk when
  they all fit the writer cache and the handle budget keeps two free beyond
  them, so no worker ever opens a handle; otherwise, and with one worker, the
  calling thread writes as before, and either way the walk opens the same
  handles it did. Where the staged outputs are clones nothing changes, since
  surviving blocks are never written there. Decode on an ext4 stage, 1 GiB,
  50 lost 1 MiB blocks, eight workers on four Alder Lake P-cores: 1.36 →
  0.94 s, one worker and CPU time unchanged, read, write and open counts
  identical, bytes identical.
- A stripe that one extent supplies whole is read straight into its buffer:
  the per-byte coverage map, which every read zeroed, scanned byte by byte
  for an alias, filled and scanned again, is kept only for stripes assembled
  from several extents or padded past a file's end, and its alias scan is one
  `memchr`. That bookkeeping was five bytes touched per byte read, on the
  thread the walks' workers wait for. Cauchy repair Decode on ext4, 1 GiB,
  50 lost 1 MiB blocks, Alder Lake: one worker 2.64–2.68 → 2.31–2.40 s,
  eight 0.94–1.00 → 0.80–0.86 s, CPU time down 0.35 and 0.7 s; reads,
  checks and bytes unchanged.
- The FFT repair walk hands the writing and hashing of the surviving blocks
  it reads to its workers too, under the same hold on the output handles:
  `FftCodec::decode_with` takes a consumer of each input stripe, and with
  workers the calling thread reads a batch of rows ahead, straight into the
  bank, and the workers write, hash and scale that batch in parallel while
  the calling thread reads the next one. Without workers or a consumer each
  stripe is consumed as it is read, as before. FFT repair Decode on ext4,
  2 GiB of 1 MiB blocks over GF(2^16), 50 lost, eight workers on four Alder
  Lake P-cores: 1.77–1.83 → 1.63–1.68 s for the parallel consume and
  1.36–1.37 → 1.27–1.29 s for the overlap; one worker unchanged.
- GF(2^16) transform rows are the stripe's own bytes on little-endian
  targets, as GF(2^8) rows already were: the walk reads each stripe into
  its row and writes each repaired row from itself, with no conversion
  buffer, no unpacking pass and no ring, and scales in place. Elsewhere the
  rows still convert through one byte buffer. One worker 2.00 → 1.98 s,
  eight unchanged, 2 MiB less resident.
- FFT transforms and derivatives run their banks in column tiles, in place
  (`reedsolomon-rs` 0.4.8): beyond 512 KiB a pass takes a tile of rows at a
  window of columns through every sweep while it stays in the cache, the
  workers sharing a pass's tiles and a lone worker running them itself, so
  one worker tiles too. This replaces the slab walk this release carried
  before, which gathered rows into each worker's scratch and back. The
  forward transform's pruned width classes and kept blocks beyond a tile go
  to the pool one after another, so one class streams through the workers'
  caches at a time (classes of a mebibyte transformed side by side on
  sibling threads cost 2% of the decode and 5% of its CPU), and smaller
  ones run side by side as before. An encode adds each tile of a chunk's
  transform into its running sum as the last pass leaves it, with no pass
  of its own. The rows live in `reedsolomon-rs`'s `RowBank`, one zeroed,
  page-aligned allocation per bank instead of a vector per row, padded a
  cache line per row where rows are a multiple of 512 bytes and backed by
  huge pages on Linux x86_64. The codec charges the banks' padding and
  page rounding, the butterflies a tiled transform keeps, on one worker as
  on a pool, and a tiled derivative's tile copies (at most 256 KiB a
  worker, never more than the bank) beside the rows. On Apple silicon,
  which does not tile, the transforms sweep whole rows as before and no
  scratch is charged. Carriers and repaired files are byte-identical, and
  reads, writes and syncs are unchanged. Against the slab walk on Sapphire
  Rapids, 1.5 GiB of 32 KiB blocks over GF(2^16), 4916 recovery blocks:
  create 4.09 → 3.27 s at one worker (CPU 3.25 → 2.43 s) and 2.87 →
  2.42 s at eight (CPU 4.46 → 3.88 s); repair of 2000 lost 16.74 →
  16.60 s and 15.55 → 14.86 s, decode 6.37 → 6.05 s and 4.06 → 3.56 s,
  with eight workers spending 15.5 s of CPU instead of 14.6 s. 512 MiB of
  4 MiB blocks over GF(2^8), eight lost: repair 4.34 → 4.16 s and 4.13 →
  4.07 s, CPU 1.26 → 1.09 s and 2.31 → 1.88 s. The AVX2 and GFNI tier the
  host takes without AVX-512 moves the same way. On an M-series, which
  does not tile, both sets stay within 3% of the slab-walk build's wall and
  CPU at 1, 8 and 18 workers, apart from sub-second GF(2^8) repairs that
  move by up to a tenth either way between runs.
- FFT decode runs its inverse transform, formal derivative and forward
  transform as one step, `reedsolomon-rs` 0.4.8's
  `TransformField::derivative_at`: three tiled passes over the bank instead
  of the walked inverse, a separate derivative pass that streamed the whole
  bank once per set bit of a row index, and the pruned forward plan. The
  codec admits the domain's rows plus one per lost block for what the step
  returns, the index of each lost row, and the step's sweeps, bookkeeping
  and tile scratch beside them. The fused rows charge more than the
  separate steps, so a binding budget narrows their stripe further; they
  are taken only where their stripe walks each block in no more passes
  than the separate steps' stripe from the same budget, so they never read
  an input more often or more bytes of it. Where the bank fits a
  transform tile, where the budget refuses those rows or would take more
  passes, and on Apple silicon, which does not tile (forced on, an
  Apple M5 Max decode took 1.81 → 2.61 s at one worker), the previous path
  runs. `ExecutionOptions::fft_fused_decode` (hidden) forces either path,
  for tests. The direct lane reads up to 256 rows ahead of its workers, a
  quarter of the domain and at least 16, instead of two per worker: the
  short batches left the pool spinning between them.
- An FFT repair reserves its staged outputs' proof frontiers as soon as the
  decode's stripe is known, and narrows the stripe to leave room for them
  when they would not fit, as the Cauchy repair does. A repair walking
  stripes narrower than a block holds a frontier for every block it decodes,
  and these were taken as they opened out of whatever the decode's bank
  left: where that came up short, on either decode path, the proof gave up
  and every staged output was read back in full (1.61 GB more on the run
  below with the fused decode).
- FFT repair of 1.5 GiB of 32 KiB blocks over GF(2^16), 2000 lost, 2 GiB
  budget, medians of three, repaired bytes and file reads (5.08 GB)
  identical, peak RSS 1959 → 1750 MiB. Intel Core i5-1240P (Alder Lake),
  Decode stage (process CPU): eight workers on four P-cores 3.86 → 2.54 s
  (22.2 → 12.4 s), four on one thread per P-core 3.58 → 2.55 s (12.3 →
  8.3 s), two 4.40 → 3.23 s (9.6 → 7.3 s), one 5.93 → 5.08 s (7.2 →
  6.4 s). Apple M5 Max, separate steps with the batch change: eight
  workers 0.76 → 0.65 s (6.4 → 5.0 s), eighteen 0.88 → 0.60 s (11.2 →
  7.3 s), one unchanged. Create and Cauchy repair unchanged.
- Carrier regeneration reads each source stripe once per group of recovery
  rows the memory budget admits, instead of once per row.
- Recovery rows that fit the memory budget alongside the codec stay resident
  and are hashed and written straight to carriers; no spool file is created or
  synced. Spooled rows, and source blocks copied into data carriers, are read
  once instead of twice.
- **Behaviour change:** staged outputs are no longer read back before
  installation. Carriers are authenticated packet by packet as their bytes
  reach the file, with the checks the scanner made; staged repair outputs are
  proven from the bytes each write hands the kernel against the authenticated
  block checksums, and fall back to the old read-back for anything that
  proof does not cover (out-of-order or repeated writes, an extent without a
  checksum, a budget refusal). What is proven is what the engine wrote; a
  storage layer that keeps different bytes is the synchronization barrier's
  contract and a later verification's question. A 1 GiB repair reads 1 GiB
  less; creation no longer re-reads its carriers. One verdict changes: a File
  packet whose whole-file fingerprint disagrees with block checksums that
  every rebuilt byte matches is installed where the read-back refused it,
  when damage hid the disagreement from verification. An output whose
  evidence already shows it is still read back and refused, so a second
  repair of such a file fails instead of installing it again while `assess`
  keeps reporting it incomplete.
- The recovery spool is never synchronized; it is scratch consumed by the same
  process. `CreationDurability::SyncFiles` covers staged carriers only.
- New `RepairDurability { SyncFiles, Buffered }` and
  `Par3RepairSession::repair_with_durability`; `repair` keeps `SyncFiles`.
  Under `Buffered` nothing is synchronized before installation and a crash
  can leave a partial or empty output where the damaged one was; the host
  must issue its own barrier.
- Source-change checks during repair settle once at the end of each stripe
  pass and before installation, not before every staged write (a 1 GiB
  repair: 16,948 snapshots → 618). A source changed mid-repair still ends in
  `SourceChanged` with nothing installed; it is noticed at the end of the pass.
- Creation planning hashes a source of at least 8 MiB on a worker pool,
  admitted as verification admits one (at most four workers, refused into the
  serial walk under memory pressure): the file hash and the block hashes of
  each 1 MiB buffer run side by side on the pool, blocks that start and end
  inside the buffer hashed in parallel, while the calling thread takes the
  CRCs and reads the next buffer. Reads keep the serial walk's order, sizes
  and count; one worker, smaller sources and sliding deduplication keep the
  serial walk unchanged. Planning reserves up to two 1 MiB buffers and the
  pool's stacks beside its stripe. Output bytes and every I/O count are
  unchanged. 1 GiB: planning 4× faster with 1 MiB blocks and 3.7× faster with
  64 KiB blocks at four or more workers, for about 0.1–0.3 s more CPU.
- Repair stages a damaged file as a clone of its source where the
  filesystem shares extents: `fclonefileat` on APFS (macOS), the `FICLONE`
  ioctl on Linux reflink filesystems (Btrfs, XFS with reflink, bcachefs).
  It applies when the source's registry hands over the very file the
  evidence verified through `SourceAccess::open_file`, identified from that
  handle, and the file has no unprotected range; a registry that does not
  hand over its file is never cloned behind its back. Repair in place, a
  source found under another name and a separate output directory on the
  same volume all clone. The clone is cut or extended to the protected length,
  and the repair writes only what it lacks: the lost blocks and any inline
  tail. Intact blocks are no longer copied into the stage. When blocks are
  lost they are still read once to compute the syndromes; a file whose blocks
  are all intact but which carries trailing bytes is cut back with no source
  read and no write. What the clone holds is proven by the evidence for the
  file it cloned, through that file's snapshot alone, which is re-checked
  right after the clone and again before installation, so nothing is read
  back. That trusts the change time to move with every write, as
  `SourceSnapshot` already does; a filesystem that hides or coarsens it
  (attribute-cached network mounts, an unflushed memory-mapped writer) can
  hide a change from it. A 1 GiB file with one lost 1 MiB block writes
  1 MiB instead of 1 GiB. On macOS the clone keeps the original's mode and
  extended attributes; on Linux the staged file is created fresh, as a copy
  would be.
  `ExecutionDiagnostics::file_clones()` counts clones.
- Where a clone is refused because the filesystem cannot share extents, or
  the stage is on another device (`EOPNOTSUPP`, `EXDEV`, `EINVAL`, `ENOTTY`,
  `EPERM`), staging falls back silently to the full copy it made before. The
  same happens when the registry hands over no file, the file is no longer
  the one its snapshot describes, or, on macOS, the file is not
  owner-writable or carries an immutable or append-only flag, which a clone
  would inherit. After a refusal that means the filesystem has no clones
  (`EOPNOTSUPP`, `ENOTTY`), later outputs of the same repair do not try
  again; an `EINVAL`, which a reflink filesystem can return for one file,
  does not stop the next. Windows, WASI and other targets are unchanged. A
  clone attempt uses `DiskSourceAccess`'s cached read handle, so it costs no
  open while handles are cached. Repair also no longer reads surviving
  blocks that no reconstruction and no staged output needs.
- On macOS and Linux, where no clone is taken and the repair keeps no
  backup (`Par3RepairSession::repair` with `backup` off), a damaged file is
  now patched where it stands instead of being copied whole into a stage:
  only the extents its
  evidence does not hold intact are written. It applies only when the
  registry hands over the very file the evidence verified, that file has a
  single link and no unprotected range, it is unchanged since its snapshot,
  and nothing else the repair reads (a placed extent, another file's
  evidence, a recovery or data payload) comes from it. The patched file is
  then read back whole and checked against its File packet before it is
  reported repaired, since its own writes move its snapshot; a mismatch fails
  the repair. The first write re-checks that snapshot, so a file rewritten
  while its syndromes were read ends in `SourceChanged` with nothing patched,
  as a cloned source does; writers to one output serialize on that check, so
  the repair's own first write cannot move the snapshot under a check still
  in progress. A patch cut short leaves the intact extents untouched, so the
  file still verifies as damaged and repairs again. Where the filesystem has
  no clones, a file with a few lost blocks now costs those blocks' writes and
  one read-back instead of a full rewrite, which on a network mount is most of
  the repair. A file with a backup, a second hard link, or a separate output
  directory is still staged and copied as before; Windows is unchanged.
  `ExecutionDiagnostics::file_in_place_repairs()` counts patched files, and
  `engine_perf` reports it as `file_in_place`.
- A repaired output that is read back before installation (a file patched in
  place, or a staged one whose writes did not prove it) is now read in runs
  of adjacent protected extents rather than one extent at a time. An output
  of 8 MiB or more is read in 1 MiB pieces hashed across up to four workers
  of an admitted pool, as disk verification already hashes a large source;
  it falls back to the serial 64 KiB read when memory or the worker budget
  refuses. The fingerprint and its verdict are unchanged.
- macOS and Linux builds take `libc` as a regular dependency, and permit
  `unsafe` only in the two file-clone calls. Every other non-Windows target
  keeps `forbid(unsafe_code)`.
- PAR-inside insertion (`InsertionPlan`) stages the output as a clone of the
  source archive on macOS and Linux reflink filesystems. It does this only
  when the source's open handle is still the file and generation the plan
  inspected. It then appends just the embedded carrier and the duplicated
  footer. Where the clone is refused, or the source has no file behind it, the
  archive is copied as before. Either way the staged output is no longer read
  back. Instead:
  - a clone is proven by the source generation, re-checked before
    installation;
  - a copy is hashed as it is written and compared with the plan's file
    fingerprint;
  - the carrier's packets are authenticated as they are written.
  A mismatch still fails before anything is installed. The carrier now goes
  straight into the staged output, so insertion writes no intermediate
  carrier files and makes no carrier fsyncs. There is one sync of the staged
  output, skipped under `CreationDurability::Buffered` through the new
  `InsertionPlan::execute_with_durability`. The output bytes are unchanged.
  For a 1 GiB stored zip with 100 × 1 MiB recovery blocks, insertion
  reads 1 GiB instead of 3.2 GiB, writes 100 MiB instead of 1.2 GiB, and
  makes 1 fsync instead of 3. On macOS a cloned output keeps the source's
  mode and extended attributes.
  `InsertionRequirements::scratch_bytes` no longer counts the carrier, which
  is no longer written to scratch.
- `SourceAccess::open_file` (default `None`) lets a source registry hand the
  engine an opaque `SourceFile` for staging by clone. `DiskSourceAccess`
  returns its cached handle, or opens the file read-only when handles are
  not cached. Wrapping registries should forward it.
- The GF(2^8) FFT codec runs on byte rows (`reedsolomon-rs` 0.4.8's 8-bit
  lane): no widening to `u16` and back, half the row workspace, so a
  budget-narrowed GF(2^8) cohort gets twice the stripe and fewer stripe I/O
  calls. The transform uses fused radix-4 butterflies and skips butterflies
  over rows the layout knows are zero (padding past the inputs, erased rows).
  Carriers and repaired bytes are identical. The recovery spool's admission
  prices a GF(2^8) encode's stripes on the same byte-row layout, so in the
  band of budgets where the old zero-extended estimate spilled recovery rows
  to a scratch spool file and read them back, they now stay resident; this
  changes I/O only, and carriers are byte-identical.
- **Behaviour change:** `fft::FftCodec::encode` and `decode` no longer zero a
  stripe before handing it to the input callback; the callback must fill every
  byte of the slice it is given, as every in-crate caller already did. Decode
  reads, unpacks and scales each row in one pass and clears only the part of
  a row past the read; encode transforms the first chunk directly in the sum
  rows. The formal derivative stores each row once and splits its columns
  across the worker pool. Decode codec time falls 4–7% at one worker and
  10–22% at eight, on both fields; carriers and repaired bytes are identical.
- On x86_64 hosts with GFNI, the FFT codec's byte maps run as affine
  transforms and the formal derivative as one AVX2 pass (`reedsolomon-rs`
  0.4.8); carriers and repaired bytes are identical.
- Repair no longer reads every selected recovery and data packet twice, once
  to reauthenticate it and again to use it, when one stripe covers the block.
  The codec's own read of the whole payload is hashed, together with the
  header and identity fields authenticated at admission, and its bytes are
  used only once the packet's hash matches. A mismatch refuses the repair
  with the same `PacketHashMismatch`, charges `failed_hash_bytes` and
  `rejected_packets` as before, and removes the outputs it had staged.
  Payloads the codec never reads are still authenticated before anything is
  installed. A stripe narrower than the block, configured or narrowed by the
  budget, authenticates every payload in its own pass before the walk, as
  before, through the stripe buffer when the budget refuses that pass its
  own. Apple M5 Max, ten 30 MiB files in 64 KiB blocks with 328 lost: file
  reads 702.2 → 680.6 MB in 11,047 → 10,391 calls, opens 54 → 45, snapshot
  checks 2,751 → 2,423 (Cauchy); 709.7 → 688.2 MB in 11,163 → 10,507 calls,
  opens 57 → 48 (FFT). Wall and CPU are unchanged at one and eight workers
  with a warm cache; on AMD Zen 4 (EPYC 9R14, eight cores) the same counts
  fall by the same amounts, Cauchy wall 2.21 → 2.20 s at one worker and
  0.46 → 0.44 s at eight, FFT 0.91 → 0.90 s and 0.61 → 0.59 s, CPU
  unchanged. Repairs in 1 MiB blocks at the default 64 KiB stripe read
  exactly what they did.
- Creation planning (`creation::CreationPlan::build`) reports a source that
  disappears or is rewritten while its inline tail (a final chunk under 40
  bytes) is read as `SourceChanged`, not the provider's `NotFound` or I/O
  error, as it already did for every other chunk. This covers both the serial
  walk and a planning pool, whose read-ahead failure was returned unchecked
  when the walk reached the tail.

## 0.4.4

- **Behaviour change:** repair output on native targets is now confined to an
  opened directory capability. Replacing the output-root path or swapping a
  destination parent during repair cannot redirect rebuild reads or installs
  outside that opened tree. Existing symbolic links in destination paths are
  refused before staging, and output names that the destination filesystem
  merges by case or Unicode normalization are refused before any output is
  created. Normal verification retains its existing host filesystem-link
  behavior.
- **Behaviour change:** repair temporaries now live in an exclusively created
  `.par3-stage-*` directory under the requested output root.
  Successful repair removes its empty staging directory. After an interrupted
  repair, callers should remove the reported temporary files and then their
  now-empty staging parent.
- Repair no longer reuses or removes entries in the deterministic temporary
  namespace used by earlier releases. This prevents a pre-existing file or
  symbolic link from redirecting or being overwritten by a repair.
- Alias preflight probes each actual destination parent and every candidate
  pair, including directories with different case-folding behavior.
- Native directory capabilities now count against the shared open-handle budget.
  Ordinary repair preflight requires at least five handles; a cross-filesystem
  install can require a sixth for its destination-local verified copy.
- Failed staging-file sizing removes the file or retains its cleanup path if
  removal fails. Native interruption checks the staging identity and cleans
  through its held capability instead of returning a replaced ambient path.
- Cross-filesystem native installs use a private destination-local copy, verify
  its bytes, and rename it atomically. Failed installation rolls back its backup.
- Unix staging directories are created with mode `0700`; Windows creates them
  with a protected owner-only ACL. Windows native calls are isolated in one
  module with safe interfaces; all other targets retain `forbid(unsafe_code)`.
- Close the staging-directory handle before removing it on Windows. WASI staging
  no longer queries a process ID, which is unsupported by that runtime.
- Native builds add `cap-std` for capability-relative filesystem operations;
  WASI continues to use the runtime's preopened directories as its outer
  capability boundary.

## 0.4.3

- New `wasm-simd` feature. It forwards blake3's `wasm32_simd`, which is what
  puts blake3's wasm SIMD kernels into a wasm build; without it a `+simd128`
  artifact hashes with the portable ones. Cargo cannot key a feature on a
  `target_feature`, so a wasm build compiled with `-C target-feature=+simd128`
  has to name the feature as well, and a wasm build without simd128 must leave
  it off — blake3's kernels compile in unconditionally once the feature is on,
  and a module that promises no SIMD must not carry v128 instructions. The
  crate fails the build of a `+simd128` wasm artifact that did not forward it,
  by asserting blake3's own reported SIMD degree at compile time, so the
  pairing cannot be lost quietly. Native builds are unaffected: blake3's build
  script only acts on the feature for `wasm32`. PAR3 verification is dominated
  by fingerprinting — 88% of a 16 MiB verify under wasmtime 47 is BLAKE3 — and
  forwarding the feature makes that verify 1.84x faster, the fingerprint itself
  1.96x, and the harness's whole run 1.49x.
- New `wasm_par3_check` example: an end-to-end create, verify, damage and
  repair pass over the published PAR3 corpus, printing a fingerprint for every
  repaired file and every created carrier. It runs natively and under a wasm
  runtime, and CI now diffs each wasm lane's canonical report against the
  native run in the same job, so a lane that computes different parity bytes
  fails rather than merely reporting `PASS`.
- Requires `reedsolomon-rs` 0.4.7, for its wasm GF(2^8) tier.

## 0.4.2

- **Behaviour change:** an interleaved set's recovery carriers are cut and
  named by row, not by global recovery index. A row is one recovery index in
  each cohort, so `vol<first row>+<rows>` of a set with `C` cohorts holds
  `rows * C` Recovery Data packets, whose indices run from `first row * C` to
  `(first row + rows) * C`. Carriers used to be cut on the global index, which
  both named them in units no other implementation writes and split a single
  row across two of them. A non-interleaved set is unchanged, since there a row
  is a recovery index.
- **Behaviour change:** `CreationOptions::first_recovery` and
  `recovery_count` must now name whole rows — each a multiple of the cohort
  count — and a range that does not is refused with
  `EngineError::InvalidState`, since no carrier name can describe a partial
  row. `VolumeLayout::Uniform` and `SizeLimited` are likewise rounded down to
  whole rows, and a limit too small for one row is refused rather than silently
  producing a carrier that splits one.
- The advanced creation API pads both numbers in a carrier name to the width
  the largest of each reaches, as `create` already did and as the format's
  other producers do, so a set's carriers sort as text. A set with fewer than
  ten carriers, and fewer than ten payload packets in each, is unaffected.

## 0.4.1 (2026-09-15)

- An assessment charges the vectors its matrix selection builds — the winning
  matrix's requirement list, each cohort's availability and next-index lists,
  and the payload references it selects — before it builds them, from the
  cohort, recovery and loss counts. They used to grow against a budget that had
  never been told about them; a budget that cannot hold them now refuses with
  `EngineError::ResourceLimit` instead of allocating them.
- A session alone on a budget, whose own admitted packets leave no room to
  resolve them, is refused with `LimitCause::ExceedsLimit` rather than
  `PeerContention`. There is no peer to wait for, so the refusal is terminal,
  and a host told it was contention parked and retried forever. A refusal a
  peer really is causing still reports `PeerContention`.
- **Behaviour change:** `create` now holds every name it is asked to protect
  against `paths::validate_relative_path`, the same table the session creator
  uses, and refuses an unsafe one with the new `Par3Error::UnsafePath`. A set
  naming a reserved device (`con.txt`) or a trailing-dot file could be created
  here and then refused by this crate's own repair on the platform that cannot
  write it.
- The copy path counts one stripe pass per extra pass over the blocks it
  copies, rather than one per block per window, which is what the
  reconstruction path already did. Copying four blocks in sixteen windows
  reported sixty passes where there were fifteen.

## 0.4.0

- Version: this release is `0.4.0`, not `0.3.2`. The entries below change public
  types, and under Cargo's 0.x rules a `par3-rs = "0.3.1"` requirement resolves
  to `0.3.2`, which would have handed those changes to callers that never asked
  for them.
- A transform plan sorts the lost rows it is given before it prices or prunes
  anything. `decode` checks that they are in range and distinct but not that
  they are ordered, and the pruned transform finds its blocks by binary search,
  so an unordered list from a public caller used to misprice every split and
  then prune blocks the decode still needed. The plan a caller gets no longer
  depends on the order it names its losses in.
- The layout's alias charge counts one location per (extent, block) pair rather
  than a fixed two per block, and reserves it before the locations are built
  instead of only comparing it with the ceiling. A carrier whose files alias the
  same blocks deeply is now refused by name rather than admitted and
  materialised. `build_index` also takes a scoped reservation for its own sweep
  workspace, and checks cancellation inside the per-block loop.
- Building a Galois field is charged what it really peaks at during creation and
  carrier regeneration, as repair already did; GF(2^16) costs about 896 KiB, not
  the 512 KiB that was reserved.
- A metadata packet is admitted for its wire bytes and its parsed body together,
  before it is parsed, rather than after the parsed body already exists.
- A Cauchy repair's output tile comes from the worker pool that was admitted,
  not the worker count that was configured, so a repair squeezed onto one thread
  banks one output row instead of reserving rows no worker will fill.
- Every repair destination is resolved before any file is staged, so a set
  carrying a name this platform cannot write is refused with a plain
  `EngineError::UnsafePath` and leaves no temporary behind.
- `note_recovery_in_flight` charges what the in-flight set actually stores, so a
  declaration naming the same index twice can be fully retracted; an index at or
  past a matrix's capacity ceiling no longer cancels a requirement it could
  never fill.
- **Breaking:** `AmplificationSnapshot` gained `stripe_passes`, and
  `reread_bytes` now means what it says. Successive stripe passes read disjoint
  slices of a block, so they are counted as passes; `reread_bytes` counts only
  bytes genuinely fetched twice, which is what a block named by more than one
  extent costs.
- Data-cache occupancy is reported as a per-session delta, so sessions sharing
  one `ExecutionDiagnostics` sum instead of overwriting each other and a
  finished session leaves no phantom cache behind.
- `COM0`, `LPT0` and the superscript aliases `COM¹ COM² COM³ LPT¹ LPT² LPT³` are
  refused as reserved device names.
- Checksum runs are allocated at exactly the size they will hold, instead of
  growing by doubling and then copying into an exact vector while the oversized
  buffer is still live, and the run descriptors are charged in the resolution
  budget. The transient name set a Directory's duplicate-name check builds is
  charged too.
- `Par3RepairSession::layout` documents that the returned layout must not
  outlive the session: it shares the set's block checksums, which are charged to
  the session's resolved-set reservation and not to the layout's.
- A layout allocates a file's extent runs at exactly the count its charge paid
  for. The allocation assumed two runs for every protected chunk while the
  charge counted one for a chunk that is a whole number of blocks, so a set of
  full-block files held capacity the budget never saw and then bought an exact
  copy of it back.
- The block-checksum builder is allocated for every described block before the
  first one is pushed, instead of doubling into as much as twice the slots the
  set's resolution charge covers while the values and runs are laid out beside
  it.
- **Breaking:** `PathRule` gained `ForbiddenCharacter`. The six characters Win32
  forbids in a name — `?`, `*`, `"`, `<`, `>`, `|` — are refused at both ends
  like the separators and the colon already were, so par3-rs no longer creates a
  set naming a file Windows could never write. The enum is `#[non_exhaustive]`,
  and the more specific rules still win: `a:b` is `Absolute` and `ab:c` is
  `Colon`.
- Opening a stage against a second, different `MemoryBudget` with the same
  `ExecutionDiagnostics` is refused with
  `EngineError::InvalidState("diagnostics already bound to another memory
  budget")` rather than silently ignored. One handle aggregates work counters
  across everything sharing it but reports the ledger of one budget, so the two
  must be the same budget; clones of one budget are fine.
- Additive-transform work is counted after the backend has performed it, not
  before, so a cancelled or failed transform no longer inflates the codec
  counters with butterflies it never executed. The pruned path already counted
  afterwards; the two now agree.
- `ResourceLimit::cause` classifies a refusal as `Unmeasured` only when it
  carries neither a need nor a ceiling, which is what the structural constructor
  produces. A positive need against a ceiling of zero — the refusal a
  `MemoryBudget::new(0)` raises for everything — is `ExceedsLimit` with its
  figures intact, and `Display` still prints them.
- `MemoryBudget::is_same` reports whether two handles are clones of one budget.
- `FileExtents::all_unprotected` answers `true` for an empty interval wherever
  it sits, instead of `false` when the two offsets fall inside one protected
  extent. Whole-file verification asks it about the gap between two consecutive
  reads, so any read narrower than a block — a stripe smaller than the block
  size, or a block wider than the 64 KiB serial read — used to look like a skip
  over protected bytes and the whole-file hash came back as `None` on an
  undamaged file.
- Metadata expansion grows its reservation before the entries it covers are
  allocated, not after. The charge still batches in 64 KiB granules, but it now
  reserves a granule ahead and hands the slack back at the end, so heap use
  never runs ahead of the budget and a set that will not fit is refused before
  the allocation it would have needed.
- A Cauchy repair's pool headroom includes the row headers a serial stripe bank
  needs, and if stripe admission is still refused while a pool is held, the pool
  is dropped and the admission is retried once serially (noted through the
  existing worker-narrowing diagnostic). A budget that admitted a pool could
  otherwise take the memory the stripe headers needed and refuse a repair that
  fits serially, so a larger budget could fail where a smaller one succeeded.
- A Root packet is charged for the duplicate-name check the tree walk runs on
  its children. The walk checks the root's children before it checks anything
  else, and that set is as large as the one a directory of the same width
  builds, but only `Directory` was charged for it.
- Resolving a set moves each parsed body out of the packet that carried it
  instead of cloning it. Every File, Directory, External Data, Root, matrix and
  option packet used to exist twice for the length of the resolution — once in
  the packet list and once in the set being built — while the budget was told
  about one copy, so a set resolved close to its ceiling peaked above what it
  had reserved.
- A repair is refused before anything is staged when two of the set's paths
  differ only by letter case *and* the destination filesystem folds case.
  `Readme` and `README` are two names a case-sensitive producer may legitimately
  put in one set, and repairing them onto a case-sensitive filesystem still
  writes two files; on macOS's default filesystem and on Windows they are one
  file, where the second output written would take the first one's place. The
  destination is asked only when the set actually carries such a pair, with a
  uniquely named probe that is always removed.
- A recovery index whose payloads conflict is never offered again. Two
  different payloads claiming one index leave that index unusable for the rest
  of the session, but it used to look unclaimed to the next-index search, which
  handed the host an index it could never satisfy while a usable one went
  unasked for.
- A packet a budget refuses is offered again rather than skipped. The scanner
  counted the packet and stepped its offset past it before asking for the
  memory its parsed body needs; a refusal a peer caused is retryable by
  contract, so the host parked and polled again, and the packet it had already
  stepped over was never yielded. Nothing moves now until the packet exists.
- `note_recovery_in_flight` reserves an upper bound for the set it builds
  before building it, rather than after. A declaration of many indices no
  longer allocates ahead of the budget; one large enough to exceed the ceiling
  is refused before the allocation instead of after it.
- `AmplificationSnapshot::stripe_passes` counts one pass per extra walk over
  the source, as documented. A Cauchy repair took the count inside its loop
  over surviving blocks, so one extra pass over a set of 100 blocks reported
  100.
- `IncrementalSet::failed_hash_bytes` includes a reauthentication lost to a
  carrier rewritten under the reader, which is what its documentation always
  said it counted. Only a hash mismatch was counted before, so the most
  expensive way to lose a packet — read and hashed in full, then thrown away —
  reported nothing. `rejected_packets` still counts only packets this set
  refused, and a carrier that moved is not one.
- A Creator or Comment body's text moves into the `String` the set keeps
  instead of being copied out beside it, and the resolution charge covers a
  lossy decode of a body that is not valid UTF-8, which can reach three bytes
  per byte and was charged as nothing.

- Store a contiguous protected chunk mapping as a run (file, first block, block
  count, byte offset) instead of one materialised extent per block, and expand a
  `FileExtent` only when one is asked for. Described tails, inline tail bytes,
  unprotected ranges and blocks named by more than one extent are the charged
  exceptions. Cohort membership remains a property of the recovery index, not of
  the layout.
- **Breaking:** `FileLayout::extents` is now a `FileExtents` container rather
  than `Vec<FileExtent>`. `len`, `is_empty`, `iter` and `get` answer what they
  answered before, but `iter` and `get` yield `FileExtent` *by value*, because
  no such value is stored; `range`, `block_at`, `is_unprotected`,
  `inline_bytes`, `first_after` and `all_unprotected` read one extent's
  properties without materialising it. `ExtentKind` and `FileExtent` are
  unchanged.
- **Breaking:** `BlockLayout::blocks` returns an iterator of
  `(u64, BlockLocations)` in ascending block order instead of
  `&BTreeMap<u64, Vec<ExtentLocation>>`. `BlockLayout::locations(block)` answers
  one block; `BlockLocations` dereferences to `&[ExtentLocation]`.
  `BlockLayout::referenced_blocks`, `aliased_blocks`, `widest_block` and
  `checksums` are new.
- Share authenticated checksum ownership between a set and the layouts resolved
  from it. Whole-block extents report `fingerprint` and `rolling_hash` from the
  set's storage instead of copying them, and the layout holds that storage
  through shared ownership, so it can never dangle and the bytes are charged
  once, by the set, under `resolved metadata`.
- **Breaking:** `Par3Set::block_checksums` returns `&BlockChecksums` instead of
  `&BTreeMap<u64, BlockChecksum>`. The new type stores checksums as sorted
  disjoint runs — External Data packets describe consecutive blocks — and offers
  `len`, `is_empty`, `runs`, `get`, `contains` and `iter`.
  `Par3Set::block_checksum` is unchanged; `Par3Set::shared_block_checksums` is
  new.
- **Breaking:** `FileEvidence::verdicts` returns `&ExtentVerdicts` instead of
  `&[ExtentVerdict]`. Verdicts are packed two bits per extent and keep all four
  states `ExtentVerdict` names, along with per-extent fingerprints, partial
  verification, source generations and whole-file results. Sealing, invalidation
  and `replay_evidence` are unchanged.
- The evidence checkpoint format is unchanged: the same magic, the same 73-byte
  header, and one state byte per extent, anchored by the same host-trusted
  digest. A checkpoint written before this representation change replays against
  a layout built after it; a blob with a different version is refused with
  `EngineError::Unsupported("evidence checkpoint version")` rather than misread.
- Retained metadata and peak working memory are now reported separately, per
  stage and per block, by the stage inventory and the geometry probe. On the
  16,384-block single-file set the retained total falls from 365.3 to 53.6 bytes
  per block and the budget's high-water mark from 21,126,190 to 1,794,446 bytes;
  on the 131,072-block probe the peak falls from 53,694,630 to 13,706,159 bytes
  and the retained total to 48.9 bytes per block.
- Add a categorised allocation ledger to `MemoryBudget`. `MemoryBudget::ledger`
  returns a `MemoryLedger` giving each `MemoryCategory` its current and peak
  reserved bytes and its reservation count. Reading it allocates nothing and
  takes no lock. Every reservation the engine takes names a category; anything
  that does not is reported as `MemoryCategory::Uncategorized`.
- **Breaking:** `EngineError::ResourceLimit` now carries a `ResourceLimit`
  struct (`what`, `need`, `limit`, `available`) instead of a `&'static str`.
  `ResourceLimit::cause` distinguishes a request that would still be refused
  with this session alone on the budget (`LimitCause::ExceedsLimit`) from one
  that the same options admit once other reservations release
  (`LimitCause::PeerContention`), so a host can queue the second and refuse the
  first. The holder in the contended case may be a peer session or this
  session's own earlier reservations; the engine cannot tell them apart and says
  so. Refusals measure against the ceiling the session would have alone, and
  refusals against a per-session ceiling report the session's total demand
  rather than the increment that tripped them, so neither reads as retryable
  when waiting cannot help. Patterns of the form `EngineError::ResourceLimit(_)`
  are unaffected; patterns naming the string need
  `ResourceLimit { what: "...", .. }`.
- Charge metadata resolution for the allocations it makes instead of reserving
  the whole retained ceiling up front. Packet decode, description resolution and
  directory expansion are charged as they happen, and the charge that survives
  resolution is the resolved set's measured container capacity
  (`Par3Set::retained_capacity_bytes`) rather than a flat multiple of the packet
  bytes it was built from. Sets with many blocks now resolve under ceilings that
  previously refused them; hostile directory graphs are still refused as
  `ResourceLimit` naming the limit they hit.
- Charge retained packets their parsed capacity rather than sixteen times their
  wire length, and resize a scanner's carrier reservation to the packet it
  authenticated.
- Charge GF(2^16) field construction for the `u32` working tables it holds while
  narrowing, which were previously understated by about 400 KiB, and charge the
  Cauchy stripe banks for their per-row vector headers.
- Bound each repair stage's resident working set. `assess` now takes a scratch
  reservation for coverage and per-cohort deficit accumulation, releases it at
  the handover, and retains only what the result's own containers measure, so
  what survives assessment follows files and losses rather than the block count.
  On a 16,384-block set the retained assessment state falls from 10,493,485
  bytes to 6,228, and stays flat from 2,048 to 16,384 blocks.
- Charge the block layout from its containers' capacities — extents, inline
  bytes, paths and the block index — and true the charge up to the built
  layout's measurement, instead of a flat 512 bytes per extent. The same
  16,384-block set falls from 512.0 to 232.3 bytes per block. Together with the
  assessment change, the budget's peak for that repair falls from 21,126,190
  bytes to 6,901,926.
- Produce Cauchy recovery rows in tiles. The syndrome bank is unchanged, but
  recovered rows are materialised and scattered `t` at a time, moving the output
  row bank from `2m` stripes toward `(m + t)`. `t` comes from admitted worker
  capacity. Column order, write count and output bytes are unchanged.
- Add a resumable acquisition continuation. `RecoveryRequirement` gains
  `in_flight`, `outstanding` and `next_indices`; existing fields are unchanged.
  `Par3RepairSession::note_recovery_in_flight` declares indices a host is
  fetching and `forget_recovery_in_flight` retracts them, so reassessment after
  a recovery-only merge advances the plan instead of requesting the same indices
  again. The declared set is bounded and charged against the retained ceiling.
- Report admission on `ExecutionDiagnostics`: `memory()` delegates to the
  budget's ledger, `admission()` gives the effective stripe, stripe buffers,
  output tile, verification batch, workers and read window, `waits()` gives the
  narrowings, `refusals()` counts refused admissions by `LimitCause`, `caches()`
  gives cache occupancy, and `amplification()` gives reread and reconstructed
  bytes so a memory saving cannot hide I/O amplification. Writes are one relaxed
  atomic operation per event; reads allocate nothing.
- Narrow before refusing, and refuse once. Stripe admission computes the width
  from real headroom instead of halving a request until something fits, and
  remeasures at most once after losing a race to a peer. A refusal that reaches
  a host through `merge`, `layout`, `assess` or `repair` is counted exactly once,
  by cause.
- Hash a large source in parallel during verification, under gates rather than
  unconditionally: BLAKE3's Rayon path is used only for updates of at least
  1 MiB, only for sources of at least 8 MiB, and only inside a private pool of
  at most four workers admitted from the shared budget. Adjacent protected
  extents are combined into runs so a file of small archive blocks is still fed
  to the hash in long updates, and a verification buffer grows from 64 KiB to
  1 MiB only when the budget admits the charge. Session verification reuses the
  pool it was already admitted and falls back to serial hashing under pressure
  without reacquiring workers. Serial, parallel and constrained-memory
  verification produce identical evidence, asserted with the checkpoint digest.
  Measured on an 18-core host, four workers verify a 512 MiB source at 1.51x the
  serial wall time for 1.09x the CPU, where eighteen workers reach only 1.23x
  for 4.0x; the numbers and the reasoning are in ENGINE.md.
- Prune an FFT decode's final forward transform to the rows the caller reads.
  The decoder computes a per-cohort plan — a block width and the blocks holding
  a lost row — charges it to `MemoryCategory::CodecScratch`, and skips the
  stages that would only produce rows nobody reads. Output is byte-identical to
  the unpruned transform, which is the oracle the tests use, over both fields,
  light, heavy and spread damage, zero padding, arbitrary recovery selections
  and widths either side of the SIMD and pool thresholds. The plan is chosen on
  total work including each transform call's own setup, so cohorts with rows too
  narrow to pay for the split run the full transform instead. The input inverse
  transform is not pruned; ENGINE.md says why.
- `ExecutionDiagnostics::codec` is new: transform calls, butterflies performed
  and skipped, multiply-accumulates, and Cauchy code-matrix factors computed and
  reused. Counters are relaxed atomics written once per transform call, never
  per symbol.
- Two `#[ignore]`d measurement probes, `tests/verification_timing.rs` and
  `tests/codec_measurements.rs`, print the tables the gates above were chosen
  from: parallel against serial verification at several widths, the FFT work per
  cohort with and without the plan, and what Cauchy factor recomputation costs
  against the multiply-accumulate it precedes. They measure the host they run
  on; the numbers recorded in ENGINE.md are this host's.
- One name-safety rule table, in the new `paths` module, is now the engine's
  only decision about a relative path it is asked to write. `contained_destination`
  (repair) and `creation::validate_name` (set creation) both call
  `paths::validate_relative_path`, so par3-rs never produces a set it would
  refuse to repair, and a hostile set is refused identically on every platform,
  before any output byte is written and before any parent directory is created.
  A component is refused when it is empty, `.`, `..`, longer than
  `paths::MAX_COMPONENT_BYTES` (255), contains `\\`, `:` or an ASCII control
  byte (NUL and DEL included), names a Windows character device (`CON`, `PRN`,
  `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, case-insensitive, with or without
  an extension, so `con.txt` too) or ends in a space or a dot. A path is
  refused when it exceeds `paths::MAX_PATH_BYTES` (4096) or is absolute — by a
  leading `/` or `\\`, or a `X:` drive prefix, which is reported as absolute
  rather than as a colon. Names that were already accepted are unaffected.
- **Breaking:** `EngineError::UnsafePath(PathViolation)` is new, and replaces
  `InvalidState("invalid output path component")` and
  `InvalidState("invalid creation path")`. It names the rule and the offending
  component: `PathViolation { path, component, rule }` with `rule: PathRule`.
  Both text fields are truncated to 255 bytes on a character boundary, so a
  hostile name cannot make the refusal unbounded. `PathRule`, `PathViolation`,
  `MAX_PATH_BYTES` and `MAX_COMPONENT_BYTES` are re-exported at the crate root.
  Packet parsing is unchanged: a set that carries such a name still parses and
  still verifies, because one unwritable name must not make a set unreadable.
- `IncrementalSet::failed_hash_bytes` and `IncrementalSet::rejected_packets`
  are new, with `Par3RepairSession::failed_hash_bytes` and
  `Par3RepairSession::rejected_packets` beside them. Both are monotonic, per
  set, and never reset. `failed_hash_bytes` counts the complete packet bytes of
  every reauthentication the engine performed on this set's payloads and lost —
  a carrier that changed under the reader, or never held what its header
  claimed. `rejected_packets` counts every packet a merge refused, by any
  cause; a replay is not a refusal. A host no longer has to keep these tallies
  beside the engine's.
- `Par3RepairSession::set` lends the session's resolved `Par3Set` instead of
  making a host clone it: file paths and lengths, the directory tree, the block
  layout and the new `Par3Set::option_packet_count` are all readable through
  the borrow. Resolution stays lazy and budgeted, so `set` reports what the
  session has already resolved rather than resolving on demand.
- `PayloadRef::packet_length` reports the complete on-carrier packet length,
  which is the work a reauthentication costs and what a failed one is charged.

## 0.3.1 (2026-09-13)

- Add `Par3RepairSession::set_execution_limits` to adjust worker and stripe
  limits between operations without discarding authenticated session evidence.
- Verify independent sources with the existing private, budgeted worker pool.
  Preserve ordered source hashing, deterministic evidence acceptance and
  generation checks, with serial fallback under resource pressure.
- Reserve aligned Cauchy and FFT repair stripes atomically and shrink them
  under contention without increasing memory ceilings. Account for retained
  peer evidence before a failed parallel verification retries serially.
- Allocate FFT tables and worker stacks before source scratch, retaining room
  for locator state and minimal decode buffers under constrained budgets.
- Charge verification rosters only for available sources needing verification;
  cached-evidence and unbound assessments require no spare roster memory.
- Accept serial verification immediately without a redundant snapshot read;
  retain acceptance checks for concurrent results delayed by peers or retries.
- Probe bounded verification batches and preserve validated peer evidence before
  returning errors. Size worker admission from combined stack and scratch costs.

## 0.3.0 (2026-09-08)

- Pin Windows packet carriers with budgeted read-only sharing locks to avoid
  full-file generation hashes inside scan and payload loops. Charge fallback
  generation hashing to the cumulative work budget.
- Expose `Par3RepairSession::validate_repair` so dry runs and execution share
  readiness, ordinary-repair layout support, and configured Cauchy loss/handle checks.
- Add bounded incremental packet ingestion, virtual source access, positioned
  BLAKE3 verification evidence, retained repair sessions, cancellation, and
  shared memory, handle, and scan-work budgets.
- Support low-rate FFT and interleaved recovery, shared and deduplicated blocks,
  packed tails, Data packets, content placement, and selective reconstruction.
- Add advanced creation, recovery-carrier reconstruction, and explicit staged
  ZIP/ZIP64/7z insertion and self-repair. Existing convenience creation defaults
  remain Cauchy-based.
- Reuse the GF8 and FFT primitives in `reedsolomon-rs` 0.4.5. Verify Data payloads
  against protected-extent fingerprints before admission, validate FFT field
  geometry, and bound Cauchy loss counts before solver allocation.
- Enable the published advanced reference corpus and document the synchronous
  host contract, interoperability, and native verification/repair performance.

This minor version introduces the advanced public engine contract. Consumers
should review the README and ENGINE.md when moving from the 0.2 convenience APIs.

## 0.2.0

An inventory of the recovery data a set carries, the Galois-field arithmetic and
the Cauchy Reed-Solomon codec that recovery data is built from, creating a
complete PAR3 set from a list of input files, repairing one, and an oracle suite
that pins all of it against the reference implementation.

### Added

- `set`: `RecoveryBlock` and `Par3Set::recovery_blocks`, the set's recovery
  blocks sorted by index and then by matrix hash, one per matrix and index and
  deduplicated — the reference implementation repeats its vital packets across
  recovery volumes so that any one volume can be read alone, and identical copies
  of a recovery block collapse into one entry. A block index selects a row of the
  Matrix packet the block names, so a set holding two matrices legitimately holds
  a block 0 for each. Each block reports the Matrix packet it names and whether
  that packet is present.
- `set`: `Par3Set::foreign_recovery_packets`, for Recovery Data packets that name
  some other Root packet. An incremental backup's child set shares its parent's
  InputSetID lineage but not its Root, so such packets are neither this set's
  recovery data nor damage; they are kept aside rather than dropped.
- `set`: `Par3Set::conflicting_recovery_packet_count`, for Recovery Data packets
  left out of the inventory because two or more of them claimed one matrix and
  index without agreeing on the bytes. None of them is listed — nothing stored
  says which is right — but the set still assembles, so a junk recovery packet
  appended to a file costs the caller that recovery block and not the file
  listing.
- `set`: `Par3Set::recovery_block_checksums` and
  `Par3Set::recovery_block_checksum`, mapping Recovery External Data packets by
  Matrix packet hash and recovery block index the way External Data packets are
  mapped by input block index, and `RecoveryBlock::matches_checksum` to check a
  block against one.

- `gf`: `Field`, `Gf8` and `Gf16` — table-driven arithmetic in the two binary
  Galois fields PAR3 uses, with `mul`, `inv`, and the region operations
  `mul_acc` and `mul_into` a codec spends its time in. GF(2^16) symbols are
  little-endian 16-bit words, as the reference implementation reads them.
  Constructors take the generator polynomial a Start packet declares and refuse
  one that is not primitive, because the log tables both fields are built on
  need the element two to reach every value; `gf::for_set` builds the field a
  parsed `GaloisField` names. Scalar and portable: no `unsafe`, no SIMD, no new
  dependencies.
- `cauchy`: `Encoder` and `Decoder`, the streaming Cauchy Reed-Solomon codec.
  The encoder takes input blocks in any order, once each, zero-pads a short one
  the way the reference pads a block holding a chunk tail, and returns the
  recovery blocks. The decoder is told which input blocks are lost and which
  recovery blocks are on hand, accumulates a syndrome per chosen row over the
  surviving blocks, and solves an `n × n` system over the lost columns alone —
  never the whole `input_blocks × recovery_blocks` matrix.
- `cauchy`: `Geometry`, which validates that a set's block counts have a Cauchy
  matrix at all. The row and column values collide unless
  `input_blocks + first_recovery + recovery_blocks <= 2^w`, so GF(2^8) takes 251
  input blocks with 5 recovery blocks and refuses 252 with 5.
- `cauchy`: `default_field`, the reference implementation's rule for choosing
  between the two fields, and `element`, one matrix element on its own.
- `cauchy`: `CodecLimits`, in the style of `ScanLimits` and `SetLimits`, bounding
  the recovery rows, syndromes and matrix a codec allocates from numbers a
  `.par3` file chose, and — since the solve is cubic in the number of lost
  blocks, and a set of two-byte blocks can name thousands of them inside any
  memory budget — the lost blocks one decoder will solve for
  (`max_lost_blocks`, 4096 by default). `Encoder::with_limits` and
  `Decoder::with_limits` take one.
- `error`: `Par3Error::UnsupportedField`, `CodecGeometry`, `CodecBlock`,
  `InsufficientRecovery`, `SingularSystem` and `CodecLimitExceeded`, for the
  ways a field or a codec geometry can be unusable. A hostile geometry is an
  error at construction, never a panic and never an allocation.

- `create`: `create`, which writes an index file and its recovery volumes for
  files under a base directory. It plans the whole set from the file sizes
  alone — block size, chunk map, tail packing, block count, Galois field,
  recovery count — then reads each input exactly once, hashing it, checksumming
  its input blocks and feeding the Cauchy encoder as the bytes go past. Given
  the same inputs and settings, every byte of every file it writes matches what
  the reference implementation writes, the Creator text aside;
  `tests/oracle_create.rs` rebuilds both oracle archives and requires it.
- `create`: `CreateOptions` and `RecoveryAmount`, for the block size (or
  `None` to take the suggested one), the recovery amount as a block count or a
  percentage, the Creator text, an optional comment, and whether an existing
  file may be replaced. Nothing is written until every target has been checked,
  so a refusal to overwrite leaves the directory untouched.
- `create`: `InputSpec`, naming the files a set protects relative to one base
  directory, plus any directories that hold no protected file. Every name is
  checked component by component against the rules the reader enforces, so
  nothing this crate writes can fail to be read back.
- `create`: `CreateReport`, which says what was built: the InputSetID, the block
  size after any rounding, the input and recovery block counts, the field, how
  many chunk tails were packed behind an earlier one, and every file written
  with the index first.
- `create`: `suggest_block_size`, the reference implementation's rule for
  choosing a block size from a set of file sizes.
- `create`: `CreateLimits`, in the same style, bounding the block size, the
  number of input files, the bytes of path text, the blocks held while their
  chunk tails are still filling, and the codec.
- `error`: `Par3Error::CreateInput`, `CreateLimitExceeded` and `FileIo`, for an
  input a set cannot be built from, a set that would exceed `CreateLimits`, and
  anything the file system refused, named by path.

- `repair`: `repair_set`, which puts a set's protected files back from whatever
  survives. It verifies every file, works out which input blocks were lost —
  those of a missing file, those that failed their checksum, the block behind
  every damaged chunk tail, and everything a truncation took away — solves for
  them with the recovery blocks the set carries, and writes each damaged or
  missing file back. Files that verify complete are never touched. Everything
  streams: a file is read a block at a time and written a block at a time, so
  nothing costs the size of a file.
- `repair`: `plan_repair` and `RepairPlan`, the dry run. It reports the
  verification, the input blocks that would have to be rebuilt, the recovery
  blocks that would be spent, how many the set has, and which files would be
  written — and a set with more losses than recovery blocks is a plan, not an
  error, so a caller can say how many more blocks would be needed
  (`missing_recovery_blocks`).
- `repair`: `RepairOptions`, for whether the damaged file is kept. With `backup`
  on, the default, it is renamed to `<name>.1`, or `.2`, and so on up to the
  first free number, the way the reference implementation does it; with it off
  nothing is deleted either — the rebuilt file is renamed over the damaged one,
  which replaces it in one step. Each rebuild is written under a temporary name,
  checked against its File packet there, and only then moved into place, so a
  rebuild that does not check out costs nothing that was still there. The
  temporary is created exclusively — a link planted under its name is refused,
  never followed — and a set directory replaced by a link is refused before its
  file is rebuilt.
- `repair`: `RepairReport` and `RepairedFile`, saying what was written, where the
  damaged file was kept, whether each rebuild checked out, and how the whole set
  verified afterwards.
- `repair`: `RepairLimits`, in the same style, bounding the input blocks a set
  may have, the bytes held for blocks of packed chunk tails that are still
  filling, and the decoder.
- `error`: `Par3Error::UnrepairableSet` and `RepairLimitExceeded`, for a set
  whose own packets do not describe a layout to repair from — two chunks
  claiming the same bytes of one input block, a tail that does not fit, a block
  no file writes, a file that cannot be checked at all, or recovery data
  computed with a matrix this crate does not implement — and for a repair that
  would exceed `RepairLimits`.

- `verify`: `FileVerdict::Damaged::damaged_tail_blocks` and
  `FileVerdict::damaged_tail_blocks`, the input blocks holding a chunk tail that
  did not match. This is the damage `damaged_chunks` names, expressed in the
  blocks a codec works in: a tail block may hold several tails from several
  files, and one wrong tail spoils all of it. An inline tail lives in the File
  packet and occupies no block, so it never appears here.

- `examples/par3rs.rs`: a std-only example front-end with `create`, `verify`,
  `repair` and `list` subcommands, so the API can be tried from a shell without
  writing a program first. It is a demonstration, not a tool, and not official
  PAR3 tooling.

### Changed

- **Breaking:** `Par3Set::recovery_packets` is gone, replaced by
  `Par3Set::recovery_blocks` for the set's own recovery data and
  `Par3Set::foreign_recovery_packets` for packets written against another Root.
  Between them they hold every Recovery Data packet the set kept, each exactly
  once — only packets excluded as contradictory are dropped, and those are
  counted. Keeping the flat list as well would have meant retaining every
  recovery block twice, and a recovery block is as large as an input block.
- **Breaking:** `FileVerdict::Damaged` is now `#[non_exhaustive]` as well as the
  enum, because it gained a field. Match it with a trailing `..`.
- `verify_file_at_path` no longer reads the file into memory. It hashes the file
  in fixed-size pieces, and narrows a mismatch down by reading one region at a
  time, so its working set is `min(block_size, file_size)` plus a fixed 64 KiB
  whatever the file's length. The verdicts are unchanged, and
  `tests/repair.rs` requires them to equal `verify_file`'s on the same bytes for
  every damage case.
- The `CauchyMatrixPacket` documentation now states the reference
  implementation's construction exactly — `inv(I ^ (MAX - R))`, applied to
  little-endian field symbols over zero-padded input blocks — instead of
  describing it loosely.
- The README, the crate documentation and the Matrix and Recovery Data packet
  documentation no longer say that the Galois-field arithmetic is unimplemented
  and that recovery is out of scope. They now draw the line where it actually
  falls: reading, verifying, creating and repairing a set built with the
  reference implementation's default settings are all here, and what is not is
  listed one item at a time.

### Tests

- The oracle suite now covers the recovery volumes as well as the index files:
  their packet layout, their round-trip, assembling a set from the volumes alone
  or from a volume truncated mid-packet, and the recovery inventory.
- `tests/oracle_recovery.rs` recomputes every recovery block in both the GF(2^8)
  and the GF(2^16) oracle archive from the regenerated input blocks, using
  scalar Galois-field arithmetic that lives in the test alone, and asserts the
  result byte for byte against what the reference wrote. It also asserts that
  the published specification's `x_I = I + 1` column numbering does *not*
  reproduce those bytes, so the deviation is pinned rather than incidental.
- `tests/oracle_codec.rs` requires the library's own encoder to reproduce those
  same five recovery blocks byte for byte, and its decoder to rebuild every
  input block that can be lost and still recovered: all fifteen loss patterns of
  the GF(2^8) archive, and every single loss plus two hundred sampled larger
  ones of the GF(2^16) archive. The longhand arithmetic in
  `tests/oracle_recovery.rs` stays where it is, as the independent standard.
- `tests/codec.rs` round-trips random data through geometries the two oracle
  archives do not cover — odd block sizes, blocks of one field symbol, non-zero
  first recovery indices, and input counts at the edge of what each field can
  address — and checks that the order input blocks arrive in does not change the
  result.
- `tests/corpus_sets.rs` holds the library to the eight PAR3 sets in the
  repository's test corpus — `gf8_packed`, `gf16_blocks`, `gf16_by_recovery`,
  `index_only`, `tree`, `tiny_inline`, `auto_block` and `large_stream` — every
  one of them written by the reference implementation, and hydrated from the
  published, signed corpus rather than committed. Each set is read and compared
  with the shape the reference recorded, its inputs are verified whole, it is
  created again from those inputs and matched byte for byte across every index
  and volume file, and damage made in memory on copies of the inputs is
  repaired back to them from the reference's own volumes. `tiny_inline` and
  `auto_block` were written without `-s`, so re-creating them holds
  `suggest_block_size` to the block size the reference chose; `index_only` pins
  the refusal to repair a set that carries no recovery data, and that the
  refusal writes nothing. The tests skip where the corpus has not been
  hydrated.

## 0.1.0

First release. A reading foundation for PAR3: it parses packets, assembles input
sets, and verifies the files a set protects. It does not create PAR3 files and
does not repair anything — see the README for the full scope.

### Added

- `hash`: CRC-64/GO-ISO (`rolling_hash`, `RollingHasher`, `quick_rolling_hash`)
  and 16-byte BLAKE3 (`fingerprint`, `FingerprintHasher`).
- `packet`: the 48-byte header, `PacketType` for all seventeen reserved
  signatures, and typed parse plus re-serialisation for Creator, Comment, Start,
  Data, External Data, Cauchy / Sparse Random / Explicit / FFT Matrix, Recovery
  Data, Recovery External Data, File, Directory and Root. Unrecognised and
  uninterpreted types are retained as `PacketBody::Opaque`, so every packet
  written back is byte-identical to the packet read.
- `scan`: `scan_packets` and friends, which find packets in any byte range,
  verify each header hash, skip damaged packets by resynchronising on the next
  magic sequence, and bound their work with `ScanLimits` — including
  `ScanLimits::max_failed_hash_passes`, which caps the hashing a hostile input
  can provoke by packing overlapping candidate headers that never check out.
- `set`: `Par3Set`, which groups packets by InputSetID, deduplicates them, and
  resolves the Root packet's tree into `Par3File` and `Par3Directory` entries
  with `/`-joined paths, under `SetLimits` — including
  `SetLimits::max_path_bytes`, which meters the path text a directory graph
  expands into rather than only counting entries. Every chunk's whole block
  range — not only its first index — is validated against the Root packet's
  block count, so verification can walk a range without re-checking it.
- `verify`: `verify_file`, `verify_file_at_path` and `verify_set`, which check
  files against their File packet's fingerprint and narrow a mismatch down to
  input blocks using the set's External Data checksums. Localisation stops at
  the end of the file being checked: blocks that begin past it are absent rather
  than wrong, and are left to be read off the reported sizes.
