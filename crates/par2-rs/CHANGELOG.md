# Changelog

## 0.15.8

- New `wasm-simd` feature. It forwards blake3's `wasm32_simd`, which puts
  blake3's wasm SIMD kernels into a wasm build; without it a `+simd128`
  artifact hashes the BLAKE3 extension with the portable ones. A wasm build
  compiled with `-C target-feature=+simd128` that has the `blake3` feature on
  has to name `wasm-simd` as well, and the crate fails such a build that did
  not, by checking blake3's reported SIMD degree at compile time. A wasm build
  without simd128 must leave the feature off. Builds without `blake3`, and
  native builds, are unaffected.

## 0.15.7

- A set is refused with `Par2Error::ResourceLimitExceeded` when a file's last
  slice needs more zero padding than the larger of 1 GiB and the file's
  length. The CRC of long zero padding is combined arithmetically, and a
  slice the file ends before is reported damaged without hashing its
  declared length.
- A main packet that repeats a file ID is refused with
  `Par2Error::InvalidMainPacket`.
- On Unix, an in-place repair refuses to write to or truncate a file that has
  a second hard link.
- Swapping two misplaced files reserves its temporary name with an exclusive
  create, so an existing file of that name is kept.

- A repair opens the working directory once, creates its staging folder
  beneath that handle and holds both until it ends. Staged files are created,
  written, read and installed relative to them, and backup renames, rollback,
  the backup purge and the removal of the staging folder act on the same
  handles. Renames of misnamed and displaced files open the working directory
  once per operation.
- On Unix, the folders of a nested staged name are resolved one component at
  a time without following links.
- On Unix, a staged file is installed only if it is a regular file with no
  second link, and it is given its original's mode through a handle opened
  without following a link.
- On Windows, a PAR2 file name's component is percent-encoded where the
  running Windows version would open it as something else: a final dot or
  space (`notes.` to `notes%2E`), and the first character of a device name
  (`NUL` to `%4EUL`). Other hosts are unchanged.
- Two files of a set that map to the same staged name fail the repair when
  the second is staged.

## 0.15.6

- Use `crc-turbo` 2.0 for PAR2 slice checksums.
- Fix creation with large slices on threadless WebAssembly. The file digest
  pass runs before striped encoding, avoiding an unsupported thread spawn.
- On WebAssembly with SIMD128, verify four consecutive full slices together.
  The scanner reuses the checked CRC and position of each matching slice
  in place. It resumes bytewise scanning when the sequence breaks.
  Repair folds the internal checksum across eight lanes. The PAR2 file
  format and repaired bytes are unchanged.
- On WebAssembly with SIMD128, speed up creation of large recovery packets
  by hashing four rows together, including across stripe boundaries.

## 0.15.5

- Add `Par2Creator::with_source_access`: creation reads its sources through a
  caller's `CreationSourceAccess`, each addressed by a `CreationSourceId` and
  recorded under a given name, instead of opening paths. Planning, creation
  and the BLAKE3 index work as they do from paths and write the same bytes.
- Add `Par2Creator::with_inputs`: each source is a `CreationInput`, which is a
  local path, a reader that can be read at any offset (`ReadAt`, implemented
  for files, byte vectors and slices), or a `Read` stream that is read once.
  The three can be mixed, and the set is the one local files of the same names
  and bytes would give. A set with a stream is encoded in one pass on the CPU
  and refused while planning when that does not fit the memory limit. A stream
  that ends early, runs past its declared length or is used twice fails with a
  `ForwardSourceError`, read with `Par2Error::forward_source`.
- Add `Par2Creator::with_named_outputs`, with `create_to` for a caller's
  `CreationOutput` and `create_packets` for a `Par2PacketSink`, and
  `create_blake3_to` and `create_blake3_packets` for the same with the BLAKE3
  index. `LocalFiles` is the destination that stages and publishes a set in a
  local directory.
- Creating a set without recovery blocks checks that its sources did not
  change while they were hashed, as creating one with recovery blocks does.

## 0.15.4

- The BLAKE3 index covers any slice size, file count and file names standard
  creation accepts. The 16 MiB slice, 1,024-file and flat-name limits are
  removed from creation, `Blake3IndexStream`, `Blake3Verifier` and
  `Blake3IndexBuilder`. Sets written within the old limits are unchanged,
  byte for byte.
- File names resolve under the directory through
  `translate_par2_name_to_local_path`, as standard verification resolves them.
- Slices and recovery rows are hashed in pieces of one worker's share of the
  verification budget, so no index path holds a whole slice.
  `visit_verified_rows` and `prepare_repair` refuse rows past 128 MiB.
- Add `Blake3Verifier::visit_verified_row_exponents`: the authenticated rows'
  exponents for any slice size, with rows past 16 MiB hashed in pieces.
  `rarpar par` uses it for strict checks, verify and dry runs.
- Source hashing for the index reads in batches of a fixed number of tasks,
  so a set of any total size is indexed; the 524,288 read task limit is
  removed.
- Add `Blake3Index::positional_check` and `Blake3Index::file_layout`: a
  file's slices checked from bytes fed in any order, hashed on any thread
  with `Blake3FileLayout::hash` and joined with
  `Blake3PositionalCheck::accept`, within a memory limit. A piece that
  covers a whole slice is ruled at once with nothing held.
- Add `Par2FileSet::blake3_index`: the set's authenticated index, from any
  loader including `from_packets`, while the set's recovery set, slice size,
  file lists, descriptions and IFSC entries still match it.
- Add `blake3_index_packet_len`: the index packet's length from a set's
  file, slice and recovery row counts.
- Requires blake3-scryer-media 0.1.2.

## 0.15.3

- On 32-bit x86, MD5 runs the crate's own assembly: a single-stream routine
  and an SSE2 paired routine. One- and two-message batches take the stream
  path, as on x86-64.
- On 32-bit x86, creation and repair use the folded GF(2^16) kernels, and the
  cache-size probe reads CPUID.
- On 32-bit ARM Linux and Android, MD5 runs the crate's own assembly: a
  single-stream routine, a paired routine, and an 8-lane NEON routine used
  from 7 lanes up when the CPU reports NEON. The repair checksum fold runs
  NEON assembly there too. `RARPAR_ARM_NEON=0` pins the code that needs no
  NEON.
- Raise the crc-turbo requirement to 1.13, whose CRC-32 uses the CRC32 and
  PMULL instructions on 32-bit ARM.
- Loading a recovery set whose slice size no single buffer on the target
  can hold fails with `Par2Error::ResourceLimitExceeded`; `plan_repair` and
  column repair refuse such a set the same way.
- On 32-bit targets, repair scans files of 4 GiB and more at their full
  length and finds slices past 4 GiB at their true offsets. A file larger
  than the address space is mapped through a moving 256 MiB window.
- `DiskFileAccess` reads of a range longer than one buffer can hold return
  an `io::ErrorKind::InvalidInput` error instead of a truncated read.
  `MemoryFileAccess` reads nothing at an offset past its data.
- `VerificationSession` gives a file past the verifier's per-file slice
  limit the verdict `verify_all` gives: `FileStatus::Damaged(0)` with
  `Repairability::ResourceLimited`, and `feed_range` returns
  `FeedDisposition::OutOfRange`.
- An IFSC packet whose entry count does not match its file's slice count is
  never held, including one merged later through `merge_packets` or
  `VerificationSession::add_par2_data`; a later matching one is taken. An
  IFSC packet that arrives before its file's description is kept and checked
  when the description arrives. Loading packets at once and merging them in
  the same order hold the same checksums.

## 0.15.2

- Add `Par2Creator::with_source_names(options, names)`: `names[i]` is
  recorded as the name of `options.inputs[i]`, in place of its path below
  `base_path`, and the file is still read from its own path, which need not
  lie below `base_path`. A name gets the same translation and limits as a
  derived one, and the file and recovery set identifiers follow from it, so
  the outputs are byte for byte those of a set created from files laid out
  under those names. Planning refuses a name that is empty, absolute or has a
  `..` part, two inputs with one name, and a name list whose length differs
  from the inputs'. Add `Par2Creator::source_names`. A creator built with
  `Par2Creator::new` writes the same set as before.

## 0.15.1

- A cancel that arrives while `Par2Creator::create` (or `create_blake3`) is
  publishing its outputs is no longer honoured: the call completes and returns
  `Ok` with every output installed. A cancel before publishing begins returns
  `Par2Error::Cancelled` as before. A cancel no longer leaves a
  `.par2-create-quarantine-` folder holding outputs that were already
  published.

## 0.15.0

- Add `Blake3FileCheck::set_pool_hashing` and `pool_hashing`: off by default;
  on, `update` hashes on the Rayon pool the calling thread is in, splitting a
  piece of at least `POOL_HASH_BYTES` (1 MiB, new) per pool thread across the
  pool, whole slices side by side. Smaller pieces stay on the calling thread.
  Verdicts are identical either way. `FileChecksumStream` gains the same
  two methods; they change nothing on a file checked by MD5, since an MD5
  chain cannot be split.
- `FileChecksumStream` checks a file with the BLAKE3 index the set was
  loaded with, when it authenticates and still describes the file, and with
  CRC32 and MD5 otherwise. It applies the trust checks of
  `Blake3Verifier::verify`: a self-contradicting full-file digest drops the
  index, a slice the index rejects is cross-checked against its IFSC entry
  until four are confirmed damaged, and an IFSC entry that accepts a
  rejected slice drops the index for that slice and every later one. A
  wrong 16 KiB digest gives way to the 16 KiB MD5.
- **Breaking:** `FileChecksumVerdict` reports `prefix_matches` and
  `full_matches` instead of the `hash_16k` and `hash_full` MD5s, so the
  verdict is the same whichever hash judged the file.
- Add `RecoveryBlockCheck`: check a recovery block's payload, fed in pieces,
  against the set's BLAKE3 index when it has one and against the packet
  hash from its header otherwise.
- **Breaking:** `Par2FileSet` gains the public field `extension` of the
  opaque type `SetExtension`. A set built as a struct literal adds
  `extension: SetExtension::default()` (or `Default::default()`); struct
  update syntax keeps working.
- `Par2FileSet::from_paths`, `from_files`, `from_packets` and
  `Par2FileSetScanner` keep the BLAKE3 extension packet (at most four
  distinct copies) and authenticate it against the set's Main, File
  Description and IFSC packets, re-encoded from their fields. A set whose
  index does not authenticate carries none. Loading performs no extra
  reads, opens or stats. `parse_packet` and the scanners keep the body of
  an extension packet instead of dropping it as an unknown type.
- `Blake3Verifier::open` and `open_unpinned` reuse the set's loaded index
  when it still describes the set and matches the pin, instead of
  authenticating the parity files' copies again.
- Add `ReadStrategy` and `ReadDiagnostics`, the same shapes `par3-rs` takes:
  how one file is read while a worker pool hashes it. `Positioned { readers }`,
  the default with every worker, has workers take adjacent pieces of the file
  from a shared queue in file order and read each with a positioned read;
  `Prefetch { readers, ahead }` adds readahead advice in file order up to
  `ahead` bytes (64 MiB by default) in front of the pieces, for rotating
  disks; `Sequential` keeps one read in flight, in file order, while every
  worker hashes. The crate never inspects the storage; the caller picks.
  Every shape issues the same reads and gives the same verdicts.
  `VerifyOptions`, `Par2RepairerOptions` and `Par2RepairSessionOptions` take
  `read_strategy` and `read_diagnostics`; `ReadDiagnostics::source_advice`
  counts the advice given, one system call per piece. The strategy covers
  MD5 verification spans (4 MiB and up), BLAKE3 verification (1 MiB spans),
  the read-back of staged files after repair, and the repairer's parallel
  scan of a damaged file (8 MiB segments). Where a shape cannot run, the file
  is read by one reader in file order: outside a pool or on a pool of one
  thread, for an access without the new `FileAccess::positioned_reads`, when
  the budget admits fewer than two read buffers, under Prefetch when the file
  gives no advice through the new `FileAccess::advise`, and for a reader
  count of zero. Scattered slices (verification that skips proven slices, and
  the repairer's pass over the gaps between settled slices) take no advice:
  Prefetch reads them as Positioned. Under `Sequential` the repairer scans a
  damaged file with its serial scanner.
- `DiskFileAccess`, `PlacementFileAccess` and `MultiDirectoryFileAccess`
  report positioned reads for the files they resolve and advise with
  `posix_fadvise(WILLNEED)` on Linux and `fcntl(F_RDADVISE)` on macOS; on
  other targets they, and the read-back of staged repair output, open no
  file for advice. `VerifiedRecoveryAccess`
  passes both through to the access it wraps.
- `DiskFileAccess` and `PlacementFileAccess` (and so
  `MultiDirectoryFileAccess`) keep up to 32 source files open for reading
  and read them at offsets, so every ranged read and piece of advice for one
  file shares one open instead of opening the file each time. MD5
  verification of a 4 GiB set on macOS now makes 17 opens in every read
  shape, where it made about 4,000 (about 4,270 under `Prefetch`, whose
  advice opened the file too). A read under way keeps reading the file it
  opened even if the path is replaced. A read that fails through a kept
  handle is retried through the path only when the path still names the
  same file (device and inode on Unix, volume and file index on Windows);
  otherwise it returns its error, so no read continues from a replacement.
  A write to a file drops its read handle, and so does asking its length,
  which each pass does before it reads the file: a file replaced between
  two passes on one access is read anew. Targets without positioned reads
  keep opening the file per read. `MultiDirectoryFileAccess` finds a file in
  its directories once for its reads and its length instead of checking them
  on every read; a write to the file sends later reads to the primary
  directory.
- **Behaviour change:** MD5 verification spreads one file over several
  workers only when its `FileAccess` reports `positioned_reads`, which
  defaults to `false`; a custom access reads such a file with one reader
  until it implements the method. The repairer's parallel scan of a damaged
  file, and MD5 verification of one file across workers, take pieces from an
  in-order queue instead of splitting the file into halves, so the reads in
  flight are adjacent.
- Add `Par2CreatorOptions::read_strategy`. Under `ReadStrategy::Sequential`
  the file-order hashing read that runs beside a multi-stripe encode runs
  before it instead, so one read of a file is in flight at a time. Output is
  unchanged; the other shapes keep it beside the encode.
- Host memory detection (physical memory narrowed by the cgroup v1 or v2
  limit) moved to the new `hostmem-scryer-media` crate, which `par3-rs` shares.
  Default budgets are unchanged.
- The default creation memory limit on a 32-bit target is 1 GiB on a host
  with more than 32 GiB of memory. An eighth of such a host does not fit a
  32-bit address, and the limit fell to its 256 MiB floor; it now grows
  with the host up to the 1 GiB cap and stays there.
- The AArch64 NEON BLAKE3 kernel moved to the new `blake3-scryer-media` crate,
  which `par3-rs` shares; the `blake3` feature depends on it. Digests and
  speed are unchanged.
- **Breaking:** `Par2Error` has a new variant, `Blake3IndexDisagreement { file_id, filename, slice }`. Exhaustive matches on `Par2Error` need an arm for it.
- **Breaking:** `Par2Error` has a new variant, `Blake3IndexInconsistent { file_id, filename, digest }`. Exhaustive matches on `Par2Error` need an arm for it.
- `Blake3Verifier` verification with `VerifyOptions::fast_verify` off is a full BLAKE3 verify: besides every slice, it checks that each file's full-file digest is the one its slice digests determine, and that a file whose first 16 KiB match their slice digests matches the 16 KiB digest. A mismatch returns `Par2Error::Blake3IndexInconsistent`. No MD5 is computed for a slice that matches its digest.
- Add `Blake3FileCheck::full_digest_consistent`: whether the index's full-file digest is the one its slice digests determine, so a streaming caller can reject a self-contradicting index before reading any bytes.
- Add `Blake3Verifier::uncovered_recovery_exponents`: the exponents of this set's recovery packets that the parity files hold but the index has no digest for. The verifier never offers them for repair.
- Slice-proof verification stages no more than the default repair memory limit across all pool threads: each worker gets an equal share, at most 16 MiB, and hashes in smaller pieces when its share is smaller. It was a fixed 16 MiB per worker.
- `RepairPlan::input_factors` is a method instead of a public field, and the matrix is built on its first call instead of by `plan_repair`. Only the dense executors read it, so a repair the transform arm completes no longer allocates or fills it: two bytes for every missing slice times every input slice, 162 MB for 2,696 missing slices of 29,960. `RepairPlan` can no longer be built with a struct literal.
- Planning a repair returns freed heap pages to the system on glibc, so verification's buffers no longer count beside the repair workspace.
- The default repair memory limit, used when `RepairOptions::memory_limit` is `None` and by `RepairOptions::default()`, `plan_repair` and the repairer, is an eighth of the host's memory (its cgroup limit when that is smaller), no less than 128 MiB and no more than 512 MiB; it was 128 MiB on every host. Pass an explicit `memory_limit` to fix the workspace.
- Transform repair plans its band and stripe so every pool thread stays busy within the memory limit, and each worker keeps its buffers for the whole repair instead of allocating them per band.
- Transform repair runs from 128 missing slices instead of 256 when the repair memory limit is at its 512 MiB maximum. On Apple M5 Max, repairing 200 missing slices of 29,200 at 716,800 bytes takes 6.4 s and 40 s of CPU instead of 13.3 s and 184 s, at 610 MB peak memory instead of 345 MB. Smaller limits keep the 256-slice floor.
- Standard verification of a damaged file runs a parallel pass over the byte ranges the ordered displaced-slice scan would step through, recording the offsets where a block could match; the scan skips the rest. Results and step counts are unchanged.
- BLAKE3 verification (`verify_directory`, `verify_placement` and `verify`) checks a whole slice that fails its BLAKE3 digest against the set's IFSC MD5 and CRC32. When those accept it, it returns `Par2Error::Blake3IndexDisagreement` instead of reporting the slice damaged. It stops checking once four failed slices fail the standard checksums too. Slices that match their digest are not read again, and `verify` checks from the bytes it already read.
- The minimum supported Rust version is 1.94.
- Add column repair (`column_repair` module): when the damaged byte ranges are known, `column_repair_need` reports from the set's layout alone how many recovery blocks a repair needs (the most damaged slices at any one 16-bit column, not the number of damaged slices), `plan_column_repair` chooses them from the held blocks, and `execute_column_repair` rebuilds only the damaged columns through the same `FileAccess` and `RepairOptions` as ordinary repair, reading from each source slice and recovery block only the columns they depend on. When many recovery blocks serve the same columns, the syndromes can be computed by the multiplicative transform of ordinary repair over bands of every source; on Apple M5 Max, 1,999 slices of a 16 GiB file damaged at the same 32 KiB repair in 2.4 s and 14 s of CPU instead of 8 s and 88 s. Damage is described by a `DamageMap` of byte ranges, whole slices and missing files; ranges may over-report but must not under-report. Every rebuilt slice is checked against the set's MD5 and CRC32 before anything is written, and the new `Par2Error::DamageNotCovered` variant reports ranges that missed damage, having written nothing. The memory limit covers the plan, the rebuilt bytes and their syndromes, the working sources and the buffer rebuilt slices are checked in and written from; the decode matrices planning inverts, with the copies each concurrent inversion holds, are checked against it before any is built; and buffers that outlive the syndrome work are taken and touched before it, so peak resident memory stays near the planned bytes. Ordinary repair is unchanged. `ColumnRepairPlan::limit_batch_sources` caps how many source slices the per-row accumulation reads as one batch, for measurement; the default is the kernel's own batch. The plan chooses how the syndromes are computed before any read: per-row accumulation, the transform, a split by rows that accumulates the rows covering whole slices and transforms the rest from copies of the same reads, or a split by columns that transforms every row up to a column and accumulates it after. Each choice that fits the memory limit is priced in multiplications, a transform multiplication at one and a half, plus a charge per read call beyond the accumulation's, and the cheapest wins; none may make more read calls than the larger of the accumulation's and ordinary repair's for the same damage and limit. `ColumnRepairPlan::strategy`, `ColumnRepairPlan::regions` (each set of rows with its `SyndromeMethod` and estimated folds) and `ColumnRepairOutcome::strategy` report the choice, and `ColumnRepairPlan::force_strategy` overrides it. `ColumnRepairPlan::cost_estimate` returns a `RepairCostEstimate`: plan-time estimates of column repair under its chosen strategy and of ordinary repair of the same damage under the same memory limit, priced by the same rule with ordinary repair's own band plan, and whether ordinary repair is expected to cost no more (ties, as when every damaged slice is damaged whole, go to ordinary repair). Because nothing is written before every rebuilt slice is checked, column repair holds the rebuilt bytes and their syndromes throughout, and under a tight limit with many damaged slices ordinary repair can cost less CPU; the caller chooses which to run. On Apple M1 Max, 1,297 ranges of 32 KiB at the same columns plus five whole slices across 15,074 slices repair in 4.3 to 5.1 s and 12 s of CPU instead of 6.4 to 9.6 s and 39 s.
- Raise the internal reedsolomon-rs dependency floor to 0.6.0.
- Verification of a file shorter than its description reports every slice the file ends before as damaged. A slice whose missing bytes were zeros matched its zero-padded checksum and was reported valid, and repair then failed reading it with "failed to fill whole buffer".
- Add `Blake3IndexStream`: build the BLAKE3 index packet of a one-file set from the file's bytes as they stream by, for callers that assemble a set without `Par2Creator`. `finish` returns the packet and its `Blake3Pin`.
- Add `Blake3Index::pin`, `Blake3Verifier::pin`, `Blake3Pin::to_hex` and `Blake3Pin::as_bytes`: the pin of the accepted index copy is available after any open, pinned or not, and renders as 64 lower-case hexadecimal digits, the form `Display` writes and `FromStr` reads.
- BLAKE3 source hashing for verify and repair runs on every thread of the pool, within its 32 MiB read-buffer budget.
- On little-endian AArch64, BLAKE3 hashing of whole slices and slice spans of 16 KiB or more uses a NEON kernel that runs independent four-lane states together. Its shape is chosen per target at compile time: Apple targets run up to four states (sixteen chunks a pass) with one looped round body; other AArch64 targets run two states (eight chunks) with unrolled rounds. One core hashes 3.8 GB/s instead of 2.5 GB/s on Apple M5 Max, 2.08 instead of 1.45 on Graviton4, 1.83 instead of 1.25 on Graviton3 and 1.00 instead of 0.99 on Graviton2. BLAKE3 verification of 200 files of 100 MiB on Apple M5 Max takes 0.60 s instead of 0.85 s. Digests are unchanged; other targets and shorter inputs use the `blake3` crate as before.
- On little-endian AArch64, BLAKE3 fed in pieces uses the same kernel: `Blake3FileCheck`, `Blake3RecoveryCheck`, `Blake3IndexStream`, recovery-row digests in creation and recovery-row checks in verify and repair cut the stream into complete subtrees of the BLAKE3 tree and merge their chaining values. On Apple M5 Max one core hashes a stream fed in 716,800-byte pieces at 3.5 GB/s instead of 2.5 GB/s. Digests are unchanged.
- The whole-file BLAKE3 check of a file too large for the bounded parallel reader hashes it as a stream with the same kernel instead of the `blake3` crate's reader.
- Add `truncate_within_base`: trim an existing regular file below a base directory to a length without following a symbolic link in any path component. It returns whether the file was longer.
- `Par2StreamCreator` called from a Rayon worker thread no longer hangs when the pool has no other free worker. Its waits run the pool's queued work, which includes the encoder's.
- Opening the BLAKE3 index reads each distinct Main, File Description and Input File Slice Checksum packet once. Every recovery volume repeats them, and each copy was read and hashed; a copy whose header names the MD5 and length of an accepted packet is now skipped. Opening a 200-file set with 13 parity files takes 19 ms instead of 160 ms.
- Creation with the BLAKE3 index hashes each file's slices for the index on a helper thread beside the file's MD5 and CRC-32 chain, from the same read window, when the create width leaves a thread for it. On Apple M5 Max a 1 GiB file at 716,800-byte slices takes 1.25 s instead of 1.69 s, the same as without the index; output is unchanged.
- Creation computes each slice MD5 in the same paired pass as its file's MD5 when the slice size is a multiple of 64 bytes, replacing the separate multi-buffer slice pass.
- Creation advances each slice's CRC-32 together with its MD5 chains in 16 KiB chunks, instead of in a separate pass over the slice.
- Creation hashes the recovery packets of a volume two at a time on the paired MD5 kernel as their rows are written, and no longer clears the encoder's staging and transfer buffers before every input batch.
- Add `StripePolicy` and `Par2CreatorOptions::stripe`. Dense creation now defaults to `StripePolicy::CacheSized`: each slice is encoded a stripe at a time, sized so the stripe's recovery rows and staged sources fit about two thirds of the host's last-level cache (read from CPUID, sysfs or sysctl; 8 MiB when unknown), and never shorter than 16 KiB while the memory budget allows. It uses less processor time and much less memory than whole-slice stripes, and reads the sources once in file order to hash them and once more in short positioned reads, one per slice per stripe. `StripePolicy::SinglePass` keeps one ordered read in slice-sized pieces with the hashes computed from the same bytes; its worker threads now divide each stripe by byte range instead of by recovery row. Both write the same bytes. `RARPAR_PAR2_CREATE_STRIPE_MIB` overrides the policy: a working set in MiB, or `0` for single pass.
- The cache-sized stripe is also capped at 8 MiB per configured worker thread. With fewer than eight threads on a processor with a large last-level cache, creation uses less processor time and memory; from eight threads up nothing changes.
- Set creation with cache-sized stripes hashes the sources on a thread beside the encode instead of in a separate scan before it, for any number of files and threads. On Sapphire Rapids at 1 MiB slices one-thread creation goes from 7.6 s to 4.9 s with the same processor time; peak memory rises by the hashing read's buffers (about 6 to 16 MB).
- On x86-64 with the folded kernels (GFNI or shuffle, SSSE3 included), worker threads divide a cache-sized stripe by byte range instead of by recovery row whenever it holds at least one kernel tile per worker. Sixteen-thread creation at 1 MiB slices on Sapphire Rapids takes 0.99 s instead of 1.57 s and about 3% less processor time; output is unchanged.
- The create memory limit now also covers the read windows of the hashing read that runs beside a multi-stripe encode: the windows are taken from the limit and the stripes planned within the rest; when the rest would not hold a stripe, the read drops to one file at a time and then to one streaming window, and a limit too small even for that is refused when the set is planned. `Par2MemoryPlan::processing_peak_bytes` includes the windows. Plans at the default limit do not change.
- On x86-64 processors without AVX2, automatic kernel selection uses the SSSE3 shuffle kernel in cache-sized stripes when the memory limit cannot hold whole slices for the SSE2 XOR-JIT kernel.
- Dense creation keeps the full input batch and staging depth for slices of 1 MiB or larger whenever the stripe is shorter than 1 MiB, the default cache-sized case. On AArch64 that is sixteen sources per batch in place of four, which lowers processor time by about 18% at 1 MiB slices. Four source slices in two slots remain for stripes of 1 MiB or longer.
- Repair on the x86 GFNI and shuffle kernels multiplies 36 sources per batch instead of 12, in 16 KiB tiles instead of 8 KiB, when more than 64 slices are rebuilt, so each output tile is brought in from the outer caches a third as often. Rebuilding 512 missing 1 MiB slices from 1536 sources on one thread takes 20% fewer cycles on Sapphire Rapids and 13% fewer on Zen 4, at the same peak memory. Smaller repairs, and the choice of the XOR-JIT tier, are unchanged.
- On x86-64 processors without AVX2, set creation uses the XOR-JIT kernel in its SSE2 width. It holds whole slices when every recovery row fits the create memory limit, reads each source once in file order, hashes while encoding, and works each input batch in 64 KiB chunk rounds over every recovery row. Peak memory on this tier rises to about the recovery size plus the JIT workspace, within the create memory limit; beyond the limit creation keeps the cache-sized stripes. Output is unchanged.
- Creation on the XOR-JIT kernel in its SSE2 width with more than one thread writes correct recovery data when a slice is encoded in several stripes, as single-pass creation does when the recovery rows exceed the memory limit. The shorter last stripe of each slice was cut into a different chunk-round grid than the byte ranges its workers were given.
- x86-64 processors with neither AVX nor BMI1 hash paired MD5 streams with ParPar's SSE2 two-chain routine. Strict verification on an Atom C3538 takes about 19% less processor time.
- Repair on x86-64 processors without AVX2 or GFNI uses the XOR-JIT kernel in its SSE2 width with 64 KiB chunks, on every pool thread. Rebuilding a deleted file at 1 MiB slices on an Atom C3538 takes about 24% less processor time.
- The recovery-file scan takes packets that its lookahead window already holds from the window, and carries a packet cut by the window's end into the next window, instead of reading those bytes again. Strict verification of a 1 GiB set with 1 MiB slices reads about 37 MB less.
- Set scans reuse one recovery lookahead buffer across volumes, and parallel verification reuses its read buffers across files, so strict verification no longer faults in fresh 4 to 8 MiB buffers for each volume and file (about three times fewer page faults, lower peak memory).
- Paired MD5 uses ParPar's AVX-512VL two-chain routine on x86-64 processors with AVX-512F and AVX-512VL, selected at run time. It works in 128-bit registers and executes about half the instructions of the scalar pair. AMD families 19h and 1Ah (Zen 4 and Zen 5) keep the scalar BMI1 pair, which is faster there because their vector rotate takes two cycles. This covers creation's file and slice hashes, recovery packet hashes and strict single-read verification.
- Packet scans authenticate neighbouring recovery packets with the multi-buffer MD5 kernel, on one thread as well as on several. This covers verify and repair.
- Add `Par2Creator::blake3_index_supported`: whether `create_blake3` can write the index for a plan, so a caller embedding it by default can fall back to `create`. BLAKE3 index errors no longer say "experimental".
- `blake3_index_supported` and `create_blake3` check the one-million-packet output limit from the plan, before any source is read. A layout past it (many files with limited volume sizing) was previously rejected only after encoding.
- The packet scan no longer evicts a scanned volume from the page cache. The recovery payloads it records are read again by repair, and on network block storage that second read came from storage.
- `CacheEvictionDeferral` suppresses page-cache eviction while held and no longer evicts the files it covered when the last scope drops. A repaired set stays in the page cache, so the next read of it (a second verify, extraction) does not go back to storage.
- Verify a single source of up to 16 KiB directly on the caller, including the whole-file check after repair.
- The experimental BLAKE3 index is the `b3sumIDXv01` packet: a metadata digest, a full-file and a first-16-KiB digest per file, a digest per source slice, and an MD5 and BLAKE3 digest per recovery row. With a power-of-two slice size of at least 1 KiB, each slice digest is the slice's chaining value in its file's BLAKE3 tree and the full-file digest is the file's standard BLAKE3 hash, merged from the slice digests, so creation hashes each source byte once. Other slice sizes store each slice's own BLAKE3 hash, and a keyed BLAKE3 hash of the slice digest list as the full-file digest. Expose file hashes, per-slice checks (`Blake3Verifier::slice_matches`) and whole-file checks (`Blake3Verifier::verify_file`).
- Add `Blake3Verifier::verify_repaired_file` and `RepairedFileCheck`: check a repaired file by reading only the slices the repair rewrote, taking the other slices from the verification that planned the repair, and report the bytes read.
- **Behaviour change:** `Par2Repairer` and `Par2RepairSession` check every slice they rebuild in memory as it is written, against the slice's CRC32 and MD5. A slice that fails, or a write out of order or short, fails the repair with the new `Par2Error::RebuiltSliceCheckFailed` naming the file, the slice and the `RebuiltSliceCheck` that failed, and the staged copy is removed.
- `Par2Repairer` and `Par2RepairSession` no longer read rebuilt slices back after repair; only the slices the repair did not rebuild are read. Strict verification still reads the whole file, since its MD5 cannot be derived from the slice checksums. The in-memory check covers the bytes handed to `FileAccess::write_file_range`, not what the storage kept: a write stored wrongly on disk is no longer caught by the read-back. Durability and any read-back of the output are the caller's concern.
- **Breaking:** add `RepairOptions::rebuilt_check` and `RebuiltCheckMode`, selecting the in-memory check `execute_repair_with_options` makes on each slice it rebuilds. The default, `Off`, checks nothing and adds no work, as before. `Standard` checks each slice's CRC32 and MD5. `Blake3` takes the set's `Arc<Blake3Index>` and checks each slice's BLAKE3 digest in place of its CRC32 and MD5, computing neither; after a `RebuiltSliceCheck::Blake3` failure the same plan can run again with `Standard`, since the first attempt wrote only into missing slices. `RepairOptions` struct literals need the new field or `..RepairOptions::default()`. `Blake3Verifier::index` now returns `&Arc<Blake3Index>`. Add `Par2Error::RebuiltSliceCheckFailed` and `RebuiltSliceCheck`. Also add `Blake3Verifier::verify_rebuilt_file`, which checks a file repaired with `Blake3` from its index entry and its length on disk without reading it.
- Report source damage from embedded BLAKE3 digests and scan recovery copies in bounded parallel batches before reconstruction.
- `Blake3Verifier::open` and `open_unpinned` resync past damaged packets, ignore other sets' packets and unusable parity files, and drop recovery rows whose header disagrees with the index.
- `create_blake3` writes the same extension packet to the index file and every recovery volume, before the existing staged validation. Opening uses any intact copy: damaged, truncated or undecodable copies are skipped, identical copies are not decoded twice, and a pinned open skips copies that do not match the pin. Two different valid copies are rejected.
- Add `Blake3Verifier::PACKET_TYPE`, `Par2FileSetScanner::saw_packet_type` and the defaulted `PacketSink::note_unknown`, so a standard scan reports extension packets it meets without another pass.
- BLAKE3 verification reports missing, symlinked, non-regular, oversized, short-read and changing sources as damage rather than errors. An oversized source is verified over its described length.
- Add `Blake3Verifier::scan_placement` and `verify_placement` to find renamed sources by BLAKE3 digest.
- Add `Blake3Verifier::select_repair_rows`, `VerifiedRecovery` and `VerifiedRecoveryAccess`: verify only the rows a repair needs and read them from the parity files in place.
- Add `VerifiedRecovery::plan_repair` and `Blake3Index::plan_repair_from`: plan a repair from the authenticated rows and, when the selected rows give a singular matrix, authenticate one more row at a time and plan again. Before, a singular selection failed with `InsufficientRecoveryData` although other rows could repair the set.
- `scan_placement` keeps at most 64 candidate files open; later candidates are reopened by name only when their full digest must be checked, so a directory with many same-size files no longer runs out of file descriptors.
- `Par2StreamCreator::new` checks the total declared slice count against the limit before allocating per-file state, and `begin_file` with an index past the declared files returns an error and poisons the creator instead of panicking.
- `DisplacedSlices::realign` creates its staged copy, renames it and removes it through the same confined opens as repair output. A symlinked parent directory is refused instead of followed, and the staged file is created exclusively.
- The `blake3` feature is on by default. A dependency declared with `default-features = false` gets the BLAKE3 extension only by naming the feature.
- The `blake3` feature turns on the `blake3` crate's `rayon` feature itself, and `Blake3IndexStream::finish` hashes the recovery rows across the current rayon pool.
- Add `FileChecksumStream` and `FileChecksumVerdict`: check a file's slices, first-16-KiB MD5 and whole-file MD5 in one pass over bytes fed in order, in pieces of any size, using the paired MD5 routine where it is selected.
- Add `check_slices` and `check_slices_into`: check a batch of slices against their slice checksums with the multi-buffer MD5 kernel.
- Add `Blake3IndexBuilder`, `PacketOffer`, `Blake3Index`, `Blake3FileCheck`, `Blake3FileVerdict`, `Blake3RecoveryCheck`, `Blake3Index::select_repair_rows_from` and `Blake3Verifier::index`: build and use the authenticated BLAKE3 index from packet bytes as a caller meets them, without parity file paths. The builder keeps the critical packets and the decoded index and never holds recovery payloads.
- Add `locate_displaced_slices` and `DisplacedSlices`: find source slices that a verification reported missing but that sit intact at another offset of the same file, as after bytes are inserted or deleted, and move them back into place through a staged copy and one rename, so repair rebuilds only the slices that are really gone.
- On x86-64 with AVX-512VL (except AMD families 19h and 1Ah), single-stream MD5 uses ParPar's AVX-512VL routine, carried into `asm!`. `FileHashState`, `SliceChecksumState` and `checksum::md5` select it. Whole-file hashing on the single-stream path uses about 7% fewer cycles.
- Multi-buffer MD5 on x86-64 with AVX-512F and AVX-512VL hashes up to 32 slices at once, as two interleaved 16-lane sets, with 16-lane and 8-lane kernels for smaller batches. `md5_simd::max_lanes` is 32 there.
- With the native MD5 backend on x86-64 and AArch64, a batch of one or two slices uses the single-stream or paired assembly.
- Add `Par2StreamCreator`, which creates a PAR2 set from bytes fed once, in order, with no paths or second read, and hands each finished packet to a `Par2PacketSink`. Files are declared up front (name, length, and for sets of two or more files the MD5 of the first 16 KiB) and fed in the declared order. The packets match `Par2Creator`'s for the same files, slice size and recovery exponents, and the BLAKE3 index packet is available with the `blake3` feature. The recovery rows stay in memory until `finish`.
- **Behaviour change:** creation no longer fsyncs its outputs or their directory and no longer reads staged volumes back. Each staged volume is checked against the layout it was written from (every recovery payload fully written, file length equal to its packets) before the set is published. Callers that need the outputs on stable storage sync the files and their directory themselves.
- Recovery payloads are no longer zero-filled before the encoder writes them, which removes one write of the recovery data.
- `Par2MemoryPlan::validation_workspace_bytes` is now always 0.
- AArch64 multi-buffer MD5 runs three or four slices as independent scalar chains and five to eight as two interleaved 4-lane vector sets, using SVE2 `xar` and `eor3` when the processor has them. `md5_simd::max_lanes` is 8 on AArch64.
- Fast verification reads each file in spans of up to 16 MiB so that slices fill the multi-buffer MD5 lanes. It uses 26% to 64% fewer cycles on an AVX-512 host, depending on slice size, and up to 16 MiB more memory per thread.
- With the 32-lane AVX-512 MD5 kernel, a fast-verification span whose 32 slices do not fit 8 MiB narrows to 16 or 8 slices when that many do, and is read whole. At 716,800-byte slices on a 16-thread Sapphire Rapids host, verifying 1 GiB peaks at 102 MiB in place of 271 MiB, uses 0.79 s of CPU in place of 0.95 s and makes 368 read calls in place of 3,177. Slices over 1 MiB, and kernels of eight lanes or fewer, are unchanged.
- Fast verification keeps every multi-buffer MD5 lane busy at large slice sizes. A span of slices larger than 16 MiB is hashed side by side in pieces, carrying each lane's MD5 state between pieces, instead of falling back to one or two slices at a time. With 8 MiB slices on an AVX2 host, one thread verifies 1 GiB in 0.41 s in place of 1.37 s. Memory per thread stays within 16 MiB.
- A checked repair running on a pool worker runs queued pool work while it waits for its slice checks, so checked repairs running at once on every worker of a small pool no longer deadlock.
- On 32-bit targets, `FileChecksumStream::update`, `Blake3FileCheck::update`, whole-file verification reads and `MemoryFileAccess::read_file_range` no longer truncate a remaining length or offset of 4 GiB or more, which could hash or return too few bytes.

## 0.14.0

- The minimum supported Rust version is 1.100.1.

- Default verification streams oversized slices in chunks of up to 4 MiB per worker and skips caller-proven slices. Experimental BLAKE3 reads share the active Rayon pool and a 32 MiB buffer budget.

- On Windows, transform creation assigns whole stripes to workers when a band can occupy at least half of them. Later passes read independent source files concurrently into their existing band buffers.

- The optional `blake3` feature embeds additional digests for verification and repair. Creation computes them from the standard creator's buffers. Library callers can optionally authenticate the extension with an independently supplied pin.

- Parallel dense multipass creation of a single file runs its ordered hash scan alongside encoding. Streaming creation hashes the file and slice MD5 chains together where the backend supports paired updates.

- Dense creation uses a two-slot input pipeline for slices of 1 MiB or larger and limits its default processing buffers to 512 MiB, allowing up to 64 MiB more to avoid an extra source pass. Kernels with flexible batch widths stage four source slices per slot.

- Dense creation can hash and encode a complete PAR2 slice in one pass when its length falls between SIMD boundaries. Kernel padding stays internal to the encoder.

- Dense creation pipelines file MD5 and slice checksums, writes recovery packets in parallel and avoids a duplicate volume sync. On Apple Silicon, parallel creation with 512 KiB slices and moderate row counts favors the dense encoder. Larger recovery sets on that path can use up to 384 MiB of processing buffers when that permits single-pass creation. Sets that still need multiple passes keep the 128 MiB default. An explicit memory budget still controls stripe sizing.

- A metadata-only disk scanner authenticates metadata and omits recovery blocks for source verification. Full scans authenticate neighboring recovery packets in parallel. On AArch64, verification also hashes four equal-sized slices together using a faster MD5 round implementation.

- Verification defaults to complete IFSC slice checksums. Set `VerifyOptions::fast_verify` to false for whole-file verification. PAR2 tuning and benchmark variables use the `RARPAR_` prefix.

## 0.13.2

### Fixed

- The AVX2 XOR-JIT repair sizes its compute tile from the L3 cache, read
  from CPUID leaf `0x8000_001D`: every logical processor sharing one L3
  stages at most a sixteenth of it, and the tile never exceeds ParPar's
  128 KiB. A host whose L3 cannot be read uses 16 KiB. With the 128 KiB tile
  the staged inputs needed most of the L3, so when the operating system gave
  the process pages from few cache sets (seen on Windows) a repair ran 2-5x
  slower. On a Ryzen 5 3600 with the process held to an eighth or a
  sixteenth of the cache sets, a repair now runs within 1.3x of an
  unrestricted one; unrestricted repairs are unchanged or faster. Repaired
  bytes are unchanged.
- The XOR-JIT repair runs at most two fewer compute workers than the host
  has logical processors, so the controller thread that builds each batch's
  code and reads and writes slices is not left waiting for a processor.

## 0.13.1

### Fixed

- Repair stages into a folder made `0700` and staged files made `0600`, and
  gives each repaired file its original's permission bits just before the
  rename that installs it. Staged files had the default mode, so a private
  file's repaired bytes were readable by others while staged and after
  install. A file that was missing keeps the default mode. No extra fsync,
  read or open; the original's mode comes from the stat the install already
  makes.
- Creation compares the handle it opens a source with against the identity
  scan's fingerprint (length, modification time, and on Unix device and
  inode), in the encoder's source reader and in the hash read, and fails
  with `CreationSourceChanged` on a mismatch. A source swapped after the scan
  for another file of the same length was read as if it were the scanned
  one. The source reader no longer stats the path. `CreationSource` and
  `Par2CreatePlan` are unchanged.
- Requires `reedsolomon-rs` 0.4.12, whose tiled matrix inversion checks its
  slice lengths in release builds.
- Scanning PAR2 bytes in memory (`scan_packets*`, `Par2FileSet::from_files*`)
  checks an unknown packet's hash and skips it without copying its body. The
  body was copied whole and then dropped, so one large unknown packet cost
  its size again in memory before the scan moved on or the examined limit
  refused it. `parse_packet` still returns the body.
- Repair's page-cache eviction of a just-installed, renamed or removed file
  opens its name with `O_NONBLOCK | O_NOFOLLOW` and advises it only when it
  is a regular file, as the deferred eviction already did, so a FIFO swapped
  in at the name cannot block the repair after it succeeded. Where cache
  advice is a no-op (everywhere but Linux and Android) the name is no longer
  opened at all.
- Repair's quick and full hash of a scan candidate open it non-blocking on
  Unix, and an extra (non-canonical) candidate without following a symlink,
  and check the open handle is still a regular file. A candidate swapped for
  a FIFO after its path check blocked the scan; it now fails it. A Linux
  file lease that refuses the non-blocking open is waited for as before.
  The later block scans of a candidate still open it by path.

## 0.13.0

### Changed

- `Repairability::IncompleteMetadata { file_ids }` reports selected files
  without File Description packets instead of silently omitting them from
  a successful verdict. Callers matching `Repairability` must handle the
  new variant. Partial sets remain loadable for incremental discovery.
- Serial and parallel verification, result aggregation, repairability
  refresh and incremental result merges retain unresolved metadata until
  each affected file is verified after its description arrives. Repair
  planning refuses an incomplete result as insufficient critical data.
- `VerificationSession::repairability` and
  `VerificationSession::verification_result` report
  `IncompleteMetadata` while a recovery-set file has no File Description
  packet, instead of skipping the file and returning `NotNeeded`.
- `plan_repair` and `plan_repair_with_memory_limit` return
  `InsufficientCriticalData` when a recovery-set file has no File
  Description packet, whatever verdict the supplied result carries. Such a
  file's slice count is unknown, so later files had the wrong slice index.
- `merge_verification_results` and parallel verification keep a file past
  the slice limit `ResourceLimited` once the missing descriptions are
  resolved, instead of reporting `NotNeeded` for a file that was never read.

## 0.12.1

No API changes.

### Fixed

- Repair works on `wasm32-unknown-emscripten`. Renaming a repaired file
  into place duplicated the working directory's handle, which the standard
  library cannot do on any wasm32 target, so every repair there failed with
  "operation not supported on this platform". The handle is borrowed
  instead, on every Unix target: one fewer `dup` per rename, nothing else
  changes.

### Tested

- CI runs the verify, repair and create harness on `wasm32-wasip2` (as a
  component, under wasmtime) and on `wasm32-unknown-emscripten` (under
  Node), beside `wasm32-wasip1`, each with and without `simd128`.
- CI compile-checks the crate for `wasm32-unknown-unknown`, with no
  feature named and on the RustCrypto backend. It already compiled there.

## 0.12.0

A caller can provide recovery payloads on demand instead of handing them over
whole. A payload named `RecoverySliceData::Provided { len }` holds no bytes:
repair asks the caller's `FileAccess` for each chunk it needs, as its memory
limit allows, so neither side holds the payloads. Before this, a caller that
could not give a file path loaded every payload into memory, outside the
repair's memory limit: 390 blocks of 4,480,000 bytes is 1.7 GB.

An audit of the published PAR2 advisories, in par2cmdline-turbo and SABnzbd,
found no gap in the crate for any of them. Each advisory class now has a
regression test in `tests/advisories.rs`, built from hand-assembled sets so
that one field lies at a time. The audit did find one gap no advisory names,
fixed here.

### Added

- `RecoverySliceData::Provided { len }` and `RecoverySliceData::provided`. Its
  `len()` is `len`, `as_bytes()` and `file_span()` are `None`, and
  `validate_packet_hash` accepts it: the caller checks the packet hash before
  naming a payload this way. `to_vec` and `read_range_padded` cannot read it
  and return an `Unsupported` I/O error.
- `FileAccess::read_recovery_range_into(&self, exponent, offset, dst)`, which
  fills `dst` with the payload bytes of recovery block `exponent` from
  `offset` on, never past the payload's end. Repair calls it on the thread
  that called the repair. The default returns an `Unsupported` error, so a
  repair given a provided payload through an access that cannot read one fails
  before it writes anything.
- A repair session built with a source access (`Par2RepairSessionOptions::
  with_source_access` or `from_set`) reads provided payloads through that
  access.
- Tests for File Description and Unicode Filename names that climb out of the
  job with parent components, a leading root, an absolute path or backslash
  separators, both when the files are rebuilt from recovery slices and when
  obfuscated copies are renamed into place (CVE-2021-29488); a repair target
  that is a dangling symlink pointing out (GHSA-j5pc-g362-c5xp), a live
  symlink to a file outside, and a symlinked parent directory; and packets
  ahead of a valid set whose length, slice size, file-ID count, IFSC count,
  name or UTF-16 name do not fit. Tests for the fake-header bound and for
  damaged length fields that still fit.

### Changed

- `RecoverySliceData` has a third variant, so a `match` on it that names every
  variant must handle `Provided`.
- `prepare_recovery_buffers` takes no `FileAccess`, so it fails on a provided
  payload with an `Unsupported` I/O error.

### Fixed

- The ordered scan of a file no longer hashes a window that no block can
  take. A window whose CRC matched was hashed with MD5 before the scan asked
  whether any matching block was still unplaced. In a run of identical bytes
  longer than a slice, every window matches the one block the first window
  already placed, so the scan hashed a whole slice for each byte it stepped:
  a sparse 96 MiB file of zeros under a set declaring one 32 MiB zero slice
  cost about 1 PiB of MD5. The scan now checks first and steps on without
  hashing. Blocks are placed exactly as before. A hash also counts towards
  the cancellation poll at its own size, so a walk that does hash checks for
  cancellation after every 1 MiB hashed, or after every slice when a slice
  is larger, not once per million steps.
- A volume packed with fake packet headers, each claiming to run to the end
  of the volume, no longer costs quadratic work. Every candidate whose length
  fits is hashed before it can be rejected, so such a volume was hashed once
  per header: about 10 s for 1 MiB, and 4 times as long for each doubling.
  One scan of one input now hashes at most 16 times the input's length for
  candidates that fail, and past that the load returns
  `Par2Error::ResourceLimitExceeded`, as the other packet-scan limits do. An
  honest volume pays one wasted pass only for a damaged length field that
  still fits the volume, far inside that bound.
- On a 32-bit target, a packet header claiming more bytes than the address
  space now reads as a packet that does not fit and the scan moves on,
  instead of failing the load with `ResourceLimitExceeded`.

## 0.11.0

### Changed

- File Description names are decoded instead of read lossily. Bytes that are
  valid UTF-8 stay UTF-8; any other name is read as ISO-8859-1, so a name a
  producer wrote in a Windows code page keeps one character per byte instead
  of collapsing into U+FFFD. Decoded names are not Unicode-normalised:
  filesystems such as ext4 treat composed and decomposed spellings as
  different names, so a name keeps the spelling its producer wrote and still
  finds the file on disk. `decode_par2_name` is the public form of that rule.
- `FileDescriptionPacket` keeps the name bytes exactly as the packet carried
  them in the new `par2_name_bytes` field. The file ID hashes those bytes, so
  they are the form to match on; `par2_name` is the decoded text.
- Unicode Filename packets (`PAR 2.0\0UniFileN`) are parsed into
  `UnicodeFilenamePacket` and reach `Packet::UnicodeFilename` and
  `PacketType::UnicodeFilename` instead of `Packet::Unknown`. A set's
  `FileDescription` takes the UTF-16 spelling for its file ID when the two
  names disagree only by encoding; a packet that does not decode, is empty, or
  carries an interior NUL is refused and the File Description's spelling
  stands. The set builder and `merge_packets` both apply them, in either
  packet order. `Par2FileSet` keeps that agreement in its new
  `unicode_names` field, so merging volumes one at a time reaches the same
  names as scanning them together: a name merged before its File Description
  applies when the description arrives, and a later disagreeing packet
  restores the File Description's spelling.
- `Par2RepairSession::merge_recovery_paths` rebuilds its repair paths when a
  merged Unicode Filename packet renames a file, so repair writes under the
  new name. Any rebuild of that state on merge now keeps the session's
  source-access handle, so access-backed sessions still read their sources.
- The packet scan budget charges a Unicode Filename packet for everything
  adopting its name can allocate (the name, its copy, and a translated path
  up to three times its length), so a set with long Unicode names returns
  `ResourceLimitExceeded` instead of retaining more than the limit.
- Test tooling only: the crate no longer has an `unrar-rs` dev-dependency.
  The real-world repair tests prove a repair by PAR2 verification and by
  comparing every repaired volume byte for byte with the untouched fixture,
  instead of extracting the archive.

### Breaking

- `Packet` and `PacketType` gain the `UnicodeFilename` variant,
  `FileDescriptionPacket` gains `par2_name_bytes`, and `Par2FileSet` gains
  `unicode_names` (a `UnicodeNames`; hand-built sets use
  `UnicodeNames::default()`). Exhaustive matches on either enum and struct
  literals of `FileDescriptionPacket` or `Par2FileSet` must name them.

## 0.10.13

### Changed

- CRC-32 comes from `crc-turbo` 1.11, the maintained fork of `crc-fast`, in
  place of `crc-fast` 1.10. Its runtime dispatch has the 256-bit VPCLMULQDQ
  fold for x86-64 CPUs that have VPCLMULQDQ without AVX-512 (AMD Zen 3, Intel
  Alder Lake through Arrow Lake), so the crate's own stopgap kernel for those
  CPUs (`crc_simd`) is removed and every CRC goes through `crc-turbo`.
  Checksums are unchanged.
- The `RARPAR_CRC32_VPCLMUL` environment override went with that kernel.
  `CRC_TURBO_TIER` pins `crc-turbo`'s tier instead, for example
  `CRC_TURBO_TIER=x86_64-sse-pclmulqdq`.

## 0.10.12

- Enforce native MD5 test selection and execution evidence in existing x86/ARM
  CI lanes; exercise both guard boundaries, lengths and alignments. Audit the
  opt-in Rust-only build for handwritten MD5 assembly exclusion. Defaults and
  production hashing/scheduling remain unchanged.

- Enable fair ARM64 Memcheck thread scheduling so existing cancellation watchdog tests run without guest-thread starvation.

- Add diagnostic-only compute-tile and source-batch controls; retain production ARM/x86 preferences and 12-input repair batches until cross-host validation supports changing them.

- Add an incremental, budgeted disk scanner so discovery can reuse its seed packets without dropping IFSC metadata split across volumes.
- Port ParPar's paired x86-64/AArch64 scalar assembly for serial strict single-read file and slice MD5, including file-parallel workers, with runtime-gated x86 BMI1 rounds. Keep the permitted parallel chain/SIMD path for a lone file with spare workers, the native single-stream fallback for unequal offsets, and the portable backend.

## 0.10.11

### Changed

- Relicensed from GPL-3.0-or-later to Apache-2.0. Releases up to 0.10.10
  stay under GPL-3.0-or-later. The tests adapted from par2cmdline's
  GPL-2.0-or-later suite stay GPL-3.0-or-later and are left out of the
  published package.
- Single-stream MD5 runs on the crate's own assembly on x86-64 and
  little-endian AArch64: AWS-LC's MD5 block functions carried into `asm!`
  (x86-64 public domain, AArch64 Apache-2.0). par2-rs
  no longer depends on `aws-lc-sys`, so it adds no C build and no AWS-LC
  version requirement to a consumer's graph. Every other target uses
  RustCrypto `md-5`, which no longer needs naming there.
- New default feature `crypto-native` selects the assembly backend.
  `crypto-aws-lc` and `native-crypto` stay as aliases for it and stay on by
  default, as in 0.10.10, and `crypto-rust` still selects RustCrypto
  everywhere. On x86-64 and AArch64, enabling neither is still a compile
  error. Digests are unchanged.

## 0.10.10

### Changed

- PAR2 creation gives the transform a separate 192 MiB default processing
  budget; an explicit memory limit controls its budget directly. The plan
  includes the larger of the transform and dense fallback peaks. This can
  increase create memory use in exchange for wider, faster transform bands.
- Memory estimates charge the selected transform buffers plus their overhead
  reserve, rather than charging unused capacity from the transform allowance.
- A single-pass transform hashes source files in parallel while filling its
  first band, preserving the same FileDesc and IFSC bytes and dense safety
  fallback. The geometry selector favors active workers over a single pass.

## 0.10.9

Faster PAR2 creation where the transform arm used to be refused or left
workers idle, at the same peak memory.

### Changed

- The create transform arm admits a 2 KiB band, and a 2 KiB stripe, when no
  4 KiB band fits in the dense arm's own memory reservation. Narrow slices
  with many recovery blocks now take the transform instead of the dense
  encoder. Measured on an x86-64 Alder Lake host (GFNI, page-cached inputs,
  medians of three, 1 thread / 8 threads on its 4 SMT performance cores):
  10 x 100 MiB at 32,008-byte slices with 3,277 recovery blocks drops from
  61.8 s / 20.8 s to 4.9 s / 3.0 s, and 32,768 slices of 5,552 bytes with
  32,768 recovery blocks from 115.4 s / 39.0 s to 4.4 s / 2.3 s. Peak RSS
  falls from 119 to 84 MiB and from 209 to 148 MiB. Shapes the fold margin
  rules out stay dense, and the arm's memory still comes out of the dense
  reservation the plan reports.
- A transform band of fewer stripes than workers is now shared by every
  worker: one fills a scratch's bucket slots and all of them fold the slots
  into disjoint ranges of output rows. Before, such a band ran on as many
  workers as it had stripes, often one. It touches no memory the old runner
  did not, so peak RSS is unchanged or lower. At 8 threads, 1 GiB of
  32,008-byte slices with 32,768 recovery blocks takes 9.7 s instead of
  13.2 s (peak RSS 794 MiB instead of 804), and 16,384 slices of 11,104
  bytes with 16,384 recovery blocks 2.3 s instead of 4.0 s. CPU time rises
  with the wall-time gain (7.4 s instead of 4.0 s in the second case),
  mostly because the extra workers share SMT cores.
- Recovery data is written with positional writes, and at more than one
  thread a finished band's slots are hashed and written in parallel. A
  create issues about half the seeks it did (238,590 instead of 504,830 for
  the 1 GiB set above) and, at 8 threads, 4-11% less wall time on shapes
  whose bands were already fully parallel. Peak RSS at 8 threads can rise by
  under 1 MiB for the pool threads' stacks; a single-threaded create keeps
  the writes on its own thread.
- A multi-pass transform create reads its sources once fewer. The whole-file
  MD5 still needs one read of every source in file order, but that read now
  also fills the first pass's band, so the strided reads cover only the
  remaining passes. Before, the first band was read strided as well as by the
  separate hashing read. Output is byte-identical. The hashing read, the
  16 KiB head and the encoder's band reads use positional reads instead of
  seek plus read, and the hashing read stages at least 1 MiB of whole slices
  per read (it read once per slice before). That raises its per-task
  staging, which the plan accounts, from 256 KiB to about 1 MiB for slices
  under 256 KiB.
- Staged volume validation keeps one sequential read of each staged volume:
  the packet scan, which already checks every packet against the MD5 in its
  header, recovery payloads included. It no longer re-opens the volume to
  re-read each packet header or re-opens it again to re-hash each recovery
  payload. A planted change to a staged recovery byte after hashing is still
  rejected.
- Together, measured on Apple silicon performance cores (page-cached inputs,
  medians of three, 1 thread / 6 threads, read calls counted at the libc
  boundary). 10 x 100 MiB at 32,008-byte slices with 3,277 recovery blocks
  (16 passes): 4.83 s / 2.39 s becomes 4.58 s / 2.34 s; system time drops
  from 0.60 s to 0.44 s single-threaded; reads fall from 2.36 GB in 565,751
  read and 543,834 seek calls to 2.19 GB in 493,056 read and 13,107 seek
  calls; opens fall from 3,349 to 49. 32,768 recovery blocks (3 passes):
  17.46 s / 6.49 s becomes 15.65 s / 5.72 s; reads fall from 4.28 GB in
  203,505 read and 267,261 seek calls to 2.83 GB in 70,900 read and 103,428
  seek calls; opens fall from 32,852 to 57. Peak RSS is unchanged (94 MiB
  and 837 MiB single-threaded).
- Streaming repair reads each source chunk without a seek when the chunk
  starts where the previous read of that source ended. Repairing one damaged
  slice of a 10 x 100 MiB set (32,008-byte slices) issues 39 seek calls
  instead of 32,787, with the same reads and output.
- On Linux the default create memory limit (an eighth of host memory, at
  least 256 MiB) now takes host memory as the smaller of physical memory and
  the process's cgroup memory limit: cgroup v2 `memory.max` or v1
  `memory.limit_in_bytes`, the tightest of the process's cgroup and its
  ancestors. The hierarchies are found through `/proc/self/mountinfo` (the
  `cgroup2` mount, and the v1 mount whose options name the memory
  controller, including a co-mounted one such as `cpu,memory` and the
  `unified` mount of a hybrid host), falling back to `/sys/fs/cgroup` and
  `/sys/fs/cgroup/memory` when mountinfo cannot be read. Before, a container
  limited to 2 GiB on a 64 GiB host defaulted to 8 GiB. An explicit memory limit is unchanged, as are the repair and
  verify defaults, which are fixed sizes.
- A multi-threaded create checks for cancellation before every recovery
  chunk it writes, as a single-threaded create does, instead of once per
  recovery slot of a band.
- The passes that hash whole source files (the identity scan, the first
  band's sweep and the source-hash hydrate) hold at most the configured
  create width of read windows in flight, never more than there are files.
  Before, they ran on the unbounded global rayon pool, so on a host with
  more cores than the configured width they could stage more windows than
  the plan's memory estimate accounted for. The plan now accounts exactly
  that bound, one window fewer than before. Output is byte-identical; wall
  time and peak RSS are unchanged within noise at 1 and 6 threads.

### Added

- `VerificationSession::with_par2_set` starts a session over a set the
  caller already loaded (for example with `Par2FileSet::from_paths`), so a
  caller holding the set does not scan every volume again to hand the
  session its packets.

## 0.10.8

Fewer redundant reads on the verify and repair paths.

### Changed

- Strict verify reads a damaged file once. Its first pass now checks every
  slice's CRC32 and MD5 alongside the 16 KiB and whole-file MD5 chain and runs
  to the end of the file, so the per-slice verdicts of a damaged file come out
  of that read instead of a second full pass; verdicts are unchanged. On a
  page-cached 255 MiB file damaged in its last slice (Apple M-series, release
  build) a verify reads 255 MiB instead of 510 MiB and takes 298-308 ms
  instead of 495-633 ms. The cost lands on clean files: the slice checks run
  on a second rayon worker beside the serial chain, so with a worker free
  wall time moves by -1% to +4%, but process CPU rises by 64-107% (the top
  of that range for 4 MiB slices, which are too large to share SIMD lanes).
  Where no worker is free — a loaded host, or many files verified in
  parallel — the slice checks cannot hide and wall time follows CPU; on a
  loaded host a clean verify measured up to 48% slower with 4 MiB slices. `VerifyOptions::single_read = false` restores the two-pass behaviour;
  it is on by default for `verify_all`, `verify_selected_file_ids` and their
  `_with_options` and `_parallel` variants. The side-by-side join opens only
  when no other rayon axis is in flight: a lone file under
  `verify_selected_file_ids_parallel_with_options`, or a verify loop that is
  not running on a rayon worker. Files verified in parallel run the two
  computations one after the other on their own worker, so a worker blocked
  on a join cannot steal another file's verification frame onto its stack.
- Planning a repair (`plan_repair_with_memory_limit`) and discarding unusable
  recovery packets after `InsufficientRecoveryData` no longer re-read and
  re-hash recovery payloads that the bounded file scan already authenticated.
  The scan records each volume's stat fingerprint — length, mtime and, on
  Unix, device and inode — taken before it opens the volume and kept only
  when the opened handle agrees and the mtime is at least two seconds old.
  `RecoverySliceData::validate_packet_hash` accepts the scan's verdict while
  the path still fingerprints the same, and reads and hashes the payload as
  before when the volume changed, was replaced, is no longer a regular file,
  or was too fresh to vouch for. The verdict holds only for the recovery set
  ID and exponent the scan hashed the payload under, both of which the packet
  hash covers: a recovery packet of another set that `Par2FileSet::from_paths`
  took in from a mixed volume is hashed against this set's ID and rejected,
  as before. Payloads built by any other constructor,
  or as a `FileBacked` literal naming a span the scan did not hash, are always
  re-hashed. A same-length rewrite that also restores the mtime is invisible
  to the fingerprint and is left to the verification of the repaired files.
  The scan's record is kept privately beside the payload, keyed by the
  volume's interned path, so `RecoverySliceData::FileBacked` keeps exactly
  the fields it had in 0.10.7. Only the recovery packets a sink keeps are
  recorded: the scan notes each settled volume's fingerprint in its
  `PacketScanBudget`, and the record (length, packet hash, recovery set ID
  and exponent) is written when the set builder, the repair inventory
  loader or the collecting scanners retain the packet. A duplicate or
  otherwise dropped packet leaves no record, so the records never outnumber
  the retained packets the budget's metadata limit already bounds. Packets
  delivered to a caller's own `PacketSink` are not recorded and are re-hashed
  at repair time as before.

### Added

- `identify_par2_files_for_set(dir, &Par2FileSet)`: `identify_par2_files` for
  the set's recovery set ID that skips the files the set protects instead of
  opening each one and reading its first 64 bytes. An entry is skipped only
  when it is a regular file at a protected name with the length the set
  records for it, and that length could not be a PAR2 file of whole packets
  (shorter than a packet header, or not a multiple of 4). Name and length
  alone never exclude an entry: a renamed volume standing at a protected
  name, whether at some other length or at exactly the recorded one, is read
  and identified like every other candidate, so the walk returns every
  volume `identify_par2_files` returns. Only a volume truncated to a length
  that is not a multiple of 4 and then sitting at a protected name with
  exactly that length is passed over. `identify_par2_files` is unchanged.

### API

- `VerifyOptions` has a new `single_read: bool` field, `true` by default (see
  above). `VerifyOptions::default()` is now written out by hand rather than
  derived; every other field keeps its default.

## 0.10.7

### Fixed

- Reject source files that grow or shrink between the parallel ordered scan
  phases with the existing source-changed error. This prevents indexing beyond
  precomputed windows and prevents serial fallback from accepting stale scan
  selections. Deterministic tests cover growth, truncation, and propagation.
- Authenticate file-backed recovery packets before accepting their boundaries
  or handing them to the inventory. A corrupt length could skip the next valid
  packet, and a corrupt first copy could occupy a recovery exponent ahead of a
  valid duplicate. Failed hashes now resume the scan one byte after the rejected
  header. Payloads remain file-backed; authentication uses a 64 KiB buffer and
  polls cancellation between chunks. Scanning now reads recovery bodies instead
  of seeking over them; repair still revalidates them against later file changes.
- Retain overlapping magic prefixes during resynchronization, including a
  truncated `PAR2` marker immediately followed by a complete packet.
- Exercise every bit flip and truncation of a recovery packet on either side of
  a valid copy, including corruption of its length, exponent, hash, and payload.

## 0.10.6

### Internal

- `crc_simd` says what it is waiting for. The 256-bit VPCLMULQDQ CRC-32 fold is
  a stopgap for `crc-fast` gating that tier on AVX-512VL; the module now names
  the upstream change that lifts the gate (awesomized/crc-fast-rust#56, open
  as of 2026-09-18) and what to check before deleting the module once a
  release carries it. No code changed.

## 0.10.5

The XOR-JIT repair tier is chosen by budget instead of by capability.

### Fixed

- On x86_64 hosts with AVX2 but no GFNI, repair selected the XOR-JIT kernel
  whenever the CPU could run it, then charged its persistent state — an
  immutable repair codebook, or two active JIT arenas whose size grows with the
  missing-slice count — against the same `RepairOptions::memory_limit` that
  pays for the controller's data buffers. Past roughly a thousand missing
  slices the arenas ate the limit: the data chunk collapsed, the pass count
  over the sources exploded, and every pass rebuilt the JIT code for each
  (output, source batch) pair at a fixed cost the smaller chunk could not
  amortize. At 2048 missing slices and a 64 KiB slice size under the default
  limit this turned a 36 s repair into a 22 minute one, and past about 2100
  missing slices the reservation no longer fit at all and the repair failed
  outright with "XOR-JIT controller capacity setup failed".
  The tier was tuned under a 512 MiB limit, where its compile-once repair
  codebook fits and the JIT code is generated once for the whole repair. Below
  that the codebook does not fit and the fallback — two per-batch active
  arenas, with the code regenerated on every pass — is what was selected, and
  it loses to the non-JIT controller at every damage level measured on a Zen2
  host at 64 MiB: 12.7 s against 14.6 s at 512 missing slices, 24 s against
  36 s at 1024, 59 s against 1330 s at 2048, and 80 s against an outright
  failure at 3000.
- The tier is now selected up front from the budget, for both storage modes:
  the chunk the XOR-JIT controller would get after its reservation is compared
  against the chunk the non-JIT method (folded where the host supports the
  split layout, plain otherwise) would get from the whole limit, and the JIT is
  taken only when it costs no chunk — never an extra pass over the sources. In
  practice that admits the codebook, which is only ever built inside the
  headroom left by a full-slice chunk, and declines the active arenas wherever
  they would shrink it. A reservation that does not fit the limit at all is now
  a selection outcome that logs why and takes the non-JIT kernel, not a failed
  repair. Genuine JIT construction and W^X faults (`InvalidInput`, `Io`, and
  per-batch sealing) remain hard errors: those are controller defects, not a
  reason to run different arithmetic.
- The repair controller now takes the largest data chunk its budget holds
  rather than halving the slice until one fits, which left up to half the limit
  unspent — at 3000 missing slices and the default limit a 16 KiB chunk where
  roughly 21 KiB fits. Fewer passes over the sources at the same memory.

### Changed

- The default repair workspace budget used when `RepairOptions::memory_limit`
  is `None` is now 128 MiB, up from 64 MiB. The limit pays for the controller's
  streamed chunk as well as any persistent kernel state, so on a large damaged
  set the old default was what forced the chunk down to a few kilobytes and the
  pass count up. Callers that set an explicit limit are unaffected.
- The repair transform arm now needs a 4x fold-count advantage over the dense
  path before it engages, up from 2x. With the larger default limit the arm
  began to admit a 407-missing, 1 MiB-slice repair on a 2.6x paper advantage
  and ran it in 35 s against 19 s dense on an AVX2 desktop; every shape
  measured at 12x or better still engages and wins (2048 missing 64 KiB
  slices: 15 s against 50 s).

### Added

- `RARPAR_PAR2_XORJIT=0` pins the non-JIT repair kernel on x86_64, for A/B
  against the budget-based selection. Any other value, or an unset variable,
  leaves the selection to the budget rule.
- The selection is logged at `INFO` with the tier, which dispatch storage it
  would use (`codebook` or `active-arenas`), the reserved bytes, and both
  candidate chunk sizes.

## 0.10.4

The placement scan no longer reads a set that is already in place.

### Added

- PAR2 creation can now compute its recovery slices with an output-pruned
  multiplicative GF(2^16) transform instead of folding every source into every
  recovery row. The arm is chosen automatically, only when the plan it builds
  performs at least twice fewer region folds than the dense schedule would, and
  it produces byte-identical output: the dense path remains the unconditional
  fallback and is still used for every shape the transform cannot win. On an
  eight-file 4 GiB set at a 768000-byte slice size, creation went from 8.8 s to
  4.5 s at 5% recovery, 10.3 s to 7.5 s at 15%, and 23.1 s to 9.0 s at 30%.
- The transform arm runs inside the existing `Par2CreatorOptions::memory_limit`
  with no new default and no raised one. Every arena it needs — the staged
  source band, the recovery rows, per-worker transform scratch, and the plan
  tables — is summed and checked against the limit before anything is
  allocated, and the band size is chosen as the largest that fits; a limit that
  cannot buy a 4 KiB band, or that would need more than 256 passes over the
  payload, takes the dense path instead. Measured peak RSS is below the dense
  arm's at the same limit on every shape tried, at the default limit and at a
  256 MiB one.
- Every band is checked before it is emitted: one recovery row, a different
  one each band, is recomputed with the dense kernels over the same staged
  bytes and compared against the transform's. A mismatch abandons the transform for that creation, logs a
  warning, and recreates every volume densely from scratch.
- `RARPAR_PAR2_TRANSFORM` forces the decision: `0` always takes the dense path,
  `1` takes the transform wherever it is admissible.
- A transform arm for the repair arithmetic. The dense executor folds every
  available source into every missing output — `missing * available` region
  folds, which at a large damaged set is the whole runtime. Repair can instead
  remove the present slices' contribution from each selected recovery block
  with one multiplicative GF(2^16) DFT over the present slices
  (`reedsolomon_rs::gf16_dft`), leaving the parity of the missing slices alone,
  and then solve for the missing slices. The solve sits behind a seam: a run
  of consecutive recovery exponents at 512 or more missing slices takes
  `reedsolomon_rs::vandermonde_solve`'s closed-form solve, whose scratch is
  charged against the same memory limit; anything else applies the
  `missing x missing` inverse the repair plan already built.
  GF addition is XOR and multiplication is exact, so the reassociated sum is
  bit-identical to the dense product, and the arm is chosen only when its fold
  count beats the dense one by a margin. It runs under the existing
  `RepairOptions::memory_limit`: a DFT row needs the same byte range of every
  present slice resident, so the slice is walked in bands sized from that
  limit, and the arm declines to the dense path whenever the limit cannot buy
  one. Every band also computes one syndrome row the dense way and compares,
  then re-encodes the solved slices at that exponent and compares again, so
  the transform and the solve are each checked independently; a disagreement
  abandons the arm and reruns the repair densely. Each worker's transform
  scratch is part of the sum charged against the limit.
  `set_transform_arm_override` (thread-local) and `RARPAR_PAR2_TRANSFORM=0|1`
  force the decision, and `transform_arm_stats` reports what the arm did and which solve it chose. Small
  repairs, GPU-capable builds, and every caller-visible API are unchanged.

### Fixed

- `scan_placement` confirmed every 16 KB match with a full-file MD5, one file
  at a time, on the calling thread — including files already sitting at the
  name their description records. A caller that scans and then verifies (the
  ordinary sequence) therefore read the whole set twice, the first time
  serially: on an eight-file 4 GiB set, a clean smart-placement verify took
  5.6 s against 0.6 s with the scan off. A file that matches exactly one
  description by 16 KB hash and length, already carries that description's
  name, and has no other disk file competing for it is now reported in place
  without being read further. Confirmed or not, such a file is read at that
  path, so the plan routes it identically, and the verification that follows
  is what settles its content. Every other candidate — a wrong name, a
  description more than one file could be — is still matched only by full-file
  MD5, and those confirmations now run file-parallel. The same set now
  verifies in 0.6 s in either placement mode.

### Changed

- `PlacementPlan::exact` lists files in place by name, length and 16 KB hash.
  It previously implied a full-hash confirmation; a file damaged past its
  first 16 KB at its own name used to land in `unresolved` and now lands in
  `exact`. `PlacementFileAccess::from_plan` treats the two the same.

### Documentation

- `Par2FileSet::recovery_block_count` and `VerificationResult`'s
  `recovery_blocks_available` now say that they are an upper bound for a set
  loaded from disk: the path scanner records recovery payloads as file-backed
  spans without hashing them, so a block with a damaged payload stays counted
  until repair validates its packet hash. No behavior change.

## 0.10.3

### Changed

- The MD5 backend is now named by a pair of features instead of one. The
  AWS-LC backend is `crypto-aws-lc` and stays on by default; `crypto-rust`
  selects the portable RustCrypto (`md-5`) backend for builds that must carry
  no C or assembly dependency, and is the backend `wasm` has always used.
  `native-crypto` remains as an alias for `crypto-aws-lc` and stays in the
  default feature list, so existing dependency declarations and default builds
  resolve to exactly the same backend they did before.
  A default build is unchanged: the same `aws-lc-sys` MD5 calls, reached the
  same way, with only the `cfg` attribute renamed.
- A native build that names neither backend is now a compile error naming both
  features, rather than a silent fall back to the RustCrypto backend. On
  `wasm`, where the AWS-LC dependency is target-gated away, `crypto-rust`
  stays the only backend and is still selected without being asked.
- On native targets `md-5` is now reachable only through `crypto-rust`. A
  default build links the AWS-LC backend alone; the RustCrypto backend and
  its crate are compiled only when that feature is on. On `wasm` nothing
  changes: `md-5` stays unconditional there, so a wasm build that names no
  feature keeps the backend it always had. The test suite keeps `md-5` as a
  dev-dependency so the AWS-LC binding is still checked against an
  independent MD5 on every build.

## 0.10.2

The short-block relocation sweep now costs what a damaged candidate is worth,
not what it weighs.

### Fixed

- When a file's terminal short block is still open after the ordinary scan —
  the tail of a canonical volume is damaged, so neither its own slice offset
  nor the file's tail carries the block — the deferred relocation search
  re-read and byte-stepped the *whole* candidate once per distinct open short
  length, even though every intact slice of it was already placed. Each step
  paid a 32-round matrix-vector product to zero-pad the rolling CRC forward
  and a hash probe of the whole-set table: about 70 ns a byte, so an 8 MiB
  volume with a damaged tail spent over half a second finding nothing, and a
  200 MiB one would have spent a quarter of a minute. Both halves are fixed.
  The sweep now reads only the bytes the merged state cannot account for, plus
  one window of lead-in on either side, and tests exactly the windows that
  cover at least one such byte; a damaged tail costs its own length. And the
  open blocks of each length are keyed by the CRC of their *unpadded* bytes,
  recovered once per block by undoing the IFSC zero padding, so the per-window
  work is the CRC slide and a comparison against a handful of sorted targets:
  4.5 ns a step in release builds on the same 8 MiB sweep. A short block
  shifted inside, concatenated into, or straddling the edge of a candidate's
  unexplained bytes is still found; only a block whose bytes are duplicated
  entirely inside already-placed slices is no longer salvaged from there, the
  same trade the whole-candidate skip already made, and one par2cmdline never
  offered in the first place (it matches a short block only at a file's end).
  The relocation log records now carry `bytes_unexplained` beside
  `bytes_reread`, so a sweep reading far more than it was entitled to is
  visible.

## 0.10.1

The ordered canonical scan no longer sizes its rolling buffer from the set's
declared slice size alone.

### Fixed

- A set's Main packet may declare any slice size that is nonzero and a
  multiple of 4. The generic scanner has long routed slices past 8 MiB to the
  mmap scanner, but the ordered canonical scan — the path a described file
  takes once its complete-file check fails — staged a two-slice rolling buffer
  straight from the declared size, on its serial cursor and on the parallel
  scan's gap resync alike, and the repair memory limit never weighed it. A set
  declaring a multi-gigabyte slice against a file at least that long (a sparse
  file will do) made the scan allocate twice that: an allocator abort or an
  out-of-memory kill of the host process, not a reported failure. The ordered
  scan now decides before its first slice-sized allocation. A slice up to
  8 MiB always streams through the ring, so a small configured limit does not
  change how ordinary sets scan; past that the ring is used only when its two
  slices fit `memory_limit`, and otherwise the same ordered walk runs over a
  mapped window source that stages nothing slice-sized. The walk keeps every
  ordered jump either way, so a candidate with a huge slice is still visited
  once per matched slice and not once per byte, and it honours the same
  seeded-evidence skips. On `wasm` targets, which have no mapping to read
  through, an unaffordable slice is reported as
  `Par2Error::ResourceLimitExceeded` instead of attempted.
- Cancellation now reaches the serial ordered walk and the mmap scanner. Both
  poll the caller's token at entry, once per 1 MiB of rolling progress, and
  inside every whole-window hash — the window is the declared slice, so a
  request landing during that hash no longer waits for the whole slice. A
  byte-stepping scan over a very large candidate could previously not be
  abandoned once under way; it now returns `Par2Error::Cancelled` within
  roughly a millisecond of the request.

## 0.10.0

A caller can now say which files in the working directory the extra scan must
leave alone.

**Semver: a compatibility break.** `Par2RepairerOptions` and
`Par2RepairSessionOptions` each gain two public fields, so external struct
literals stop compiling. Build them through `new()` / `Default::default()` and
future additions arrive as minor versions.

### Added

- `Par2RepairerOptions::exclude_paths` and
  `Par2RepairSessionOptions::exclude_paths`: paths under `base_dir` that must
  never be enrolled as extra scan candidates. An extra candidate is a file the
  set does not describe, rolling-scanned window by window on the chance that it
  holds a copy of some slice — worth doing for a renamed or concatenated
  source, pure waste for a file whose bytes provably belong elsewhere. The
  motivating case is a directory holding two recovery sets: each set's extra
  scan read the *other* set's volumes end to end, once per scanning pass,
  and could never match a byte of them. Entries are canonicalised the same way
  discovered candidates and `extra_paths` are, so a symlink and its target name
  the same exclusion, and an entry naming a file the set itself describes is
  inert. Only the extra scan is bounded: canonical sources, `.par2` packet
  inputs and explicit `recovery_paths` are unaffected.
- `Par2RepairSession::set_exclude_paths`: replace a live session's exclusion
  set without discarding the session. A retained session outlives the facts
  that decide the set, so it has to be adjustable in place. A path that becomes
  excluded loses whatever the session had retained from it — a location still
  pointing into a file the caller has just disowned would otherwise be readable
  by a repair — and a path that stops being excluded discards the cached
  assessment so the next `analyze` can find it. Re-setting an unchanged list
  does nothing, so a host may recompute it every pass for free.
- `Par2RepairerOptions::discover_extras` and
  `Par2RepairSessionOptions::discover_extras` (default `true`, the previous
  behaviour): setting it to `false` skips the `base_dir` walk entirely, so
  extra candidates come only from the explicit `extra_paths`.

Both fields default to the pre-existing behaviour, so a caller that does not
set them scans exactly what it scanned before.

### Changed

- `Par2RepairerOptions::scan_carry` documents that a carry must come from a
  pass with the same `exclude_paths` and `discover_extras` as well as the same
  `base_dir`/`extra_paths`/`scan_skip_*`: those settings decide which files the
  scan was allowed to look at, and carried block locations are only a complete
  account of the tree for a pass allowed to look at the same ones.

## 0.9.1

### Changed

- The optional `native-crypto` backend requires `aws-lc-sys` 0.45 rather than
  0.44. The workspace moved to 0.45 when a sibling crate was published, but
  this crate was not republished, so the copy of 0.9.0 on crates.io still asked
  for 0.44 while its sibling asked for 0.45. Those are incompatible ranges, so
  anything depending on both resolved two `aws-lc-sys` builds and linked two
  copies of the same native library; the `rarpar` release audit refuses that,
  which is how it was found. No API or behaviour change.

## 0.9.0

### Changed

- The VPCLMULQDQ CRC tier override is renamed from `WEAVER_CRC32_VPCLMUL` to
  `RARPAR_CRC32_VPCLMUL`; values and semantics are unchanged and there is no
  alias. The knob sits in the CRC kernel shared byte for byte with other
  crates in the workspace, which make the same rename.

## 0.8.0

Two ways for a host that has already read the payload to stop paying for this
crate to read it again: a verification pass can be handed across the boundary
into a repair, and a verification can be told which slices are already proven
and read only the rest.

**Semver: a compatibility break, and takes 0.8.x rather than 0.7.2.**
`VerifyOptions` gains a field *and* becomes `#[non_exhaustive]`, so external
struct literals stop compiling — the same one-time move `ScanDiagnostics`,
`CarryDiagnostics` and `CarryRetryReason` made in 0.7.0. Under Cargo's pre-1.0
rules a `0.7.2` would have been picked up automatically by anyone requiring
`0.7` and would have failed their build with no version signal that anything
moved. Build the options with `..Default::default()` and future additions
arrive as minor versions.

### Breaking changes

- `VerifyOptions` is now `#[non_exhaustive]` and adds `proven_slices`. Callers
  using struct literals must switch to
  `let mut options = VerifyOptions::default();` and assign the fields they
  want. Nothing else about the type changed, and a default-constructed
  `VerifyOptions` behaves exactly as before.

### Added

- `ScanCarry::from_verification`, which builds a repairer scan carry out of a
  verification the host ran itself: a `Par2FileSet`, a `VerificationResult`,
  and the per-file `FileStatFingerprint`s the host captured when it read the
  files. A host that verifies a set and then decides to repair no longer
  watches `Par2Repairer` scan and hash the bytes it just read — the payload is
  read once. Refusals are reported as the new `ExternalCarryError` rather than
  absorbed: an attestation this crate cannot make sense of must never reach a
  repair.
- `FileStatFingerprint::capture_path`, the public capture a host uses to build
  those fingerprints. It is the same function every stat gate in this crate
  calls, so a host-captured fingerprint and the gate that re-checks it cannot
  come to disagree about what "the same file" means.
- `VerifyOptions::proven_slices`: a per-file mask of slices the caller has
  already proven. Verification then reads only the unproven slices, seeking
  over the ranges the proven ones cover, and returns a result shaped exactly
  as a full read would have — per-slice accounting exact, statuses derived
  from evidence and read together, totals correct. A 4096-slice file with 1%
  unproven costs roughly 1% of the read.
- `CarryDiagnostics`, `CarryRetryReason` and `ExternalCarryError` are now
  re-exported from the crate root alongside `ScanCarry`.

### Trust contract

Both features are caller-attested, and they are not attested the same way.

- **`ScanCarry::from_verification`.** The caller attests that it read the bytes
  it claims and fingerprinted each file at the moment of that read. A false
  attestation cannot corrupt output: the carried analysis is installed only if
  every path still matches its fingerprint, a mutating repair re-stats every
  source it will read immediately before touching anything, and a repair that
  consumes a carry — from any origin — reads every source slice through the
  validated path, checking it against its IFSC checksum on the way into
  staging and into the Reed-Solomon input stream. A wrong attestation
  therefore degrades to a rescan, or to a caught checksum mismatch that
  retries from a fresh scan before installing anything. The cost of being
  wrong is the scan the carry was meant to save.
- **`VerifyOptions::proven_slices`.** A wrong attestation *does* produce a
  false `Complete` for the slices it covers: verification reads nothing that
  could contradict it. That is the same trust class as the crate's existing
  file-level evidence paths. Attest only slices whose bytes were checksummed
  against this set's own per-slice checksums, on a file that is no longer
  being written.

### Runtime behaviour

- A carry built from a host verification describes canonical placement only.
  It cannot express a file found under another name, a copy in an extra search
  path, or a block relocated within a file — the scanner exists to find those.
  Those slices are not lost, only unclaimed: repair reconstructs them from
  parity, which costs Reed-Solomon work and produces the same bytes. A
  `FileStatus::Renamed` entry is refused outright rather than silently
  downgraded.
- `ScanCarry` now records the recovery set ID and slice size it was laid out
  from, and a carry from another set is refused before its files and blocks
  are installed. File IDs nearly settled this already; the slice size is what
  turns a local slice index into a byte offset, and nothing else was checking
  it.
- `ScanDiagnostics` reports an externally-built carry honestly:
  `bytes_scanned` is zero because this crate read nothing, and the bytes
  behind the carried verdicts appear under `slices_settled_by_evidence` /
  `bytes_skipped_by_evidence`, the counters that already exist to disclose an
  analysis reached without reading its sources.
- Per-slice evidence applies only where a per-slice verdict can mean
  something: the file must exist, its on-disk length must equal the
  description's, it must carry a complete IFSC set, and it must be non-empty.
  Evidence about a missing file does not resurrect it; evidence about a file
  whose length no longer matches is discarded rather than believed, because
  the offsets those verdicts were about are not the offsets in the file now on
  disk; a mask of the wrong length is dropped whole. An empty or all-`false`
  map leaves verification byte-for-byte what it was.
- Once any slice is skipped the whole-file MD5 arm cannot run, so completeness
  comes from slice proof plus a matching length — the shape fast verify has
  reported since 0.5.0. Evidence composes with fast verify by subsuming it for
  the files it covers: both prove from the same IFSC entries, and evidence
  reads strictly less.
- An evidenced read batches its MD5s by lane rather than by adjacency, so a
  mask whose unproven slices are scattered costs the same per slice as one
  whose unproven slices are contiguous. Batching by adjacency would have
  handed the eight-lane kernel one slice per call on an alternating mask,
  which measured *slower* than reading the whole file — an option that is a
  pessimisation on the masks real hosts produce is worse than no option. The
  new `verify_slice_evidence` bench group pins this: on a 4096-slice, 128 MiB
  file (Apple M5 Max), a full strict verify is 154 ms, 50% unproven is 69 ms,
  1% unproven is 1.40 ms, and a fully proven file is 5.0 µs.
- The `rarpar` CLI sets neither: its verify and repair paths are unchanged.

## 0.7.1

A host that has already vouched for most of a damaged file no longer has to
watch the analysis read it again. The new opt-in
`Par2RepairSessionOptions::trust_seeded_evidence_for_scan` lets the ordered
canonical scan seek past the byte ranges of slices seeded evidence has already
located, so a damaged candidate's scan reads only the ranges no verdict
accounts for.

**Semver: additive, 0.7.x-minor material.** Every new item lands under an
existing `#[non_exhaustive]` umbrella — the option on
`Par2RepairSessionOptions` and the two counters on `ScanDiagnostics`, both of
which have been `#[non_exhaustive]` since 0.7.0. No public signature changed,
no variant was added, and `Par2RepairerOptions` — the one options type callers
can still build exhaustively — is untouched. Nothing here needs a major bump.

### Added

- `Par2RepairSessionOptions::trust_seeded_evidence_for_scan`, default `false`.
  With it off, behaviour, reads, verdicts and diagnostics are exactly what they
  were: no fingerprint is captured, no plan is built, and no scan path changes.
  The `rarpar` CLI does not set it.
- `ScanDiagnostics::slices_settled_by_evidence` and
  `ScanDiagnostics::bytes_skipped_by_evidence`. Both stay zero without the
  opt-in. A non-zero value is the disclosure that an outcome was reached
  without reading its sources in full; `bytes_scanned` now excludes what was
  skipped, so the two sum to the candidate's length.

### Runtime behaviour with the option on

- A slice is settled only when seeded evidence named it for exactly the path
  being scanned, the block is a full slice, and the scan state already holds a
  location for it at that path and offset. A skip therefore cannot drop a
  block: the block it declines to look for is already placed.
- Every path-keyed slice verdict records the stat fingerprint its path carried
  when it was admitted — length, mtime, and on Unix device and inode. The file
  is re-stat'd immediately before its scan, and any verdict whose fingerprint
  no longer matches is refused: that candidate is read in full, with no error
  and no partial trust.
- The skip is scoped to the ordered canonical scan, which is the path a damaged
  source file takes. Extra candidates, the generic rolling scanner and the
  whole-file hash probe are untouched. A file with honoured skips takes the
  serial ordered scanner rather than the parallel one, for the same reason
  skip-data sampling already does: the parallel scan's first phase reads every
  aligned window up front.
- Repair is unaffected. This governs analysis reads only; repair inputs still
  go through their existing validated read paths.
- What the option buys is what it costs: a verdict that is wrong about bytes
  that never moved is believed, because nothing re-reads to catch it. Seed
  verdicts against a settled file — verdicts fed while a file is still being
  written carry fingerprints that no longer match by scan time, and are
  refused.

## 0.7.0

A carried analysis that reaches a repair no longer throws itself away. Before
this change, every damaged set whose analysis ran with a `ScanCarry` read and
hashed the whole source set twice — once to analyse, once again from scratch
before mutating. Repair now consumes the carried analysis when it can prove
the inputs are still the files the scan read.

### Breaking changes

- `CarryDiagnostics` adds `carry_consumed_for_repair`, and `ScanDiagnostics`
  adds `carried`. Because both public structs can be constructed
  exhaustively, callers using struct literals must add these fields or use
  `..Default::default()`.
- `CarryRetryReason` adds `RepairInputChanged` and
  `RepairInputNotFingerprinted`. Exhaustive matches on it need new arms.
- `ScanDiagnostics`, `CarryDiagnostics` and `CarryRetryReason` are now
  `#[non_exhaustive]`. This is the last release in which adding a counter, a
  flag or a retry reason to them is a breaking change: construct the structs
  with `..Default::default()` and match the enum with a wildcard arm, and
  future additions arrive as minor versions.

### Runtime behavior

- A carried pass that reaches a mutating repair re-stats every source the
  repair would read and compares it against the fingerprint the carried scan
  captured — length, mtime, and on Unix device and inode. All matching lets
  the repair proceed on the carried analysis with no second scan; anything
  else retries the pass from a fresh scan and records why.
- A repair that consumes a carry takes the validated read path: each source
  slice is checked against its IFSC checksum on the way into staging and into
  the Reed-Solomon input stream, and each source path is re-stat'd as it is
  read. A source that changed in a way `stat` cannot see is caught there,
  before anything is installed, and also retries from a fresh scan.
- Carried results that do not mutate — a clean verify, an insufficient or
  resource-limited verdict, any verify-only pass — are still re-established
  from a fresh scan before they are reported, unchanged from 0.6.0.
- `Par2RepairOutcome::scan` now says whether its counters describe this pass
  or the pass that produced the carry.


## 0.6.0

This release defers short-block relocation until candidate scans have merged,
so a block already found by another candidate is not searched for repeatedly.
The result preserves the exhaustive relocation search for candidates with
unexplained bytes while avoiding quadratic re-reads in obfuscated sets.

### Breaking changes

- `ScanDiagnostics` adds relocation-search counters: candidates scanned and
  skipped, rolling windows stepped, bytes re-read, and blocks placed. Because
  the public struct can be constructed exhaustively, callers using struct
  literals must add these fields or use `..Default::default()`.

### Runtime behavior

- Repair scans now merge candidate results before relocating remaining short
  blocks. Diagnostics make the deferred search's work visible and cancellation
  remains checked before each candidate is re-read.


## 0.5.0

A rebuilt creation encode pipeline, a faster strict-verify path for damaged
files, and bounded packet-inventory loading. The bounding work changed two
existing public items, so this is a compatibility break from 0.4.1 and takes
the 0.5.x range rather than a 0.4.x patch — under Cargo's pre-1.0 rules a
`0.4.2` would have been picked up automatically by anyone requiring `0.4`,
and would have failed their build with no version signal that anything moved.

### Breaking changes

- `packet::scan_packets` returns `Result<Vec<(Packet, u64)>>` instead of
  `Vec<(Packet, u64)>`. It now charges against a `PacketScanBudget` on default
  limits, and a stream that exceeds one surfaces `ResourceLimitExceeded`
  instead of being silently truncated or inflating unbounded. Callers that
  discarded the old return value need no change; callers that used it need a
  `?` or an explicit match.
- `Par2RepairerOptions` gains a `packet_scan_limits: PacketScanLimits` field.
  The struct is exhaustively constructible through public API, so existing
  struct literals must add the field — `..Default::default()` in the literal
  keeps future additions from breaking again.

### Performance

- The strict verify pipeline no longer streams a damaged file's whole-file MD5
  to completion before finding out it was doomed. One pass reads slice-aligned
  chunks, feeds the 16 KiB and whole-file MD5 chains, and CRC32s each slice out
  of the same buffer; the first slice CRC32 that disagrees with its IFSC entry
  ends the pass, because a file whose content provably differs has no reachable
  verdict other than the damaged branch — believing otherwise would require an
  MD5 second-preimage, the same assumption a passing full hash already rests
  on. The per-slice validity vector then comes from the slice scanner, which
  may take the span-parallel path. Verdicts are bit-identical in every case:
  `Complete` still requires the full length and whole-file MD5, and a clean
  slice scan under a failed full hash still reports `Damaged(0)`.
- An intact file pays only the CRC32 arithmetic, which rides on bytes already
  in cache for the MD5 chain and goes through the folded SIMD CRC tier:
  measured at +0.49% on an in-memory stream (941 → 937 MB/s), the worst case,
  since real verification has I/O for it to hide behind. The measurement is a
  permanent `--ignored` test (`perf_intact_ride_along_overhead`), so the claim
  can be re-checked on any host.

### Public API

- `Par2CreatePlan::skipped_empty`: the inputs a plan excluded because they are
  zero-length, in input order, as the caller spelled them. A PAR2 set cannot
  describe an empty file — the format protects slices and an empty file has
  none — so such inputs get no packets and are invisible to verify and repair.
  The exclusion itself is long-standing and matches the reference tool
  ("Skipping 0 byte file"); what is new is that the plan now names the excluded
  files instead of dropping them silently, so a caller can no longer read the
  set as protection it does not provide. Produced sets are byte-identical to
  before.

### Runtime Behavior

- Packet-inventory loading is bounded: [`PacketScanBudget`]/`PacketScanLimits`
  meter packets examined, packets retained, and retained metadata bytes across
  every input file of one load, with checked arithmetic and cancellation polled
  on every charge. Nothing in the container format bounds the physical packet
  stream, so a small input could previously inflate into tens of megabytes of
  retained parse metadata. Exceeding a limit is `ResourceLimitExceeded`, never
  a truncated set. The bounded entry points (`scan_packets_bounded` and
  friends) are additive; the pre-existing entry points run on default limits,
  and the two whose shape that changed are listed under Breaking changes
  above.
- The ordered canonical repair scanner admits its working set against the
  configured memory limit before allocating: worker count, Phase-A staging
  windows, and per-worker match scratch are derived from the remaining budget,
  and slice sizes whose ordered working set cannot fit route to the generic
  mmap scanner instead of allocating past the limit.

- Creation now encodes stripe-major behind a producer-fed ring: bands of
  recovery rows run as scoped OS threads dispatched once per stripe, and every
  input batch is staged once and streamed to all bands, instead of a fresh
  dispatch per batch. Whole-file source hashing is fused into the same feed —
  the raw batch rides the ring beside its staged form, and the band that owns
  a batch hashes it under an ordered turn before releasing the slot — so the
  pass never runs more busy threads than the host admits. The serial MD5 head
  this folds away was 9–14% of create CPU on 4-vCPU x86 hosts, and the
  dedicated-hasher shape it replaces gave 9% of create wall back to the
  scheduler on those same hosts. `WEAVER_PAR2_CREATE_AREAS` pins the ring
  depth for A/B.

- Creation's staging areas de-alias the L1D: kernel-family lanes and output
  rows sit 1 KiB off a 4 KiB period instead of at power-of-two strides, so one
  pass's streams stop competing for a single cache set. Neoverse N1 went from
  35 L1D refills per thousand instructions to 3 on the eight-volume create
  corpus case. The aarch64 CLMUL create family also grew its input batch from
  twelve sources to sixteen — a whole number of kernel passes per batch;
  `WEAVER_PAR2_CREATE_GROUPING` pins the batch width.

- Creation's staging area is now **block-interleaved** for the aarch64 CLMUL
  family: the sixteen sources the wide kernel pass folds into a destination
  share one contiguous stream, thirty-two bytes each in turn, instead of
  sitting in separate slices the pass reads at a common offset. Lane-major, a
  pass puts every source line plus a destination line into one L1D set per
  block, which no stride residue can make fit a 2-way set — the lane/row skew
  above moved Cortex-A72's 2-way L1D only from 29 refills per thousand
  instructions to 26. Interleaved, the pass is one sequential stream plus its
  destination: two streams, which any associativity holds. The x86 folded
  family has always laid its staging out this way and never had the problem;
  the x86 kernels, the packed XOR-JIT family and the word-wise reference path
  keep lane-major, which is the right shape for each of their kernels. On the
  bench fleet this pipeline takes create from 0.54× the reference tool to
  1.22× on Cortex-A72 and from 0.77× to 1.10× on Neoverse V2, byte-identical
  sets throughout. `WEAVER_PAR2_CREATE_INTERLEAVE=N` pins the interleave
  width (`1` = the lane-major layout) so layouts can be compared without a
  rebuild.

- Create's automatic kernel ladder now prefers the folded shuffle family over
  the packed XOR-JIT tier when both are available: on create's access shape
  the JIT tier measured 1.3–4.4× slower than shuffle2x-256 at 64/16/8 KiB
  slices on Zen 2. Repair's XOR-JIT codebook and selection are untouched.

## 0.4.1

This is a patch release from 0.4.0. Additive only: no existing item changed
shape or meaning, so it stays inside the 0.4.x compatibility range.

### Public API

- `SliceEvidence::from_in_stream_crc32`: mint a slice verdict a caller derived
  itself, in stream, from the slice's PAR2 CRC32. This is for a caller that
  already hashes every payload byte for its own reasons and can cut that hash
  on the recovery set's block grid — it hands over the conclusion rather than
  the bytes, so nothing is read, buffered or hashed twice.
- `InStreamCrc32Proof` / `InStreamCrc32ProofError`: the attestation such a
  verdict carries. Like `ContiguousAssemblyProof`, it verifies nothing itself;
  it records that the caller asserted the slice's full extent was covered, over
  bytes the repair source will serve, with an independent second-grid CRC32 over
  the same span — and refuses to exist otherwise.
- `SliceEvidence::in_stream_proof` and `SliceEvidence::may_seed_repair_input`:
  read the attestation, and ask whether a repair session may act on a verdict.
- `ProgressPhase` and `ProgressUpdate::phase`: which pass within a stage an
  update came from. `ProgressStage::Creating` covers two passes that count
  different things — the source scan counts files, the recovery encode counts
  stripes — and their totals coincide whenever a set has as many files as the
  encoder has stripes, which left consumers unable to tell the passes apart.
  Every existing field keeps its meaning and every existing emitter keeps its
  stage; consumers that reset per-pass state should key on `phase` rather than
  on a change in `total`. (A consumer that constructs `ProgressUpdate` by
  literal — a test double, say — must add the field; the default is
  `ProgressPhase::Whole`.)
- `md5_simd::max_lanes`: how many independent messages the active multi-buffer
  MD5 kernel hashes per pass on this host. Callers sizing their own batches
  should use it rather than assuming a width.
- `md5_simd::md5_multi_into`: `md5_multi` writing into a caller-owned slice,
  for loops that would otherwise allocate a `Vec` per batch. `md5_multi` itself
  is unchanged in signature and meaning, but no longer caps its input at four
  messages — it now accepts any number and chunks internally.

### Runtime Behavior

- A repair session now admits an attested in-stream CRC32 verdict where it
  previously admitted only `Crc32AndMd5`. A **bare** CRC32 comparison with no
  attestation — what `VerificationSession::verify_from_slice_crcs` produces — is
  refused exactly as before; the refusal reason now says "unattested".
- Repair and settle-time behaviour are unchanged. Repair still re-derives both
  the IFSC CRC32 and MD5 over every byte it consumes, so a mistaken attestation
  fails the repair loudly rather than installing wrong bytes, and an attested
  verdict never promotes a file to a whole-file match.
- Transaction-owned files are identified by a retained open handle on every
  platform that has one, rather than by a set of numbers read back off the path.
  On Unix that replaces `(device, inode, birth)`, a triple forgeable on
  inode-recycling filesystems: overlayfs hands a freed inode straight back
  (measured 9/9 deterministic), and file times come off a coarse clock, so a
  delete+recreate inside one tick could make a foreign file read as ours. On
  Windows it replaces nothing — the non-Unix arm held no handle, dropped the one
  it was handed, and answered "yes, still ours" unconditionally, so *any* foreign
  file at an owned path satisfied the pin. Either way the transaction could
  quarantine or overwrite someone else's data. While the pin lives the record
  cannot be recycled, so no other file can carry our identity, and the handle
  follows the file through the quarantine rename.
- `FileIdentity::Windows` carries the file's creation time alongside
  `(volume, index)`, the counterpart of `birth` on the Unix and wasi arms, taken
  from the `GetFileInformationByHandle` call that already reports the index. It
  hardens the sites that have no pin to consult; it is not a substitute for one.
  NTFS **file tunneling** replays a removed file's creation time onto a file
  recreated with the same name in the same directory — measured 10/10
  same-directory rounds against 0/10 cross-directory — and every comparison site
  in the creation transaction is same-name and same-directory. The filesystem
  forges this timestamp deliberately and reliably, exactly where the check
  matters, which is the Windows counterpart of the coarse-clock birth-time
  replay that rules out a timestamp-only fix on Linux.
- The forgery NTFS does *not* offer is the Unix one: its 64-bit file index pairs
  the MFT record number with a sequence number the volume bumps on every reuse,
  so a delete-and-recreate produced a different index in 0 of 20 measured rounds
  even unpinned. Windows was never one plausible-looking number away from safety;
  it was missing the comparison. The retained handle is what makes the answer
  authoritative on both platforms.
- No behaviour change on wasi or any other target without a handle to hold. The
  wasi arm still pins nothing and still says so explicitly.

### Performance

- Multi-buffer MD5 now backs slice hashing on **both** the creation and the
  verify/repair sides. One MD5 stream is a serial dependency chain that no SIMD
  can widen, so the kernel instead holds one independent message per 32-bit
  lane and advances all of them with a single vector round. Lane width follows
  the ISA only — 8 on AVX2, 4 on NEON/SSE2/wasm-simd128, 1 scalar — with no
  per-microarchitecture tuning and no `target-cpu` flags.
  - Creation's source scan hashes a batch of consecutive slices per pass
    instead of one slice at a time. The whole-file and first-16 KiB digests
    stay single serial streams over the same bytes: they are different
    messages and cannot be laned within a file, and laning them *across* files
    would have to displace the existing per-file rayon parallelism, so it is
    deliberately not done.
  - The verifier and the repair scanner already batched four slices per pass;
    they now take the kernel's full width, so an AVX2 host hashes eight.
  - The kernel no longer materializes a zero-padded copy of each message. Block
    pointers resolve straight into the caller's buffer, with at most 192 bytes
    of per-lane scratch for the straddling and final blocks, so a long PAR2 tail
    pad costs no allocation and no payload copy.
  - Messages of differing lengths may now share one batch; lanes retire
    independently at their own final block.
- Digests are unchanged. PAR2 output is byte-identical to the previous release
  on every lane width, and the scalar, NEON, SSE2, AVX2 and wasm-simd128 kernels
  are cross-checked against each other and against the `md-5` reference.
- Slice CRC32 gains a 256-bit VPCLMULQDQ folding kernel on the one x86-64 class
  `crc-fast` leaves on a slower tier than its instruction set allows: a CPU with
  VPCLMULQDQ but without AVX-512VL (Intel client parts from Alder Lake through
  Arrow Lake) currently falls all the way to a 128-bit SSE fold. On that class
  the CRC itself runs 1.48x faster and costs 32% less CPU for the same bytes.
  - Everywhere else the dispatch stands aside, by design: with AVX-512VL
    present `crc-fast`'s wider ZMM fold is the faster kernel, and on aarch64
    and wasm it is already on the best kernel it has. The cost when standing
    aside is one predictable branch per update, on a call that processes
    kilobytes; on targets with no tier the branch constant-folds away.
  - Honestly bounded: PAR2 never computes a CRC alone. Every hot CRC is paired
    with MD5 over the same bytes, and MD5 is roughly 25x the cost, so a slice
    pass sees 0.9% less CPU and a full verify or create sees no change that
    rises above run-to-run noise. The win is real but it is a CPU-efficiency
    win at the slice-hash level, not a throughput change to any workflow.
  - `WEAVER_CRC32_VPCLMUL` overrides the tier gate: `0` pins `crc-fast` (so the
    two can be A/B'd on one binary without a rebuild), `1` engages wherever the
    instructions exist. It widens *policy* only — the ISA probe is never
    bypassed, so forcing it on a CPU without VPCLMULQDQ is refused rather than
    executing an undefined opcode.
  - CRC32 values are unchanged. The kernel is pinned against `crc-fast` by an
    exhaustive differential suite (every length 0..=192 at every alignment mod
    64, seven initial values across nineteen length classes, and 64 randomized
    streaming-split trials), and the seam is checked at every prefix of update
    sequences that cross the tier threshold in both directions.
- PAR2 creation got a round of structural work, and the sum crossed a line:
  create now beats `par2cmdline-turbo` outright on Zen 4 (1.13×) and Haswell
  (1.05×) in the current benchmark round (>1 = this crate is faster), while
  still flushing and re-validating every written recovery volume before
  commit, which the reference tool does not do.
  - The source scan no longer hashes every file twice: the plan rebuild
    reuses the scan's digests instead of re-reading the sources.
  - The recovery feed is chunk-tiled with per-kernel tile constants,
    default-on. `WEAVER_PAR2_CREATE_STRIPE_MIB` additionally caps the stripe
    working set; it ships default-off as a documented hatch because its win
    is microarchitecture-dependent.
  - GF(2¹⁶) kernel selection for create follows the reference tool's ladder
    arm for arm (see the `reedsolomon-rs` changelog for the ladder and the
    new 512-bit shuffle kernel). `WEAVER_PAR2_CREATE_KERNEL` overrides the
    arm for single-binary A/Bs; the capability probe is never bypassed.
  - The XOR-JIT arm builds its packed code once per input batch and reuses it
    across every stripe. The per-row rebuild it replaces — codegen, mapping,
    and both W^X transitions per output row per stripe — measured at 60% of
    create wall time on AVX-512-without-GFNI silicon. Admission reserves the
    whole store up front, so a cache miss can never allocate past what the
    plan admitted.

## 0.4.0

This release leaves the 0.3.x compatibility range because `Par2Error` gained
variants; everything else is additive.

### Migration

- `Par2Error` gained creation-related variants (`InvalidCreationOptions`,
  `UnsafeCreationSource`, `CreationSourceChanged`, `CreationOutputExists`,
  `UnsafeCreationOutput`, and related), and existing variant positions moved.
  Exhaustive `match` arms over `Par2Error` need updating; matching with a
  catch-all arm is unaffected.
- `ProgressUpdate` values from phases that hash concurrently (creation's
  source scan) are delivered from multiple threads: individually accurate but
  unordered. Consumers should latch maxima rather than assume each update
  supersedes the previous one; the struct documentation describes this.

### Public API

- PAR2 creation: `Par2Creator`, `Par2CreatorOptions`, `Par2CreatePlan`,
  `Par2CreateOutcome`, `Par2MemoryPlan`, `BlockSizing`, `RecoveryAmount`,
  `RecoveryVolumePlan`, `VolumeScheme`, `CreationBackend`, `CreationSource`,
  and `ForwardKernel`. Creation plans deterministically, validates every
  written volume against expected hashes, and commits atomically.
- `CacheEvictionDeferral`: an RAII scope that defers the crate's page-cache
  eviction (`POSIX_FADV_DONTNEED`) until the outermost scope drops, so
  multi-pass flows (verify, then repair, then re-verify) are served from page
  cache instead of re-reading payloads from physical storage.
  `execute_repair_with_options` holds one for the repair duration; callers
  orchestrating their own multi-pass flows should hold one across the whole
  span.

### Runtime Behavior

- Creation encodes recovery data across all cores (banded accumulation with
  a staging pipeline), hashes source files in parallel, and validates written
  volumes in parallel. Output is byte-identical at every thread count;
  `WEAVER_PAR2_CREATE_THREADS=1` pins the sequential path.
- Repair no longer re-reads verified payloads from disk between its passes
  (the eviction deferral above); on network block storage this removed a
  fixed multi-second cost per repair.
- `Par2MemoryPlan` values now account for concurrent workers, so reported
  peaks are host-parallelism-dependent.

## 0.3.0

This is a minor release from 0.2.4 and contains source-compatible additions as
well as the migration items below.

### Migration

- `BlockLocation::path: PathBuf` is now
  `BlockLocation::source: SourceLocation`. Use `location.path()` when only a
  filesystem path is useful, `location.file_id()` for access-backed sources,
  or match `SourceLocation::{Path, Access}` when both must be handled.
- `Par2RepairSessionOptions` and `Par2RepairSessionDiagnostics` are now
  `#[non_exhaustive]`. Construct options with `new`, `with_source_access`,
  `from_set`, or `Default`, then assign public fields. Do not construct or
  destructure these types exhaustively outside the crate.
- `execute_repair_with_solver` accepts caller-provided solvers only on
  `wasm32`. Native callers must use `execute_repair_with_options` or the
  higher-level repairer/session APIs, which use the streamed CPU controller.

### Public API

- Added access-backed repair sessions for sources that are addressed by
  `FileId` rather than filesystem path. New APIs include
  `with_source_access`, `from_set`, `add_slice_evidence_for_file`,
  `invalidate_file`, `invalidate_access_sources`, `source_generation`, and
  `set_source_access`.
- Added `FileAccess::open_range_reader` with a default implementation returning
  `None`. Existing `FileAccess` implementations continue to compile; they may
  override it to reuse one seekable reader across many repair ranges.
- Added access-source counters to retained-session diagnostics.

### Runtime Behavior

- Native CPU repair now uses the bounded streaming repair controller for all
  repair sizes, with explicit cancellation, backpressure, staging, and memory
  accounting.
- Repair output is staged until compute and content verification succeed.
- The declared minimum supported Rust version is 1.97.1.
