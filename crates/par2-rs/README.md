# par2-rs

[![crates.io](https://img.shields.io/crates/v/par2-rs.svg)](https://crates.io/crates/par2-rs)
[![docs.rs](https://docs.rs/par2-rs/badge.svg)](https://docs.rs/par2-rs)

Verify and repair files with PAR2 recovery sets, in Rust, with no C bindings
and no `par2` program needed.

```toml
[dependencies]
par2-rs = "0.15"
```

Verification uses complete per-slice CRC32 and MD5 checksums by default. Set `VerifyOptions::fast_verify` to false for full verification: whole-file MD5 on the standard path, the index's full-file and 16 KiB digests with `Blake3Verifier`.

## Usage

The Cargo feature `blake3` is on by default; a dependency declared with
`default-features = false` gets it only by naming it. It enables the
`Par2Creator::create_blake3` API; `Par2Creator::blake3_index_supported` says
whether a plan is within what the index covers: an index packet of at most
8 MiB and at most one million packets across the outputs, with any file
names, file count and slice size standard creation accepts.
`blake3_index_packet_len(files, source_slices, recovery_rows)` gives the
packet's length from those counts, or `None` past the 8 MiB bound; creation
appends one copy to every output, so each grows by that many bytes. `Blake3IndexStream` builds the
same packet for a one-file set whose bytes arrive once, in order. `create_blake3` returns the ordinary
creation outcome and a `Blake3Pin`. Use `Blake3Verifier::open_unpinned` to check files
against the embedded digests, or `Blake3Verifier::open` to also check the
extension against a pin obtained through a trusted channel. A standard PAR2
reader can still verify and repair the set using the standard checksums.
Creation writes the same extension packet to the index file and every recovery
volume. Opening uses any intact copy and skips damaged or foreign packets,
unreadable parity files and recovery rows whose header disagrees with the
index; with a pin, copies that do not match it are skipped. It fails only
when no usable copy remains, two valid copies differ, or the set's standard
packets cannot be authenticated against it. `Par2FileSetScanner::saw_packet_type`
reports whether a standard scan met a given packet type, such as
`Blake3Verifier::PACKET_TYPE`, without an extra pass.

### The pin

The pin (`Blake3Pin`) is the BLAKE3 hash of the complete index packet, header
included. Every creation surface returns it: `Par2Creator::create_blake3`,
`Par2StreamCreator::finish` (`StreamCreateOutcome::blake3_pin`) and
`Blake3IndexStream::finish`. On the read side `Blake3Index::pin` and
`Blake3Verifier::pin` give the pin of the accepted copy, so an unpinned open
reports the value a later pinned open would check. `to_hex` and `Display`
write it as 64 lower-case hexadecimal digits, and `FromStr` reads that form
back.

A pin checked against the same files it came with adds nothing; it is meant to
travel separately. A publisher that writes a listing of the set's files, such
as an NZB, can carry it there, for example as
`<meta type="par2-blake3-pin">` with the hex digits as its text, and a reader passes
it to `Blake3Verifier::open` or `Blake3IndexBuilder::pinned`.
BLAKE3 verifies source slices and identifies damage. A missing, symlinked or
non-regular source is reported missing; a source longer than described is
verified over its described length and reported damaged. A whole slice that
fails its BLAKE3 digest is checked against the set's IFSC MD5 and CRC32; when
those accept it, verification returns `Par2Error::Blake3IndexDisagreement`
instead of a verdict, and the caller verifies without the index. Checking
stops once four failed slices fail the standard checksums too, so a heavily
damaged set pays for at most four standard slice hashes. With
`VerifyOptions::fast_verify` false, BLAKE3 verification is a full verify: it
also checks each file's full-file digest against the slice digests and, when a
file's first 16 KiB match their slice digests, those bytes against the 16 KiB
digest, still without MD5. A mismatch returns
`Par2Error::Blake3IndexInconsistent`, and the caller verifies without the index.
`visit_verified_row_exponents(usize::MAX, ..)` checks every recovery block
against its BLAKE3 digest, at any slice size; `uncovered_recovery_exponents` lists recovery packets in the
parity files that the index has no digest for, which only their packet MD5 can
check. `scan_placement` and
`verify_placement` find renamed sources by their BLAKE3 digests. Before
reconstruction, `select_repair_rows` verifies only the rows a repair needs and
returns a `VerifiedRecovery` whose `access` wrapper reads them from the parity
files in place; `prepare_repair` instead copies them into memory.
`VerifiedRecovery::plan_repair` plans the repair from those rows and, when
the selected rows give a singular matrix, verifies further rows one at a time
until a plan succeeds. After
truncating any source longer than described, `verify_repaired_file` checks a
repaired file by reading only the slices the repair rewrote, given the file's
entry from the verification that planned the repair; `verify_rebuilt_file`
checks the same file without reading it after a repair run with
`RebuiltCheckMode::Blake3`,
from the slice digests the repair already checked in memory, and its length on
disk; `verify_file` reads a whole file and checks it against its full-file
digest. Its second digest covers
the first 16 KiB (or the entire file when shorter). Embedded digests are
trusted to the same extent as the PAR2 files themselves.

The extension is the BLAKE3 index, the `b3sumIDXv01` packet. When the slice
size is a power of two of at least 1 KiB, each slice digest is the slice's
chaining value in its file's BLAKE3 tree (the file's BLAKE3 hash when the file
is a single slice), and the full-file digest is the file's standard BLAKE3
hash, merged from the slice digests, so creation hashes each source byte once.
For other slice sizes each slice digest is the slice's own BLAKE3 hash and the
full-file digest is a BLAKE3 hash, keyed by the context string
`PAR2 BLAKE3 v1 slice list`, of the file's slice digests in order.
`Blake3Verifier::slice_matches` checks one slice's bytes against its digest.

File names are resolved under the directory as standard verification
resolves them, through `translate_par2_name_to_local_path`, so a name with
subfolders is read there and a name that would leave the directory is read
at its translated name inside it. On Windows a name the running version
would open as a device or as another file is translated too: `NUL` to
`%4EUL`, and `notes.` to `notes%2E`. A device name with an extension, such
as `aux.txt`, is translated only where Windows reads it as the device,
before Windows 11. The final component of a source that is a
symlink is reported missing. No path of the index holds a whole slice:
sources, rereads for the IFSC cross-check and recovery rows of more than
16 MiB are hashed in pieces of one worker's share of the verification
budget. `visit_verified_rows` and `prepare_repair` hand rows over whole and
refuse rows past 128 MiB; `visit_verified_row_exponents` hands over only the
exponents and takes rows of any size.

`Blake3Index::positional_check` checks one file's slices from bytes that
arrive in any order and at any boundaries, such as articles decoded on
several threads. `Par2FileSet::blake3_index()` gives a loaded set's index,
or `None` once the set's fields no longer match what it authenticated:

```rust,ignore
let index = set.blake3_index().unwrap(); // else use the standard checksums
let mut check = index.positional_check(&file_id, 64 << 20).unwrap();
let layout = check.layout(); // Copy, Send, Sync
// On any thread: all the hashing, no lock.
let fed = layout.hash(offset, &article);
// On the owner: cheap joins.
check.accept(fed);
let mut ruled = Vec::new();
check.take_ruled(&mut ruled); // (slice, matches) as each slice completes
let verdict = check.finish(); // per-slice Option<bool>, full_matches, overran
```

A slice is ruled the moment its last byte is accepted, with the verdict
`Blake3FileCheck` gives the same bytes, and the full-file verdict is merged
from the slice digests. A piece that ends inside a chunk is held until its
neighbour arrives; when what the check holds passes `memory_limit`, the open
slice holding the most is given up and stays `None`. A byte accepted twice
gives up every slice it lies in. Bytes past the file's length are reported as
`overran`. The 16 KiB prefix digest is not checked here.

Default verification uses complete IFSC tables at every slice size. Large
slices stream through bounded buffers, including on post-repair readback.
Caller-proven slices can be skipped on this path.

`RepairOptions::rebuilt_check` selects an in-memory check of every slice
`execute_repair_with_options` rebuilds, made as the bytes are written. The
default, `RebuiltCheckMode::Off`, checks nothing and adds no work, for callers
that verify the output themselves. `RebuiltCheckMode::Standard` checks each
slice's CRC32 and MD5; `RebuiltCheckMode::Blake3` takes the set's index
(`Blake3Verifier::index`) and checks the BLAKE3 digest alone, with no MD5 or
CRC32 computed. A slice that fails, or a write that arrives out of order or
incomplete, fails the repair with `Par2Error::RebuiltSliceCheckFailed`, naming
the file, the slice and the `RebuiltSliceCheck`. After a
`RebuiltSliceCheck::Blake3` failure the caller can run the same plan again
with `RebuiltCheckMode::Standard` and verify with standard PAR2 checks: the
repair wrote only into missing slices. `Par2Repairer` and `Par2RepairSession`
always check rebuilt slices with the standard check, treat a checked slice as
proven and do not read it back; strict verification still reads the whole file for its MD5,
which cannot be derived from slice checksums. The check covers the bytes
handed to `FileAccess::write_file_range`, not what reached the disk: a write
the storage stored wrongly is no longer caught by a read-back. Durability and
any read-back of the output are the caller's concern.

```rust
use par2_rs::{DiskFileAccess, Par2FileSet, Repairability, scan_packets_from_path, verify_all};
use std::path::Path;

fn main() -> par2_rs::Result<()> {
    let packets = scan_packets_from_path(Path::new("release.par2"))?
        .into_iter()
        .map(|(packet, _offset)| packet)
        .collect();
    let set = Par2FileSet::from_packets(packets)?;

    let access = DiskFileAccess::new("/downloads/release".into(), &set);
    let result = verify_all(&set, &access);

    println!("{} recovery blocks available", result.recovery_blocks_available);
    match result.repairable {
        Repairability::NotNeeded => println!("everything verified clean"),
        Repairability::Repairable { blocks_needed, .. } => {
            println!("repairable: {blocks_needed} blocks to rebuild")
        }
        Repairability::Insufficient { blocks_needed, .. } => {
            println!("not enough recovery data: {blocks_needed} blocks short")
        }
        other => println!("{other:?}"),
    }
    Ok(())
}
```

`Par2Repairer` does the whole job: scan, verify, work out the repair, rebuild,
and verify again.

After `verify_all`, `locate_displaced_slices` searches each damaged source at
its recorded path for slices that bytes inserted or deleted earlier in the file
have shifted. `DisplacedSlices::mark_available` counts them as present, so
less recovery data is needed. `DisplacedSlices::realign` then writes a
corrected copy beside the original and renames it over the original, through
the same confined opens and renames as repair output, so a symlinked parent
directory is refused. The
original is only read, so a realignment that is interrupted at any point
leaves the file as it was.

`Par2RepairSession` is for files that are still downloading. It remembers
what it has already verified, so each new check only looks at what changed,
and repair starts from what is known. Its input can be files in a
directory, your own `FileAccess`, or a set you have already parsed; repair
always writes real files.

`verify_all` reads through the `FileAccess` trait. `DiskFileAccess` reads
files from disk; your own implementation can verify bytes that are still
arriving over the network, or that never exist as files.

`ReadStrategy` says how one file is read while the worker pool hashes it,
in verification, the read-back after repair and the repairer's scan of a
damaged file. `Positioned`, the default, has several workers read adjacent
pieces at once, which suits flash storage and the page cache. `Prefetch`
adds readahead advice in file order ahead of the reads, for rotating disks;
each advice is one system call, counted by `ReadDiagnostics::source_advice`.
`Sequential` keeps one read in flight. The crate never inspects the
storage: pass the strategy in `VerifyOptions`, `Par2RepairerOptions` or
`Par2RepairSessionOptions`. A custom `FileAccess` gets several readers per
file by returning `true` from `positioned_reads`, and gives advice through
`advise`. Ordinary and column repair read each file with one reader.
Creation takes `Par2CreatorOptions::read_strategy`: under `Sequential` the
hashing read runs before a multi-stripe encode instead of beside it.

For staged volume discovery, `par2_rs::par2_set::Par2FileSetScanner` keeps an
unfinished, budgeted scan. Call `scan_path` for the seed, inspect
`recovery_set_id` and `file_descriptions`, append other volumes, then `finish`.
This avoids reopening the seed and retains slice checksums whose descriptions
arrive in a later volume. Propagate scan errors; a failed scanner cannot finish.

## Streaming verification

These checks take bytes, not paths, for callers that read members and
volumes themselves and feed them as they arrive. None of them opens, reads,
seeks or syncs anything.

- `FileChecksumStream::new(&set, &file_id)` checks one file in a single pass.
  Feed its bytes in order with `update`, in pieces of any size. Each slice is
  judged as soon as it is complete, and `finish` judges the first 16 KiB and
  the whole file. The verdict does not say which hash judged it. With the
  `blake3` feature, a set loaded with a BLAKE3 index that authenticates is
  checked by that index, under the trust checks of `Blake3Verifier::verify`:
  an index whose full-file digest contradicts its slice digests is not
  used, a slice the index rejects is checked against its IFSC entry until
  four damaged slices are confirmed, and once the IFSC accepts a slice the
  index rejected, that slice and every later one are judged by the IFSC
  alone. Otherwise each slice's CRC32 and MD5 are checked (the last slice
  zero-padded) together with the 16 KiB and whole-file MD5. Where the native
  MD5 backend is built and the slice size is a multiple of 64 bytes, the
  slice and file MD5s run together in the paired kernel. Otherwise whole
  slices are hashed in multi-buffer lanes next to the file hash. After the
  first bad slice the whole-file hash is skipped, since the file cannot match.
  `set_pool_hashing(true)` lets BLAKE3 hashing use the Rayon pool the caller
  is in: a piece of at least `POOL_HASH_BYTES` (1 MiB) per pool thread is
  split across the pool, whole slices side by side. It changes nothing on
  MD5, since an MD5 chain cannot be split.
- `RecoveryBlockCheck::new(&set, exponent, packet_hash)` checks a recovery
  block's payload, fed in pieces of any size, so the block never has to be
  held whole. A set loaded with a BLAKE3 index checks it against the index,
  and a block the index does not cover, or whose header carries another
  packet hash than the index records, does not match. Otherwise it is
  checked against the packet hash from its header.
- `check_slices(&slices, &expected, slice_size)` checks a batch of slices
  from anywhere in the set against their IFSC checksums. MD5 runs in
  multi-buffer lanes and CRC32 comes from `crc-turbo`. A short last slice is
  zero-padded without the padding being copied.

The set's loaders (`Par2FileSet::from_paths`, `from_files`, `from_packets`
and `Par2FileSetScanner`) keep the BLAKE3 extension packet they meet and
authenticate it against the set's Main, File Description and IFSC packets,
re-encoded from their parsed fields, as `Blake3IndexBuilder` does. A set
whose index does not authenticate, or whose packets were not encoded as the
specification lays them out, carries none and is checked with the standard
checksums. The index lives in the opaque `Par2FileSet::extension` field; a
set built field by field takes `SetExtension::default()`. Loading reads,
opens and stats nothing more, and a set without the extension pays nothing.
A set with it holds about 52 bytes per slice, 64 bytes and a copy of the
description per file, and about 48 bytes per recovery block. `Par2FileSet::merge_packets` does not add an index.
`Blake3Verifier::open` and `open_unpinned` reuse the set's index when it
still describes the set (and matches the pin), instead of authenticating
the parity files again.

With the `blake3` feature, `Blake3IndexBuilder` builds a `Blake3Index`
without parity paths. Offer it every complete packet you meet: the index
authenticates the set's Main, File Description and IFSC packets by their
exact bytes, so those are needed as well as the extension. The trust model
and the copy rules are those of `Blake3Verifier::open_unpinned`, or of
`Blake3Verifier::open` with `Blake3IndexBuilder::pinned`. A copy that fails
its MD5 is reported and skipped. A copy that repeats the accepted extension
is not hashed again. A second extension copy that decodes but differs fails
the offer. The builder keeps only the parsed critical packets, a digest of
each, and the decoded index. It ignores recovery packets and copies nothing
from them.

`Blake3Index` has `file_hashes`, `file_digests` and `slice_matches`, like the
verifier, plus three more. `file_check` and `recovery_check` judge by the
index alone, with no fallback to the standard checksums; they are for a
caller that wants BLAKE3 verdicts only. Other callers use
`FileChecksumStream` and `RecoveryBlockCheck`.

- `file_check` takes a file's bytes in order and returns per-slice verdicts,
  then the 16 KiB and full-file verdicts. Each byte is hashed once, for
  either digest layout, on the calling thread unless `set_pool_hashing`
  lets it use the Rayon pool the caller is in, as above.
- `recovery_check` checks a recovery block's payload, fed in pieces of any
  size. The digest covers the set ID, the packet type, the exponent and the
  payload, so the block never has to be held whole.
- `select_repair_rows_from` authenticates the rows a repair needs through
  `FileAccess::read_recovery_range_into`, in pieces of at most 1 MiB.
  `plan_repair_from` does the same and plans the repair, authenticating one
  more row at a time while the selection is singular.

`Blake3Verifier::index` returns the same checks for a verifier opened from
paths. `select_repair_rows`, `prepare_repair`, `visit_verified_rows` and
`VerifiedRecovery` still read rows from the parity files the verifier holds.

## What it does

- Reads every PAR2 packet type, from any number of `.par2` files, as one set.
- Finds damage block by block, so one bad block does not condemn a whole
  file.
- Identifies files cheaply from their first 16 KiB, and by their full MD5
  when a set has no per-block checksums.
- Finds renamed and moved files by their content.
- Finds slices shifted inside a file by inserted or deleted bytes, and moves
  them back instead of rebuilding them.
- Skips malformed or truncated packets instead of failing the whole set.
- Repairs known damage ranges with fewer recovery blocks than damaged
  slices (column repair, below).

## Column repair

PAR2's Reed-Solomon code works on each 16-bit word position of a slice on
its own. When the caller knows which byte ranges are damaged, for example
which articles of a download failed, each word position needs only as many
recovery blocks as there are slices damaged at that position. Scattered
damage across many slices can then be repaired with the most damaged slices
at any one position, not the number of damaged slices.

```rust,no_run
use par2_rs::{DamageMap, DiskFileAccess, FileId, Par2FileSet, RepairOptions};
use par2_rs::{column_repair_need, execute_column_repair, plan_column_repair};

fn repair_known_damage(set: &Par2FileSet, file: FileId) -> Result<(), Box<dyn std::error::Error>> {
    let mut damage = DamageMap::new();
    damage.add_range(file, 1_000_000..1_716_800); // bytes known to be bad
    damage.add_slice(file, 40); // a slice that failed its checksum
    let need = column_repair_need(set, &damage)?; // layout only, no recovery data
    println!("{} recovery blocks needed", need.recovery_blocks);

    let limit = Some(1 << 30);
    let plan = plan_column_repair(set, &damage, limit)?;
    let mut files = DiskFileAccess::new("/downloads/release".into(), set);
    let options = RepairOptions { memory_limit: limit, ..Default::default() };
    execute_column_repair(&plan, set, &mut files, &options)?;
    Ok(())
}
```

- Damage is given as byte ranges, whole slices whose damage is not
  located, and missing files. Ranges are rounded out to whole 16-bit words
  and clipped to the file's length.
- Ranges may over-report damage but must not under-report it. Over-reported
  bytes are rebuilt and written back unchanged. Every rebuilt slice is
  checked against the set's MD5 and CRC32 before any byte is written; if
  unreported damage makes one fail, the repair returns
  `Par2Error::DamageNotCovered` and writes nothing.
- Source slices are read only at the columns the damaged columns depend
  on; gaps shorter than 64 KiB are read through. The damaged ranges are
  written once each, in pieces of at most 16 MiB. The work runs on the
  current rayon pool.
- The plan chooses how the syndromes are computed, before any read
  (`ColumnRepairPlan::strategy`, with each set of rows, its method and its
  estimated cost from `ColumnRepairPlan::regions`). By default every source
  is read once, in batches multiplied into every recovery row. When many
  recovery blocks serve the same columns, the multiplicative transform of
  ordinary repair can be cheaper: those columns are read from every source
  at once and transformed instead, in bands that fit the memory limit, and
  damaged slices are then read a second time to be checked. The plan prices
  each choice that fits the limit in multiplications, a transform
  multiplication at one and a half, plus a charge for each read call beyond
  the batches', and takes the cheapest. No choice may make more read calls
  than the larger of the batches' and ordinary repair's for the same damage
  and limit. Two splits are also priced: by rows (rows covering whole
  slices batched, the rest transformed from copies of the same reads) and
  by columns (every row transformed up to a column and batched after it).
  `ColumnRepairPlan::force_strategy` overrides the choice.
- Every rebuilt byte is held until it is checked, and the syndromes it is
  solved from until the solve, so the memory limit must cover about twice
  `ColumnRepairNeed::rebuilt_bytes` plus a working area of a few slices; a
  smaller limit is refused at planning. Damaged slices are kept
  from their first read for the check when they fit the limit, and read
  again when they do not. The limit also covers the plan itself and the
  buffer rebuilt slices are checked in and written from (32 slices or
  16 MiB, whichever is larger, and no more than the damaged slices). It
  does not cover the process's own memory (code, libraries,
  thread stacks, the loaded set) or the allocator's overhead: on Apple M5
  Max with 18 threads, peak resident memory was 26 to 47 MiB above the
  planned bytes, 26 MiB of it held before planning.
- Column repair is not always the cheaper repair. Nothing is written
  before every rebuilt slice passes its check, so the rebuilt bytes and
  their syndromes stay in memory throughout. Under a tight limit with many
  damaged slices, that leaves the transform less room for its bands than
  ordinary repair has, and ordinary repair of the same damage can cost less
  CPU. `ColumnRepairPlan::cost_estimate` gives both estimates under a
  memory limit, priced by the same rule as the strategies, with ordinary
  repair priced from its own band plan, and says whether ordinary repair is
  expected to cost no more; ties go to ordinary repair. It is a plan-time
  estimate, not a measurement.
  Column repair never runs ordinary repair itself; the caller chooses.

Column repair does not lift PAR2's limit of 32,768 source slices, and it
helps only when the damage locations are known: a slice with unlocated
damage costs a recovery block at every position, as in ordinary repair.
It works on any existing set, and ordinary repair is unchanged by it.

## Creation memory

Dense creation encodes each slice in stripes. By default
(`StripePolicy::CacheSized`) a stripe is sized so that its recovery rows and
staged sources fit about two thirds of the processor's last-level cache, as
the host reports it (8 MiB when it does not), and at most 8 MiB per worker
thread. This uses the least processor time and memory. The sources are read
once in file order to hash them, on a thread of its own beside the encode
(before it under `ReadStrategy::Sequential`, so one read is in flight at a
time), and once more in pieces: each stripe reads its part of every slice
with a short positioned read. Worker threads split a stripe's recovery rows between
them, except with the folded kernels on x86-64, which divide the stripe by
byte range whenever it holds at least one kernel tile per worker, so each
keeps a small part of every row in its own core's cache. On x86-64 processors
without AVX2 the default instead holds whole slices whenever every recovery
row fits the memory budget, reads the sources once, and works each input batch
in 64 KiB chunk rounds over every recovery row. When the rows do not fit, the
automatic kernel choice takes the SSSE3 folded shuffle in cache-sized stripes
instead; a processor without SSSE3, or an explicit XOR-JIT request, encodes the
longest piece of every slice the budget holds, as `StripePolicy::SinglePass`
does, with the hashing read beside it. The whole-slice plan's memory is the
recovery rows plus two staged input batches of 12 slices and the raw bytes of
one multi-buffer hashing run.

`StripePolicy::SinglePass` (`rarpar par create --single-pass`) takes the
longest stripe the memory budget allows, whole slices when they fit. The
sources are then read once, in order, in slice-sized reads, and hashed from the
same bytes; worker threads divide each stripe by byte range. Prefer it when the
sources are on storage where extra or scattered reads are slow. Its default
processing budget is 512 MiB, with up to 64 MiB of headroom to finish in one
pass, and for stripes of 1 MiB or longer it keeps two input batches in flight.
When the recovery rows exceed the budget, each slice is encoded in several
stripes.

Both policies write the same bytes. Callers can set an explicit memory limit
under either. It covers the stripe buffers and, when slices are encoded in
several stripes, the read windows of the hashing read beside the encode: those
come out of the limit first and the stripes are planned within the rest; the
windows shrink to one file at a time, then to one streaming window, only when
the rest would not hold a stripe. A limit that cannot hold a stripe beside the
smallest window is refused when the set is planned. Peak process RSS also
includes allocations outside the encoder.

## Creation outputs

`Par2Creator::create` writes each volume to a stage file beside its target,
checks it against the layout it was written from (every recovery payload
complete, the file exactly as long as its packets), and only then publishes
the set, removing the stage files if anything fails. It never reads a volume
back and never syncs: a caller that needs the set on stable storage syncs the
output files, and their directory, after `create` returns.

## Streaming creation

`Par2StreamCreator` creates a set from bytes that arrive once, in order, with
no paths: for example an archive as it is written, or a download as it lands.
It runs the single-pass encoder and hashes each slice from the bytes it
stages, so nothing is read twice and no file is opened. Its packets are the
ones `Par2Creator` writes for the same files, slice size and recovery
exponents.

```rust,no_run
use par2_rs::{PacketKind, Par2PacketSink, Par2StreamCreator, StreamCreatorOptions, StreamFile};

struct Append(Vec<u8>);
impl Par2PacketSink for Append {
    fn packet(&mut self, _: PacketKind, parts: &[&[u8]]) -> par2_rs::Result<()> {
        parts.iter().for_each(|part| self.0.extend_from_slice(part));
        Ok(())
    }
}

# fn main() -> par2_rs::Result<()> {
let data = vec![0u8; 3_000_000];
let file = StreamFile { par2_name: "data.bin".into(), length: data.len() as u64, prefix_md5: None };
let mut creator = Par2StreamCreator::new(StreamCreatorOptions::new(1 << 20, vec![file], 10))?;
creator.begin_file(0)?;
for chunk in data.chunks(64 * 1024) {
    creator.update(chunk)?;
}
creator.end_file()?;
let mut sink = Append(Vec::new());
creator.finish(&mut sink)?;
# Ok(())
# }
```

A caller must plan for two things:

- **Every file is declared up front**: its name and exact length. Files are
  then fed in the declared order, which need not be PAR2's own file order;
  beginning a file out of turn is an error.
- **A set of two or more non-empty files needs each file's 16 KiB MD5 up
  front** (`prefix_md5`: the MD5 of the first 16 KiB, or of the whole file
  when shorter). PAR2 weights each slice by its file's place in identifier
  order, and the identifier includes that digest. A set of one non-empty
  file needs none.

`fill` lets a reader write straight into the encoder's buffer, as
`std::io::Read::read` does, instead of copying through `update`. Empty files
are declared and fed like any other; the set does not describe them.

The recovery rows (`recovery_count × slice_size` bytes) stay in memory until
`finish`, which hands each packet to the sink whole: the main, file
description and slice checksum packets, the creator packet, then every
recovery packet in exponent order, then the BLAKE3 index packet when
`blake3_index` is set. The sink only appends; it never seeks or rewrites.
`new` refuses a shape whose one-pass encode does not fit the memory limit.

## MD5 backend

MD5 is the slowest single step in verifying, scanning and creating, so the
default backend is fast assembly:

- `crypto-native` (default): AWS-LC's MD5 assembly, built into this crate, on
  x86-64 and little-endian AArch64; RustCrypto's `md-5` elsewhere. On x86-64
  with AVX-512VL, single-stream MD5 runs ParPar's AVX-512VL routine instead,
  except on AMD families 19h and 1Ah (see below). No C compiler is needed.
  The speed figures below use it.
- `crypto-rust`: RustCrypto's `md-5` everywhere. About 25% slower on x86-64;
  the results are the same.

```toml
par2-rs = { version = "0.15", default-features = false, features = ["crypto-rust"] }
```

Strict single-read verification interleaves the independent file and slice
MD5 chains using ParPar's paired assembly when verification is confined
to one worker, on x86-64 and little-endian AArch64. x86 selects the AVX-512VL
two-chain routine or the scalar BMI1 rounds only after runtime detection;
CPUs with neither AVX nor BMI1 run the SSE2 two-chain routine. The baseline
x86 and ARM compressors need no optional instructions. AMD families
19h and 1Ah (Zen 4 and Zen 5) keep the BMI1 rounds, because their two-cycle
vector rotate makes the AVX-512VL routine slower there.
The 16 KiB identity hash snapshots the file chain. Slice zero padding never
enters the file hash. Unequal block offsets and single-stream hashing keep
the assembly fallback; once damage is found, remaining slices use the
existing SIMD batches. A lone file with spare workers keeps the existing
parallel file-chain/SIMD-slice pipeline. File-parallel workers do not open a
nested join and use the paired compressor instead. The portable backend
retains its previous pipeline.

Creation hashes each slice's MD5 together with its file's MD5 through the
same paired assembly when the slice size is a multiple of 64 bytes, instead of
a separate multi-buffer pass over the slices. Other slice sizes and the
portable backend keep the multi-buffer slice batches. The slice CRC-32 advances in
the same 16 KiB chunks as the file MD5.

Slice checksums hashed apart from their file (fast verification, the repair
scanner, recovery-packet bodies and the multi-buffer creation path) run up to
32 MD5 messages at once: 32 lanes on x86-64 with AVX-512F and AVX-512VL (two
interleaved 16-lane sets; batches of eight to sixteen take a 16-lane kernel
and smaller ones an 8-lane kernel), 8 on AVX2 and AArch64 (two interleaved
4-lane sets, with SVE2 where the processor has it), and 4 on SSE2 and
WebAssembly simd128. These kernels are Rust intrinsics selected at
runtime and run under either crypto backend. Fast verification reads each
file in spans of at least 4 MiB, grown to as many slices as the kernel has
lanes at every slice size. A span that fits in 16 MiB is read whole; a larger
one hashes its slices side by side in pieces of 16 MiB divided by its slice
count, carrying each lane's MD5 state between pieces, so large slices keep
every lane busy without holding more than 16 MiB. When a lone file's spans
are the parallel axis, a span grows past what fits whole only while every
worker still gets one. Verification of caller-chosen slices batches by lane
width the same way within 4 MiB. With the native backend on x86-64 and
AArch64, a batch of one or two slices runs on the single-stream or paired
assembly instead.

To compile without any handwritten MD5 assembly module:

```sh
cargo build --locked -p par2-rs --no-default-features --features crypto-rust
cargo nextest run --locked -p par2-rs --no-default-features --features crypto-rust --lib --no-fail-fast
```

This configuration uses safe RustCrypto streaming MD5, including the safe
pair-update fallback. The earlier paired scalar Rust compressor is also
retained as the independent assembly-test oracle. The native single-stream,
AVX-512VL single-stream and paired assembly modules are excluded at compile
time. This is an MD5
backend guarantee: the crate still contains unsafe SIMD, mmap, file-system
FFI and repair-buffer code, and its dependencies are not certified unsafe-free.
It does not provide a whole-crate `forbid(unsafe_code)` configuration.
On x86-64 and little-endian AArch64, RustCrypto 0.11 uses its software MD5
compressor. RustCrypto has its own assembly on LoongArch64; select its
software compressor explicitly when requiring software MD5 there:

```sh
RUSTFLAGS='--cfg md5_backend="soft"' cargo build --locked -p par2-rs --no-default-features --features crypto-rust
```

This additional setting concerns MD5, not all transitive code.

The backend features are additive, not mutually exclusive. If `crypto-native`
and `crypto-rust` are both enabled, native MD5 wins and both backends compile
for differential testing. Cargo feature unification can enable native MD5
through another dependency, so inspect the resolved graph when requiring
Rust-only MD5. `crypto-aws-lc` and `native-crypto` are compatibility aliases
that enable `crypto-native`. On x86-64 and AArch64, enabling neither backend
is a compile error.

## GPU repair

`metal` and `wgpu` repair on the GPU through `reedsolomon-rs`, and fall
back to the CPU when there is no suitable device. On Apple Silicon, `metal`
can also create sets on the GPU, through `CreationBackend`.

## Speed

How many times faster than par2cmdline-turbo a heavy repair runs, measured
through the `rarpar` command (2.0× is half the time):

| CPU | Arch | Instruction set | par2 (heavy) |
|---|---|---|---:|
| AMD EPYC 9R14 (Zen 4) | x86-64 | GFNI + AVX-512 | 3.1× |
| Intel Xeon Platinum 8488C (Sapphire Rapids) | x86-64 | GFNI + AVX-512 | 2.5× |
| Intel Core i5-1240P (Alder Lake) | x86-64 | GFNI + AVX2 | 2.7× |
| Intel Xeon Platinum 8124M (Skylake-SP) | x86-64 | AVX-512 | 2.2× |
| AMD Ryzen 5 3600 (Zen 2) | x86-64 | AVX2 | 1.9× |
| Intel Xeon E5-2666 v3 (Haswell) | x86-64 | AVX2 | 2.2× |
| Intel Atom C3538 (Denverton) | x86-64 | SSSE3 (no AVX) | 1.5× |
| Apple M5 Max † | arm64 | NEON | 7.8× |
| Arm Cortex-A72 | arm64 | NEON | 1.4× |
| Arm Neoverse N1 | arm64 | NEON | 1.8× |
| Arm Neoverse V2 | arm64 | NEON | 1.9× |

† From an older release, awaiting a re-measure.

The Apple row is CPU only, against par2cmdline-turbo's published macOS arm64
binary.

Every case on every machine, the method and the versions measured are in
[the rarpar benchmarks](https://github.com/scryer-media/rarpar/blob/main/docs/benchmark.md).

## Provenance

This is an independent Rust implementation, heavily informed by
[par2cmdline-turbo](https://github.com/animetosho/par2cmdline-turbo), Anime
Tosho's speed-focused fork of
[par2cmdline](https://github.com/Parchive/par2cmdline). Both are
GPL-2.0-or-later, and par2cmdline-turbo is what the speed figures compare
against.

The PAR2 format is specified in the
[Parity Volume Set Specification 2.0](https://parchive.sourceforge.net/docs/specifications/parity-volume-spec/article-spec.html).

Changes by version are in [CHANGELOG.md](https://github.com/scryer-media/rarpar/blob/main/crates/par2-rs/CHANGELOG.md).

## License

Apache-2.0 from version 0.10.11 onward. See
[LICENSE](https://github.com/scryer-media/rarpar/blob/main/crates/par2-rs/LICENSE).
Releases before 0.10.11 stay under GPL-3.0-or-later.

The single-stream AArch64 MD5 assembly comes from AWS-LC (originally
OpenSSL), also under Apache-2.0. The paired and AVX-512VL single-stream MD5 instruction streams come from
[ParPar](https://github.com/animetosho/ParPar#license), Public Domain/CC0. The repository's tests adapted from par2cmdline stay GPL and are
not part of the published crate.
