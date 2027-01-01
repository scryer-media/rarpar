# Changelog

This file records user-visible `rarpar` CLI changes. Library API changes are
documented in each crate's own changelog so those notes ship with the crate.

## rarpar 0.11.5

- A RAR5 volume whose Quick Open data declares more than 256 MiB, or holds
  more than 1,048,576 header records, is opened by reading its headers from
  the archive itself (unrar-rs 0.17.3).
- Dependencies: `unrar-rs` 0.17.3 and `par3-rs` 0.9.8.

## rarpar 0.11.4

- The par3cmdline-style self-repair stages the rebuilt file in a new private
  folder named `par3_<set id>_<random>.tmp` beside the archive and no longer
  removes an existing `par3_<set id>_0.tmp`.
- A crafted multi-volume RAR5 member can no longer stall extraction
  (unrar-rs 0.17.1).
- Dependencies: `sevenz-turbo` 0.31.10, `lzma-turbo` 0.12.6 and `zip` 9.10.1.

## rarpar 0.11.3

- Fix: `auto` with several sets and `--output` extracts a set whose name
  gives an empty or dots-only label (such as `...r00`) into
  `OUTPUT/rarpar-set`. Such a label named the output folder's parent.
- Fix: the 7z commands refuse an archive whose name without its extension is
  `.` or `..` when `-o` contains `*`. The archive is reported with
  `ERROR: Cannot use archive name as output folder`, counted as an archive
  with errors (exit code 2) and kept under `-sdel`; other archives are still
  extracted.
- `xz compress` and `xz decompress` give the output the input's permission
  bits only, never its set-user-ID, set-group-ID or sticky bits.
- On Unix, `par3 archive` reads each member from a handle on the base folder,
  one path component at a time, following no symbolic link. A folder or
  member replaced by a link after the inputs were checked fails the run, as
  does a member that is no longer a regular file or directory. Each member's
  times and mode are read the same way.
- On Windows, the `par3` commands refuse a set that records a member name
  Windows does not take as plain file names: one with a colon or another
  character Windows forbids, or one the running Windows version would open
  as a device or as another file, such as `NUL` or a name with a trailing dot
  or space. The refusal is `unsafe PAR3 member path: <name>`
  (exit 3; exit 7 from the par3cmdline-style commands).
- `cleanup` keeps the carrier files of a PAR3 set that records an unsafe
  member name.
- On Windows, `auto` with several sets and `--output` names a set's folder
  with a leading `_` when the running Windows version would open its label
  as a device, and with `_` in place of trailing dots.
- On Windows, extraction prefixes a RAR member name with `_` when the running
  Windows version would open it as a device, and `par` commands look for a
  PAR2 file named that way, or with a trailing dot or space, under a
  percent-encoded name (unrar-rs 0.17.0, par2-rs 0.15.7).
- `rar extract` creates folder members through the same link-refusing path
  as files, after the files, and gives them their archived times and mode.
  A link target that climbs past a link the archive created is refused, and
  a member written at a hard link's name replaces the name (unrar-rs
  0.17.0).
- 7z-compatible extraction limits each block's decoders to 4 GiB of memory;
  `-smemx{Size}[b|k|m|g|t]` sets the limit. A block over it fails with
  `ERROR: Decoding needs more memory than the limit (-smemx raises it)`
  (exit 2). A link target with `..` after a named part is refused, a folder
  member that names the output folder itself no longer changes its mode or
  times, and `-sdel` deletes only the volumes the archive spans.
- `xz` stages output made from a file owner-only until it takes the input's
  mode.
- `cleanup` relates a PAR2 file to a set only when its name continues the
  set's label at a `.`, and never replaces a file already in the trash:
  a taken name gets a numbered suffix.
- `par` commands refuse a PAR2 set whose slice size pads a file far past its
  length (exit 4) (par2-rs 0.15.7).
- The par3cmdline-style self-repair bounds the hashing of damaged packets
  and no longer zero-fills a declared gap.
- `rar restore` with `--overwrite` replaces a symbolic link found at the name
  of a volume it rebuilds instead of writing through it. A rebuilt volume
  that fails its checksum is not installed and no volume is renamed
  (unrar-rs 0.17.0).
- `par repair` creates, writes and installs its staged files through one
  handle on the working directory and one on its staging folder
  (par2-rs 0.15.7).

## rarpar 0.11.2

- Use `crc-turbo` 2.0 for CRC checks in the CLI, PAR2, PAR3 and RAR.

## rarpar 0.11.1

- `rar extract`, `rar test`, `auto` and `cleanup` open a set once per run
  when a password is supplied, instead of once without it and again for
  each candidate; a header-encrypted set skips the open without a password.
  Discovery reads and probes each volume through one file handle.
- Fix: `rar extract` and the post-extraction check take each member's
  archive index from the archive. They used the member's position in the
  listing, which skips a continuation entry whose first volume is absent, so
  on such a set every later member was read from the entry before it.
- 32-bit ARM builds link against the AWS-LC version in the lock (unrar-rs 0.16.14).
- The 7z commands prefix Windows device names with an underscore on extraction.
  Both plain and password-protected archives use a 64 MiB end-header limit and
  a 256 MiB header decoder budget. A limit refusal is reported separately from
  an incorrect password.
- `par create` embeds the BLAKE3 index for sets with file names in
  subfolders, more than 1,024 files or slices over 16 MiB, which 0.11.0
  created as standard PAR2 sets. A set is still created without the index
  when it has no recovery rows, when its index packet would exceed 8 MiB or
  its outputs one million packets, on a GPU creation backend, and under
  `--dry-run`.
- `par verify` and `par repair`, with and without `--strict`, check the
  recovery rows of a set with the index at any slice size, hashing rows over
  16 MiB in pieces.
- RAR4 and RAR5 decoding and stored extraction use less processor time
  (unrar-rs 0.16.15).
- Builds use sevenz-turbo 0.31.7, lzma-turbo 0.12.5, bzip2-turbo 0.2.4,
  ppmd-turbo 0.2.4, mzstd 0.2.19, crc-turbo 1.13.1 and zip 9.10.1.

## rarpar 0.11.0

- New global `--read-strategy auto|sequential|positioned|prefetch` sets how PAR2 and PAR3 verification, the PAR2 repair scan, and PAR2 and PAR3 creation (`par3 create` and `par3 inside insert`) read one file from several threads. `auto`, the default, picks once per run from the storage under the input: `prefetch` (positioned reads behind readahead advice in file order) on rotating disks, including md, dm and cache layers with a rotating member, and `positioned` on flash and wherever the storage cannot be told quickly (macOS, Windows, network and other file systems without a block device, errors, unfamiliar layouts, and a walk past 40 system calls, 2 ms or four layers). The `par3` facade picks the same way. `--json` reports of `auto`, `inspect`, `cleanup`, `par verify`, `par repair`, `par3 create`, `par3 verify`, `par3 repair` and `par3 inside insert` carry the choice, why the medium is `unknown` when it is (`unsupported`, `error` or `budget`), and the detection's system calls and microseconds as `read_strategy`.
- `--par3-memory-mib` defaults to an eighth of the host's memory, or of its cgroup limit when that is smaller, where it was 256 MiB everywhere: between 128 MiB and 512 MiB for PAR3 verify, repair and scans, and at least 256 MiB for PAR3 creation (`par3 create`, `par3 archive`, sidecars and `par3 inside insert`). The `par3` facade without `-m` uses the same defaults. Give `--par3-memory-mib` to set the budget.
- PAR3 commands check each recovery file's metadata about twice while scanning it, instead of after every read: a clean `par3 verify` of a 20 GiB file protected by 13 recovery files makes 73 metadata calls in all instead of 2,166. A recovery file that changes during the scan still stops the command.
- `par3 verify` of a clean set no longer reads the data of its recovery packets: it counts them from their headers and reports them as unchecked, as `recovery_checked: false` and `unchecked_recovery_packets` under `--json` and a line in the text output. When verification finds damage, and with `--strict`, it hashes every recovery packet and does not count a damaged one, so repairability is reported from checked data. A damaged recovery packet whose copy in another recovery file is sound counts through that copy. `par3 repair` hashes every recovery packet it uses, as before.
- `par3 verify`, `par3 repair` and `par3 create` hash on every worker `--par3-workers` allows (all CPUs by default), where hashing was capped at four, and on AArch64 hash whole files and long reads with the same wide NEON kernel as single blocks. On an 18-core Apple silicon host, creating a set for a 20 GiB file used about 8% less CPU, and a dry run about 10% less. Peak memory rises by up to 16 MiB for wider read buffers; the number of reads is unchanged.
- `par3 repair` uses full FFT above 24 losses per cohort. For lighter GF16 repairs, it also uses full FFT when stripes exceed 64 KiB, multiplication maps would spill, and the full-width FFT fits the memory budget.
- `par3 create` writes FFT sets by default. Without `--capacity-log2` it takes the smallest FFT geometry that holds the requested recovery, and interleaves cohorts only when one cannot hold the set; `--interleave` still goes with `--capacity-log2`. `--codec cauchy` writes a Cauchy set as before. A request no FFT geometry holds (no input blocks, or more than 32,768 recovery blocks per input block) is a usage error that names `--codec cauchy`, and so is a set over standard input, which stays Cauchy only: add `--codec cauchy` to `par3 create -`. Creation reports `codec`, `capacity_log2`, `interleave` and `recovery_blocks` under `--json` and prints the codec. Fix `--capacity-log2` to add recovery to an FFT set later.
- `par create` embeds the BLAKE3 index (`b3sumIDXv01`) by default; it is no longer experimental. `--no-blake3` writes a set without it. A set outside what the index covers (no recovery rows, nested file names, more than 1,024 files, slices over 16 MiB) is created as a standard PAR2 set. `--strict` on verify and repair runs a full verify, with the index's BLAKE3 digests when the index is valid and with MD5 otherwise. `--experimental-blake3` is still accepted and no longer needed. PAR2 sidecars streamed by `xz compress --sidecar par2` and `par3 archive --sidecar par2` embed the same index.
- `par verify --strict` and `par repair --strict` on a set with a valid BLAKE3 index check every source slice, each file's whole-file and first-16-KiB digests and every recovery block against the index, on every thread, and compute no MD5 over source or recovery data of a clean set. Strict uses the standard MD5 checks for the whole run when the set has no valid index, when the index disagrees with the standard slice checksums or with itself, when the parity files hold a recovery block the index has no digest for, and when BLAKE3 verification runs out of file descriptors. After repair, strict reads every repaired file in full. `auto` cleanup verifies associated PAR2 sets the same way.
- `par repair` of a large set is faster. The repair plan keeps every thread busy within the memory budget, each worker keeps its buffers for the whole repair, and the multiply kernels no longer allocate on every call. On Sapphire Rapids with 16 threads, repairing one 20 GiB file at 716,800-byte slices within a 128 MiB budget takes 68 s instead of 93 s with 9% of the slices lost, and 24 s instead of 34 s with 1% lost.
- `par verify` of a set without a BLAKE3 index keeps its read buffers inside the same host-sized budget on any thread count; they were 16 MiB per thread.
- On x86-64 processors with AVX-512, `par verify` and `par repair` of a set without a BLAKE3 index use less memory and fewer reads at slice sizes from 256 KiB to 1 MiB. On a 16-thread Sapphire Rapids host with 716,800-byte slices, verifying a 20 GiB file peaks at 101 MiB in place of 265 MiB.
- `par repair` returns verification's freed buffers to the system before it allocates the repair workspace, on glibc builds.
- `par repair` no longer builds the full coefficient matrix unless its dense path runs. The matrix sat outside the memory budget and grew with the damage: 162 MB for 2,696 lost slices of 29,960.
- `par repair` now sizes its default budget from the host: an eighth of its memory (or of its cgroup limit), no less than 128 MiB and no more than 512 MiB, where it was 128 MiB everywhere. A host with 4 GiB or more gets 512 MiB. At 512 MiB on Sapphire Rapids with 16 threads, repairing one 20 GiB file at 716,800-byte slices takes 32 s instead of 58 s with 9% of the slices lost, and 11 s instead of 20 s with 1% lost; peak memory rises from 0.37 GB to 0.76 GB and from 0.18 GB to 0.57 GB.
- `par verify` and `par repair` on the standard path search a damaged file for displaced slices on every thread before the ordered scan, which then skips the bytes where nothing can match. Results are unchanged.
- `par create` prints the BLAKE3 index pin (`blake3 pin: <hex>`, the BLAKE3 hash of the index packet as 64 lower-case hex digits) and reports it as `outcome.blake3_pin` under `--json`. `par verify` and `par repair` print the pin of the index they used and report it as `blake3_pin`; the field is `null` on the standard PAR2 path.
- `par create` on x86-64 processors without AVX2 reads the sources once by default when the recovery data fits the memory budget.
- Use unrar-rs 0.16.11 and par3-rs 0.9.0. The library crates declare lower minimum Rust versions than the CLI: 1.94 for par2-rs, par3-rs and reedsolomon-rs, 1.97.1 for unrar-rs.
- Verify and repair automatically detect the `b3sumIDXv01` packet. A damaged slice stays on the BLAKE3 repair path. Recovery rows are checked before use. Repair checks each slice it rebuilds against its BLAKE3 digest in memory as it is written, and then checks only the repaired file's length; with `--search-dir`, or when slices were moved into place, the whole repaired file is checked against its full-file digest.
- `par repair` on the standard path checks every slice it rebuilds against its CRC32 and MD5 in memory as it is written and fails if one does not match; with the BLAKE3 index it checks the BLAKE3 digest alone. When a rebuilt slice fails its BLAKE3 digest, `par repair` prints a warning, repeats the repair with the standard check and verifies the repaired files without the index; the index's pin is dropped, so `blake3_pin` is `null`. Without `--strict`, a repaired file whose damaged slices were all rebuilt is no longer read back; only its length is checked. `--strict` still reads the whole file for its MD5. The in-memory check covers what repair wrote, not what the storage kept: a write stored wrongly on disk is caught only by `--strict` or a later verify.
- Creation records whole-file and first-16-KiB BLAKE3 digests from the same buffers as the slice checksums. With a power-of-two slice size of at least 1 KiB, the full-file digest is the standard BLAKE3 hash of the file, merged from the slice digests, so each source byte is hashed once. Sets created with the experimental packet of 0.10.0 use standard PAR2 verification.
- `par create` computes the BLAKE3 index digests on a thread beside the MD5 and CRC-32 checksums, so on a multi-core machine embedding the index no longer lengthens creation of a large file.
- Creation writes the `b3sumIDXv01` packet to the index file and every recovery volume. Verify and repair use any intact copy, so a damaged or absent index file keeps the BLAKE3 path; they fall back to MD5 only when no usable copy remains or the standard packets cannot be authenticated. Damaged, truncated or unreadable parity files also keep the BLAKE3 path.
- `par create` encodes each slice in stripes sized to the processor's cache, which uses less processor time and memory. The sources are read once to hash them and once more in short positioned reads. `--single-pass` reads them once, in order, in slice-sized reads, for sources on storage where the extra reads are slow. Both write the same bytes.
- `par create --memory-mib` now also covers the buffers of the hashing read that runs beside the encode, so peak memory stays within a small limit; a limit too small to create the set is refused before any work starts.
- `par create` no longer fsyncs the files it writes or reads them back after writing, and no longer writes each recovery volume twice. It issues fewer storage calls and uses less memory. Sync the outputs yourself if they must survive a power loss.
- On Intel x86-64 processors with AVX-512, `par create` and strict verification compute their paired MD5 hashes with AVX-512 instructions, which uses less processor time. AMD Zen 4 and Zen 5 keep the existing routine, which is faster there.
- `par repair` on a set without the BLAKE3 index trims a repaired file that is longer than described. Before, it rebuilt the damaged slices, left the extra bytes in place and reported the repair as failed.
- `par repair` trims a file that is longer than described through the same confined path it writes through: it opens the file below the set's directory without following a symbolic link in any path component, and leaves anything that is not a regular file alone.
- `par repair` with `--search-dir`, on a set with the BLAKE3 index, restores a source that is only longer than described and sits in a search directory: it copies the file into the set's directory at its described length. Before, the repair failed.
- `par repair` no longer fails after restoring a file whose whole-file digest in the BLAKE3 index is wrong. It prints a notice and confirms the repair with the standard PAR2 checks.
- `par verify` of one file from standard input counts a slice as intact when the BLAKE3 index rejects it and its standard MD5 and CRC32 match, and prints one notice naming the file and slice. Before, it reported the slice damaged.
- `par verify` of one file from standard input counts the recovery blocks the standard scan finds when the BLAKE3 open reaches fewer than the damage needs, so a repairable set is no longer reported as unrepairable.
- Scanning a PAR2 set no longer drops its recovery volumes from the page cache, so a repair that follows in the same run reads them from memory instead of from storage.
- PAR2 repair no longer drops the set's files from the page cache when it finishes, so reading them again right after a repair does not go back to storage.
- BLAKE3 verification hashes on every configured thread.
- BLAKE3 verification on ARM64 hashes source slices with a wider NEON kernel and reads each repeated metadata packet of the parity files once. On Apple M5 Max, verifying 200 files of 100 MiB with the BLAKE3 index takes 0.60 s instead of 0.85 s.
- `par repair` of 128 to 255 lost slices uses the transform repair path on hosts whose repair memory budget is the 512 MiB maximum. On Apple M5 Max, repairing 200 lost slices of a 20 GiB set takes 6.4 s instead of 13.3 s, at about 610 MB peak memory instead of 345 MB.
- Sets without the packet pay no extra reads or opens: detection uses the packets the standard scan already validates.
- On the BLAKE3 path, smart placement finds renamed files by BLAKE3 digest. A source longer than described is reported damaged and truncated on repair; a symlinked source is reported missing. Repair reads the verified recovery rows from the parity files in place instead of copying them to a temporary file.
- BLAKE3 repair verifies another recovery row when the rows it selected cannot rebuild the damaged slices together, instead of failing.
- When the BLAKE3 open recovers too few recovery rows, for example behind a packet with a damaged length, verify and repair add the rows the standard scan finds, each checked against its BLAKE3 digest before use.
- When recovery volumes added to a set after its BLAKE3 index was written hold rows the index has no digest for, and the indexed rows cannot cover the damage, verify and repair print a notice, drop the index and its pin, and use the standard PAR2 checks, which use those rows. Before, a set repairable with them was reported as lacking recovery data. `par verify` from standard input counts those rows by their packet MD5 without `--strict`.
- `par verify --strict --name` from standard input no longer fails a correct stream when the BLAKE3 index's full-file or first-16-KiB digest contradicts its slice digests. A contradicting full-file digest is found before the stream is read and the stream takes the standard PAR2 checks; a contradicting first-16-KiB digest is settled by the description's 16 KiB MD5, which strict now also computes. Each prints a notice.
- When BLAKE3 verification runs out of file descriptors, verify and repair print a notice and use the standard PAR2 checks instead of failing.
- When the BLAKE3 index marks a slice damaged that the standard MD5 and CRC32 accept, verify and repair print one notice naming the file and slice, drop the index and its pin, and verify and repair with the standard PAR2 checks.
- When the volumes read after damage is found carry an unusable copy of the BLAKE3 index, verify and repair print the fallback notice and use the standard PAR2 checks instead of failing.
- `par repair` finds source slices that moved inside a damaged file, as after bytes were inserted or deleted, and moves them back into place before repairing, so only the slices that are really gone need recovery data. It reports `moved N displaced slice(s) into place`, or `would move N` under `--dry-run`.
- On x86-64 processors with AVX-512, default PAR2 verification hashes up to 32 slices at once and uses a quarter to two thirds less processor time, depending on slice size, for up to 16 MiB more memory per thread.
- Default PAR2 verification of sets with slices over 2 MiB hashes as many slices at once as smaller slices do, and uses up to two thirds less processor time there.
- With `--strict`, PAR2 volumes of the set found under other names are scanned together with the named volumes, so every volume is read and authenticated once. Before, finding one scanned all the set's volumes a second time.
- The lockfile takes BLAKE3 1.8.9, which fixes out-of-bounds reads in its AVX2 and AVX-512 assembly. No crate's requirement changes.

## rarpar 0.10.0

- Default PAR2 verification checks complete IFSC tables at every slice size and fails on any non-complete file. Native repair fails without rewriting a file whose description fails validation with zero damaged slices. The par2cmdline-style repair command preserves its downloader-facing stdout verdict. Before deleting sources, auto checks associated PAR2 sources against their prefix and whole-file MD5.
- Clean default stdin verification reports `null` for the unchecked recovery count in JSON. Experimental BLAKE3 fallback notices respect quiet and JSON output. PAR3 smart placement checks search directories up front and enumerates them only when needed.

- Build with Rust 1.100.1 and refresh CLI dependencies, including sevenz-turbo 0.31.0, zip 9.9.0 and BLAKE3 1.8.8.

- On Windows, multi-file PAR2 creation avoids repeated thread synchronization when encoding a band of independent stripes and reads the next source band across files in parallel.

- `par create --experimental-blake3` embeds a `BLAKE3v1Manifest` packet in the PAR2 index. The same flag on verify or repair tries those digests and falls back to the usual MD5 checks if needed.

- Single-file PAR2 creation overlaps source hashing with dense multipass encoding.

- PAR2 creation uses fewer input buffers for large slices and limits default dense encoding buffers to 512 MiB on those sets, with up to 64 MiB of headroom when a complete slice then fits.

- PAR2 creation overlaps whole-file MD5 with slice checksums and writes independent recovery packets in parallel. On Apple Silicon, moderately sized recovery sets with large slices use the faster dense encoder.
- PAR3 percentage creation reuses the recovery plan. Clean verification defers placement discovery until needed. RAR archive tests stream output to a sink, and 7z tests decode independent blocks in parallel.

- Clean PAR2 verification skips recovery payload hashes by default. Strict verification and verification that finds damage authenticate recovery packets before reporting available blocks. Full scans authenticate neighboring recovery packets in parallel. On AArch64, verification also hashes four equal-sized slices together using a faster MD5 round implementation.

- PAR2 verification and repair check slices in parallel by default. Use `--strict` to check file-description hashes as well. Tuning variables now use the `RARPAR_` prefix.

## rarpar 0.9.9

- Extracting RAR5 members with BLAKE2sp checksums is faster on x86-64
  CPUs with AVX-512VL and for single-CPU bulk verification on AArch64
  with SVE2, through unrar-rs 0.16.9.
- `rarpar xz decompress` and `xz test` on more than one thread finish an
  .xz stream read from standard input or a pipe whose last block was decoded
  as it arrived, such as a single-block file from `xz`. They reported
  "truncated xz input" at its end (exit 1).
- PAR2 repair with the AVX2 XOR-JIT kernel (AMD processors) sizes its
  compute tile from the L3 cache and keeps two processors for its
  controller, through par2-rs 0.13.2. Repairs no longer slow down 2-5x when
  the operating system places the process's memory in few cache sets.

## rarpar 0.9.8

- `rarpar xz` takes `--scratch-mib` on decompress, test and list, through
  lzma-turbo 0.12.1. A stream whose dictionary, or a block a threaded decode
  holds whole, is larger than `--memory-mib` is then decoded in a scratch
  file in the temporary directory, removed as it is made, reserved on disk
  and mapped into memory, with every scratch file open at once held to that
  budget. Without it such a stream is refused, as before. A window over the
  budget, or a scratch file that cannot be made, is a resource failure
  (exit 4).
- `rarpar 7z` extracts LZMA2 archives whose dictionary is over 512 MiB on
  one thread, through sevenz-turbo 0.30.4, as 7-Zip does. They failed with a
  memory-limit error.
- lzma-turbo 0.12.1 bounds what hostile xz input can make a decoder hold,
  its indexes included. sevenz-turbo 0.30.4 finds the end header of a 7z
  file whose start header is zeroed in one pass over its last megabyte.
- The lockfile takes crc-turbo 1.11.1. No crate's requirement changes.
- The lockfile takes url 2.5.9 and form_urlencoded 1.2.3, for
  RUSTSEC-2026-0592 (a stack overflow in `Url::origin()` on nested `blob:`
  URLs).

## rarpar 0.9.7

- RAR packed segments with at least 4 GiB remaining read correctly on
  32-bit builds, through unrar-rs 0.16.5. A premature length cast could
  produce an empty read and unexpected EOF despite available input.
- RAR4 solid Unix link-target decoding stops at the existing byte ceiling
  before retaining excess output. Filesystem link text compatibility is
  unchanged; the new strict inspection API is available to library callers.
- A RAR4 solid archive whose member ends with a table switch extracts the
  members after it, through unrar-rs 0.16.5. They failed with "PPMd block
  without model" while UnRAR extracts the same archive cleanly.
- RAR 1.5 and 2.0 members with 4 GiB or more to unpack decode correctly on
  32-bit builds, through unrar-rs 0.16.5.
- RAR extraction creates every member inside the folders it checked, through
  unrar-rs 0.16.7. Another process swapping an output folder for a symlink
  mid-extraction could move a member out of the destination.
- RAR extraction restores a symlink member's owner on the link itself on
  every Unix, through unrar-rs 0.16.7. On macOS it gave the link's target the
  archive's owner, as RAR does there; rarpar departs from RAR on purpose.
- 7z extraction never sets set-user-ID, set-group-ID or sticky bits from an
  archive's Unix mode: only the permission bits (`0o777`) are applied.
- 7z extraction on Windows opens each output folder without following a
  junction or symlink and holds it open, without delete sharing, until the
  member is written, as Unix already resolved folders by handle. Files are
  created only when new, without following a reparse point.
- A split 7z set (`.7z.001`, `.002`, ...) ends at a sibling volume that is a
  symlink or not a regular file, and takes each volume's size from the file
  it opened. A linked sibling could pull an outside file into the set. The
  first volume, which names the set, may still be a link.
- PAR2 repair keeps a private file private, through par2-rs 0.13.1: staged
  repairs are `0600` in a `0700` folder, and the repaired file gets the
  original's permission bits before it is installed.
- PAR2 create refuses a source swapped after it was scanned for another file
  of the same length, through par2-rs 0.13.1.
- reedsolomon-rs 0.4.12 checks the tiled matrix inversion's input lengths in
  release builds, and the folded split scatter's lane and staging length.
- RAR extraction on Unix sets each extracted file's and folder's owner,
  times and mode through its own handle, through unrar-rs 0.16.7, so a name
  swapped for a symlink mid-extraction cannot redirect them to another file.
- PAR3 inside-archive insert and strip write each staged output through the
  handle that created it, through par3-rs 0.8.4, instead of reopening it by
  name.
- `par3 rs` self-repair of an archive with an embedded set reopens its
  rebuilt temporary without following a symlink on Unix, so one swapped in
  mid-repair fails the repair instead of taking the packet bytes.
- A RAR comment or owner record whose header declares a huge packed size
  fails with a read error instead of aborting on the allocation, through
  unrar-rs 0.16.7.
- A RAR5 file-copy member whose source is extracted from the archive is
  copied from its temporary through a handle opened without following a
  symlink on Unix, through unrar-rs 0.16.7, so a link swapped in at the
  temporary name cannot pull another file into the output.
- 7z extraction on Windows sets a member's time and read-only attribute
  through one handle opened on it without following a reparse point, so a
  name swapped for a link after the link check cannot pass the read-only
  attribute to the link's target.
- RAR extraction on Windows with owner restoration skips an NTFS ACL record
  declaring more than any security descriptor holds before decoding it,
  through unrar-rs 0.16.7, instead of decoding all of it into memory.
- par2-rs 0.13.1's in-memory packet scan skips an unknown packet without
  copying its body. The CLI scans files by streaming and was not affected.
- PAR2 repair cannot hang after installing its output when another process
  swaps an installed file for a FIFO, through par2-rs 0.13.1.
- PAR2 repair's hash of a scanned file no longer blocks when another process
  swaps that file for a FIFO after it was checked, through par2-rs 0.13.1.
- Discovery of a directory holds at most `--max-files` plus one of its files
  in memory instead of its whole listing. Which files are found, their order
  and the "discovery exceeded max files" error are unchanged.
- RAR5 recovery-record checks and repair hold one bit per recovery chunk
  instead of one byte, through unrar-rs 0.16.7.
- `par3 archive` on Unix opens each member to read it without following a
  symlink, so a member swapped for a link after it was checked under
  `--base-path` fails the run instead of adding the link's target.

## rarpar 0.9.6

- PAR2 verify and repair refuse success when a protected file still has no
  File Description packet after searching the available volumes. No output
  is repaired or removed while this metadata remains incomplete.
- `par verify` fails with the resource-limit error when a file has more
  slices than the verifier reads, as `par repair` already did, instead of
  reporting success for a file it never read.

## rarpar 0.9.5

- PAR2 verify and repair no longer hash a slice for every byte of a long run
  of identical bytes whose block is already placed, through par2-rs 0.12.0.
  A sparse 96 MiB file of zeros beside a set declaring one 32 MiB zero slice
  cost about 1 PiB of MD5.
- A PAR3 repair no longer hashes zeros up to a block size a hostile Start
  packet declares when it checks a Data packet, through par3-rs 0.8.2.
- PAR2 loading bounds the work spent on fake packet headers, through
  par2-rs 0.12.0. A volume packed with headers that each claimed to run to
  the end of the file was hashed once per header, so its cost grew with the
  square of its size: 9.8 s for 1 MiB. A scan now stops with a resource-limit
  error once it has hashed 16 times the file's length in rejected
  candidates. A damaged length field in an honest set costs one pass, and
  the set still loads and repairs.
- An audit of the published RAR and PAR2 advisories (UnRAR, WinRAR, 7-Zip,
  libarchive, SABnzbd's CVE-2021-29488, par2cmdline-turbo's
  GHSA-j5pc-g362-c5xp and others) found no other gap. unrar-rs 0.15.3 and
  par2-rs 0.12.0 carry a regression test for each advisory class.
- 7z goes through sevenz-turbo 0.29.6:
  - BZip2 members are decoded by `bzip2-turbo`, a translation of the 7-Zip
    26.04 codec, in place of the `bzip2` crate, and can decode on a second
    thread. A BZip2 coder reads exactly one stream through its trailer:
    output short of its declared size or past it is an error.
  - `rarpar par3 archive` writes a 7z whose empty file is followed by
    directories with a header that reads back. Before, it did not.
  - A corrupt block with no packed streams, a coder with no or several
    outputs, or a coder chain past 64 is refused as corrupt instead of
    panicking. A block that decodes to more than its declared size is
    refused as invalid data instead of its surplus being dropped.
  - Pack and unpack sizes above 4 GiB are no longer truncated on 32-bit
    targets.
- RAR sets written by RAR versions before 3.4 read as reference UnRAR reads
  them, through unrar-rs 0.16.2. Every volume of a RAR 3.1 to 3.3 set with
  old-style names (`.rar`, `.r00`, ...) read as volume 0, so rebuilding a
  lost volume from its `.rev` files failed. A stored RAR 1.4 member failed
  its checksum. In a solid RAR 2.9 to 4.x archive, a member that unpacks to
  nothing left the member after it failing, and every later one. A file's
  own comment was shown as the archive comment.
- A RAR 3.0 set whose name ends in a digit rebuilds a lost volume from its
  `.rev` files, through unrar-rs 0.16.3: `b713_02_01.rev` of set `b7` is
  read as 13 data volumes, as reference UnRAR reads it, not 713. Before,
  `rar restore-volumes` and `auto` failed with "no valid RAR recovery
  volumes were found".
- `rar restore-volumes set.part1.rar`, the archive named without a
  directory, finds the set's `.rev` files beside it, through unrar-rs
  0.16.3. Before, it failed with "no valid RAR recovery volumes were found"
  unless the name was written `./set.part1.rar`.
- The `.rev` files of a RAR set with old-style volume names now join that
  set: RAR 3.0's `<set><data>_<recovery>_<position>.rev` (`arc33_03_01.rev`)
  and the `<set><number>.rev` later versions write (`arc01.rev`). Before,
  each `.rev` was a set of its own. `inspect` listed one set per `.rev`;
  `auto -o DIR` extracted into `DIR/arc` instead of `DIR`; `cleanup` deleted
  the data volumes, left the `.rev` files behind and failed with "no RAR
  volumes provided"; and the `unrar` interface's `x` did not rebuild a lost
  volume from them.
- The `unrar` interface's `-vp` asks for an old-style set's volumes past
  `.r99` by the names RAR gives them, `.s00` onward. Before, it asked for
  `.r100` and stopped there, so a RAR 3.0 set of 119 volumes could not be
  extracted one volume at a time.
- A RAR set with a volume missing reads each remaining volume at its own
  number. Before, the volumes after the gap moved up one place each, so the
  `unrar` interface's `t` and `x` read the next volume in the missing one's
  place and failed with "Write error: unexpected EOF". They now report the
  missing volume, "Cannot find volume N", as UnRAR does.
- An operation on one named archive leaves a `.rev` to the set whose label
  it continues furthest, as a scan of the whole directory does. With `a.rar`
  and `a9.rar` side by side, `a901.rev` is a recovery volume of `a9`; an
  operation on `a.rar` took it too, and `--delete-sources` could then delete
  the other set's recovery volume. A label spelled in another case counts
  only where the filesystem holds the two spellings as one name.
- A volume whose name states a number above RAR's volume limit
  (`set.part1000000000.rar`) is refused with a resource-limit error. Its
  number sized the table of volumes, which could use up memory.
- Every other dependency is at its latest compatible release, among them
  aws-lc-rs 1.19, zip 9.6, sevenz-turbo 0.29.7 and serde_json 1.0.154.
  sevenz-turbo 0.30 and lzma-turbo 0.12 are out and not taken in this
  release.

## rarpar 0.9.4

- PAR2 file names written in a Windows code page, or in decomposed Unicode,
  are read as the producer spelled them, and Unicode Filename packets are
  honoured, through par2-rs 0.11.0. Before, such a name arrived with
  replacement characters, so `par2 verify` and `par2 repair` looked for a
  file that did not exist.
- Security: RAR extraction refuses a hard-link or file-copy target that
  passes through a symlink, junction or other reparse point, through
  unrar-rs 0.15.1, as
  [UnRAR 7.30 beta 2 (October 27, 2026), security fix 1(d)](https://www.rarlab.com/rarnew.htm)
  does: "hard link extraction is blocked by default if hard link target
  includes symlinks". No CVE had been assigned when this entry was
  written. Before, `x -o-` over a destination whose kept `file.txt` was a
  symlink to a file elsewhere linked that file in as the archive's hard
  link and changed its mode. The refused member now fails extraction with
  `unsafe link target`.
- Security: on Unix, RAR extraction run by a user other than root no longer
  restores set-user-ID or set-group-ID from the archive, through unrar-rs
  0.15.1, as [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  does. No CVE had been assigned when this entry was written. Files lose
  both bits; directories lose set-user-ID and keep set-group-ID.
- Security: RAR extraction refuses a link member with a doubled separator
  in its name, such as `a//b/link`, whose target climbs with `..`, through
  unrar-rs 0.15.1, as [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  does. No CVE had been assigned when this entry was written. Before, the
  doubled separator counted as an extra directory level, so a target
  could point one level outside the destination.
- Security: on Windows, RAR extraction refuses a symlink or junction whose
  target starts with a drive letter, such as `C:..\..\x`, through unrar-rs
  0.15.1, as [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  does: it resolves outside the destination. No CVE had been assigned when
  this entry was written. On Unix such a target is a relative path and is
  created as before.
- Security: on Unix, RAR extraction opens each output file without
  following a symlink, through unrar-rs 0.15.1, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  does. No CVE had been assigned when this entry was written. A symlink
  that appears at the output path while a member is being extracted now
  fails that member instead of having its target overwritten.
- Security: every human-readable line `rarpar` prints, including the
  `unrar`, `7z` and `par3` compatibility front ends, error messages and
  the password prompt, shows terminal control characters escaped as
  `\xNN`, as
  [UnRAR 7.30 beta 2 (October 27, 2026), security fix 1(b)](https://www.rarlab.com/rarnew.htm)
  does for its console and log output. No CVE had been assigned when this
  entry was written. Before, an archive member name or a PAR2 or PAR3 file
  name was printed raw, so a crafted name could move the cursor, rewrite
  earlier lines or reorder text. Escaped are backspace, a carriage return
  not followed by a line feed, SUB, ESC, DEL, the C1 controls U+0080 to
  U+009F and the bidirectional embeddings and overrides U+202A to U+202E.
  `--json` output is unchanged.
- On Unix, RAR extraction of a member archived on Windows or another
  non-Unix OS no longer sets its mode, through unrar-rs 0.15.1, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  does: the file keeps the mode the OS gives it at creation, so a Windows
  read-only member is no longer made 0o444.
- Security: RAR extraction refuses every Windows junction member with
  `unsafe link target`, on every platform, through unrar-rs 0.15.1, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  does unless absolute links are allowed. No CVE had been assigned when
  this entry was written. Before, a junction with a relative target was
  created as a junction on Windows and a symlink elsewhere.

## rarpar 0.9.3

- CRCs come from `crc-turbo`, the maintained fork of `crc-fast`, through
  unrar-rs 0.14.1, par2-rs 0.10.13, par3-rs 0.8.1 and the 7z extractor.
  On x86-64 CPUs with VPCLMULQDQ and no AVX-512 the 256-bit fold now comes
  from `crc-turbo` instead of a kernel carried in unrar-rs and par2-rs. The
  `RARPAR_CRC32_VPCLMUL` environment override is gone; `CRC_TURBO_TIER` pins
  the CRC tier instead.
- Requires `lzma-turbo` 0.10.2, which takes its CRCs from `crc-turbo`, so
  `crc-fast` is no longer in the binary.
- Builds with `ctutils` 0.4.4, which fixes non-constant-time mask generation
  and `u128` comparisons (RUSTSEC-2026-0385) in the SHA-2 and HMAC code.

## rarpar 0.9.2

- `auto --dry-run` assesses the PAR3 and PAR2 repairs the real run makes
  before its restores, as dry runs in the real run's order, and lists them
  as `par3_verify_repair` and `par_verify_repair` steps. A restore is
  deferred only to parity the assessment passes, and a parity set short of
  recovery data fails the dry run as its repair fails the real run, unless
  the other parity's passing sets list every file it left damaged, when the
  step is deferred to them (`deferred_to` `par3` for a PAR2 set, `par2` for
  a PAR3 set), as the real run repairs with PAR3 first and reassesses a
  short PAR3 set after PAR2. The dry run used to credit any parity set that
  listed a volume, and could pass where the real run stops at the failed
  parity repair. It exits with the code of the first failing step.
- `auto --dry-run` counts a damaged or missing volume as rebuilt by the PAR2
  or PAR3 repair before the restore only when that set lists the volume at
  its own path, not merely its file name, so a set under another root no
  longer defers an unrelated set's shortage. A name listed in another case
  counts where the volume's directory folds case, as discovery groups the
  set's volumes.
- `auto --dry-run` counts a `.rev` file of the set that a PAR2 or PAR3 set
  lists among the usable recovery volumes by the time the restore runs, so a
  restore that those repairs make sufficient is deferred to them instead of
  failed; the deferral names the `.rev` files alongside the volumes. A set
  with no `.rev` file on disk whose `.rev` files a parity set lists is a
  deferred step without a plan, where it used to be left out of the report.
- A dry run foresees the refusal the restore makes of an output or `.bad`
  name that a symlink holds, even one pointing nowhere, which it used to
  report as free.
- `par3 inside` keeps the passwords given by `--password-file`,
  `--password-env` and `--password-fd` when damage to an archive's signature
  or encryption header hides that its headers are sealed, so repairing that
  damage can rebuild the sealed `PAR3` record header instead of refusing.

- Require explicit native MD5 and Rust-only coverage evidence in the existing
  safety CI jobs; keep assembly as the default backend.

- Allow absent working directories while expanding PAR2 siblings; skip
  protected files at impossible volume lengths and all sub-header files unread.

- Resolve deferred PAR2 metadata before `par verify --name` selects a streamed
  file, retaining slice checksums and recovery counts from obfuscated siblings.
  Send tracing diagnostics to stderr so warnings leave JSON output parseable.

- RAR5 volume recovery allocates buffers for the useful volume length and
  creates read-ahead buffers only for multi-chunk restores (unrar-rs 0.13.0).

- Retain production compute-tile and source-batch defaults while exposing
  diagnostic-only controls for further validation.

- Reuse the initial PAR2 scan across recovery volumes and defer unrelated
  sibling header reads until verification needs recovery data. Preserve
  obfuscated volumes, including ones at a protected file name and length.
- Use ParPar's paired x86-64/AArch64 MD5 assembly where strict verification is
  already serial, preserving the available two-chain parallel pipeline, 16 KiB
  prefix, slice padding, and single-stream fallback.

- Add `rar test-volumes <REV>...`, which reads only the named `.rev` files and
  prints one line for each: `<path>: OK`, or why it failed (a CRC32 mismatch
  with the expected and actual values, an invalid header, a RAR 3.0 name-form
  volume with no checksum, a file that is not a recovery volume, a missing
  file, or `unreadable (<kind>)` with the I/O error kind for a file it cannot
  open or read, which does not stop the other files being tested). It exits 1
  unless every file tests OK. Unlike `rar t`, it does not go on to a set's
  other `.rev` files. `--json` prints a `rar_test_volumes` report (schema
  version 1) with each file's format, status and CRC32 values, and
  `status: "unreadable"` with the I/O error kind as `message` for a file it
  cannot read (unrar-rs 0.14.0).

- `rar restore-volumes --dry-run` and the restore step of `auto --dry-run` now
  plan the restore with the options a real run uses, and write nothing
  (unrar-rs 0.14.0). To judge the volumes they read every data volume of a set
  with `.rev` files in full, where `auto --dry-run` read only headers before.
  They name the volumes a restore would rebuild, count the usable recovery
  volumes that cover them, and count the damaged volumes it would set aside as
  `.bad`. Where the restore would fail, the plan fails with the restore's exit
  code: a set short of recovery volumes reports `insufficient recovery
  volumes: need M, have K for <names>` and exits 1, and without `--overwrite`
  an existing `.bad` backup (exit 3) or restored volume (exit 1) is refused in
  the restore's words.

- `auto --dry-run` counts a damaged or missing volume as repaired before the
  restore when its file name appears exactly among the protected files of a
  PAR2 set related to the RAR set or of a PAR3 set `auto` repairs. A set short
  of recovery volumes is deferred to that repair, not failed, when the volumes
  no parity names fit within its usable `.rev` files: the step passes, shows
  `[deferred]` in place of `[ok]`, carries `deferred_to` (`par2`, `par3` or
  `par2+par3`) in the JSON, and its message ends `; PAR2 repair runs first for
  <names>`. The dry run does not check that the parity holds enough recovery
  data for those volumes. A set whose restore cannot be planned is recorded
  as a failed step, `cannot plan restore: <error>`, and the other sets are
  still planned and the report printed. Each plan is listed as a
  `dry-run rar_restore_volumes` line and in the JSON report's
  `executed_actions`, and the discovery JSON of `auto`, `inspect` and
  `cleanup` gains a top-level `dry_run` flag.

- `rar restore-volumes` now prints its result, which it did not before:
  `restored M volume(s) (<names>) from K recovery volume(s) read`, where K
  counts every valid recovery volume the restore read and can exceed M, or
  `nothing to restore: all data volumes valid`, as a dry run says it too.
  `--json` prints a `rar_restore_volumes` report (schema version 1) with the
  dry run's plan or the real run's outcome. The plan gives each recovery
  volume's `slot` and `volume_number`. A data volume's `index`, a recovery
  volume's `volume_number` and the outcome's `missing_volume_numbers` are
  zero-based positions in the whole set, data volumes first.

- `rar restore-volumes`, its dry run and the restore step of `auto` refuse a
  named path that is not one of the set's volumes by its name, or that
  numbers a data volume past the set's count, and two files for one volume,
  with an error naming the paths and exit 1. A file found beside the named
  ones that does not fit the set is passed over (unrar-rs 0.14.0).

- Builds against unrar-rs 0.14.0. With unrar-rs 0.13.0's changes it also
  caches up to 64 RAR5 key derivations and keeps passwords and key material
  out of `Debug` output.

- `par3 inside` (EXPERIMENTAL) changes its on-disk layout: each archive or
  volume now carries its PAR3 carrier as one RAR5 service record named
  `PAR3`, placed before the end-of-archive header. The trailing and block
  layouts are gone, and `--layout` accepts only `service`. Archives
  protected by an earlier version do not verify with this one: remove their
  protection with that version, then insert again. Archives with encrypted
  headers (`-hp`) are now protected with their password (`--password-file`,
  `--password-env` or `--password-fd`; prompted for on a terminal): the
  record header is encrypted like the archive's other headers, and volume
  sets with encrypted headers are accepted, their order and completeness
  checked from the unsealed headers. Of several candidate passwords the
  next is tried only when one is rejected, so a damaged header is reported
  as damage, not as a wrong password. Without the password an `-hp` archive
  is refused for insertion, and verification reports its record header as
  unchecked (`"framing_checked": false` in the JSON host report, a new
  field). A damaged record header is now detected and rebuilt by repair.
  The RAR orchestration moved into the `rarpar` library (`par_inside`): it
  uses unrar-rs 0.14.0's service-record hooks and par3-rs 0.8.0's
  container-blind `embedded` sets. The experimental RAR4 PAR-inside path is
  dropped; RAR 2.9-4.x archives are refused.

## rarpar 0.9.1

### Fixed

- The `linux-x86_64-musl-direct` binary runs on x86_64 CPUs without AVX
  again. 0.9.0's was built on GitHub's Ubuntu 26.04 runner, whose C
  toolchain comes from Ubuntu's amd64v3 package variant: its gcc targets
  x86-64-v3 by default, and the musl `libc.a` it installs is built the same
  way. mimalloc's startup environment scan came out as AVX2 code, so every
  command, `--version` included, died with SIGILL before `main` (seen on a
  4-core Atom C3538). The Linux release builds now install the baseline
  amd64 toolchain packages and pass `-march=x86-64 -mtune=generic` to C code
  on x86_64. They also fail if the C compiler predefines anything past
  baseline x86-64 or a C runtime archive it links carries such instructions.
  The glibc, arm64, macOS and Windows binaries are unchanged.

## rarpar 0.9.0

### Changed

- Release archives and the package layout carry one `LICENSE` file: the
  rarpar terms, the unRAR restriction, and the full GPL-3.0 and Apache-2.0
  texts. `LICENSE.GPL-3.0-or-later` and `LICENSE.unrar-rs` are gone; the
  terms are unchanged.
- `par3 repair --backup` keeps the damaged file by moving it to `<name>.1`
  (or the next free number) and moving the rebuilt file into its name,
  instead of renaming the rebuilt file over it (par3-rs 0.7.1). On ext4 the
  rename over a file flushes the whole rebuilt file to disk before the
  command returns. That is the likely main cost behind a repair keeping
  backups running at 0.23–0.77× of `par2cmdline-turbo`'s on cloud block
  volumes in the 0.8.1 PAR2-against-PAR3 comparison; not yet re-measured.
  The rebuilt file claims the name with a no-replace rename (Linux and
  macOS), so a file another process creates there meanwhile fails the
  repair instead of being replaced. Repair without `--backup` is
  unchanged.
- `t` (test) decodes each file into a sink instead of extracting the
  archive into a temporary directory, so testing writes nothing; a 50 GiB
  stored release no longer needs 50 GiB free in `$TMPDIR`. A set holding
  symlinks, hard links or file copies still extracts into a temporary
  directory, because those members are checked against their targets.
  Each tested file prints `Testing  <name> OK`. On a 4-core Atom C3538,
  testing 248 MiB of stored media takes 0.20 s instead of 0.50 s.
- Stored members extract without a second copy of every byte for hashing,
  and large ones read ahead of the writes on a second thread, with
  decryption on a third (unrar-rs 0.11.2). On a 4-core Atom C3538 the
  stored-media cases move from 0.85–0.92× of UnRAR 7.23 to 1.17–1.57×, and
  encrypted stored media from 1.79× to 3.09×.
- The Linux musl binaries build mimalloc with transparent huge pages off by
  default (`MI_DEFAULT_ALLOW_THP=0`), so mimalloc no longer asks the kernel
  for huge pages. On a kernel with THP set to `madvise` or `always`, peak RSS
  roughly halves at the same wall time: on a 16-core Alder Lake, 67 → 20 MiB
  for an 820 KiB RAR5 archive and 105 → 49 MiB for a compressed binary set.
  The exception is RAR4 PPMd with a 32 MiB model, which runs about 6% slower
  (6.2 → 6.6 s). `MIMALLOC_ALLOW_THP=1` restores the old behaviour. The glibc,
  macOS and Windows binaries use the system allocator and are unchanged.
- The Windows build compiles without warnings: the 7z metadata code imports
  the Unix mode flag only where it applies it, and the terminal-echo test is
  Unix-only. No behaviour change.
- The 7z codec moves to sevenz-turbo 0.29.0, whose lzma-turbo requirement is
  a caret one, and `rarpar xz` to lzma-turbo 0.10.0, so the binary links one
  lzma-turbo; sevenz-turbo 0.27.0 pinned lzma-turbo to exactly 0.9.0. The
  RAR codec moves to unrar-rs 0.12.0, and its PPMd to ppmd-turbo 0.2.0.
  AWS-LC is `aws-lc-rs` 1.18.2 over `aws-lc-sys` 0.46 throughout. The sibling
  libraries are named by caret version floors instead of exact pins (par2-rs
  0.10.11, par3-rs 0.7.1, unrar-rs 0.12.0), so their patch releases unify with
  a consumer's.
- Failures are read from those libraries' typed errors instead of their
  messages. A RAR member above a resource limit, or one whose dictionary or
  PPMd model the allocator refuses, exits with `EXIT_RESOURCE`. `rarpar xz`
  reports lzma-turbo's memory limit as a resource limit. The 7z facade takes
  "Unexpected end of data" from a block error's I/O kind rather than from a
  search of its message.

### Benchmark harness only

- The PAR3 suite's `fleet` profile follows the usenet posting census: four
  posting shapes (1.5 MiB blocks at 10% over 10 x 30 MiB; 10 MB blocks at
  20%, 4 MiB blocks at 10% and 512 KiB blocks at 2% over 1 GiB), each as a
  Cauchy and an FFT set, plus the ZIP-inside set. No version impact.
- `rarpar-bench par3 run` runs PAR2 rows on each shape's Cauchy set:
  `par2-rs`, and `par2cmdline-turbo` with `--par2`, creating, verifying and
  repairing at the same block size, recovery count and damage. Results
  schema `rarpar-par3-bench-v4`; v3 files still read. No version impact.
- The separate `par3 versus` run and `par3 versus-report` are gone:
  `par3 versus-render` draws the PAR2-against-PAR3 charts from suite results,
  one SVG per shape and op with `par2-rs`, `par2cmdline-turbo`,
  `par3cmdline` and `rarpar par3`, each codec, against `par2cmdline-turbo`.
  Repair rows say **retains file** or **in place**. The fleet `versus` key is
  removed. No version impact.
- `rarpar-bench par3 tables` prints the benchmark page's PAR3 tables, each
  per-set cell as rarpar's median wall seconds and then the reference ÷
  rarpar ratio, `4.4 (14×)`, with two decimals below 0.1 s. No version
  impact.
- PR review fixes, no version impact:
  - `--candidate-arg` reaches the `par2-rs` rows.
  - The untimed PAR2 seed runs only when `verify` or `repair` is selected.
  - The fleet plan names only the selected ops for the PAR2 rows.
  - `par3 versus-render` reads every arm from the first `--target`.
  - An unmeasured repair row keeps its retains-file or in-place mark.
  - Each machine's group states its own runs per arm and names any arm
    with fewer successful runs.
  - Inputs from different rarpar versions, or whose shape differs in file
    layout or damage targets, are refused.
  - A shape ID that is not a plain file-name component is refused.
  - `par3 tables` reads PAR-inside cells at the carrier row's worker count
    whatever `--workers` says.
  - The published charts render byte-identical.

### Documentation only

- The benchmark page's PAR3 sections and its PAR2-against-PAR3 section come
  from a `rarpar 0.8.1` round on Alder Lake and Denverton over the census
  shapes, with eight charts under `docs/par3-versus/`; the same round
  re-measures both machines' RAR and PAR2 rows, which were carried from
  `rarpar 0.3.3`. The page records that `par3cmdline` protects 200 + 20
  Cauchy blocks with GF(2^16) where `rarpar 0.8.1` picks GF(2^8). No version
  impact.

## rarpar 0.8.1

### Changed

- `par create` uses a 192 MiB default transform processing budget and parallel
  source hashing in single-pass mode. `--memory-mib` remains the explicit
  processing limit and can select a larger or smaller transform budget.
- Stored RAR extraction can preallocate output blocks up to the bytes confirmed
  present in its input volume segments, reducing allocation work on supported
  filesystems without trusting an overstated output size.

### Benchmark harness only

- The fleet's on-host UnRAR oracle (`unrar-portable-onhost`, Linux arm64)
  links dynamically against the host's glibc. `fleet build-unrar` runs the
  stock makefile with only `CXX=g++` and keeps the stock `LDFLAGS`, where it
  used to add `-static`. A static glibc link cannot back UnRAR's
  wide-character console output: the binary jumped to a null pointer inside
  `fputws` the first time it printed its banner, so every RAR suite on the
  first 0.8.0 fleet round's Cortex-A72 host failed with the oracle
  segfaulting. The build now refuses a result that is not an executable for
  the host's architecture, or that is killed by a signal or does not print
  UnRAR's banner when run with no arguments, before installing it.
  `unrar-build.json` records the shared libraries and the banner in place of
  `static_link`. No version impact of its own.

### Documentation only

- The benchmark page and the README's performance table carry the `rarpar
  0.8.0` fleet round for the seven cloud machines (Zen 4, Sapphire Rapids,
  Skylake-SP, Haswell, Cortex-A72, Neoverse N1, Neoverse V2), with their 14
  charts regenerated. Alder Lake, Zen 2, Denverton and both Apple M5 Max lanes
  are carried from the 0.3.3 publication, marked †, pending a re-measure. The
  Linux arm64 UnRAR reference is now the dynamically linked on-host build
  above. A new PAR3 section compares `rarpar par3` with `par3cmdline 0.0.1` on
  the same seven machines. No version impact.

## rarpar 0.8.0

A minor bump, as for 0.7.0: a command line that 0.7.0 accepted
(`--no-backup`) is now a usage error.

### Changed

- `par3 repair` and `par3 inside repair` keep no backup of a damaged file by
  default: the rebuilt file replaces it, and the damaged bytes are not kept.
  The new `--backup` keeps the damaged file as a numbered backup
  (`NAME.1`, or the next free number), as both did by default before.
  `--no-backup` is removed, and passing it is a usage error (exit 2), as it
  is on `par3 verify`, which accepted it and ignored it. `auto` mode's PAR3
  repair keeps no backup either. The par3cmdline front end's `r` and `rs`
  keep the `.1` backup as par3cmdline does.
- On par3-rs 0.7.0, a repaired file that can be neither cloned nor patched
  in place is staged by copying the bytes its source holds intact in
  sequential runs, and the rebuilt extents are written whole, in offset
  order, where the memory budget allows, rather than in one piece per stripe
  pass.

### Release workflow

- The musl archives now use mimalloc as their global allocator. The
  `musl-allocator` feature has been a default feature since 0.3.2, but the
  release jobs build with `--no-default-features` and an explicit feature
  list that left it out, so the musl archives of 0.3.2 through 0.7.0 used
  musl's own allocator. The musl rows now list `musl-allocator`, and the job
  fails if a musl binary carries no mimalloc.
- AWS-LC is built the way weaver builds it, in the release jobs and in CI:
  from source by the aws-lc-sys cc builder, linked statically, with assembly
  and not size-optimised (`AWS_LC_SYS_USE_SYSTEM=0`, `AWS_LC_SYS_STATIC=1`,
  `AWS_LC_SYS_SMALL=0`, `AWS_LC_SYS_CMAKE_BUILDER=0`, `CARGO_INCREMENTAL=0`).
  On Windows it compiles with clang-cl, where x86_64 used MSVC's `cl`
  before, and never falls back to aws-lc-sys's prebuilt NASM objects
  (`AWS_LC_SYS_PREBUILT_NASM=0`).
- The release jobs pass per-target `CFLAGS_<target>`/`CXXFLAGS_<target>` to
  every C dependency: `-DNDEBUG -ffunction-sections -fdata-sections
  -fvisibility=hidden` on Linux and macOS (with `-mno-outline-atomics` on
  aarch64 musl) and `/O2 /DNDEBUG /Gy /Gw` on Windows. AWS-LC's C assertions
  are now compiled out, as in its own release builds. No flag sets `-O3`:
  the release profile already compiles AWS-LC at `-O3` (`/O2` with clang-cl),
  and a level in CFLAGS would override the `-O0` its jitterentropy sources
  need. On Windows the flags are set on the build step only, not job-wide:
  the runner's target is also its host, so job-wide flags reached the host
  build of the release job's `xtask` steps, where `ring` (a dependency of
  `xtask` only, never of rarpar) broke on them. On aarch64 ring switches to
  the GNU clang driver, which rejects the cl-dialect flags; on x86_64 the
  docs step runs under Git Bash, whose path conversion turned `/O2` into a
  Windows path. That stopped the first 0.8.0 release run on both Windows
  targets before anything was published.
- The release job's AWS-LC check (`confirm-native-code.sh`/`.ps1`, replacing
  `confirm-aws-lc.*`) now reads the aws-lc-sys build output as well as the
  dependency graph, and the binary: it fails unless AWS-LC came from the cc
  builder, statically, without `OPENSSL_SMALL` or `OPENSSL_NO_ASM`, with its
  C sources at `-O3` (`/O2`) and its six jitterentropy sources at `-O0`
  (`-Od`), and unless the stripped binary still carries AWS-LC's assembly
  (and mimalloc on musl). CI's `target-checks` lanes now build the release
  feature list in release mode with the same flags and run the same check.

### Benchmark harness only

- `rarpar-bench par3` and the fleet `macro-par3` suite run every `rarpar`
  create and repair buffered, one `rarpar-wN` row per worker count (and per
  kernel variant), and never pass `--fsync`: durability is a consumer
  concern, not a PAR3 one. The durable rows, the `rarpar-wN-buffered` rows
  and the report's durability column are gone. The `--help` probe stays for
  older candidates: `--buffered` is passed where `par3 create|repair --help`
  lists it (0.6.x and earlier), and an op that lists neither switch
  (`par3 repair` before 0.7.0) runs the plain command with a note in the
  results. `engine_perf` rows and stage breakdowns, and the PAR3 arms of
  `par3 versus`, run buffered too. `--durability` is removed and
  `par3.durability` is a fleet config error. `results.json` moves to schema
  `rarpar-par3-bench-v2`, which drops the durability fields and adds
  `buffered_args` and `buffered_unsupported`; the v2 harness refuses a v1
  file. No version impact of its own.
- `rarpar-bench par3` and the fleet `macro-par3` suite split every `rarpar`
  repair row in two. `rarpar-wN` repairs in place and keeps no backup; the
  new repair-only `rarpar-wN-backup` keeps a numbered `.1` backup of every
  file it repairs, as par3cmdline does, so it is the row that is like for
  like with the reference on bytes written. Each row's switch comes from
  `rarpar par3 repair --help`: `--backup` for the `-backup` rows where the
  help lists it, `--no-backup` for the in-place rows where it lists that
  (0.7.0 and earlier); a help that lists neither runs only the `-backup`
  rows, plain, with a note. A repair whose numbered backups contradict its
  row fails as `backup-mismatch`. A PAR-inside set keeps its one compatible
  `rs` row. The report, the repair SVG labels, `par3 matrix` and the fleet
  plan name the like-for-like rows. `results.json` moves on to schema
  `rarpar-par3-bench-v3`, adding `backup_args` and `in_place_unsupported`;
  the v3 harness refuses v1 and v2 files. `par3 versus` gives each PAR3 arm a
  `-backup` repair twin on the same set, reports what each repair left
  behind and whether each PAR2/PAR3 pair is like for like on bytes written,
  and moves to schema `rarpar-par3-versus-v2`, refusing v1. No version
  impact of its own.
- An `engine_perf` create or repair counts as buffered only on its own
  output evidence: a build that synced, or cannot show it did not, fails
  its timed row as `engine-not-buffered` and has its untimed stage breakdown
  flagged. The report no longer says a PAR-inside set's compatible repair
  runs buffered; it syncs the rebuilt carrier. No version impact of its own.
- `rarpar-bench par3 run` gains an untimed Linux perf pass after each
  covered op's timed runs, on the plain sets: `--perf-stat N` runs every
  reference and `rarpar` row of `--perf-ops` (default `repair`) N times
  under `perf stat`, and `--perf-record SET` runs each `rarpar` row of that
  set once under `perf record` (`--perf-freq`, default 499), kept as perf
  script text and folded stacks under `--perf-out`. `results.json` gains
  `perf` and `perf_runs`, the report a counter table per row, and a pass
  that was skipped, had a perf run fail, or ran nothing writes
  `INCOMPLETE.txt`. A fleet `linux-perf` machine with `macro-par3` now runs
  it (`perf.par3_ops`, default `["repair"]`, and `perf.par3_record_sets`)
  and warns `par3-perf-incomplete` when it falls short. Until now the
  fleet's perf pass covered only the corpus suites, so macro-par3 rows never
  ran under perf, and the plan's perf line listed the record cases whether
  or not they ran ("(none)" when there were none). The plan now names only
  what runs, and a `samply` machine that runs no corpus suite no longer
  tries to profile corpus cases. No version impact of its own.

## rarpar 0.7.0

A minor bump, as for 0.4.0 and 0.6.0: a command line that 0.6.x accepted
(`--buffered`) is now a usage error, and a JSON field is gone.

### Changed

- On par3-rs 0.6.0, which issues no storage barriers, `par3 create`,
  `par3 repair` and `par3 inside insert|repair|remove` no longer fsync what
  they write by default. Outputs are still flushed and authenticated before
  installation, but a crash can lose them. `par3 create -` from standard
  input follows the same default.
- `par3 create --buffered` and `par3 inside insert --buffered` are removed;
  buffered output is the default, and passing `--buffered` is a usage error
  (exit 2). The `"buffered"` field of the `par3 create` JSON report is gone.

### Added

- `--fsync` on `par3 create`, `par3 repair` and
  `par3 inside insert|repair|remove`: once the run has succeeded, every file
  it wrote (the installed carriers, repaired files or archive volumes) is
  opened and synced. Parent directories are not synced. These reports carry
  `"fsync": true|false`. `auto` mode repair has no `--fsync` and does not
  sync.

### Fixed

- On Windows, `rarpar rs` of a damaged ZIP that carries its own PAR3
  packets (PAR-inside self-repair) failed with "The process cannot access
  the file because it is being used by another process" when it moved the
  damaged carrier to `.1`, and left the rebuilt `par3_<id>_0.tmp` beside it.
  par3-rs 0.6.1 shares delete access on its view of the carrier, so the
  rename succeeds as on other platforms.

### Release workflow

- Release binaries are now built with the workspace release profile (fat
  LTO, one codegen unit, stripped symbols, abort on panic) on every
  platform. The release job builds the crate as packaged for crates.io,
  where the workspace profile does not apply, so the binaries of 0.2.1
  through 0.6.2 were built with Cargo's default release profile instead:
  the Linux and macOS binaries kept their symbol table, and a panic
  unwound rather than aborting. The job now reads the profile from the
  workspace `Cargo.toml`, passes it to the build, and fails if a Linux or
  macOS binary still carries a symbol table.
- Windows release binaries, and the Windows binaries CI tests, now reserve
  the 8 MiB main-thread stack that `.cargo/config.toml` asks for. Both
  workflows set `RUSTFLAGS`, which replaces the config's `rustflags`, so
  the Windows binaries of 0.3.0 through 0.6.2 reserved the MSVC default of
  1 MiB. The release job now checks the reserve in the built binary.
- The release build runs as one job per OS (`build-linux`, `build-macos`,
  `build-windows`), and CI's `platform-tests` and `target-checks` are split
  the same way, so no job carries another OS's steps only to skip them.
  The step bodies live in `.github/scripts/release/` and
  `.github/scripts/ci/`. Check names (`build-<platform>`,
  `platform-tests-<platform>`, `target-checks-<platform>`) and artifact
  names are unchanged. This restructuring carries no version impact of
  its own.

### Test builds

- The workspace test profile drops debuginfo, split-debuginfo and incremental
  compilation, and dev/test builds optimise only the crates that dominate test
  time (reedsolomon-rs, par2-rs, par3-rs, ppmd-turbo, blake3, zlib-rs,
  lzma-turbo at opt-level 3; debug assertions and overflow checks
  stay on). Measured locally, the test phase of every lane falls 3x to 20x
  (platform lane 107 s to 32 s, par3-rs 83 s to 12 s, reedsolomon-rs 86 s to
  5 s); test binaries at opt-level 3 cost more to compile, and sccache cannot
  cache them. No version impact: only the root dev and test profiles change.

### Benchmark harness only

- The bench harness (`bench/rarpar-bench`) gains a `fleet` PAR3 profile for
  the `macro-par3` fleet suite: Cauchy and FFT pairs at the small and medium
  shapes, Set A, the over-PAR2-cap Set C FFT shape, and PAR-inside repair of
  a ZIP. `par3 render` draws the PAR3 SVGs, and the fleet collector now
  renders them per platform. These harness changes carry no
  version impact of their own.
- The harness probes each candidate's `par3 create|repair --help` for
  `--fsync` or `--buffered` to learn which durability a plain command gives
  and which switch selects the other, so durable rows against rarpar 0.7.0
  run with `--fsync` and rows are labelled by the mode that ran.
- `rarpar-bench fleet` benchmarks the published rarpar release, run natively
  on each host. `[machines.bundle] source = "release"` (the default) with a
  `tag` or `version` downloads each host platform's release asset and the
  release's `SHA256SUMS` from GitHub, refuses an asset whose sha256 does not
  match, and stages the unpacked `rarpar` (`rarpar.exe` from the Windows zip),
  all before any credential check, host probe or launch; the asset, its digest
  and the release are recorded in the run state and `BUILDINFO.json`.
  `fleet plan --stage` runs that download, verification and staging as a dry
  check that contacts no host. The container build is gone:
  `bundle.source = "docker"`, the `image`, `build_host`, `rust_target` and
  `crt_static` bundle keys, `[fleet] docker` and `capabilities.docker` are
  config errors, and `prebuilt` remains for dev spot tests. No version impact
  of its own.
- The fleet builds no oracle on the orchestrator and runs nothing in a
  container. RARLAB publishes no Linux arm64 UnRAR, so a Linux arm64 host
  builds its `rar` oracle itself at run start with the new
  `unrar-portable-onhost` recipe. The orchestrator ships the sha256-pinned
  `unrarsrc` tarball, and `rarpar-bench fleet build-unrar` checks it again,
  refuses a makefile that carries `-march`, `-mcpu` or `-mtune`, runs the
  stock makefile with only `CXX=g++` and a static link and with the flag
  variables removed from make's environment, refuses a dynamically linked
  result or one that misses its `binary_sha256` pin, and records
  `results/unrar-build.json`. `recipe = "unrar-portable"`, which built UnRAR
  in a container, and `lane = "docker-cpu"` are config errors. No version
  impact of its own.

## rarpar 0.6.2

### Fixes

- `xz compress --sidecar`, `par3 archive` and `par3 create -` refuse (exit 3)
  a planned set file that exists as a directory or other non-regular file,
  `--overwrite` or not, before replacing anything; `xz compress` and
  `par3 archive` replaced the archive and then failed to install the set.
- `par3 create OUTPUT -` takes a `.par3` suffix in any case as the set's
  suffix, as `par3 create` over files does: `SET.PAR3` writes `SET.par3` and
  `SET.vol0+1.par3`, not `SET.PAR3.par3` and `SET.PAR3.vol0+1.par3`.
- `par verify --name` from standard input keeps its verification buffers
  within `--par3-memory-mib` instead of up to 64 MiB beyond it; a stream
  ending inside a slice still reports that slice missing.
- `rar list`, `rar test` and `rar extract` read the whole volume set when the
  archive is named in another case than its volumes on a filesystem that
  ignores case (macOS and Windows by default): `rar list SET.part01.rar` over
  `set.partNN.rar` read the named volume alone. The match follows the
  filesystem rather than the platform: a volume in another case joins when
  its name respelled in the archive's case opens the same file, so a
  case-sensitive volume keeps `SET.*` and `set.*` apart on any platform.

### Changed

- `par create` (PAR2) is faster on narrow slices with many recovery blocks,
  and at more than one thread, on par2-rs 0.10.9, without raising peak
  memory by more than 1 MiB: 10 x 100 MiB at 32,008-byte slices with 3,277
  recovery blocks takes 4.9 s instead of 61.8 s single-threaded, and 1 GiB
  with 32,768 recovery blocks 9.7 s instead of 13.2 s at 8 threads. A create
  issues about half the seeks it did.
- `par create` (PAR2) reads less on the same shapes: a multi-pass create
  reads its sources once fewer, and staged volumes are checked with one read
  each instead of a re-read of every recovery packet. With 32,768 recovery
  blocks over 10 x 100 MiB it reads 2.83 GB instead of 4.28 GB and takes
  15.7 s instead of 17.5 s single-threaded on Apple silicon performance cores.
  Output is unchanged.
- `par create` (PAR2) on Linux sizes its default memory limit from the
  container's cgroup memory limit when that is below physical memory, so a
  create in a memory-limited container no longer plans for an eighth of the
  host's memory.
- `rarpar auto` reads each PAR2 volume through a full packet scan twice per
  run instead of five times: the repair takes the packet set discovery
  loaded, and the rediscovery after a repair keeps the classification and
  set of every volume whose length, mtime and inode are unchanged and were
  last written at least 2 s before discovery read them. Repairing one
  damaged slice of 10 x 100 MiB with a 156 MB PAR2 set reads 2.51 GB instead
  of 2.98 GB and takes 1.04 s instead of 1.62 s on Apple silicon
  performance cores, at the same peak RSS.
- `par verify --name` from standard input verifies against the PAR2 set it
  already loaded instead of scanning every volume a second time: checking a
  100 MiB file against a 156 MB set reads 262 MB instead of 418 MB, takes
  0.33 s instead of 0.53 s and peaks at 7.6 MB RSS instead of 32.7 MB on
  Apple silicon performance cores. Its output is unchanged.

### Library versions

- par2-rs 0.10.9 (pinned exactly): the faster and leaner create above, the
  cgroup-aware memory default, `VerificationSession::with_par2_set`, and
  repair reads without a seek per slice.
- par3-rs 0.5.2 (pinned exactly, was 0.5.1): adds the experimental
  `inside::rar4` module, which no `rarpar` command uses. PAR3 behavior is
  unchanged.
- unrar-rs 0.11.0: unchanged.

## rarpar 0.6.1

### CLI Changes

- New `rarpar xz` commands: `compress`, `decompress`, `test` and `list` for
  `.xz` files, on `lzma-turbo` 0.9.0. Compression takes the xz presets
  (`--level` 0-9, `--extreme`), a `--check` of `crc32`, `crc64` (default),
  `sha256` or `none`, and `--block-size`, and compresses up to `--threads`
  blocks at once; the bytes do not depend on the thread count. Decompression
  decodes multi-block files on several threads within `--memory-mib` (default
  1024), handles concatenated streams and padding, and verifies every check.
  `-` reads standard input or writes standard output, and an absent INPUT is
  standard input when it is piped. Every action streams a pipe in bounded
  memory: decompression and `test` decode a pipe on several threads, and
  `list` reads a pipe in one pass and names what that cannot report. Inputs
  are always kept,
  existing outputs need `--overwrite`, outputs keep the input's permissions
  and modification time, and `--json` reports every action.
- `par3 create OUTPUT -` makes a PAR3 set for one file read from standard
  input in one pass, in memory bounded by the recovery blocks, with no
  temporary files. It requires `--name`, `-s/--block-size` and
  `-c/--recovery-count`, and refuses the options that depend on the stream's
  length. `par3 create`'s `-s` default of 1 MiB is unchanged for files.
- `par verify SET --name NAME` verifies one protected file read from standard
  input, reporting damaged and missing slices and whether the set could repair
  them. `par repair` exits 2 when given `-` or `--name`.
- The global `-o/--output` directory is no longer dropped when a command also
  takes a positional OUTPUT: for `xz compress`, `xz decompress`,
  `par create`, `par3 create` and `par3 archive`, a relative OUTPUT is placed
  under it and an absolute one wins. Inputs are still found where they were:
  `par create`'s `--base-path` defaults to the parent of OUTPUT as typed.
- `par3 create -` no longer needs the `sevenz` feature.
- `xz compress --sidecar par2|par3` and `par3 archive --sidecar par2|par3`
  write a conventional PAR2 or PAR3 set beside the archive in the same pass,
  from the bytes as they are written: no read-back, no temporary files, memory
  bounded by the recovery blocks within `--par3-memory-mib`. The block size
  and recovery count are fixed up front (`--sidecar-block-size` and
  `--sidecar-recovery-count`; aliases of `-s` and `-c` on `par3 archive`). An
  archive on standard output needs `--sidecar-name` (exit 2 otherwise). A PAR2
  sidecar is byte for byte the set `par create` makes from the finished
  archive. `--format 7z --sidecar par2` is refused: the 7z start header is
  written last, after PAR2's whole-file MD5 has passed it.
- RAR3 PPMd members extract faster: `unrar-rs` 0.11.0 decodes them through
  the `ppmd-turbo` crate, 1.16-1.71x faster than 0.6.0 on the RAR4 PPMd
  fixtures (32 MiB order-16 member: 3.41 s wall, from 4.71 s). Output is
  unchanged, and a PPMd stream that overruns its packed data by more than 64
  bytes now fails at that symbol rather than at the next output flush. The
  `ppmd-debug` feature and `UNRAR_RS_RAR4_DEBUG_PPM` are gone.
- The libraries `rarpar` links changed license: `reedsolomon-rs` 0.4.10 and
  `par3-rs` 0.5.1 are Apache-2.0, and `unrar-rs` 0.11.0 is Apache-2.0 plus
  the unRAR license restriction. `par2-rs` stays GPL-3.0-or-later. The CLI
  itself is unchanged: GPL-3.0-or-later with its section 7 permission to
  combine with `unrar-rs`, and its binaries still carry the unRAR
  restriction.
- FFT-codec PAR3 repair needs less memory and runs faster: 1.2 to 1.9
  times faster on the measured hosts, and the 4096 × 16 KiB repair's charged
  peak falls from 137.9 MB to 15.8 MB. On AMD CPUs with AVX2 kernels, FFT
  create and repair also take a four-step transform where it measured
  faster. Output is unchanged.

### Fixes

- `par3 create -` and `--sidecar par3` under `--overwrite` refuse (exit 3) a
  stream too short for a block when the previous set's volumes would remain.
- `par3 create -` and `--sidecar par3` stop at the first input block
  GF(2^16) cannot hold, instead of first taking in the rest of the read.
- `par3 create -` makes its output directory and checks that it takes files
  before reading standard input, rather than after consuming the stream.
- `--json xz` reports `--delete-sources` and a missing INPUT at a terminal as
  its one JSON failure document, not a plain-text error.
- `par verify --name` refuses (exit 2) a NAME that more than one file in the
  set answers to, instead of verifying the stream against the first.
- `par verify --name` checks a file the set has no slice checksums for by its
  length and whole-file MD5, as `par verify` does on disk, instead of failing;
  the `--json` report's `stream.slice_checksums` says which check ran.
- `rar extract` accepts a header-encrypted archive or a volume set named
  without a directory (`rar extract set.part1.rar`), instead of failing with
  "No such file or directory"; `./set.part1.rar` already worked.
- `rar test` and `rar list` read the whole volume set the named archive
  belongs to, as `rar extract` does. `rar test` failed every multi-volume set
  ("unexpected EOF while copying member data", or "encrypted data not aligned
  to AES block size" for an encrypted member split across volumes), and
  `rar list` named only the members that start in the named volume.

### Library versions

- unrar-rs 0.11.0: RAR3 PPMd decoding through `ppmd-turbo` 0.1.1, a
  caller-set bound on the PPMd model arena (`Limits::max_ppmd_arena_size`,
  default the format's 256 MiB), and the move to Apache-2.0 plus the unRAR
  restriction.
- par3-rs 0.5.1 (pinned exactly): the move to Apache-2.0, an FFT decode
  that keeps two banks of `capacity` rows (lower charged memory, faster
  repair), and the four-step transform on AMD CPUs with AVX2 kernels.
- reedsolomon-rs 0.4.10: the move to Apache-2.0, and the four-step transform
  with its CPU gate.
- par2-rs 0.10.8: unchanged.

## rarpar 0.6.0

### CLI Changes

- `par verify` and `par repair` read a damaged file once. The strict pass
  checks every slice's CRC32 and MD5 beside the whole-file hash and runs to
  the end of the file, so a damaged file no longer costs a second full read;
  verdicts are unchanged. Clean files pay more CPU for the slice hashes.
- `par repair` no longer re-reads and re-hashes the recovery packets the set
  scan already authenticated while their volumes are unchanged on disk.

- The format probes that read the first bytes of every file in a directory
  (PAR3 sibling discovery and `auto` classification) no longer pull in
  read-ahead (random-access advice on Linux, `F_RDAHEAD` off on macOS). A
  Linux NFS client that had cached a probed file's read-ahead split every
  later mebibyte read of that file into two requests; `par3 verify` now
  reads a file over NFS in whole-mebibyte requests.
- `par3 verify` and `par3 repair` verify a source on an NFS or SMB mount in
  one pass, hashing it whole and by block together, so a damaged file is not
  read over the network twice; files on a local disk are still hashed whole
  first.
- `par3 verify` and `par3 repair` read a source in whole-mebibyte requests
  instead of 64 KiB ones, and repair reads each recovery and data packet it
  uses once, authenticating it from the bytes it decodes.
- `rar restore-volumes`, and the extraction commands that restore a missing
  volume from RAR3 (RAR 2.9-4.x) `.rev` files, rebuild those volumes about
  eight times faster: the decoder is applied as a matrix to whole regions on
  every core instead of byte column by byte column. Restored volumes are
  byte-identical to before.
- Restoring several missing volumes from RAR5 `.rev` files multiplies on every
  core: about twice as fast with eight of 41 volumes missing.
- Restoring from `.rev` files reads and checks the volumes side by side,
  hashes restored volumes as they are written, and for RAR5 checks the intact
  data volumes during the decode instead of reading them twice. Restoring a
  2.1 GB set with one or eight of 41 volumes missing now takes about 0.25 to
  0.33 s for either RAR3 or RAR5, against 1 to 5.6 s for RARLAB unrar 7.20.
  Damaged volumes are renamed to `.bad` exactly as before.
- **Experimental:** `rarpar par3 inside insert|verify|repair|remove` embeds
  PAR3 recovery inside existing RAR5 archives and RAR5 volume sets made by
  RARLAB rar, verifies and repairs them from it, and takes it out again. The
  region layout is not part of the PAR3 specification yet: it may change
  before it is stable, and output from this version may not verify with a
  later one. Every run says so on stderr (silenced by `--quiet`), `--json`
  reports carry `"experimental": true`, and the help text starts with
  "EXPERIMENTAL:". No flag is needed to run it. The par3cmdline, unrar and
  7-Zip front ends do not read these regions.
- One PAR3 set covers a whole volume set, with one File packet per volume.
  Each File's chunks are the archive's bytes before the region, one
  unprotected chunk holding the region, and the bytes after it, so the File's
  hash is the hash of the original archive. Archive bytes are never changed,
  and no RAR archive is created or recompressed.
- `--layout trailing` (the default) appends the region after the
  end-of-archive header and any volume padding. It works on every RAR5
  archive, including ones with encrypted headers (`-hp`) and locked ones.
  `--layout service` instead places a stored `PAR3` service header with the
  skip-if-unknown flag before the end-of-archive header; it is refused for
  `-hp` and locked archives. `--layout block` uses an unassigned header type
  with the skip flag and is kept for comparison only.
- Reader behaviour after insertion, across 15 RARLAB-made fixtures (stored,
  compressed, solid, recovery record, quick open, comment, encrypted files,
  encrypted headers, locked, service headers, many files, SFX, and stored,
  recovery-record and solid volume sets) and one 4.6 GB archive, each listed,
  tested and extracted by RARLAB unrar 7.23, 7-Zip 7zz and unrar-rs and
  compared with the archive before insertion: trailing gives the same result
  in unrar and unrar-rs, and 7-Zip warns "data after end of archive"; service
  gives the same result in all three; block makes 7-Zip refuse the archive and
  unrar-rs warn about an unknown header.
- `--placement spread` (the default) gives every volume the set's metadata
  and an even share of the recovery packets, so any one volume, the first and
  last included, can be rebuilt. `last` puts all recovery in the last volume
  and cannot rebuild that volume; `independent` writes one set per volume and
  cannot rebuild any lost volume. Rebuilding a lost volume needs about one
  volume's worth of recovery: on a 1 GiB set of ten volumes it failed at 2%
  and 5% and succeeded at 11%, 12% and 15%.
- `insert` takes `-s`, `-c` and `-r` (5% by default) as `par3 create` does;
  the default block size is the smallest power of two from 4096 that keeps
  at most 2048 blocks. Output goes to `-d DIR` or, with `--in-place`, over the
  input. Insertion is deterministic: the same archive and options give the
  same bytes. RAR4 archives, unknown trailing data and archives that already
  hold PAR3 packets are refused.
- `verify` finds the other volumes of a set by the names recorded in the set
  and by `.partN.rar` numbering, follows renamed sets, and reports each
  volume's data and region separately. A missing volume that no set covers
  is reported and fails the run.
- `repair` rebuilds damaged and missing volumes in place, keeping numbered
  backups (`--no-backup` to drop them), or into `-d DIR`. It rebuilds the
  region as well as the data: the layout and packet count are solved from the
  region's checked length, and lost recovery packets are recomputed from the
  rebuilt data, so the output matches the protected file byte for byte.
- `remove` writes the archives without their regions, checked against the
  hash recorded in the set; the result is byte-identical to the original.
- On 1 GiB (one archive, stored random data) inserting took 0.72, 0.88 and
  1.5 s wall at 2%, 5% and 15%, for regions of 22, 55 and 162 MB, and
  repairing burst or scattered damage took 1.6 to 2.6 s. RARLAB `rar` adds a
  recovery record of about the same size in 1.0 to 1.7 s and repairs a burst
  in 4.4 to 8.8 s; at 2% it could not repair the scattered damage PAR3
  repaired. Neither recovers an archive whose end, with the region, is cut
  off.
- RARLAB `rar r` on an archive holding a region: with the archive intact, or
  with only the region damaged, it reports nothing to repair and writes
  nothing. With damaged data and a recovery record it writes `fixed.NAME`,
  repaired and byte-identical to the original archive, without the region,
  for all three layouts; inserting again under the original name reproduces
  the protected file byte for byte. Without a recovery record it writes
  `rebuilt.NAME`, also without the region, with the damaged data still
  damaged; `par3 inside repair` restores that archive exactly.
- New `sevenz` feature, on by default, brings in sevenz-turbo (7z reading
  and writing) and blake3. Builds without it behave as 0.6.0 did.
- `rarpar par3 archive OUTPUT.7z INPUTS...` writes a 7z archive and computes
  its PAR3 recovery data from the bytes as they reach the disk, in one pass,
  without reading the archive back. By default the set is written beside the
  archive as `OUTPUT.par3` and recovery volumes, laid out as
  `par3 c -s<size> -c<count>|-r<percent>` lays them out over the finished
  archive; with `--inside` it is appended after the 7z end header, laid out
  as `par3 i -r<percent>` appends it. 7z readers stop at the end header and
  ignore it. Options: `--base-path`, `--level 0..9` (0 stores), `--filter`
  (x86, arm, arm-thumb, arm64, ia64, sparc, ppc, riscv), `--no-solid`,
  `-s`/`-c`/`-r` for the sibling set, and `--inside` with `-r 0..250`.
  Archives that fit in half of `--par3-memory-mib` are held and coded at the
  end; larger ones are coded as they stream. A final layout no streaming lane
  covered falls back to one read of the finished archive, reported as
  `read_back` in `--json` output. Every non-Creator packet is byte-identical
  to par3cmdline 0.0.1's over the same archive.
- `rarpar par3 archive --format zip OUTPUT.zip INPUTS...` writes a ZIP
  instead, through the zip crate: each file stored (`--level 0`) or deflated
  on its own through flate2's zlib-rs backend at `--level 1..9`, with no
  encryption. Deflate runs as one stream per member, on one thread. The
  writer streams, with data descriptors, so no byte is rewritten; members
  larger than 4 GiB less 16 MiB get ZIP64 sizes from the start, and the archive gets the
  ZIP64 end records when it passes 4 GiB or 65,535 entries. Directories are
  stored with a trailing slash, and every entry keeps its modification time
  (local time, 1980 to 2107) and, on Unix, its permission bits. `--filter`
  and `--no-solid` are 7z only and refused with `--format zip`. The sibling
  set is laid out as for 7z. With `--inside` the set follows par3cmdline's
  ZIP layout: the end records (22 bytes, or 98 with the ZIP64 records) form
  their own protected chunk after the data chunk, the packets follow as an
  unprotected chunk, and a copy of the end records ends the file as a fourth
  chunk, protected by the same blocks as the original. Every non-Creator
  packet is byte-identical to par3cmdline 0.0.1's `i -r<percent>` over the
  same ZIP, and with the same Creator text so is the whole file. `--json` output now names the `format`.
- Where `--format zip --inside` differs from the request it was built to:
  - The copy of the end records after the packets is protected, as
    par3cmdline protects it, rather than only the original archive's bytes.
  - The central directory stays where the writer put it and only the end
    records are copied after the packets, as par3cmdline lays it out. The
    zip crate and par3cmdline read such a file, and 7-Zip reads it with a
    "data after the end of archive" warning and exit code 0; Info-ZIP `unzip` extracts it with a
    warning and exit code 2, and Python's `zipfile` refuses it.
  - A layout where par3cmdline's size estimate and the packets it writes
    would disagree (a data tail under 40 bytes ahead of whole footer
    blocks, which only a block size of 98 bytes or less can produce) is refused
    rather than written.
- The par3cmdline front end now runs `vs` and `rs` on ZIP and 7z files that
  carry their PAR3 packets inside them, where 0.6.0 refused them:
  - `vs` judges such a file by its protected chunks alone, as par3cmdline
    does: "protected data is complete" when every protected chunk verifies,
    otherwise "damaged" with par3cmdline's count of available bytes. It
    never reports on the appended packets themselves.
  - `rs` restores the protected bytes, then refills the packet region as
    par3cmdline's `copy_inside_data` does: every complete packet still found
    in the damaged file, in file order, then zeros. The damaged file is kept
    as `<name>.1`.
  - `i`, `ti` and `d` are still refused: they write recovery data, which is
    left to `rarpar par3 archive --inside`.
- Three par3cmdline front-end lines that `v` and `r` share with `vs` and
  `rs` now match par3cmdline:
  - without a Root packet, the Creator, Comment and Start header lines are
    printed;
  - with a Root packet but no File packet, the message is "File Packet or
    Directory Packet is missing.";
  - the recovery block count is printed only when both a Matrix packet and a
    Recovery Data packet are held, and a 16-bit Cauchy repair prints
    "Computing Reed Solomon matrix:".
- rarpar accepts 7-Zip's extract, test and list command lines. Started under
  the name `7z`, `7za`, `7zz` or `7zr` (a link or copy of the binary), or as
  `rarpar 7z ...`, it runs `x`, `e`, `t` and `l` on 7z archives (single
  files, `.001` split sets, solid and non-solid, encrypted data and
  encrypted headers, with trailing data such as an inside PAR3 set). It
  decodes LZMA, LZMA2, PPMd, BZip2, Deflate and Copy, with the BCJ, BCJ2 and
  ARM64 filters and AES-256. It parses 7-Zip's whole switch table, so an
  unknown or malformed switch gets 7-Zip's "Command Line Error" and exit
  code 7. Of the switches, it acts on `-o`, `-p`, `-y`, `-ao[a|s|t|u]`,
  `-i`, `-x`, `-r`, `-an`, `-ai`, `-t`, `-so`, `-bso`, `-bse`, `-bb`, `-ba`,
  `-slt`, `-scrc`, `-sdel`, `-ssc`, `-spd`, `-spm` and `-mmt`, with list
  files (`@file`) and wildcards in archive and member names. It prints
  7-Zip 26.01's lines on standard output and standard error, including the archive information block, `l` and `l -slt`
  listings, overwrite and password prompts on standard input, per-item
  errors ("CRC Failed", "Data Error", "Wrong password?", "Unexpected end of
  data", "Unsupported Method"), the closing summary and `-scrc` sums, and
  exits with 7-Zip's codes (0, 1, 2, 7, 8, 255). Extracted files are
  byte-identical to 7-Zip's, with the same names, modes and times. The
  command lines SABnzbd and NZBGet run work unchanged.
- Where the 7-Zip front end differs from 7-Zip:
  - Only 7z archives (and `.001` split sets of them) are read. `-t` with any
    other type fails to open the archive, as 7-Zip does for a 7z file opened
    as that type. ZIP, RAR and the other formats 7-Zip reads are not
    supported.
  - The commands `a`, `u`, `d`, `rn`, `h`, `b` and `i` fail with "Unsupported
    command" and exit code 7, the error 7-Zip gives for an unknown command.
    Creating archives is left to `rarpar par3 archive`.
  - The banner is one line, "rarpar VERSION (7-Zip compatible decoder) :
    Copyright (c) the rarpar authors", and the help text lists only the
    supported commands and switches.
  - No progress output is printed.
  - `-si` (archive from standard input) is a command-line error.
  - `-scrc` computes CRC32 only; other hash types are a command-line error.
  - The other switches are accepted and ignored. Names are always read and
    printed as UTF-8 whatever `-scc` and `-scs` say, `-spf` paths are
    sanitised as without it, `-ax` excludes no archive, and `-t#` and
    `-tsplit` open the archive as 7z.
  - A member whose data fails to decode keeps the bytes decoded before the
    fault, as in 7-Zip, but how many depends on the decoder's buffering. A
    damaged member may keep fewer bytes than 7-Zip keeps, or, when its block
    fails within its first 4 KiB or, for LZMA2, within the failing chunk,
    may not be created at all.
  - On Windows, symbolic links are written as regular files holding the link
    target, and times are shown in UTC.
  - When writing an output file fails, the per-item error and the closing
    "System ERROR" text approximate 7-Zip's.
- rarpar's compatibility front ends now cover the consumer side only:
  decoding, verifying, repairing and listing. Creating recovery data stays
  with rarpar's first-party commands, `rarpar par create` for PAR2 and
  `rarpar par3 create` for PAR3, which are unchanged. Each front end refuses
  the create side in its own tool's command-line style.
- rarpar accepts par3cmdline's verify, repair and list command lines. Started
  under the name `par3` (a link or copy of the binary), it runs `v`/`verify`,
  `r`/`repair` and `l`/`list` with the base path (`-B`), verbosity (`-v`,
  `-q`), memory (`-m`) and search (`-S`) options, `--`, extra input files and
  wildcards, and prints par3cmdline's verification, repair and listing
  reports and its exit codes (0, 3, 4, 6, 8). `-h`, `-V` and `-VV` work as
  in par3cmdline. Started as `rarpar`, it takes a command line whose first
  word is a par3cmdline command and whose PAR file argument ends in `.par3`
  (`.zip` or `.7z` for `i`, `ti`, `d`, `vs` and `rs`). Such command lines
  previously reached the unrar front end; all others are routed as before.
- The par3cmdline front end refuses, with exit code 3, after par3cmdline's
  own argument checks (so a malformed option still gets par3cmdline's
  message, and `vs` on a file that is not a ZIP still exits 6):
  - the create-side commands `c`/`create`, `tc`, `e`/`extend`, `te`,
    `i`/`insert`, `ti` and `d`/`delete`, with a message that points to
    `rarpar par3 create`;
  - `vs` and `rs`;
  - the create-only switches `-b`, `-s`, `-r`, `-rm`, `-c`, `-cf`, `-cm`,
    `-u`, `-l`, `-n`, `-R`, `-D`, `-d`, `-e`, `-i`, `-lp` and `-C`, with
    par3cmdline's own "Cannot specify ... unless creating." messages;
  - `-fu`, `-ff` and `-abs`, which par3cmdline accepts with any command but
    which only shape creation, with a rarpar message.
- Removed: the par2cmdline front end (`par2 r ... set.par2`, as SABnzbd runs
  it) used to ignore every switch except `-B`, including par2cmdline's
  create-only ones. It now rejects `-b`, `-s`, `-r`, `-c`, `-f`, `-u`, `-l`,
  `-n` and `-R` with par2cmdline's own messages and exit code 3, as
  par2cmdline does, so a command line that par2cmdline would refuse is no
  longer silently repaired. Repair options (`-B`, `-q`, `-v`, `-p`, `-N`,
  `-m`, `-t`, `-T`) are still accepted. `c`/`create` and `v`/`verify` with a
  `.par2` argument now exit 3 with a message that points to `rarpar par
  create` or `rarpar par verify`; they used to reach the unrar front end and
  exit 7 as an unsupported command. The unrar front end already accepted
  only `x`, `e`, `t`, `l` and `lb` and is unchanged.
- Where the par3cmdline front end differs from par3cmdline:
  - Repair is all or nothing: rarpar never repairs part of a set.
    "Repair is possible partially." is never printed; a repair that is not
    possible changes nothing.
  - A misnamed input found among the extra files is used as a source and the
    file is rebuilt under its own name; par3cmdline renames it. "files have
    the wrong name" is never printed.
  - `-m` sets the engine's memory budget, and a budget too small to read or
    repair the set fails with exit code 8; par3cmdline treats it as a hint.
    Without `-m` the budget is 256 MiB, as for `rarpar par3`.
  - `-S` is checked between the extents searched in extra files, not inside
    one.
  - Permissions and timestamps are not checked or restored.
  - Recovery files beside the named PAR file are loaded in name order, not
    directory order.
  - Of the timing lines only the repair's "done in ... seconds." is printed,
    and the `-v` packet statistics are not printed.
  - `-V` prints "par3cmdline version 0.0.1 (rarpar facade)", and `-VV`
    prints a rarpar notice instead of par3cmdline's copyright.

### Fixes

- 7-Zip facade extraction stays inside the output folder: a member is never
  written through a folder that an extracted link created ("Dangerous link
  via another link was ignored"), files are opened without following a link
  at their own name, a link is judged from the folder it is created in, and
  a link target over 4096 bytes is refused while it streams. A link member's
  recorded mode is never applied through the link, so a target reached
  through a link already in the output folder keeps its own mode. A member whose
  solid block failed is reported as failed even when its own CRC matched.
- 7-Zip facade: after `--`, words starting with `@` are member names, not
  list files, and `-sdel` deletes an archive only when something was written
  from it: not when the member filters selected nothing, nor when the
  overwrite policy (`-aos`) skipped every destination.
- 7-Zip facade archive discovery: `-ax` excludes archives, so an excluded
  archive is never opened and never deleted by `-sdel`; `-ai`/`-ax` keep
  their own `r` recursion, so `-air!*.7z` finds archives in every folder
  below; and a folder named as the archive is walked without following
  links, so a self-referential link ends the walk and a link out of the
  folder finds nothing outside it.
- 7-Zip facade name matching follows `-spd`, `-spm` and the `w-` modifier
  everywhere 7-Zip does: the archive name, `-ai`/`-ax` and `-i`/`-x` all take
  them, so `-aiw-!set*.7z` or `-spd set*.7z` opens (and under `-sdel`
  deletes) only the archive literally named `set*.7z`, and the implicit `*`
  that selects every member stays a wildcard under `-spd`.
- 7-Zip facade: a folder that cannot be read while scanning for archives
  (the folder named as the archive, anything below it, or an `-air` walk)
  fails the command with 7-Zip's scan error and exit code 2, instead of
  counting as empty and exiting 0 with nothing processed. A wildcard name or
  `-ai` rule in one folder fails the same way when that folder or one of its
  entries cannot be read, even when another selector already found an
  archive, so `-sdel` never runs after an incomplete scan.
- 7-Zip facade: a command-line argument that is not valid Unicode is a
  command-line error (exit code 7). It was read with U+FFFD in place of its
  bytes, so it could name a different archive, which `-sdel` then deleted.
- 7-Zip facade: a password typed at the prompt is no longer echoed. Echo is
  switched off on a Unix terminal and on the Windows console while the
  password is read, and restored after; the Windows prompt already said it
  would not be echoed. Input that is not a terminal is read as before.
- 7-Zip facade: a link member refused as dangerous leaves nothing at its
  name, as 7-Zip's does, instead of the empty placeholder opened when its
  data began.
- 7-Zip facade: a Unix link target that is not UTF-8 is created byte for
  byte, not rewritten with U+FFFD into a link to a different name.
- par3cmdline facade: the block-map report is counted from ranges, so a set
  with a huge block count no longer walks every block; non-UTF-8 arguments
  reach the files they name byte for byte on Unix; `\` separates path
  components on Windows; every `-fu` spelling is remembered; unsupported
  options are refused before any file is read; hidden entries are no longer
  skipped and an unreadable directory entry no longer stops the listing;
  only regular files are bound to protected names, so a directory at a
  protected name reports the file missing; empty directories a set records
  are created without following links; a moved-file search has no byte or
  candidate ceiling; directory-tree ordering is linear rather than
  quadratic; a PAR filename given in another case on a case-insensitive
  filesystem finds its recovery volumes by their on-disk spelling. Verify
  and list read through a protected name that is a link to a regular file,
  as par3cmdline does, while repair still refuses to write through one.
- par3cmdline facade, PAR-inside (`vs`/`rs`): complete packets are copied by
  par3cmdline's own window rule, archive reads go through a mebibyte cache
  and repeated self-repair replaces the previous `.1` backup instead of
  failing.
- `par3 archive` checks every recovery-volume name before installing the
  archive, refusing a symbolic link and, without overwrite, an existing file;
  a volume is never written through a link. An archive path that would also
  be its own PAR3 index or a recovery volume (`set.par3`, in any case) is
  refused before anything is written. `--max-files` stops the input
  walk as soon as the limit is passed, the streaming lanes' memory budget
  counts the state kept per block and the archive bytes still buffered
  when the lanes start, so `--par3-memory-mib` is no longer exceeded by
  about half once an archive outgrows the buffer, ZIP member times are local times (DOS
  time has no zone), and setuid, setgid and sticky bits are kept in ZIP
  external attributes. An odd `--block-size` too large to round up to an
  even size is refused as a usage error instead of aborting.
- `par3 inside repair` puts a lost host beside the surviving hosts of its
  own set when one command repairs sets from several directories, and a
  `--dry-run` repair reports `"status": "planned"` with `"dry_run": true`
  instead of `"repaired"`. A `--dry-run` removal refuses a missing or
  damaged host as a removal would, and reports `"status": "planned"` with
  `"dry_run": true` for an intact set. A `--dry-run` insertion no longer
  creates the `-d` output directory or in-place staging directories, and
  still refuses an existing output. In place, `insert`, `repair` and
  `remove` stage each output in its own volume's directory, so the final
  rename never crosses a filesystem.
- `par3 inside repair` and `remove` refuse a host name recorded in the set
  that is not one safe file name (absolute, `..`, or a separator) before
  writing anything, so an output never lands outside the chosen directory.
  Missing-volume gaps are enumerated only up to the volumes present plus the
  hosts the sets record, so a volume renamed to a huge `.partN.rar` suffix
  yields a report instead of unbounded work. Only regular files count as
  present volumes, so a directory named like a missing `.partN.rar` volume
  no longer masks it and lets verification report the set healthy.
- Release binaries are built with the `sevenz` feature, so `par3 archive`
  and the 7-Zip facade ship in them, and the `cargo xtask` feature audit
  refuses a release build without it.
- `par3 verify` and `repair` assess the set once unless a placement search
  ran, resolve each carrier directory once, sniff each sibling once, and take
  a directory entry's type from the listing; on a three-file set with 52
  recovery blocks, verify drops from 181 path stats to 60 and repair from 324
  to 111, with the same bytes read.
- `par verify` and `repair` read and hash the PAR2 volumes once instead of
  twice; on ten 3 MiB files with 10% recovery, verify reads 34.7 MB instead
  of 37.9 MB. Volume discovery no longer opens a file the set protects at its
  recorded length when no PAR2 volume can have that length (under 64 bytes
  or not a multiple of 4), as `par2_rs::identify_par2_files_for_set` does;
  any other protected file has only its 64-byte header read, so an
  obfuscated volume renamed onto a missing file's name and exact length is
  still found and the set repaired.
- `par verify` and `repair` of a set whose named `.par2` is its only file
  build the set from the parse volume discovery already made, so that file
  is parsed once instead of twice. With other volumes the whole list is
  parsed together, so one budget meters it and slice checksums described in
  another file are kept.
- RAR volume discovery for a named archive (the unrar facade and
  `rarpar rar`) no longer resolves the real path of every file in the
  directory: the archive is matched by the spelling it was given, and only a
  file that could carry its real name is resolved. A six-volume set beside
  eight unrelated files goes from 27 path resolutions (14 of the first
  volume) to 1.
- `par3 verify` and `repair` of a named carrier no longer sniff the files the
  set protects when looking for renamed carriers beside it: the `.par3`
  carriers are scanned first and only the other siblings are sniffed. Ten
  protected files beside the set: verify opens 14 files instead of 24.
- `par3 archive --overwrite` with the archive under an input directory no
  longer packs the previous archive, its PAR3 index or its recovery volumes
  into the new archive. On Windows and macOS the recovery volumes match
  without regard to case, as their default volumes name files, so `SET.7z`
  rebuilt beside `set.vol0+1.par3` no longer packs that stale volume.
- `par3 archive` counts each recovery row's own allocation against
  `--par3-memory-mib`, so many recovery blocks of a small block size are
  refused before they are allocated instead of overrunning the budget.
- `par3 archive` writes and syncs the sibling index and recovery volumes
  beside their names before it installs anything, so a failed write (a full
  disk, say) no longer leaves the archive replaced and the previous set
  truncated.
- par3cmdline facade: `vs` and `rs` given a ZIP or 7z with a directory
  (`par3 vs sub/archive.zip`, or an absolute path) find it in that
  directory instead of reporting it missing.
- par3cmdline facade: the verbose header and the partial-set report print
  the Galois field generator of a Start packet declaring an eight-byte (or
  larger) field with its leading 1 spelled out, instead of shifting a 64-bit
  value out of range and panicking in an overflow-checked build.
- par3cmdline facade: `-S<n>` also stops a candidate scan already under way
  when the time is up, instead of letting one large extra file be searched
  to its end first.
- `par3 inside verify` and `repair` scope a missing volume's coverage to its
  own directory: a set elsewhere that records a volume of the same name no
  longer hides it, so the run reports it and fails.
- `par3 inside` lists each volume family's directory once and opens each
  volume once, however many volumes of the family are named.
- 7-Zip facade extraction on Unix is anchored to an open handle on the
  output folder: every folder on a member's way is opened (or made) relative
  to the folder above it without following links, and the member's file,
  link, overwrite removal and rename, and metadata go through the handle of
  the folder it lands in. A folder swapped for a link while extraction runs
  can no longer redirect a member outside the output folder, and a new file
  is created exclusively, so a link or hard link planted at its name is
  refused rather than truncated. On Windows the folders are still checked
  and then opened by path, which keeps a member inside the output folder
  only while no untrusted party can write to that tree during extraction.
- 7-Zip facade: a volume `-sdel` cannot delete is reported with its path and
  the system's reason, and counts as an error of its archive, so the summary
  lists the archive with errors and the command exits 2 instead of 0.
- `par3 inside` on Windows and macOS matches a `.partN.rar` family's stem
  without regard to case, as their default volumes name files: naming
  `set.part1.rar` beside `SET.part2.rar` opens and verifies every volume, and
  a missing volume is reported in the directory's spelling, instead of
  verifying only the named volume and reporting the family healthy. On Linux
  stems still match exactly.
- 7-Zip facade: an archive two selectors both name (a positional name and an
  `-ai` rule, say) is processed once, so `-sdel` deletes it once and exits 0
  instead of failing on the second pass, and without `-sdel` it is no longer
  extracted or prompted for twice.
- 7-Zip facade: a member's time or mode that cannot be restored after
  extraction is an error of that member, named with its path and the
  system's reason, so the summary counts it under `Sub items Errors` and the
  command exits 2 instead of 0.
- `par3 archive` without `--overwrite` installs the archive with a
  no-clobber rename, so an archive that appears at the output name while
  the build runs is refused as "output exists" instead of replaced; the
  preflight only saw the name before the build began.
- rarpar requires unrar-rs 0.10.9, the version that carries the restore and
  decoder fixes it advertises, so a lockfile cannot resolve an older one.
- `par3 inside insert --placement independent -d DIR` removes the outputs of
  the sets it already inserted when a later volume's set fails, so a failed
  run no longer leaves earlier volumes behind for a retry to refuse. A
  shared set, `par3 inside repair` and a host bound across directories get
  the matching par3-rs fixes below.

### Library versions

- par3-rs 0.5.0 (pinned exactly): mebibyte source reads, the verification
  order by mount kind, single-read packet authentication during repair,
  `session_repair::create_directory`, and the RAR5 PAR-inside support and
  fixes.
- par2-rs 0.10.8: strict verify reads a damaged file once, repair planning
  trusts the scan's recovery packet authentication while a volume's stat is
  unchanged, and `identify_par2_files_for_set` skips the files a set
  protects that are present at recorded lengths no PAR2 volume can have.
- reedsolomon-rs 0.4.9 and unrar-rs 0.10.9: the RAR recovery-volume restore
  above.
- sevenz-turbo 0.26.1, zip 8.6 (with flate2's zlib-rs backend) and blake3
  for the `sevenz` feature; crc-fast, filetime and libc are now also used by
  rarpar itself.

## rarpar 0.5.4

### CLI Changes

- PAR2 inspection and repair retain valid recovery packets following a corrupt
  packet length and prefer valid copies over corrupt duplicate exponents.
- PAR2 repair analysis reports a source-changed error instead of panicking when
  a source file grows between parallel scan phases; shrinking files also reject
  the stale scan.
- PAR3 repair confines output to the opened destination tree, rejects unsafe
  destination links and filesystem aliases, and uses exclusively created private
  staging directories. Ordinary source-file verification keeps its existing link
  behavior.

### Library versions

- par2-rs 0.10.7: authenticate recovery packets during the bounded file scan
  and reject changed source extents during parallel repair analysis.
- par3-rs 0.4.4: confine repair reads and installs to the opened output tree.
  Other library versions are unchanged.

## rarpar 0.5.3

### CLI Changes

- `rar extract` decodes RAR5 LZ members about 3.5% faster on x86-64 machines
  with AVX2 and BMI2 (any Intel Haswell or AMD Zen part onward). The symbol
  decoder is now compiled a second time for that feature level and chosen at
  runtime; the output is byte-identical and `RARPAR_LZ_DECODE_V3=0` pins the
  baseline loop. Other machines are unchanged.

### Library versions

- unrar-rs 0.10.8: the x86-64-v3 symbol decoder above; a NEON BLAKE2sp load
  that was undefined behaviour as written (it never misbehaved); streaming
  BLAKE2sp on NEON no longer copies every byte twice; a test-isolation fix in
  the LZ decoder's adaptive-engine test.
- par2-rs 0.10.6: documentation only, naming the upstream `crc-fast` change
  the VPCLMULQDQ CRC stopgap is waiting on.

## rarpar 0.5.2

### CLI Changes

- `par repair` no longer slows to a crawl, or fails outright, on an AVX2 x86
  machine without GFNI when a large number of blocks is missing. The JIT
  arithmetic tier kept per-output state that grew with the missing-block count
  and was paid for out of the same repair memory budget as the data buffers,
  so past about a thousand missing blocks the repair read the source files over
  and over: at 2048 missing blocks in a 2 GiB set a 36 s repair took 22
  minutes, and past about 2100 missing blocks the repair aborted with an
  XOR-JIT capacity error. The tier is now chosen only when its state costs the
  data chunk nothing, and a shortfall picks the other kernel and logs why
  instead of failing.
- `par repair` also uses the whole of its memory budget for its data chunk. It
  previously halved the chunk until it fit, leaving up to half the budget
  unspent and reading the sources more times than the limit required.
- `par repair` now works in a 128 MiB budget instead of 64 MiB. The budget
  sets how much of a slice the repair holds at once, so on a badly damaged set
  the old figure was itself a large part of the runtime.
- `RARPAR_PAR2_XORJIT=0` pins the non-JIT repair kernel on x86, for comparing
  the two.

### Library Versions

- `par2-rs` 0.10.5, for the repair kernel selection and chunk sizing above.
  `reedsolomon-rs`, `unrar-rs` and `par3-rs` are unchanged.

## rarpar 0.5.1

### CLI Changes

- `par create` computes recovery slices with an output-pruned GF(2^16)
  transform when that beats folding every source into every recovery row. The
  choice is automatic and the `.par2` output is byte-identical either way; the
  existing `--memory-mib` limit still bounds the whole creation, and a job the
  transform cannot win, or cannot fit, takes the previous path unchanged. An
  eight-file 4 GiB set at `-s 768000` went from 8.8 s to 4.5 s at `-r 5`,
  10.3 s to 7.5 s at `-r 15`, and 23.1 s to 9.0 s at `-r 30`, using less peak
  memory than before at both the default limit and `--memory-mib 256`. Set
  `RARPAR_PAR2_TRANSFORM=0` to force the old path.

- `par repair` can now reconstruct a heavily damaged set through a syndrome
  transform instead of the dense Reed-Solomon product. On a set where thousands
  of blocks are missing the dense arithmetic folds every surviving block into
  every missing one; the transform reaches the same bytes in far fewer passes
  over memory. It is chosen automatically, only when it wins and only when it
  fits inside the repair memory budget already in force, and it checks itself
  against the dense arithmetic on every pass, so an ordinary repair of a few
  blocks behaves exactly as before. `RARPAR_PAR2_TRANSFORM=0` pins the old
  path; `=1` forces the new one wherever it is admissible.

- `par verify` and `par repair` under the default smart placement no longer
  read a set that is already in place twice. The placement scan hashed every
  matching file in full, serially, before verification read it all again; a
  file already at its recorded name is now left to verification, and the
  remaining confirmations run in parallel. A clean eight-file 4 GiB verify
  went from 5.6 s to 0.6 s, the same as `--par-placement canonical`.

### Build Changes

- The crypto backend is now selected by an explicit feature rather than riding
  along with `runtime`. `crypto-aws-lc` forwards the AWS-LC backend to
  `par2-rs` and `unrar-rs` and is on by default; `crypto-rust` forwards the
  portable RustCrypto backends instead, for a build that must carry no C or
  assembly dependency. `runtime` forwards neither, so
  `--no-default-features --features runtime` now fails to compile — naming
  both features — instead of quietly resolving a backend.
- Every shipped artifact is still built with AWS-LC. The release and CI
  feature matrices name `crypto-aws-lc` explicitly, the release feature audit
  now requires all three packages to resolve it, and a new step reads the
  dependency graph of the exact feature list that was built and fails if
  `aws-lc-sys` is not in it.

### Library Versions

- `unrar-rs` 0.10.7 and `par2-rs` 0.10.4, for the backend feature scheme above,
  the placement scan fix, and the transform arms for create and repair;
  `unrar-rs` 0.10.7 also stops hashing a split streaming member with BLAKE2sp
  when no header names one.
  `reedsolomon-rs` 0.4.6 adds the GF(2^16) transform and the closed-form
  consecutive-exponent solve those arms run on.
  `par3-rs` is unchanged; it has no AWS-LC code path at all and gains no crypto
  feature.

## rarpar 0.5.0

### CLI Changes

- `par3 create` completes a recovery count or percentage to the whole rows that
  hold it when `--interleave` is set, so a request that is not a multiple of the
  cohort count no longer fails. `--first-recovery` names a row rather than a
  global recovery index for the same reason: an interleaved set takes a multiple
  of the cohort count, and anything else is refused as a command-line error
  naming that count instead of as an engine-state failure.
- A PAR3 operation refused because a name in the set breaks a name-safety rule
  now exits 3 (unsafe operation rejected) rather than 1. Creation raises it
  before it writes a byte of the set and repair before it writes a byte of any
  output, so nothing on disk has changed when it does.
- Keep repair dry runs read-only and reject layouts requiring explicit
  self-repair. Size CLI handle budgets for retained carrier collections, count
  only admitted carrier siblings, and expand inferred RAR cleanup members to
  their complete volume family.
- Retain authenticated PAR3 discovery packets across automatic repair and
  rediscovery, including renamed carriers. Defer PAR3 deficits until available
  PAR2 recovery has run, then reassess the affected sets.
- Reject overwrite plans leaving authenticated obsolete carriers and repair
  destinations that alias on the target filesystem. Apply Cauchy loss limits
  to repair dry runs and resolve cleanup membership against `-C`.
- Add `par3 create`, `par3 verify`, and `par3 repair`, using the bounded engine
  in `par3-rs` 0.4. Support FFT/interleaving, deduplication, Data packets,
  content placement, configurable volumes, dry-run creation plans, and explicit
  memory, worker, and repair-loss limits.
- Discover and repair PAR3 sets in `auto` before archive extraction. Handle
  independent copies and multiple sets, and preserve shared protection carriers
  during cleanup. Existing `par` commands continue to handle PAR2.
- Report file-coordinate damage, verified prefixes, cohort deficits, installed
  outputs, backups, and partial repair failures in human and JSON output.
- Keep creation durable by default, with an explicit buffered-write option.
  Embedded-container self-repair remains a library API.

### Libraries

- `unrar-rs` moves from 0.9.2 to 0.10.5. `rev` restores of a RAR3/RAR4 set no
  longer fail with `Bad file descriptor` when the missing volume is the set's
  last data volume, and they cost a fraction of the CPU they did: restoring a
  missing 1 MiB volume of the recovery fixture falls from about 3.0 s to 0.26 s
  on one core, byte-identical. A volume whose reader cannot report its length
  parses again, which 0.9.2's scan guard had broken for RAR4. Extraction gains
  BLAKE2sp hashing through the upstream `blake2s_simd` streaming state with
  runtime SSE4.1/AVX2 detection, cheaper RAR5 parallel-decoder literal replay,
  and a literal-run fix that keeps bounded progress when a pending filter holds
  the flush border. The parse-provenance flag, the incremental header prefixes,
  the shared KDF cache and the `Adaptive`/`Serial` decode modes are library APIs
  for streaming embedders; the binary keeps the unchanged `Auto` default and
  exposes no new option for them. See its
  [changelog](crates/unrar-rs/CHANGELOG.md).
- `par2-rs` moves from 0.9.1 to 0.10.2. The deferred short-block relocation
  sweep now reads only the bytes the scan cannot account for instead of
  byte-stepping the whole candidate once per open short length, so a damaged
  volume tail costs its own length rather than seconds; and the ordered
  canonical scan sizes its rolling buffer against the repair memory limit, so a
  set declaring a multi-gigabyte slice is scanned through a mapped window
  instead of aborting the process on an allocation it never reserved. `verify`
  and `repair` can also be cancelled while a very large candidate is being
  scanned. The extra-scan controls added in 0.10.0 are for the repairer API the
  CLI does not use. No API or option change reaches the binary. See its
  [changelog](crates/par2-rs/CHANGELOG.md).
- `par3-rs` is required at 0.4.2, the version the new `par3` commands are built
  against. It cuts and names an interleaved set's recovery carriers by row,
  bounds every repair stage's resident working set against an explicit memory
  budget, verifies large sources in a small admitted worker pool, prunes an FFT
  decode to the rows the caller reads, and refuses a set naming a path this
  platform could never write with `UnsafePath` rather than a generic
  engine-state error. See its [changelog](crates/par3-rs/CHANGELOG.md).
- `reedsolomon-rs` moves from 0.4.3 to 0.4.5. It carries the GF(2^8) region
  arithmetic and Cantor-field FFT primitives the PAR3 engine runs on, and a RAR3
  decoder that no longer clears and reallocates its syndrome and error-evaluator
  scratch on every call — the order-of-magnitude part of the `rev` restore
  saving above. See its [changelog](crates/reedsolomon-rs/CHANGELOG.md).

Every library the binary needs is now on crates.io at the version the workspace
carries, so the `[patch.crates-io]` block that stood in for the unpublished PAR3
engine and its arithmetic is gone. The CLI now names `unrar-rs`, `par2-rs` and
`par3-rs` by workspace path alongside the 0.10.5, 0.10.2 and 0.4.2 floors, so a
tagged binary is built from the tree it was cut from and the floors can no
longer drift silently behind the libraries beside them.

## rarpar 0.4.1

The 0.4.0 tag never produced a release: its build refused to link two
`aws-lc-sys` versions, because the copies of `par2-rs` and `unrar-rs` on
crates.io asked for incompatible ranges. 0.4.1 carries everything listed
under 0.4.0 below, with that conflict resolved and the RAR4 hardening added.

### Libraries

- `unrar-rs` moves from 0.9.0 to 0.9.2. RAR4 archives whose headers declare
  data that cannot exist now fail fast with `CorruptArchive` instead of
  hanging, panicking, or trying to decode gigabytes from a kilobyte; every
  reproducer the nightly fuzzing lane has saved since 2026-08-16 is covered.
  The checks run at header time or on paths the decoder reaches only once its
  input is exhausted, so legitimate archives pay nothing and the decode
  benches are unchanged within noise. `restore_volumes_from_paths` also
  restores missing volumes of a RAR5 set written with encrypted headers
  (`-hp`), which previously refused with "insufficient RAR5 recovery
  volumes". See its [changelog](crates/unrar-rs/CHANGELOG.md).
- `par2-rs` moves from 0.9.0 to 0.9.1: its optional `native-crypto` backend
  requires `aws-lc-sys` 0.45 rather than 0.44, matching `unrar-rs`. No API or
  behaviour change. See its [changelog](crates/par2-rs/CHANGELOG.md).
- `reedsolomon-rs` stays at 0.4.3.

## rarpar 0.4.0

### CLI Changes

- GPU acceleration is disabled on every platform. The `metal` and `wgpu`
  features are gone from the tool, `par create --backend metal` is no longer
  accepted, and the Apple Silicon release archive is CPU-only like every other
  archive. `--backend auto` still parses and resolves to the CPU path. The
  release feature audit now refuses any GPU feature request instead of
  admitting Metal on Apple Silicon.
- The VPCLMULQDQ CRC tier override the binary honours is renamed from
  `WEAVER_CRC32_VPCLMUL` to `RARPAR_CRC32_VPCLMUL`; values and semantics are
  unchanged and there is no alias. The `unrar-rs` runtime override knobs the
  binary inherits move from `WEAVER_*` to `UNRAR_RS_*` at the same time. A
  deployment that set the old names must rename them, which is why this is a
  minor release rather than a patch.
- A password named on the command line is now asserted on the archive after
  it opens, so members encrypted behind readable headers extract with it.
- RAR extraction goes through the `unrar-rs` 0.9.0 entry API. Output files are
  no longer preallocated to the member's declared size before extraction.

### Libraries

- `unrar-rs` moves from 0.5.5 to 0.9.0: the entry-handle extraction API, solid
  archives that refuse further extraction after an interrupted member instead
  of decoding wrong bytes, `volume_number` reported as absent when the format
  states nothing, and the `WEAVER_*` to `UNRAR_RS_*` knob rename. See its
  [changelog](crates/unrar-rs/CHANGELOG.md).
- `par2-rs` moves from 0.6.0 to 0.9.0: verification carried into repair without
  re-reading the payload, proven-slice verification, seeded-evidence scan
  settlement, and the CRC knob rename. See its
  [changelog](crates/par2-rs/CHANGELOG.md).
- `reedsolomon-rs` stays at 0.4.3.

### Dependencies

- Third-party crates move to their latest releases: `aws-lc-rs` 1.18.1 on
  `aws-lc-sys` 0.45, `cap-std` 4.0.3, `wgpu` 30.0.1, and the `wasmtime` test
  harness on 48, whose conformance test adopts wasmtime-wasi's `FsPerms`
  preopen API.

## rarpar 0.3.4

### Libraries

- `reedsolomon-rs` moves to 0.4.3, including guarded AVX512BMM capability
  detection for future SIMD dispatch work. See its
  [changelog](crates/reedsolomon-rs/CHANGELOG.md).
- `par2-rs` moves to 0.6.0. Repair scans now merge candidates before relocating
  unresolved short blocks, avoiding repeated relocation re-reads; its new
  `ScanDiagnostics` counters make that work observable. See its
  [changelog](crates/par2-rs/CHANGELOG.md).

## rarpar 0.3.3

### CLI Changes

- `par create` now warns on stderr for every zero-length input it excludes
  from the set (`skipping empty file (a PAR2 set cannot protect it): …`), on
  every noise level including `--quiet` — the same unconditional report
  `par2cmdline` gives, because an input the set will not protect is a warning,
  not progress chrome. `--json` reports the same list as the plan's
  `skipped_empty_files`. The exclusion itself is unchanged and matches the
  reference tool; details in the `par2-rs` changelog.

### Performance

- PAR2 creation now beats `par2cmdline-turbo` on every ARM class in the bench
  fleet: 1.22× on Cortex-A72 (was 0.54×), 1.10× on Neoverse V2 (was 0.77×),
  1.01× on Neoverse N1 (was 0.74×), and extends Zen 4 to 1.16× (>1 =
  `rarpar` faster), byte-identical sets throughout. The levers are a
  de-aliased, block-interleaved staging layout feeding sixteen-source CLMUL
  passes, a stripe-major banded pipeline with source hashing fused onto the
  encode bands, and a create-side kernel ladder correction on Zen 2; details
  in the `par2-rs` and `reedsolomon-rs` changelogs.
- Solid RAR4 archives no longer decode their first member twice (up to −33%
  wall on small solid PPMd archives); details in the `unrar-rs` changelog.

### Libraries

- `reedsolomon-rs` moves to 0.4.2. See
  [its changelog](crates/reedsolomon-rs/CHANGELOG.md).
- `unrar-rs` moves to 0.5.4. See
  [its changelog](crates/unrar-rs/CHANGELOG.md).
- `par2-rs` moves to 0.5.0 — a compatibility break, because bounding the
  packet inventory changed `scan_packets`'s return type and added a field to
  `Par2RepairerOptions`. See [its changelog](crates/par2-rs/CHANGELOG.md).

## rarpar 0.3.1

### CLI Changes

- Fixed a hang at 100% CPU when extracting RAR4 archives whose compressed
  payloads carry stacked delta+x86 VM filters (typical of compressed ELF
  binaries). Pre-existing since 0.2.4; details in the `unrar-rs` changelog.
- RAR4/RAR5 members whose filtered output straddles the declared member size
  now extract byte-identically to reference UnRAR (previously clamped a
  different way at decode time).
- The portable Linux musl builds — including the container image — now ship
  with the mimalloc allocator. This erases the musl allocator tax on
  allocation-heavy paths: the musl channel moves from ~5% slower than the
  glibc build to at or slightly ahead of it on the same hardware.

### Performance

- Encrypted RAR3/RAR4 extraction on x86-64 CPUs without SHA extensions flips
  from losing to reference UnRAR to beating it: 0.67–0.73× → 1.28–1.34× on
  Haswell (>1 = `rarpar` faster), from a rebuilt SHA-1 key-derivation path
  with runtime-dispatched SSSE3/AVX2 kernels. Hosts with SHA extensions were
  already ahead and are unchanged.
- PAR2 creation now beats `par2cmdline-turbo` outright on Zen 4 (1.13×) and
  Haswell (1.05×), while keeping `rarpar`'s write-and-revalidate commit.
- The published benchmark tables and charts were remeasured across all
  eleven machines on one workspace commit; per-class numbers are in
  [docs/benchmark.md](docs/benchmark.md).

### Libraries

- `reedsolomon-rs` moves to 0.4.1. See
  [its changelog](crates/reedsolomon-rs/CHANGELOG.md).
- `unrar-rs` moves to 0.5.1. See
  [its changelog](crates/unrar-rs/CHANGELOG.md).
- `par2-rs` moves to 0.4.1. See
  [its changelog](crates/par2-rs/CHANGELOG.md).
- `aws-lc-rs`/`aws-lc-sys` and the rest of the dependency tree were swept to
  current; the full workspace test matrix (1840 tests plus the slow-test
  corpus lanes) ran green on the swept tree.

## rarpar 0.3.0

### CLI Changes

- Added global `--par-placement smart|canonical`. `smart` remains the default
  and locates renamed or moved protected files by content. `canonical` limits
  PAR2 work to recorded paths and explicitly supplied search locations.
- Added the direct repair-compatible form
  `rarpar r [-B DIR] PARFILE [WILDCARD]`. The documented `rarpar par verify`
  and `rarpar par repair` commands remain the general interface.
- Explicit RAR discovery now probes only the selected archive's
  name-compatible siblings and recognizes extended old-style `.rNN`, `.sNN`
  through `.zNN`, numeric, and post-numeric volume names.
- In `auto`, volumes restored from `.rev` files remain beside their archive
  set. `--output` affects extracted payloads, not restored intermediate
  volumes.
- Relative archive paths are canonicalized before compatibility-mode set
  discovery, avoiding accidental sibling selection when the working directory
  changes.
- Header-encrypted multi-volume archives use their validated filename family
  to assemble sibling volumes when encrypted headers hide volume topology.
- Normal compatibility `x` and `e` extraction restores missing volumes from
  discovered `.rev` recovery files before extraction. Incremental `-vp` mode
  remains non-mutating and waits for later volumes through its continue/quit
  protocol.

### Libraries

- `reedsolomon-rs` moves to 0.3.0. See
  [its changelog](crates/reedsolomon-rs/CHANGELOG.md).
- `unrar-rs` moves to 0.4.0. See
  [its changelog](crates/unrar-rs/CHANGELOG.md).
- `par2-rs` moves to 0.3.0. See
  [its changelog](crates/par2-rs/CHANGELOG.md).
