# Changelog

## 0.17.3

- `Limits::max_quick_open_size` (default 256 MiB,
  `limits::DEFAULT_MAX_QUICK_OPEN_SIZE`) bounds the packed and unpacked size
  a volume's Quick Open data may declare, and
  `Limits::max_quick_open_headers` (default 1,048,576,
  `limits::DEFAULT_MAX_QUICK_OPEN_HEADERS`) the header records read from it.
  Both are checked before the data is read. Over either, the headers are read
  from the archive itself and `ParsedHeaders::quick_open_error` returns the
  `RarError::ResourceLimit`, of kind `LimitKind::QuickOpenSize` or
  `LimitKind::QuickOpenHeaders`.
- `FileCopySourceError` is the cause inside the `RarError::Io` a file-copy
  member without a source returns; `RarError::file_copy_source` reads it. The
  error's variant, kind and text are unchanged.
- `RarError::carried_by` finds the crate's error inside an `io::Error` by
  reference, also through `VolumeProviderError::Io`.
- `crypto-rust` builds for `wasm32` with `simd128` run AES through
  `aes-wasm-turbo`, a new dependency on `wasm32` only. An encrypted 82 MB
  member extracts in 47% to 58% of the instructions. Output is unchanged.
  Builds without `simd128` and native builds keep their backends, and
  `crypto-host` still hands decryption to the embedder.
- Extraction takes fewer instructions and less memory; see
  [the measurements](https://github.com/scryer-media/rarpar/blob/main/docs/unrar-memory-performance.md).
  Output is unchanged.
  - On Apple Silicon a member of 8 MiB or more whose only hash is CRC32 is
    hashed on the calling thread instead of a thread of its own.
  - CRC32 values of adjacent ranges are combined with `crc-turbo`.
  - Decoded output reaches the caller's writer in writes of at most 1 MiB.
  - After a read of stored data that ends at a volume boundary, the next one
    completes the current 1 MiB span.
  - The multi-threaded RAR5 decoder rebuilds its Huffman tables in place
    instead of allocating a set for each block that carries one, and sizes
    its input buffer to the member, from 192 KiB to 4 MiB.
  - RAR5 delta filters of one to four channels are decoded with NEON on
    AArch64.
  - The key cache for a member read across volumes is created on first use.
  - A compressed member with less than 256 KiB of packed data is read
    straight into the decoder's input buffer. The single-threaded RAR5
    decoder keeps that buffer from one member to the next.
  - `Entry` builds its `MemberInfo` on the first call that needs it.
  - A RAR5 header is read with two reads instead of three, and opening a
    member or volume makes fewer allocations.

## 0.17.2

- A volume facts walk (`RarArchive::parse_volume_facts` and its variants,
  `RarVolumeFactsCursor`, `parse_volume_header_encryption` and
  `header::parse_header_encryption`) no longer reads ahead of the headers
  into members' data, as before 0.16.15. A reader that holds a
  volume's headers without its data areas is no longer asked for the data.
  Opening an archive still reads headers through the 8 KiB window.

## 0.17.1

- The byte count a RAR5 extraction returns, whole or per volume, is the
  bytes handed to the writer. It can exceed the declared size when a
  filtered block carries the member past it; the bytes written are
  unchanged.
- The RAR5 per-volume decoders decode up to the reach of a queued filter
  block, as the whole-member decoder does. A member whose filter block
  reached past both its declared size and the end of its compressed block
  no longer stops the decode from advancing.

## 0.17.0

- `Limits::max_header_metadata` (default 1 GiB,
  `limits::DEFAULT_MAX_HEADER_METADATA`) bounds the header metadata an
  archive retains across its volumes. Passing it returns
  `RarError::ResourceLimit` with `LimitKind::HeaderMetadata`.
  `RarArchive::open_with_limits` applies limits to the first volume.
  `ParsedHeaders` and `Rar4ParsedVolume` can no longer be built literally.
- A file name shorter than its header declares keeps the bytes present and is
  no longer padded to the declared length. RAR5 redirection records are
  parsed within the extra area without retaining each one; the last valid
  record is kept.
- A RAR5 Quick Open cache is parsed at most once per header walk.
- A symbolic link whose target climbs with `..` past a link the same archive
  created is refused with `RarError::UnsafeLinkTarget`. On Windows a
  backslash counts as a separator in the target check for every link kind.
- A file member written at a name the extraction made a hard link, or at a
  hard link's target, replaces the name instead of truncating the shared
  file. A hard-link member no longer changes the mode of a file the
  extraction did not write.
- RAR4 filter blocks queued after the output has passed the member's declared
  size are dropped.
- Restoring RAR5 volumes refuses a recovery matrix above 256 MiB with
  `LimitKind::RecoveryMatrix` (`VolumeRestoreError::MatrixTooLarge` on the
  stream path) and allocates it fallibly.
- The in-memory sink's capacity hint is bounded by the spill threshold.
- Inline recovery sizes are computed with checked arithmetic.

- RAR5 recovery-volume restore always rebuilds a volume in a partial file
  beside its output and renames it into place, including when a same-size
  volume fails its CRC. With `overwrite_existing`, a symbolic link at an
  output name is replaced instead of written through, and a failed decode
  leaves no truncated output.
- On Windows, a member name component gets its leading `_` when the running
  Windows version would open it as a device, asked of the system instead of
  read from a list. That covers `COM¹` and, before Windows 11, names with an
  extension such as `aux.txt`. Hard-link and file-copy targets are rewritten
  the same way as member names.
- With `verify_restored`, a rebuilt RAR5 volume is compared with its recorded
  CRC before anything is renamed or installed. A mismatch returns
  `DataCrcMismatch` and leaves every volume where it was.

## 0.16.16

- Use `crc-turbo` 2.0 for RAR and recovery record checksums.
- On WebAssembly with SIMD128, the four-channel RAR4 and RAR5 delta filter
  decodes and interleaves sixteen rows at once. Short tails and other channel
  counts retain the existing byte loop.
- On WebAssembly with SIMD128, RAR4 and RAR5 decode up to sixteen literals
  at once when at least 248 byte values use eight-bit codes. Each group
  stops before the first special symbol or different code length. The
  regular decoder handles that symbol, short tails and window edges.
- Speed up Huffman table construction on WebAssembly with SIMD128 by
  counting groups of sixteen identical literal code lengths together.

## 0.16.15

Decoding speed. Output is unchanged. Figures are medians of interleaved
runs against 0.16.14 on an Apple M1 Max and an Intel Core i5-1240P.

- New: `RarArchive::set_max_decode_threads` bounds the threads that decode a
  member at once, and `RarArchive::set_inline_hashing` computes checksums on
  the thread that produces the bytes, with no hashing or read-ahead thread.
  Both are off by default and scoped to the archive, as `DecodeMode` is. A
  cap of one takes the `DecodeMode::Serial` path. On the i5-1240P a 256 MiB
  RAR5 member takes 1,452 ms of processor time and 266 ms elapsed by
  default, 906 ms and 512 ms at a cap of two, and 769 ms and 786 ms at one.
- `RarArchive::comment` honours the archive's decode mode.

- RAR5 multi-threaded decoding keeps its workers running across consecutive
  batches instead of starting and joining them once per batch. Workers claim
  blocks in stream order; the calling thread applies them in order and
  decodes a block itself when the next one is not ready. The number of
  threads and the bound on decoded blocks held are unchanged. A member
  decoding on the per-batch path at the same time is counted as a user of
  the pool, so the two share its threads.
- The RAR5 symbol loops, multi-threaded and single-threaded, look codes up
  in a one-level table (12 bits for literals and lengths, 10 for distances),
  refill the bit buffer without a branch and decode up to four literals per
  refill. The wide tables are built only for blocks with at least 8,192
  compressed bits left. x86-64 has an x86-64-v3 clone of the multi-threaded
  loop, picked at runtime.
- Together: an 82 MB solid RAR5 member of video extracts in half the wall
  time on both machines, with 39% (M1 Max) and 43% (i5-1240P) less processor
  time; a repetitive 69 MB solid member is 1.4x as fast in wall time.
- RAR 2.9 to 4.x LZ decoding uses the same one-level tables, branch-free
  refill and four literals per refill: 27% (M1 Max) and 40% (i5-1240P) less
  time on an 82 MB solid RAR4 member of video.
- The decode thread pool is started only by a round that can dispatch to
  it; a member that decodes inline no longer starts it. A 200-archive loop
  over a small RAR5 LZ archive takes 41% less time on the i5-1240P.
- `HuffmanTable::build` fills its quick table one run per symbol.
- Idle decode-pool threads park on a condition variable instead of running
  the pool's yield loop between jobs, so a member no longer spends processor
  time yielding while its decoded blocks are applied or its input is read.
- The stage that replays decoded RAR5 items into the window takes a literal
  run and the match after it as one item, keeps its cursor and distance
  history in locals, and stores short literals and matches with fixed-width
  copies until the dictionary first wraps.
- RAR5 filters reuse one output buffer between blocks. The delta filter
  decodes straight from the window when its block does not wrap, and the ARM
  filter is one branch-free loop.
- The RAR 2.9 to 4.x serial loop replays literals and matches into the
  window in spans, as the RAR5 apply stage does, and its delta filter
  decodes one to four channels in a single pass.
- Header walks read through an 8 KiB window (up to 64 KiB for a Quick Open
  cache) instead of issuing several reads and seeks per header. Opens that
  must not read past the last header are unchanged.
- A compressed RAR5 member read volume by volume decodes on the worker
  ring instead of one batch at a time, and blocks that reuse the previous
  block's tables join the ring. A one-block member no longer asks for the
  decode pool.
- BLAKE2sp for a compressed member of 8 MiB or more is computed on a hash
  thread on every route, including extraction to memory and solid members,
  on hosts with more than two processors. RAR4 members keep their CRC-32 on
  the writing thread.
- RAR 3.x recovery-volume restore sizes its buffers to the volumes, reads
  the next chunk while the current one is decoded and verifies restored
  volumes in parallel.
- x86-64 has an x86-64-v3 clone of the RAR 2.9 to 4.x span loop, picked at
  runtime; `RARPAR_LZ_DECODE_V3=0` turns it off with the RAR5 one.
- Huffman decode tables are rebuilt with fewer branches and wider fills,
  and the lazily built wide table is no longer pre-filled before it is
  written.
- The single-threaded RAR5 loop writes through the same span stores as the
  multi-threaded apply stage, rebuilds a block's tables in the storage of
  the previous set, and has an x86-64-v3 clone on x86-64: 10 to 12% less
  processor time on one processor of the i5-1240P.
- RAR 3.x to 4.x key derivation assembles 64 iterations at a time and
  compresses them in place when the password and salt fit one SHA-1 block.
  The derived key and IV are unchanged.
- A RAR5 match costs less on both decode paths: workers write decoded
  items straight into reserved storage, distances come from one table, the
  distance history is a ring, and 17 to 32 byte matches are copied inline.
  On a 256 MiB member of text the multi-threaded path executes 20% fewer
  instructions on the i5-1240P and the single-threaded path 15% fewer.
- An encrypted stored member of 8 MiB or more is decrypted in place: one
  buffer carries each span through decryption, hashing and writing, where
  every span was copied once before it was decrypted.
- A stored member of 8 MiB or more is copied by two threads and starts no
  hashing thread: one reads ahead of the calling thread, which writes, and
  whichever of the two would wait for the other computes the checksum. An
  encrypted member takes one thread more, which reads the ciphertext ahead of
  the thread that decrypts it.
- A stored member's reads are passed on as they arrive. For an encrypted
  member each is cut to whole cipher blocks, and at most 15 bytes are
  carried to the next.
- On Apple silicon the hash coordinator computes a compressed member's CRC-32
  itself instead of handing it to two lane threads. BLAKE2sp keeps its lanes.
- Stored-copy buffers are sized to the member when it is smaller than the
  buffer, and pooled buffers are reused most-recent-first.
- `RarArchive::listed_member_infos` returns the members `metadata()` lists,
  each with the index `by_index` takes. A position in `metadata().members`
  is not that index when the archive holds a continuation entry whose first
  volume is absent.
- A plain stored member that spans volumes and is checked by CRC-32 has its
  bytes checksummed once. The member's CRC-32 is combined from those of its
  volumes, where every volume with a packed checksum was read through CRC-32
  a second time. Each volume is still checked before the read that completes
  it is written, with the same errors. Read from a `VolumeProvider`, volume by
  volume, or in `DecodeMode::Serial`, such a member starts no hashing thread.
- Fix: `Entry::copy_to_volumes` without a provider, on a stored member of a
  solid multi-volume archive, gave the first bytes read from each later
  volume to the previous volume's writer and could omit the last volume from
  its result. Each volume's writer now receives that volume's bytes.

## 0.16.14

- On 32-bit ARM with `crypto-aws-lc`, the AWS-LC SHA-256 block function is linked under the symbol prefix of the `aws-lc-sys` that `aws-lc-rs` links, read at build time, instead of a fixed `aws_lc_0_47_0` prefix. Builds against aws-lc-sys 0.48 and later link again.

## 0.16.13

- On 32-bit x86, RAR29 SHA-1 uses the SHA-NI and SSSE3/AVX2 transforms and the LZ symbol loop uses its x86-64-v3 clone, under the same selection and environment pins as x86-64.
- On 32-bit ARM Linux and Android, BLAKE2sp runs NEON assembly when the CPU reports NEON and RAR29 SHA-1 runs on the SHA-1 instructions when the CPU reports them, and the portable code runs otherwise. `RARPAR_ARM_NEON=0` and `RARPAR_ARM_SHA=0` pin the portable code.
- On 32-bit ARM with `crypto-aws-lc`, the RAR5 key derivation's SHA-256 runs on AWS-LC's block function, which uses the SHA-256 instructions when the CPU reports them.
- Raise the crc-turbo requirement to 1.13, whose CRC-32 and CRC-64 use the CRC32 and PMULL instructions on 32-bit ARM.
- On 32-bit targets, a RAR5 match distance past the address space is treated as a distance beyond the dictionary, as in unrar, instead of failing with `RarError::CorruptArchive`.
- A dictionary larger than one allocation can hold fails with `RarError::DictionaryTooLarge`, whose `max` is now `isize::MAX`; the window allocator's ceiling is capped the same way.
- RAR5 header, extra-area and data-area sizes past `usize` no longer wrap: encryption detection asks for more bytes (`EncryptionStatus::Insufficient`), and `probe_volume` no longer takes a volume number past `u32` for the first volume.
- RAR4 stored extraction of a member whose size does not fit `usize` fails with `RarError::CorruptArchive` instead of truncating the size.
- Stored-member output preallocation also runs on Android, and on 32-bit Linux and Android it reserves the full length.

## 0.16.12

- The crate builds for 32-bit Android (`armv7-linux-androideabi`).

## 0.16.11

- The minimum supported Rust version is 1.97.1, the floor its ppmd-turbo dependency declares.
- Raise the internal reedsolomon-rs dependency floor to 0.6.0.

## 0.16.10

- The minimum supported Rust version is 1.100.1.

- Test and benchmark environment controls now use the `RARPAR_` prefix.
- Raise the internal reedsolomon-rs dependency floor to 0.5.0.

## 0.16.9

- RAR5 BLAKE2sp verification uses 256-bit vector rotates on x86-64 with
  AVX-512VL, fused bulk rotations on AArch64 with SVE2, and byte shuffles
  on WebAssembly with SIMD128. Verified extraction of a 64 MiB stored
  member took 22–28% less time on the tested x86 hosts, 5% less on a
  single Graviton4 CPU, and about 14% less in Wasmtime and Node.

## 0.16.8

### Added

- `RarArchive::member_archive` returns an archive that holds one member.
  A caller that gives each worker its own archive takes this instead of
  building the whole set again per member.
- `RarVolumeFactsCursor::step_delta` returns a `RarVolumeFactsDelta`: what
  changed in a volume's facts since the cursor's previous step, as the
  members and services from the first that changed on.
  `RarVolumeFactsDelta::apply_to` adds it to the facts the previous step
  gave, which then equal what `step` gives.
- `StoredLayoutBuilder::add_volume_delta` learns a volume from such a delta
  and answers as `add_volume` given the facts the delta adds up to, with
  work in the size of the delta.

### Changed

- The archive keeps an index of the member segments it holds, built on
  first use, so adding a member no longer scans every held segment. On
  synthetic sets of 4 KB stored members, walking 160,000 members took
  29.9 s and now takes 0.09 s. What the archive answers is unchanged.
- Adding a volume links split members and services through maps of open
  chains and names, joins only the parts the add made joinable and sorts
  once per add. Name lookups, service parents and the file-copy fallback
  use maps built on first use. Adding 4,096 single-volume members took
  1.48 s and takes 21 ms; 8,000 name lookups took 1.47 s and take 1.2 ms.
  Members, services, order, chains, parents and errors are unchanged.
- The facts cursor no longer opens a RAR4 volume on every step to read Unix
  owner records. It resolves each `UOW` service to its file from the
  headers and keeps each owner record it read across steps. Over a 1,600
  member volume fed in 512-byte pieces, owner resolution took 17.4 s and
  takes 1.05 s. The facts are unchanged.
- `StoredLayoutBuilder::map_physical_range` starts at the first extent
  whose data reaches the offset instead of the volume's first extent, and
  `add_volume` resolves only the members the new volume carries or whose
  chain waits for it. Answers are unchanged.

## 0.16.7

### Fixed

- Extraction creates each member's file, directory or symlink inside the
  directories it checked. The folders above an output were made and checked
  by path and the output then created by path, so a folder renamed or
  swapped for a symlink in between, by another process writing to the
  output tree, moved the output out of the extraction root. On Unix the
  folders are now walked from the root by descriptor (`openat` with
  `O_NOFOLLOW | O_DIRECTORY`) and the output is made relative to the last
  one (`openat`, `mkdirat`, `symlinkat`). On Windows each folder is opened
  without following a reparse point and held without delete sharing until
  the output exists. A symlink folder planted by the archive is still
  replaced by a real directory, and error kinds are unchanged. On macOS an
  existing folder the process can search but not read now fails to extract
  into, as it already did for hard-link targets.
- Restoring a symlink member's owner changes the link itself (`lchown`) on
  every Unix. On macOS it called `chown`, which follows the link and gave
  its target the archive's owner and group. This departs from RAR on macOS
  on purpose: RAR follows the link there.
- On Unix, a regular file member's owner, times and mode are set through the
  file's open handle (`fchown`, `futimens`, `fchmod`) after its last write,
  and a directory member's through a handle opened without following a link
  from the parent the extraction holds. They were set by path, so a name
  swapped for a symlink after the output was made, by another process
  writing to the output tree, redirected them to another file. Values,
  order and error handling are unchanged; a directory that cannot be opened
  for reading, and a file name ending in a separator, keep the path calls.
  Windows is unchanged.
- Reading a compressed service into memory (an archive comment, a RAR4 `UOW`
  owner record) no longer reserves the header's declared packed size before
  reading. A tiny archive declaring hundreds of GiB could abort the process
  on that allocation; the reservation now stops at the 16 MiB comment
  ceiling and the buffer grows on demand, so legitimate services read as
  before and the forged one fails with the short read.
- A RAR5 file-copy member whose source is not on disk is extracted from the
  source member to a temporary and copied from there. On Unix (not Android)
  that copy now reads one handle opened with `O_NOFOLLOW | O_NONBLOCK` and
  checked as a regular file on the handle, instead of stating and then
  reopening the temporary by name, so a symlink swapped in at that name by
  another process writing to the output tree fails the copy instead of
  pulling in the file it points at. The copy makes the calls
  `std::fs::copy` makes (`fclonefileat`, then `fcopyfile`, on Apple;
  `copy_file_range`, then `sendfile`, on Linux), so the output's content,
  mode and times are unchanged, and it does one stat fewer.
- On Windows with owner restoration, an NTFS ACL service whose header
  declares more than 1 MiB is skipped before any byte is decoded, logged the
  way a descriptor `SetFileSecurityW` rejects is. Its whole decoded size went
  into one buffer first. A security descriptor is at most 131,226 bytes (two
  SIDs and two ACLs whose size is a 16-bit field), so no real ACL is
  affected.
- RAR5 recovery-record assessment and repair keep one bit per recovery chunk
  for whether it is intact, instead of one byte, so a record declaring a huge
  chunk grid takes an eighth of the memory. Results are unchanged.
- On Unix, a directory member unpacked to a path with no final name (`.`,
  `./`, `/`, a path ending in `..`) is accepted as the existing directory the
  caller named and its metadata set by path, as in 0.16.6. The anchored
  parent walk above needs a final name and refused such a path with
  `InvalidInput`.
- The anchored walk opens each directory it holds search-only: `O_PATH` on
  Linux and Android, `O_SEARCH` on Apple, FreeBSD, NetBSD, Solaris and
  illumos, falling back to a read-only open where the kernel refuses
  `O_SEARCH`. Outside Linux it read-opened them, so extracting into an
  existing directory the process can write and search but not read (mode
  `0300`), which path-based creation allowed, failed with
  `PermissionDenied`. Other Unix targets still read-open.
- Requires `reedsolomon-rs` 0.4.12, whose tiled matrix inversion and split
  encode scatter check their slice lengths in release builds.

## 0.16.6

### Changed

- A resumable facts walk over a reader that states no length asks for a
  header's end once that header's size field is read. `short_at` inside a
  header was one byte past what was held, so a caller feeding exactly what
  the walk asked for stepped once per header byte: 10,400 steps for a
  303-header RAR5 volume, now 607. A reader that states its length (a file,
  a cursor, a prefix view) gets the answers it got before, and no answer is
  past what the parser needs next.
- `StoredLayoutBuilder::add_volume` takes the volume added last again with
  the headers it was added on followed by more, as a volume still arriving
  states them. Only the new headers are learned, and the layout answers as
  one fed the longer headers in the first place. It was refused as
  different facts, so a caller had to lay the whole set out afresh for each
  header that arrived. New headers that name a member the volume already
  carries, or that lie before or over a part it holds, are still refused.

## 0.16.5

### Added

- `RarArchive::read_link_target` inspects a link target without creating a
  filesystem object. Its caller-selected byte ceiling is at most 64 KiB.
  RAR3 Unix targets require bounded packed and expanded sizes, a payload
  checksum and exact decoded length; returned text must be nonempty UTF-8
  without NUL. These strict inspection rules do not replace the existing
  filesystem link compatibility policy. In a solid archive a RAR3 target
  read consumes its member in ascending order, and a read that fails after
  the member's decode began poisons the archive as a failed `Entry`
  consumption does.
- `RarArchive::member_redirection` borrows the existing typed RAR5
  redirection, including its separate directory-target flag, so callers can
  distinguish junctions and directory targets from regular-file links.

### Fixed

- A RAR5 redirection record of type 0 (`FSREDIR_NONE`) leaves a plain file,
  as UnRAR reads it. It was kept as a redirection of unknown type, so the
  member was refused instead of extracted.
- A RAR3 Unix link split over volumes is admitted on the packed size of all
  its parts. It was admitted on the first volume's part alone, so later
  parts could exceed the link ceiling.
- Attached-volume and provider-backed segment readers compare the remaining
  packed length in 64 bits before narrowing the bounded read count. On
  32-bit targets, a segment with at least 4 GiB remaining could otherwise
  become an empty read and fail with unexpected EOF. Native 64-bit reads
  are unchanged; total archive or unpacked size alone is not the trigger.
- RAR4 solid link-target decoding enforces an already-requested output
  ceiling before retaining bytes, including both encrypted reader routes.
  Existing first-NUL/text compatibility rules remain unchanged.
- A RAR4 solid member whose last symbol is followed by a table switch (code
  256 "1": new tables, same file) now reads the end-of-file code after the
  new tables, as UnRAR's `ReadEndOfBlock` does. Its new-table bit is what
  tells the next member to read its own tables; stopping after the switch
  left the next member decoding on stale tables, which failed as "PPMd block
  without model" on a real solid release that UnRAR extracts cleanly.
- RAR 1.5 and 2.0 matches with 4 GiB or more of the member still to come
  stay visible on 32-bit targets, and the window's dictionary-history check
  compares in 64 bits there. Native 64-bit decoding is unchanged.

The [source comparison](docs/link-target-grounding.md) records the exact
reference UnRAR source and intentional strict-API differences.

## 0.16.4

No API changes.

### Fixed

- The crate builds for `wasm32-unknown-unknown` (a browser), and for any
  other target that is not Unix, Windows or WASI: a RAR 1.4-4.x DOS time
  is read as UTC there, as such a target has no libc `mktime` and no time
  zone to ask. Unix, Emscripten, Windows and WASI are unchanged; WASI's
  `mktime` has no zone either, so it has always read these times as UTC.
  `MemberInfo::mtime` documents which targets read which.

### Tested

- CI runs the extraction harness on `wasm32-wasip2` (as a component, under
  wasmtime) and on `wasm32-unknown-emscripten` (under Node), beside
  `wasm32-wasip1`, each with and without `simd128`, and checks the
  `wasm32-unknown-unknown` build with `crypto-rust` and with
  `crypto-host,crc-host`.
- The harness digests cover each member's modification time, so a target
  that reads a RAR4 time differently from the native UTC run fails.

## 0.16.3

No API changes.

### Fixed

- A RAR 3.0 `.rev` name, `<set><data>_<recovery>_<position>.rev`, is read
  against the set's base name, as reference UnRAR reads it. The data count
  was taken from every digit before the first underscore, so the `.rev`
  files of a set whose name ends in a digit were rejected (`b713_02_01.rev`
  of set `b7` read as 713 data volumes) and a lost volume could not be
  rebuilt: "no valid RAR recovery volumes were found".
- A restore given a bare file name (`set.part1.rar`, no directory) looks in
  the current directory for the set's other volumes and `.rev` files. It
  looked nowhere, so the restore failed with "no valid RAR recovery volumes
  were found" where `./set.part1.rar` worked.
- `RarArchive::add_volume` refuses an index above `RAR_MAX_VOLUME_NUMBER`
  with a `ResourceLimit` error, as it does a volume number read from a
  header. The index is the volume's place when its headers state no number,
  and the table of volumes grew to hold whatever the caller passed.

## 0.16.2

Fixes for archives written by old RAR versions, found by comparing the crate
with reference UnRAR on the output of RAR 3.0 through 3.3. Two of them also
affect archives from current writers: the solid fix covers RAR4 archives from
RAR 3.0 through 5.00, and the comment fix any RAR4 archive with a file
comment. No API changes.

### Fixed

- RAR4 end-of-archive record: the volume-number bit is 0x0008 and the
  reserved-space bit 0x0004, as UnRAR defines them. They were swapped, so a
  volume written by RAR 3.1 through 3.3, whose end record reserves space and
  states no number, read as volume 0. Every volume of such a set claimed to
  be the first, and rebuilding a lost volume from its `.rev` files failed
  with "insufficient RAR3 recovery volumes". Sets from RAR 3.4 and later set
  both bits and read the same as before. `rar4::end_flags::VOLUME_NUMBER` and
  `REV_SPACE` change value.
- RAR 1.4 file headers store the method raw, 0 for store and 1 to 5 for the
  compressed levels. The reader used the RAR 1.5 codes (0x30 to 0x35), so a
  stored RAR 1.4 member failed its checksum.
- Solid RAR 2.9 to 4.x streams: a member that unpacks to nothing still
  carries packed bytes, and they are now decoded. Skipping them left the next
  member with stale tables, so it failed and every later member reported
  `SolidStatePoisoned`.
- `RarArchive::comment` returns only the archive comment, the `CMT` record
  ahead of the first file. A file's own comment is no longer returned when
  the archive has none.

## 0.16.1

A caller can lend the memory for the RAR 2.9 PPMd model arena too, which a
block header may declare at up to 256 MiB, through the same
`WindowAllocator` that lends the LZ window. Set
`Limits::max_heap_ppmd_arena_size` below 256 MiB and any larger arena, up to
`Limits::max_ppmd_arena_size`, is asked of the allocator instead of the
decoder allocating it. Its default is 256 MiB, so a caller that already sets a
window allocator lends no arena until it lowers the limit, and without an
allocator nothing changes. The lent arena need not be zeroed, lives as long as
the decoder across members and solid members, and is lent again for the 1 MiB
model the decoder restarts after damaged PPMd data.

### Added

- `Limits::max_heap_ppmd_arena_size`, set with
  `Limits::with_max_heap_ppmd_arena_size`: the largest PPMd arena kept in the
  decoder's own memory when a window allocator is set.

### Changed

- `Limits::max_ppmd_arena_size` also caps a lent arena: one above it fails
  with `RarError::ResourceLimit` before the allocator is asked.
- An allocator that refuses an arena, or returns memory shorter than asked,
  fails the member with `RarError::WindowAllocatorFailed`, carrying the
  allocator's own error, as for a window.
- Built on `ppmd-turbo` 0.2.2, which can take its arena from a caller. No
  `ppmd-turbo` type is in this crate's API.

## 0.16.0

A caller can lend the memory for a large LZ dictionary window, so a RAR5 or
RAR7 dictionary above what it wants on the heap can live in, for example, a
memory-mapped scratch file instead of being refused. A dictionary at or under
`Limits::max_dict_size` stays on the heap as before; without an allocator
nothing changes. The lent memory need not be zeroed.

### Added

- `WindowAllocator` and the unsafe `WindowMemory` trait, set with
  `Limits::with_window_allocator`, and `Limits::max_allocated_dict_size`, set
  with `Limits::with_max_allocated_dict_size`, the ceiling for a lent window.
- `RarError::WindowAllocatorFailed`, for an allocator error or memory that
  breaks the contract. The archive is not marked damaged.

### Changed

- `Limits` is `#[non_exhaustive]`. Build it from `Limits::default()` and set
  fields or use the `with_*` setters; a struct literal no longer compiles
  outside the crate.

## 0.15.3

An audit of the published RAR advisories, in UnRAR, WinRAR, 7-Zip,
libarchive, junrar and the other RAR readers, found no gap to fix in the
crate. Each advisory class now has a regression test in `tests/advisories.rs`,
built from hand-assembled archives so that one field lies at a time.

### Added

- Tests for member names that climb out of the extraction root, in either
  separator, with drive, UNC or NTFS stream prefixes; symlinks that point out;
  a member written under an extracted or pre-existing symlink; hard links and
  file copies naming a target outside the root; set-user-ID and set-group-ID
  bits for an unprivileged extraction; RAR5 headers whose sizes do not fit;
  dictionaries past the limit; random packed data in every RAR5 method and
  every RAR 1.5, 2.0, 2.6 and 2.9 method, alone and solid, including a PPMd
  model asking for the largest arena; malformed RAR4 Unicode names; a split
  member without its next volume; an oversized KDF count; and a RAR5 recovery
  volume from another set or naming a slot past it.

## 0.15.2

A caller that walks a volume's facts each time more of the volume lands no
longer re-reads every header from the signature on each walk. A store volume
holds its headers between its members' payloads, so a volume arriving piece by
piece was walked from the signature once per piece, each walk reading every
header the last one had already read.

### Added

- `RarVolumeFactsCursor` holds a facts walk between calls: `step` reads on from
  the header the last step stopped at, `resumes_at` says where that is, and
  `restart` begins the next step at the signature. Each step returns exactly
  what `RarArchive::parse_volume_facts_walk_with_shared_kdf_cache` returns for
  the same bytes, error included, provided no byte the image held before
  `resumes_at` changed since the last step; a caller that repairs or replaces
  such a byte calls `restart` first. A change there without it is not
  detected. Bytes at or past `resumes_at`, and bytes arriving before it where
  the image held none, need no restart. RAR5 and RAR4 volumes resume, `-hp`
  included; a RAR 1.4 volume and a RAR5 volume answered from its Quick Open
  cache begin at the signature each step. The one-shot walk is now this
  cursor's first step and is otherwise unchanged.

## 0.15.1

### Security

- A hard-link or file-copy target that passes through a symlink is refused,
  as [UnRAR 7.30 beta 2 (October 27, 2026), security fix 1(d)](https://www.rarlab.com/rarnew.htm)
  refuses it: "hard link extraction is blocked by default if hard link
  target includes symlinks". No CVE had been assigned when this entry was
  written. Before, a target such as `dir/file.bin` was resolved as a path,
  so a `dir` symlink already in the output directory, or one extracted
  earlier from the same archive, linked a file outside the output
  directory into it and then changed that file's mode or attributes. A
  file copy read the outside file the same way. Now every target
  component is opened beneath the extraction root without following
  symlinks — on Unix with `openat(O_NOFOLLOW | O_DIRECTORY)`, linked with
  `linkat` through the held directory handles and its mode set through a
  descriptor checked to be the file just linked; on Windows by opening
  each component with `FILE_FLAG_OPEN_REPARSE_POINT` and holding the
  directories without delete sharing until the link is made. A symlink,
  junction or other reparse point anywhere in the target, including one
  that points back inside the output directory, or a directory component
  that is not a directory, is `RarError::UnsafeLinkTarget`, and the
  existing output is left in place. Unlike UnRAR there is no switch to
  allow it.
- On Unix, a process that is not root no longer restores set-user-ID or
  set-group-ID from the archive, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  stopped doing. No CVE had been assigned when this entry was written.
  Before, a Unix-origin member's mode was applied as stored, so an archive
  could leave a set-user-ID executable owned by the extracting user. Now
  an extracted file loses both bits and a directory loses set-user-ID but
  keeps set-group-ID; the same mode is used when a hard link's mode is set
  through its descriptor. Root keeps the stored mode.
- A link member whose name has a doubled separator, such as `a//b/link`,
  may no longer climb out of its directory with `..`, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  refuses it. No CVE had been assigned when this entry was written.
  Before, every separator counted as a directory level, so `a//b/link`
  was allowed three `..` while the OS resolves it two deep, and a target
  `../../../x` landed one level outside the output directory. Now a
  doubled separator anywhere in the name — `//`, or for RAR 4.x and older
  names `\\` and `\/` — allows no `..` at all, and such a link is
  `RarError::UnsafeLinkTarget`. The name itself is still kept as written.
- On Windows, a symlink or junction target that starts with a drive letter,
  such as `C:..\..\x` or `c:foo`, is `RarError::UnsafeLinkTarget`, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  refuses it: there it resolves against that drive's current directory,
  outside the output directory. No CVE had been assigned when this entry
  was written. On Unix such a target is a relative path (`C:..` is a file
  name) and is created as before, as UnRAR does. Hard-link and file-copy
  targets, which resolve beneath the output directory, are unchanged.
- On Unix a regular member's output file is opened with `O_NOFOLLOW`, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  added "as the additional protection against overwriting the link
  target". No CVE had been assigned when this entry was written. A symlink
  already at the output path was, and still is, removed first; before, one
  placed there between that removal and the open was followed and the file
  it pointed to truncated and overwritten. Now that open fails with
  `RarError::Io` (`ELOOP`) and the file is left alone.
- Every Windows junction member is `RarError::UnsafeLinkTarget`, on every
  host, before anything is created, as
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm)
  refuses junctions unless absolute links are allowed: a junction is
  absolute in practice, and a relative one does not resolve once created.
  No CVE had been assigned when this entry was written. Before, a junction
  whose target passed the relative-link checks was created as a junction
  on Windows and as a symlink on Unix. unrar-rs has no option to allow
  absolute links, so there is no way to extract one.

### Changed

- Native WebAssembly conformance tests use Wasmtime 50.0.1.
- On Unix, a member archived on another OS — Windows, an unknown host, or
  the RAR 4.x legacy Mac marker — gets no `chmod`: it keeps the mode the OS
  gave it at creation, 0o666 for a file or 0o777 for a directory less the
  process umask. Before, unrar-rs converted its attributes, turning a
  Windows read-only file into 0o444, and to apply the umask it read it
  with `umask(2)`, which can only read the mask by setting it and so raced
  other threads of the process creating files. A Windows read-only member
  is therefore writable after extraction on Unix now. This follows
  [UnRAR 7.30 beta 2 (October 27, 2026)](https://www.rarlab.com/rarnew.htm),
  which stopped converting other-OS attributes for the same thread-safety
  reason. Unix-origin members, and RAR5 members with a Darwin host, keep
  their stored mode (less set-user-ID and set-group-ID as above), and on
  Windows the read-only attribute is still set.

## 0.15.0

### Added

- `MemberInfo::data_hash_uses_mac` exposes the RAR5 file-encryption record's
  independent hash-MAC flag. Encrypted members can carry plain CRC32 and
  BLAKE2sp checksums, so callers must not infer MAC use from `is_encrypted`.
  Older RAR formats report `false`. Split members retain the final part's
  flag with its whole-member checksums; incomplete members still withhold
  those checksums. Keyed verification remains in the library.

### Breaking

- Adding this public field requires downstream `MemberInfo` struct literals
  to provide `data_hash_uses_mac`. This source compatibility change advances
  the crate's minor version while it is at 0.x.

### Fixed

- A split RAR 2.0+ part whose packed CRC is `0xffffffff` is no longer
  checked against its data, as UnRAR skips it (volume.cpp:21-22).
- A RAR4 `-hp` volume rebuilt by `rar rc` opens again. Its encrypted end
  header carries the recovery-space flag and ends in zero bytes that fail the
  header CRC; UnRAR accepts that end header and so does unrar-rs
  (arcread.cpp:524-535). Any other CRC failure still reads as a wrong password
  (arcread.cpp:536-546).
- A RAR5 member with no unpacked data still has its block header and tables
  read, so the next member of a solid archive decodes with the tables UnRAR
  uses (unpack50.cpp:14-16, extract.cpp:899-922).
- Decoding stops after the last block of a member, so the AES padding that
  follows the last block of a member stored with unknown size (`-si`) is no
  longer read as a block header (unpack50.cpp:38-42).
- A continuation volume is taken by its first split file header, not by
  name, so a set renamed with `rar rn` reads on (volume.cpp:158-159,
  arcread.cpp:48-61).
- `Entry::copy_to` on a link member from attached volumes refuses with
  `UnsupportedLinkType`, as the provider and solid routes do, instead of
  failing with an unexpected end of file.

## 0.14.3

### Fixed

- `MemberInfo::crc32` and `MemberInfo::hash` for a split member state the
  member's own checksum, never a part's. Only a final part's header states
  the whole-member CRC32 or BLAKE2sp; every earlier part's states the
  checksum of that volume's packed bytes. The listing used to report the
  first part's, so a RAR4 LZ member split over four parts whose headers
  carry `3376f01c`, `35c71b14`, `706971b0` and `06b19020` was listed with
  `3376f01c`, which names nothing; only `06b19020` is the member's CRC. Both
  fields are now `None` until the final part's header has been read, as
  `unpacked_size` already was, and carry that header's values from then on.
- A member extracted through a volume provider (`by_index_via`) now records
  the continuation headers the extraction read, so once `copy_to` or
  `copy_to_volumes` returns, `member_info` lists the member's checksum, size
  and volume span as the final part states them. A solid member decoded on
  the way to a later one is recorded the same way.
- A volume holding a member's first part, added after a volume holding a
  later part, no longer marks the member as continuing past that later
  part.

## 0.14.2

### Changed

- Documentation only; no code changes. The crate documentation, README and
  package description now say that the crate reads and uses both kinds of
  recovery data RAR writes, recovery volumes (`.rev`) and a volume's own
  recovery record (`-rr`), for RAR5 and RAR 2.9-4.x, with a `# Recovery`
  section and examples for each, and that every byte a repair writes is one
  the archiver already wrote. The supported-formats list names the RAR4
  filters (x86, Itanium, delta, RGB, audio) beside RAR5's. `RecoveryOptions`,
  `RecoveryReport` and `RevTestResult::status` are documented, and the
  `recovery` module's docs cover records as well as volumes.
- Test tooling only: the `wasmtime` dev-dependency behind the wasm host
  tests no longer enables its on-disk compilation `cache` feature, which
  pulled `zstd` 0.13 and its RustSec advisories (RUSTSEC-2026-0391 and
  related `zstd-safe`/`zstd-sys` advisories) into the lockfile. The
  published library's dependencies are unchanged.

## 0.14.1

### Changed

- CRC-32 and CRC-64 come from `crc-turbo` 1.11, the maintained fork of
  `crc-fast`, in place of `crc-fast` 1.10. Its runtime dispatch has the
  256-bit VPCLMULQDQ fold for x86-64 CPUs that have VPCLMULQDQ without
  AVX-512 (AMD Zen 3, Intel Alder Lake through Arrow Lake), so the crate's
  own stopgap kernel for those CPUs (`crc_simd`) is removed and every CRC
  goes through `crc-turbo`. Checksums are unchanged.
- The `RARPAR_CRC32_VPCLMUL` environment override went with that kernel.
  `CRC_TURBO_TIER` pins `crc-turbo`'s tier instead, for example
  `CRC_TURBO_TIER=x86_64-sse-pclmulqdq`.

## 0.14.0

### Added

- `test_recovery_volumes` tests each given path as a recovery volume, the
  check reference UnRAR makes when it tests a `.rev`: the header must parse
  and the CRC32 it states must match the bytes it covers (a RAR5 volume's
  payload, everything before a RAR3 volume's trailing CRC32). It returns one
  `RevTestResult` per path, in the order given, with both CRC32s on a
  mismatch, and it does not fail as a whole: a path that does not exist is
  `RevTestStatus::Missing`, and one that cannot be opened or read is
  `RevTestStatus::Unreadable { kind }` with the I/O error's kind. Each file
  is opened once and read through once, and only the given paths are read:
  nothing is discovered beside them or checked against a set. A RAR
  3.0-style `name<d>_<r>_<p>.rev` carries no checksum and is reported
  `Unverifiable`, whatever numbers its name carries. A RAR5 header that
  numbers its volume 0 is `InvalidHeader`, as reference UnRAR fails it.
- `plan_volume_restore` works out what `restore_volumes_from_paths` would do
  with the same paths and options without writing, renaming or creating
  anything. The `RestorePlan` gives every data volume's `DataVolumeStatus`
  (a RAR5 volume's size and CRC32 against the `.rev` table; a RAR3 volume's
  headers through to its end-of-archive header, the volume number that
  header states and the data CRC it states), the path a restore would write
  it to and the `.bad` name it would move it to. It lists the set's `.rev`s,
  each with its recovery slot, its `volume_number` in the whole set and
  whether the restore can use it: one whose CRC32 fails, or whose number
  falls outside the set's recovery slots, is listed as unusable. A RAR5
  set whose table gives a data volume more bytes than a usable `.rev`
  carries is refused by the plan and the restore alike, naming the `.rev`,
  the volume and both lengths, as the rebuild would write past anything the
  `.rev`s hold. A `.rev` that states no set RAR could have written is not
  listed; `test_recovery_volumes` reports on it. Both functions share
  discovery, slot assignment, validity checks and output naming, so for the
  files as they are when the plan runs, its `missing_volume_numbers()` and
  output paths are the volumes the restore rebuilds and the paths it
  reports. A set short of usable recovery volumes, one whose every `.rev`
  fails its CRC32 included, is a plan with `is_sufficient()` false and the
  counts, not an error, so a caller can say how many more volumes it needs
  before fetching them.
- `RevTestStatus`, `RevTestResult`, `DataVolumeStatus`, `DataVolumePlan`,
  `RecoveryVolumePlan` and `RestorePlan` are `#[non_exhaustive]`, so a later
  release can add to them: match the enums with a wildcard arm, and read the
  structs' fields rather than building them.
- `restore_volume_set` rebuilds a set's missing and damaged data volumes from
  volumes the caller holds, without staging files. The caller gives the set's
  shape as a `RestoreSet` (each slot's length, or `None` for a volume it
  lacks, built with `RestoreSet::new`), serves reads through a `VolumeSource`
  (`SliceVolumeSource` over buffers and `FileVolumeSource` over open files are
  provided) and takes the rebuilt bytes in a sink called as
  `write(index, offset, bytes)`, each volume's offsets running on from 0.
  Every volume the decode uses is checked first: a RAR5 `.rev` header, or a
  RAR 3.10 `.rev` footer, must state the set's counts and its own position, a
  RAR5 table may give no data volume more bytes than a usable `.rev` carries,
  and each data volume must pass the check `plan_volume_restore` makes;
  volumes in `known_bad` are rebuilt unread. When the rebuilt volumes fit
  `StreamRestoreOptions::memory_bytes`, each data volume is read once and the
  rebuild is held until every check has passed; otherwise a check pass and a
  decode pass read each data volume twice at most, in slices of 4 KiB or more
  when the volumes run that long. The field arithmetic runs on a pool of
  `StreamRestoreOptions::workers` threads, at most the machine's available
  parallelism, that the call builds for itself, never the caller's; reads and
  sink calls stay on the calling thread. A RAR5 volume of odd length is
  rebuilt from whole words, each input read to the next even byte, as
  reference UnRAR reads it. A RAR3 set's last volume is cut at its
  end-of-archive block where reference UnRAR cuts it, and the bytes the cut
  could drop reach the sink only once it is decided. A set whose `.rev`s show
  neither the RAR5 signature nor a RAR 3.10 footer is told by its data
  volumes: one that starts with the RAR5 signature makes it a RAR5 set with no
  `.rev` header to read (`NoRecoveryVolumes`); otherwise it is taken as RAR
  3.0's when a data volume's RAR 1.5-4.x main header reads and marks it a
  volume, and refused (`InconsistentSet`) when none does. A RAR 3.0 `.rev`
  states nothing to check and is used unverified at the position given, unless
  it is shorter than a data volume present and not known bad, as RAR writes
  each as long as the longest; a slot longer than the `.rev`s, from bytes
  appended to a volume or a wrong file in it, therefore makes every RAR 3.0
  `.rev` unusable until that slot is passed in `known_bad`. `RestoreSet` and
  `StreamRestoreOptions` are
  `#[non_exhaustive]`: build the options from `Default`. The
  `VolumeRestoreReport` gives each rebuilt volume's length, CRC32 and whether
  it passes the check a present volume gets; a failure is a
  `VolumeRestoreError`, an I/O one naming the volume as a `VolumeRef`.
- `assess_volume_set` makes the same checks without rebuilding, reading each
  present volume once (and before that, when the `.rev`s do not show the
  set's format, the start of the data volumes), and returns a
  `VolumeAssessment`: every data and recovery volume's status, and whether
  the set is sufficient. A set short of usable recovery volumes is an
  assessment, not an error. The stream and path restores share the `.rev`
  parsers, the RAR3 header walk and the decoders, and keep separate I/O, so
  the path restore reads and writes as it did.
- A volume's own recovery record, the `RR` service block `rar a -rr` and
  `rar rr` add, is decoded and used, for RAR5 and RAR 2.9-4.x volumes alike.
  `locate_recovery_record` finds it and gives its `RecoveryRecordLayout`:
  the format, the protected bytes `0..P` (everything before the `RR` header,
  an SFX module included), the record's offset and size, the unit size and
  the data and parity unit counts, and whether the record was found by
  scanning back from the end of the volume, as it is when the headers before
  it are damaged or, in RAR5, encrypted. A RAR3 volume with encrypted
  headers (`-hp`) needs the password to be walked, as it does for `rar r`.
  `assess_recovery_record` checks every data unit against the checksum the
  record keeps for it and every parity unit against its own check, reading
  the protected bytes once and the record once, and returns a
  `RecoveryRecordAssessment`: the damaged and the unrepairable data units,
  the damaged parity units, the RAR3 checksum entries that are what is
  damaged (the parity vouches for the sector), and the bytes no checksum
  survives for. `repair_from_recovery_record` returns a
  `RecoveryRecordRepair` holding every damaged unit rebuilt as
  `RecoveryRecordPatch`es, each confirmed against its checksum; it only
  reads, and the repair writes the patches into the volume itself
  (`write_in_place`) or into a copy (`write_repaired_copy`). When any
  damaged unit cannot be rebuilt the result is the new
  `RarError::RecoveryRecordInsufficient` naming those units, and no partial
  repair is offered. The record itself is never rebuilt or rewritten, and
  nothing here writes a record. A RAR3 sector is rebuilt from the XOR
  parity of its slot when it is the slot's only damaged sector; a RAR5 unit
  is rebuilt 64 KiB slice by slice from the GF(2^16) Cauchy parity the
  `.rev` restore decodes, each slice from that slice's intact parity chunks,
  so damage is repairable while no slice has more damaged units than intact
  chunks. A record is found by its position, never by its first copy: a
  backward scan takes the candidate nearest the end that sits where its
  counts say the record must, so a copy of a record header among the
  protected bytes or a stray chunk after the record is passed over. Memory
  stays bounded whatever the headers state: a few MiB of buffers for RAR3,
  and for RAR5 one chunk, 8 bytes per data unit per slice and, to rebuild a
  slice, 64 KiB per damaged unit in it, plus the rebuilt bytes. The records
  the tests recompute from the protected bytes match the ones RARLAB's `rar`
  wrote byte for byte, and on the damaged RAR3 archives checked, a repair
  equals what `rar r` writes wherever every damaged sector is repairable;
  where some are not, `rar r` leaves those sectors as they were and this
  crate refuses. The RAR3 header's `FileCRC` field is not checked: no CRC32
  convention over any byte range gives it, and `rar r` ignores it. All four
  types are `#[non_exhaustive]`.
- `container` module: `Rar5Container` walks a RAR5 archive's block headers
  (CRC-checked, unsealing `-hp` headers with a password) into a block map
  with the volume number, end-of-archive flags, solid, locked and
  recovery-record flags, the main header's quick-open and recovery-record
  locators, and named service records. A wrong password is
  `RarError::InvalidPassword` whether or not the archive has a password
  check value, and a walk past `limits::MAX_HEADERS_PER_VOLUME` blocks is a
  `RarError::ResourceLimit`. `append_service_record`
  and `remove_service_record` plan adding or removing a service record whose
  name and payload the caller supplies; `ServiceRecordAppend` and
  `ServiceRecordRemoval` write the result, copying every other byte of the
  archive verbatim. The record goes immediately before the end header, so no
  offset the archive records moves; its header has the data-area and
  skip-if-unknown flags, no CRC or time, and is sealed under `-hp` with the
  archive's header key and a deterministic IV, so a damaged record header can
  be rebuilt byte for byte (`service_record_header`,
  `service_record_header_len`, `HeaderSealing::from_archive`). Locked
  archives, a duplicate name, a change that would move a block a locator
  names, a record too long for a file length, and a source archive whose
  length changed since it was walked are refused with the new
  `RarError::ModificationRefused`; archives that do not walk cleanly to
  their end header fail the walk. No member is ever created, rewritten or
  compressed.

### Changed

- A RAR3 restore reads each data volume once: the volume it takes its
  names from is no longer checked a second time when the volumes are placed
  in their slots. A volume that changes after it was read is left to
  `verify_restored`, which checks every rebuilt volume's headers and data
  CRC before it is installed.
- A RAR3 set whose every `.rev` fails its CRC32 is taken as a RAR5 set is:
  a restore with volumes to rebuild fails as short of recovery volumes
  ("insufficient RAR3 recovery volumes: need N, have 0") instead of with "no
  valid RAR recovery volumes were found", and one whose data volumes are all
  intact reports nothing to restore.
- A RAR3 data volume with a header whose CRC16 fails is `InvalidHeaders`:
  the volume scan behind `plan_volume_restore`, `restore_volumes_from_paths`
  and the stream restore stops at the first such header, so the volume is
  rebuilt rather than read as input, whether or not its end-of-archive
  header carries a data CRC that would have caught the damage. The header
  reader itself still parses such a header, for the extraction paths that
  recover what they can; `RawRar4Header::crc_matches` says whether it may be
  trusted.
- `Rar5Container::read` refuses a main header out of its place, as
  `RarError::CorruptArchive`: a second one, one after any block but the
  encryption header, or an end-of-archive header before any. A second
  main header used to overwrite the lock flag and locators the first
  stated, so an archive whose lock forbids changes could be changed.
- `restore_volumes_from_paths` refuses a RAR5 set whose table gives a data
  volume more bytes than a usable `.rev` carries, as `plan_volume_restore`
  does, before it reads a data volume or writes anything. RAR writes every
  `.rev` payload as long as the longest volume, so a table past that is not
  the set's, and rebuilding to it would write zeros past the recovery data.

### Fixed

- `restore_volumes_from_paths` takes only the files of the set it is given.
  Beside the given paths it takes the files named in the set's naming: for
  RAR5, `name.partNN.rar` and `name.partNN.rev` at the set's digit width;
  for RAR3, `name.partN.rar` or `name.rar`, `name.r00`, ..., and `.rev`s
  named after the same base. The naming is taken from a volume of the set,
  as reference UnRAR takes it. A given path not named as one of the set's
  volumes, or naming a data volume past its count, and a second file for a
  volume another file fills, are errors naming the paths; a file found
  beside the given paths and named otherwise is passed over. Files found
  beside the given paths are taken in name order, not in the order the
  directory lists them. It used to take every file whose name started as a
  given path's did, and the last one found for a volume won, so a copy of a
  volume, or another set's volume with the same prefix, could fill a slot or
  be moved to `.bad` and replaced.
- A RAR5 restore places data volumes by the number their names carry, as
  reference UnRAR does, instead of opening each one to read the number its
  headers state. A volume whose headers are damaged, or that is too short to
  have any, is judged by its size and CRC32 against the `.rev` table like
  any other, moved to `.bad` and rebuilt. The restore used to fail when that
  read raised an error, and otherwise report the volume missing and then
  refuse the file at its name, or with `overwrite_existing` replace it
  without moving it aside.
- A RAR5 `.rev` whose header numbers it volume 0, which reference UnRAR
  refuses, no longer describes the set to a restore.
- A RAR3 data volume that is cut short, ends without an end-of-archive
  header, is not marked a volume by its main header, or whose end-of-archive
  header numbers it as another volume is `InvalidHeaders`: a restore moves
  it to `.bad` and rebuilds it. A volume cut short in its packed data or
  between headers used to pass as valid, as did a misnumbered one, so the
  rebuild used wrong bytes and reported success; one cut short inside a
  header failed the whole restore with an I/O error.
- A RAR3 restore writes each rebuilt volume to a hidden partial file beside
  its name and, with `verify_restored`, reads it back through the same
  handle and checks it as it checks a data volume: headers, end-of-archive
  volume number and data CRC. Only once every rebuilt volume is written and
  has passed are invalid volumes moved to `.bad`, existing outputs refused
  and the partial files moved into place; a failure up to then removes the
  partial files and leaves every other file as it was. It used to move
  invalid volumes aside and write the outputs in place first, and its
  verification read only the rebuilt volume's signature, so a wrong rebuild
  was installed and reported as restored.
- A rebuilt volume's name takes its extension's case from the data volume
  the set's naming comes from (`name.part05.RAR`, `NAME.R01`), instead of
  always lower case.
- A RAR5 restore reads each input through the word the longest volume ends
  in, as reference UnRAR reads whole words of each. A rebuilt volume of odd
  length used to take a zero for its last word's high byte, which the
  `.rev` payload carries past the volume's length, so its last byte was
  rebuilt wrong and `verify_restored` failed the restore.
- The cut of a RAR3 rebuilt last volume walks its headers as the volume
  scan and the stream restore do: a member is skipped by its full 64-bit
  packed size, so a volume holding a member over 4 GiB is cut after its
  end-of-archive block instead of failing the restore from inside the
  member's data; and a volume whose headers are encrypted (`-hp`) or
  damaged is left as it is, for `verify_restored` to judge, where the walk
  used to read the encrypted or damaged bytes as headers and fail the
  restore after the volume was written.
- A restore checks every `.bad` name it would move a damaged volume to
  before it moves the first one, for RAR5 and RAR3 alike, so a restore that
  refuses a taken `.bad` name without `overwrite_existing` leaves every
  volume at its own name. It used to move the damaged volumes before the
  taken name, then stop, leaving them under `.bad` and their names empty.
- `locate_recovery_record` and the repair and assessment built on it return
  an I/O error met while reading the main header's locator, other than an
  early end of file, instead of falling back to the backward scan: the scan
  reads from the end of the volume and could succeed over the unreadable
  bytes and hide the error. Damaged or cut-short headers still fall back
  to the scan.

## 0.13.0

### Changed

- RAR5 volume recovery caps each input/output buffer at the useful volume
  length, including its GF16 padding byte. It allocates a second input set
  only when another chunk needs read-ahead. Larger restores keep the existing
  buffer budget and overlapping read/decode pipeline.
- `KdfCache` holds 64 RAR5 derivations instead of 4, so a repeat parse of
  an archive with up to 64 distinct (password, salt, KDF count) triples runs
  no PBKDF2 a second time. The RAR4 side keeps its 1024 slots.
- `Debug` output carries no password or key material. `KdfCache` prints
  each cached entry's salt and KDF count only, and `Rar5KeyMaterial` prints
  its type name only; neither prints the password, key, hash key, password
  check or IV.
- `MemberCipherKey` is no longer `Copy` (it stays `Clone`, `PartialEq` and
  `Eq`) and zeroizes its key when dropped. This is a breaking change: code
  that reused a `MemberCipherKey` after moving it must borrow or clone it.

## 0.12.0

### Changed

- `LICENSE` is shorter and plainer. The terms are unchanged: Apache-2.0,
  plus the unRAR restriction on the RAR engine.
- A reader error that does not carry a `RarError` reaches `RarError::Io`
  whole, so its kind, OS error code and payload are the reader's own. It
  used to be rebuilt from its rendered message, which kept only the text.
- A volume provider's refusal and a header or signature error on a
  continuation volume travel inside the segment readers' `io::Error` as
  themselves (`VolumeProviderError` and `RarError`), instead of as their
  rendered text, so a caller can downcast them.
- `VolumeProviderError::Io` is `Io { volume, error }`: it names the volume
  index the provider was asked for, as `Unavailable` does, and renders
  "volume {volume} I/O error: {error}". A provider builds it with the index
  it was given. The segment readers used to add the volume number to the
  rendered text; now the error carries it.
- `RarError::Io` no longer returns its I/O error from
  `std::error::Error::source`, because its message already renders it and a
  reporter walking the chain printed it twice. No `RarError` or
  `VolumeProviderError` has a source.
- `From<io::Error> for RarError` returns the `RarError` an I/O error
  carries, and wraps any other I/O error in `Io` whole. Every reader, writer
  and decoder boundary in the crate converts through it, so an error raised
  on a `Read` or `Write` path reaches the caller as its own variant rather
  than as `Io` around it.
- A RAR5 compressed block whose header checksum does not match is the new
  `RarError::BlockHeaderChecksumMismatch { expected, actual }` instead of
  `RarError::CorruptArchive`. Its message is the one it had, so logs read
  the same. A caller that matched this failure as `CorruptArchive` must
  match the new variant. The variant is `#[non_exhaustive]`, so it is
  matched with `..`.
- `RarError::ResourceLimit` is `ResourceLimit { kind, requested, max,
  member }` in place of `ResourceLimit { detail }`. `kind` is the new
  `LimitKind`, which names the limit: a `Limits` field, a limit built into
  the crate, or the platform's address space. `requested` and `max` are the
  sizes, and `member` is the member when the limit belongs to one. The
  variant is `#[non_exhaustive]`; `RarError::resource_limit` builds one.
- The allocator refusing a dictionary or a PPMd model is the new
  `RarError::AllocationFailed { bytes }`, not a `ResourceLimit`. A PPMd
  model above `max_ppmd_arena_size` is `ResourceLimit` of kind `PpmdArena`.
- A hash or copy worker that panicked or stopped early, or a hash stream
  used after it was finished, is the new `RarError::Internal { detail }`.
  These were I/O errors carrying only text.
- The decoder's window overruns, AES ciphertext not a whole number of
  blocks, and a continuation volume that changed format or lacks the
  member's continuation are `RarError::CorruptArchive`. A segment above
  `max_data_segment` is `ResourceLimit`, and a volume the segment readers
  lack is `MissingVolume`. These all used to be I/O errors carrying only
  text. On a `Read` path each one travels inside the `io::Error` as itself,
  with a kind that matches it (`InvalidData` for corruption, `NotFound` for
  a missing volume, `OutOfMemory` for an allocation), and comes back out
  with `io::Error::downcast`.
- A member that overflows a packed size or a timestamp beyond FILETIME is
  `CorruptArchive`, not a `ResourceLimit`.
- Requires `ppmd-turbo` 0.2.0. A fault inside the PPMd codec itself, which
  0.2.0 reports apart from a corrupt stream, is `RarError::Internal`.
- The `crypto-aws-lc` backend uses only `aws-lc-rs` (`cipher` for AES-CBC,
  `hmac` for the MAC conversion) and no longer depends on `aws-lc-sys`
  directly, so it always shares the one AWS-LC a consumer's own `aws-lc-rs`
  links. The requirement is `aws-lc-rs` 1.18 (any 1.18.x). The CRC32 and
  BLAKE2sp MAC conversions take about 0.1–0.2 µs longer per member; the
  bulk AES-CBC rate is unchanged.
- These changes of variant are why this is 0.12.0 rather than a patch.

## 0.11.2

### Changed

- A stored member with a CRC32 or BLAKE2sp check, extracted to a file, a
  writer or memory, reads each span straight into the buffer the hash
  workers receive, instead of copying every byte into a second buffer for
  them. The span is 1 MiB, down from 4 MiB. On a 4-core Atom C3538,
  extracting 248 MiB of stored multi-volume media takes 350 ms instead of
  460 ms (UnRAR 7.23: 400 ms), and peak RSS falls from 14.5 to 9.5 MiB.
- Hash worker buffers are allocated at the 1 MiB they are filled to,
  instead of 4 MiB.
- When the hash runs on worker threads (a member of 8 MiB or more on a
  native target), a stored member's reads run on their own thread, up to two
  spans ahead of the writes, so reading the volume and writing the output
  overlap instead of taking turns. Spans still reach the output and the hash
  in order; a read error is reported after every span read before it has been
  written; the reads and writes are the same calls. `DecodeMode::Serial`
  keeps the reads on the calling thread. On the Atom C3538 the 248 MiB set takes 260 ms instead of
  350 ms, and the other stored cases are 8–29% faster; peak RSS on that set
  rises from 9.8 to 13.6 MiB.
- An encrypted stored member copied that way also decrypts on a thread of
  its own: one thread reads the ciphertext, the next decrypts it, and the
  calling thread writes, so reading, decrypting and writing each have a
  core. The decrypting reader still sees the member as one ordered stream,
  so errors and size limits behave as before; a read error is returned again
  to every later read of that stream, never followed by an end of stream that
  a retry could take for a short member. On the Atom C3538, 62 MiB of
  encrypted stored media extracts in 110 ms instead of 140 ms, with or
  without encrypted headers; CPU time rises from 190 to 230 ms and peak RSS
  from 12.2 to 15.5 MiB, because the decrypt thread copies each span out of
  the read-ahead buffer. The reading thread reuses those buffers at their
  full length, so only a newly allocated one is ever zeroed.
- The Unix owner and mode helpers are compiled only on Unix, so Windows
  builds, tests included, have no dead-code warnings. No behaviour change.

## 0.11.1

### Changed

- Direct-to-file extraction preallocates stored members on Linux and macOS
  when at least 8 MiB is both declared and present in their open volume
  segments. It leaves logical length unchanged and skips compressed members;
  truncated or overstated inputs cannot reserve the declared size alone.
- Native WebAssembly conformance tests use Wasmtime 48.0.6.

## 0.11.0

### Added

- `Limits::max_ppmd_arena_size` bounds the PPMd model arena a RAR3 PPMd
  block header may declare (`(mem + 1) << 20` bytes from its memory-size
  byte). A header above the limit fails the member with
  `RarError::ResourceLimit` before the arena is allocated. A limit lowered
  between solid members also bounds a model the next member continues from
  the previous one without a reset header. The default,
  `limits::RAR_PPMD_MAX_ARENA_SIZE`, is the format's 256 MiB ceiling, so
  existing callers decode exactly what they did; until now that ceiling
  applied whatever the caller's limits said. `Limits` has public fields, so
  code that builds it without `..Limits::default()` must name the new field.

### Changed

- Relicensed from GPL-3.0-or-later to Apache-2.0. The unRAR license
  restriction is unchanged and still governs the RAR engine; `LICENSE` keeps
  that paragraph in full and now carries the Apache License 2.0 text.
  Releases up to 0.10.9 stay under GPL-3.0-or-later with the same
  restriction. The `reedsolomon-rs` requirement moves to 0.4.10, its first
  Apache-2.0 release.
- RAR3 PPMd blocks decode through the `ppmd-turbo` crate. Its `RarPpmd`
  holds the variant H model and the carry-less range coder across blocks and
  solid members and decodes runs of literals up to the escape character
  straight out of the bit reader's own buffer; the commands after an escape
  are still read here one symbol at a time, as `Unpack29` reads them. The
  decoder keeps no input between calls, so a streaming reader joins the end
  of one fill to the start of the next before offering it a symbol's worth
  of input. The reader still ends exactly where the coder stopped, a solid
  member boundary inside a PPMd block still resumes the same coder, and the
  64-byte allowance for zeros read past the end of the packed data is
  unchanged. Output is unchanged. On an Apple M5 Max the RAR4 PPMd fixtures
  extract 1.16-1.71x faster than with 0.10.9 (32 MiB order-16 member: 3.41 s
  wall, from 4.71 s).
- A PPMd stream that runs more than 64 bytes past the end of its packed data
  now fails at that symbol rather than at the next output flush, with the
  same `RarError::CorruptArchive`.
- PPMd model and coder faults still surface as `RarError::CorruptArchive`; a
  model whose memory cannot be allocated surfaces as
  `RarError::ResourceLimit`. `ppmd-turbo` is not part of the public API: no
  public type or impl names it.

### Removed

- The crate's own PPMd model, sub-allocator, SEE and range coder (the
  crate-private `decompress::ppmd` module), now provided by `ppmd-turbo`.
- The `ppmd-debug` feature. Its per-symbol trace hooks lived in the removed
  model, so the feature no longer did anything, and `UNRAR_RS_RAR4_DEBUG_PPM`
  is no longer read.

### Internal

- The streaming bit reader's input buffer is eight bytes longer than its
  largest fill, which stays 512 KiB. Joining the end of one fill to the start
  of the next moves the new fill up behind the bytes the accumulator still
  holds from the old one. A whole fill left no room for that, so a PPMd block
  header ending within seven bytes of a fill border panicked on the copy. The
  join is new in this version, so no release carried the panic.
  `byte_span_gathers_an_accumulator_straddling_two_whole_fills` drives every
  such offset over whole fills.
- `ppmd_fixtures_decode_through_short_fills` skips when its two RAR4 PPMd
  archives are not hydrated, as the other RAR4 fixture tests do. Neither is in
  the packaged crate or in the fixture set the no-fixture test lane hydrates,
  and the test unwrapped the reads.

## 0.10.9

### Changed

- RAR3 recovery-volume restore no longer decodes one byte column at a time.
  For a fixed set of missing volumes the column decoder is linear, so
  `restore_volumes_from_paths` derives it once as a matrix
  (`Rar3RsCoder::decode_matrix`) and applies the rows for the missing data
  volumes to whole regions with the gf8 kernels on every core. Restored bytes
  are unchanged. On an Apple M5 Max, restoring a 41 + 10 volume set of
  2.1 GB took 3.7-5.5 s and 51-53 CPU-s with one volume missing and
  4.3-5.1 s with eight missing; it now takes 0.5 s and 0.64-1.07 s. RARLAB
  unrar 7.20 takes 4.1-4.4 s and 4.6-4.7 s on the same sets.
- RAR5 recovery-volume restore reads every unit of a chunk before decoding
  it and applies the whole decode matrix with `Rar5RsCoder::apply_units`, on
  every core, instead of multiplying unit by unit on one thread. The working
  set stays at 64 MiB, now shared by the units and the outputs. On the same
  host, a 2.1 GB 41 + 10 set with eight volumes missing went from 1.22-1.27 s
  to 0.55 s (unrar 7.20: 1.31 s); with one missing, where the restore is
  bound by reading and checking the volumes, from 0.51 s to 0.48 s. Restored
  bytes are unchanged.
- Recovery-volume restore reads side by side. The `.rev` headers, the
  recovery-volume CRC32s and the data-volume checks run on every core and
  are applied in volume order, so errors surface where they did. Each chunk
  of the decode is read from all of its volumes at once, and a restored
  volume is hashed as it is written instead of read back to verify it. RAR3
  `.rev` CRC32s are computed in 256 KiB reads instead of loading each file
  whole.
- RAR5 restore no longer reads the intact data volumes twice. When the
  volumes that are absent or the wrong size are ones the recovery volumes
  can cover, the decode checks the other volumes' CRC32s as it reads them
  and writes to hidden partial files; only when every CRC32 matches are bad
  volumes renamed to `.bad` and the partial files moved into place. Each
  partial file is created exclusively under a name carrying the process ID,
  a per-process counter and the clock's nanoseconds, so it never opens,
  truncates or follows a file or symlink already in the output directory,
  whatever `overwrite_existing` says, and concurrent restores never share
  one; a taken name is skipped for the next. Moving a partial file into
  place replaces an existing output on every platform when
  `overwrite_existing` is set, and is refused as before when it is not. If one
  fails, the partial files are removed and the restore continues as before
  from the verdicts the decode found, so renames and refusals are unchanged.
  The next chunk is read while the current one is decoded, inside the same
  64 MiB working set.
- On the 2.1 GB 41 + 10 sets above, restores now take 0.26 s (RAR3) and
  0.25 s (RAR5) with one volume missing and 0.32 s and 0.33 s with eight
  missing, against 4.4-4.6 s, 0.98-1.09 s, 4.7-5.6 s and 1.37-1.51 s for
  unrar 7.20. Peak RSS is 70-73 MiB in every case (unrar: 79-353 MiB).
- `reedsolomon-rs` requirement raised to 0.4.9 for `decode_matrix`,
  `apply_decode_matrix_gf8` and `Rar5RsCoder::apply_units`.

### Fixed

- A RAR3 PPMd member whose corrupt model drives a frequency total past the
  range coder's range no longer panics (an assertion in debug builds, a
  division by zero in release builds). The coder records the fault, and the
  member fails with `CorruptArchive` or a CRC mismatch instead. Found by the
  `rar_extract` fuzz target; the input is kept as a regression test.
- A RAR5 restore without `overwrite_existing` no longer replaces a file that
  appears at a restored volume's name after the existence check. Each
  restored volume is hard-linked into place, which the filesystem refuses
  atomically when the name is taken, and the restore fails with the usual
  refusal while the file at that name is left untouched. On a filesystem
  that cannot hard-link the volume is created exclusively and copied into
  place instead, so the name is never replaced there either.
- A RAR3 restore checks the data volume it takes its names from again when
  it assigns the volumes to slots, as the serial restore did, instead of
  reusing the verdict of the side-by-side check. A volume damaged after that
  check is treated as missing rather than fed to the reconstruction.

## 0.10.8

### Fixed

- The in-crate NEON BLAKE2sp loaded message words with `vld1q_u32`, which
  stdarch lowers to an LLVM load carrying `align 4`, while the seam that calls
  it always passes a byte-aligned `&[u8; 16]`. The instruction itself is
  alignment-agnostic, so nothing ever misbehaved, but the load was undefined
  behaviour as written and Miri and a sanitizer build are both entitled to say
  so. It now goes through `vld1q_u8` plus a reinterpret, which carries
  `align 1`, costs no instruction, and yields the same lanes on these
  little-endian targets.

### Changed

- The RAR5 fast symbol loop is compiled twice on x86-64: once at the shipped
  baseline and once as an x86-64-v3 clone (`avx2,bmi1,bmi2,lzcnt,popcnt`)
  selected on a cached CPU probe. The source is the same; only instruction
  selection inside the bit reader changes (`shrx`/`bzhi` for the
  variable-width extracts), which the baseline cannot emit because it must run
  on any x86-64. Measured interleaved
  on an Alder Lake-P host, medians of six rounds: 3.85% faster on the solid LZ
  extraction whose profile is 80% this loop, 2.7% on the streaming shape, no
  bench slower. `RARPAR_LZ_DECODE_V3=0` pins the baseline for A/B on one
  binary. The PPMd decode loop was cloned the same way, regressed 3.2% on one
  workload, and is not.
- Streaming BLAKE2sp on NEON drains before it buffers. `Blake2spState::update_with`
  appended the whole input to its buffer and then compressed super-blocks out
  of it, so every streamed byte was copied in and copied out again on top of
  the compression itself; it now retires the buffered tail one super-block at
  a time while refilling it from the head of the input, then compresses
  straight out of the caller's slice for as long as a full super-block plus
  the non-final tail remains. This is the shape the leaf-group path already
  used. Measured on a 64 MiB streaming hash in 4 MiB chunks:
  38.380 ms to 37.579 ms, about 2%, on an aarch64 host too busy for a tighter
  figure; the number is indicative, and the reason for the change is the two
  removed passes rather than the measurement.

### Added

- `archive_hotspots` gained `blake2sp_streaming_4mib_chunks`,
  `blake2sp_streaming_64kib_chunks` and `blake2sp_oneshot_64mib`, so the
  hashing path has a microbench of its own rather than being measured through
  an extraction workload that spends its time elsewhere.

### Internal

- `crc_simd` says what it is waiting for: the upstream `crc-fast` change that
  lifts the AVX-512VL gate on its VPCLMULQDQ tier (awesomized/crc-fast-rust#56,
  open as of 2026-09-18), and what to check before deleting the stopgap once a
  release carries it.
- The PPMd symbol-search differential test now covers 31/32/33, 47/48/49 and
  63/64/65 states as well as 1..=24, so the shipped SSSE3 kernel's batch
  boundaries are checked past the first three batches.
- The RAR5 pipelined controller counts its dispatches on the decoder itself,
  and the tests that own their decoder assert on that per-instance count
  rather than the process-wide counter.
  `adaptive_rounds_switch_engines_without_restarting_the_window` asserts the
  count is unchanged across an inline round; under the default multi-threaded
  test runner another test dispatching its own pipelined batches moved the
  process-wide counter between the two reads, and the assertion failed for a
  reason that had nothing to do with the decoder under test. The process-wide
  counter stays for the tests that drive extraction through the public API
  and never hold a decoder to ask.

## 0.10.7

### Changed

- A streaming member's BLAKE2sp digest is computed only when its first header
  names one. Until now a member that continued into another volume was hashed
  with BLAKE2sp on the chance that a later volume's header would introduce a
  digest the first did not carry; a RAR archive commits to one hash type for
  the whole file and repeats it in every volume's header of a split member, so
  no later header can. Extracting a split, CRC-only member no longer pays a
  second full pass over its bytes — one whose eight BLAKE2s leaves share a
  single vector state, so it runs at one worker's rate and the copy stalls
  behind it. Checksum coverage is unchanged: the whole-file CRC still arrives
  with the final volume's header and is still verified, and a header that does
  name a BLAKE2sp digest is still hashed and compared.
  A chain whose final volume names a BLAKE2sp digest while the first header
  named a CRC fails verification as a BLAKE2sp mismatch, the two volumes
  having disagreed on the hash type; a first header that named no hash at all
  accepts the member unchecked. Both follow the reference decoder.

## 0.10.6

### Changed

- The crypto backend features are documented as the supported way to opt out
  of AWS-LC: `crypto-aws-lc` stays on by default, `crypto-rust` selects the
  pure-Rust AES/CBC/SHA-2/HMAC backend for builds that must carry no C or
  assembly dependency, and `native-crypto` remains an alias for
  `crypto-aws-lc`. No feature, dependency, backend precedence or code path
  changed; a default build is byte-for-byte the build it was.

## 0.10.5

### Added

- `DecodeMode::Adaptive` selects staged RAR5 inline or parallel batches from
  measured input and decode costs, preserving dictionary/filter state across
  switches. Existing pool and staging limits still apply; `Auto` is unchanged.
- Archive-local `DecodeMode::Serial` selects inline RAR4/RAR5 decoding for
  input-limited readers, without changing process environment, checksum policy
  or solid continuation. The default remains `Auto`.

### Fixed

- Literal-run replay respects retained dictionary capacity and makes bounded
  progress when a pending filter holds the soft flush border.
- Deprecated extraction and solid-skip entry points now honor archive-local
  decode mode, with scope restoration on success and failure.

### Performance

- Group all eight BLAKE2sp leaves on one x86 hash worker. Use the upstream
  `blake2s_simd` streaming state with runtime SSE4.1/AVX2 detection; retain
  local SSE2/SSSE3 fallbacks for older hosts. Remove the custom AVX2 and
  AVX-512 kernels. Other architecture backends remain unchanged.
- Store RAR5 parallel-decoder literals as bytes plus one descriptor per run,
  and replay runs with bounded bulk window writes instead of expanding each
  eight literal bytes into a sixteen-byte operation.
- Serial chases keep large-member checksums on one hash worker rather than
  fanning out to additional CRC/BLAKE2sp lanes. Completed archives retain
  parallel CRC acquisition, now with bounded incremental result folding.
  Large writer updates are split into bounded chunks. Worker failures are
  reported as errors and remaining workers are joined during cleanup.

## 0.10.4

### Added

- Incremental RAR4/RAR5 header prefixes let consumers begin extracting
  members while later archive data is still arriving. Readers must wait for
  committed input; the member catalog remains incomplete until the volume
  tails have been parsed. Encrypted headers, split members and solid decoder
  state are supported.

### Fixed

- Prefix extensions resume at the next physical header instead of rescanning
  prior headers and repeatedly reconciling the full member catalog. Parsed
  deltas are validated before catalog mutation, with cumulative header limits
  and ordered continuation binding preserved.
- Missing required split-member continuations return an error instead of
  reporting a short member as complete. Continuation headers may omit the
  member name.

## 0.10.3

Reading a volume image that is still arriving no longer re-derives its key on
every attempt, and can now say when a further attempt is pointless. Both are
for the same caller: one that parses a volume's facts each time more of it
lands, until the headers complete. On a header-encrypted (`-hp`) volume every
such attempt ran the full RAR5 PBKDF2 — up to 2^24 iterations — because the
facts walk built its KDF cache per call and dropped it again; and a store
volume's end-of-archive record sits past all of its payload, so that repeated
for as many attempts as the volume had pieces.

### Added

- `RarArchive::parse_volume_facts_with_shared_kdf_cache` parses exactly what
  `parse_volume_facts` does, against a caller-owned `Arc<crypto::KdfCache>`.
  The archive key of an `-hp` volume derives from (password, salt, KDF count),
  all properties of the volume rather than of the parse, so the first walk pays
  the derivation and every later walk of the same volume pays a lookup. The
  RAR4 branch of the walk, which derives per header salt, shares the same
  cache.
- `RarArchive::parse_volume_facts_walk` and
  `parse_volume_facts_walk_with_shared_kdf_cache` return the new
  `RarVolumeFactsWalk`: the same facts plus `short_at`, the first offset the
  walk could not read when the image ended underneath it, and `None` when the
  walk stopped on an end-of-archive record. It is a lower bound — the least the
  walk needs to make any progress — so waiting for it can cost a parse that
  still comes up short and can never skip the parse that would have succeeded.
  For a store volume it points past the member's payload, which is where that
  volume's end record actually is. Every way an image can end under the walk
  is reported: between two headers, inside a header, and — on a reader that
  states its length — inside a member's declared data. The last two are where
  `parse_volume_facts` fails instead, and it still does: the walk carries the
  error a decode-bound parse raises for the same bytes, and the plain entry
  points re-raise it, so no existing caller sees a truncated volume parse
  succeed. This mirrors RARLAB's reader, which treats a stream ending between
  headers as the end of an archive and a stream ending inside one as an
  unexpected end.
- `crypto::KdfCache::rar5_derivation_count` and `rar4_derivation_count` report
  how many derivations a cache has actually performed, which is what separates
  a cache that was consulted from one that was used.
- `header::parse_all_headers_with_kdf_cache` and
  `header::parse_all_headers_with_kdf_cache_and_options` are now public; they
  were already the in-crate shape of the above. The RAR4 walk's equivalent
  stays crate-private with the rest of the `rar4` module.
  `header::parse_header_encryption` needs no such variant: it walks with no
  password and stops at the archive's plaintext type-4 record, deriving
  nothing.

### Changed

- The RAR4 side of `crypto::KdfCache` holds 1024 derivations instead of 4.
  RAR3/RAR4 `-hp` salts every header separately, so a volume walk derives once
  per header and a repeat walk of the same image only stays cheap while every
  salt from the first walk is still cached; four slots evicted the first before
  the second walk reached it and then missed on every header in turn. The
  RAR5 side is unchanged at 4: an `-hp` RAR5 set keys all of its headers, on
  every volume, from one salt.

Existing entry points are unchanged in behaviour and in signature;
`parse_volume_facts` creates a cache and delegates.

## 0.10.2

### Fixed

- `restore_volumes_from_paths` no longer fails with `Bad file descriptor` when
  the missing volume of a RAR3/RAR4 set is its last data volume. RAR pads every
  recovery column to the longest volume, so the rebuilt last volume ends in
  zero padding past its end-of-archive header; the trim that removes it reads
  the headers back through the output handle, which was opened write-only.
  The output is now opened readable as well, the equivalent of unrar closing
  and reopening the last volume in update mode before the same trim.

### Performance

- RAR3/RAR4 recovery-volume restores use a fraction of the CPU they did. The
  column decoder no longer allocates two heap buffers and clears kilobytes of
  scratch per reconstructed byte (see `reedsolomon-rs` 0.4.4), the coder is
  built once and cloned into each rayon split rather than rebuilt per split,
  and a whole chunk of columns is decoded into one buffer allocated once per
  volume. Restoring a missing 1 MiB volume of the recovery fixture drops from
  about 3.0 s to 0.26 s of CPU on one core with byte-identical output. RAR5
  restores, which already worked a buffer at a time, are unchanged.

Requires `reedsolomon-rs` 0.4.4.

## 0.10.1

### Fixed

- `RarArchive::parse_volume_facts` and `RarArchive::parse_volume_header_encryption`
  no longer fail on a RAR4 reader that cannot report its length. 0.9.2's scan
  guard learned the volume's size with an end-relative seek so it could refuse
  a member whose declared packed data cannot fit in the file; a reader that
  answers that seek with `ErrorKind::Unsupported` — a sparse image of a volume
  still arriving, which has no end yet — made every RAR4 header parse fail with
  that I/O error, and a consumer that had walked such images since 0.9.1 lost
  RAR4 parsing entirely. The two facts walks now record the length as unknown
  for that one error kind, skip the fit check alone, and keep the stalled-scan
  and header-count guards, which need no length. Every parse whose result can
  reach the decoder — `RarArchive::open` and its variants, `parse_rar4_headers`,
  `parse_rar14_headers` — still refuses such a reader with that I/O error, so a
  header declaring packed bytes the volume does not hold is never handed to
  the decode loop. A reader that reports a length is checked exactly as before.

## 0.10.0

A parse result now says whether it came from the archive's Quick Open cache.
Until now a caller could only see that a *locator* was present, which says
nothing about provenance: `rar` writes a `QO` block holding file records and no
end-of-archive record, this crate refuses such a cache and walks the headers
physically, and the caller was left re-walking every locator-bearing volume to
find out what it had already been given.

### Added

- `ParsedHeaders::headers_from_quick_open` and
  `RarVolumeFacts::headers_from_quick_open` report where the returned headers
  came from: `true` only when the whole result was read out of the `QO` block,
  `false` for every physical walk — a cache that was present but rejected, an
  encrypted cache that could not be opened, a parse under
  `HeaderParseOptions { allow_quick_open: false }`, and every RAR4/RAR1.4
  volume, which has no such cache. Cache-derived headers stay
  non-authoritative, and a caller that routes bytes by them should re-parse
  with Quick Open disabled; it can now skip that second walk when the flag is
  `false`. `quick_open_offset.is_some()` is not a substitute — it reports a
  locator record, not provenance.

### Changed

- **Breaking.** `ParsedHeaders` and `RarVolumeFacts` are ordinary structs with
  all-public fields and no `#[non_exhaustive]`, so adding a field breaks any
  downstream code that builds one as a struct literal. Hence the minor bump
  rather than a patch. Nothing else about parsing changed: the same caches are
  accepted and the same ones refused.
- `RarVolumeFacts::headers_from_quick_open` decodes as `false` on facts a
  pre-0.10 binary serialized, and those binaries did consult the cache by
  default — so such a row can report a physical walk it never performed. A
  store that persists these facts across an upgrade should key entries by
  crate version and re-parse anything older.

## 0.9.2

Hardening against pathological RAR4 input found by the nightly fuzzing lane.
Every reproducer it saved since 2026-08-16 (18 inputs of 73 bytes to 1.6 KiB,
each declaring 2.5 MB to 4.2 GB of output) now fails fast with
`CorruptArchive` instead of hanging, panicking, or trying to decode gigabytes
from a kilobyte. Legitimate archives pay nothing for it: the checks run at
header time, or on paths the decoder only reaches once its input is already
exhausted, and the RAR4 LZ and PPMd decode benches are unchanged within noise.

### Fixed

- A RAR4 file header declaring a `packed_size` above `i64::MAX` made the
  volume scan seek *backwards* (the size was cast to `i64` for a relative
  seek), re-read the same header indefinitely, and grow the member list
  without bound; this was reachable from `RarArchive::open` alone. Every data
  skip is now a checked forward seek, each scan must strictly advance per
  header, and no volume yields more than `MAX_HEADERS_PER_VOLUME` headers.
- A RAR4 member whose data offset plus declared `packed_size` lies past the
  end of its volume is rejected when its header is read, unless the header
  says the data continues in the next volume. That is where most of the
  fuzzer's inputs now stop, before any decoder runs.
- The RAR4 LZ decoder could spin forever once its input ran out: the
  bit reader kept reporting bits remaining from a stale accumulator while
  refilling from nothing on every call. `bits_remaining()` no longer refills
  past end of input, and a decode round that neither consumes input nor
  produces output ends the member as corrupt.
- PPMd: the run-length counter overflowed `i32` after enough binary-context
  symbols and, with overflow checks on, panicked (it also feeds an array index,
  so a silent wrap was not benign); it saturates. A stream repeating the
  VM-code escape with no output is bounded by the filter queue's own limit,
  and a range decoder fed zeros past end of input fails after 64 of them
  instead of decoding symbols forever.
- The sliding window's invisible-byte accounting is a running total rather
  than a scan of every recorded range per symbol.

### Added

- `limits::MAX_HEADERS_PER_VOLUME`.
- The fuzz seed corpus under `fuzz/corpus/<target>/` carries the 18
  reproducers, and `tests/fuzz_corpus_regressions.rs` replays them. Both are
  excluded from the published crate together with the rest of `fuzz/**`.

## 0.9.1

A recovery-volume fix for header-encrypted sets.

### Fixed

- `restore_volumes_from_paths` now restores missing volumes of a RAR5 set
  written with `-hp` (encrypted headers). The volume-number probe required a
  readable main header to accept a data volume, and an encrypted one has none,
  so every present volume was counted as missing and the restore refused with
  "insufficient RAR5 recovery volumes". The layout name now places such a
  volume, and the `.rev` table's per-volume size and CRC32 still decide
  whether it is really present — a misnamed file is rejected, never trusted.
  The corpus gains `rar5_hp_recovery_volumes.*` (five 4 KiB volumes and two
  `.rev` files under the corpus HP password) from the `recovery_volumes`
  recipe, and the integration suite restores two missing parts of it.

## 0.9.0

Extraction is now reached the way the Rust archive ecosystem reaches it: take
a member handle from the archive, then say where its bytes go. The eight entry
points that came before are kept as deprecated wrappers over the same engines,
so nothing has to move today.

### Added

- `RarArchive::by_index`, `by_name` and `by_index_via` hand back an `Entry`.
  Taking one decodes nothing; it resolves the member and borrows the archive.
- `Entry` consumes itself into a destination: `copy_to` writes straight into a
  writer, `copy_to_volumes` splits the member across one writer per volume it
  spans, `unpack_to` and `unpack_in` write it to disk with the metadata the
  archive carries, `skip` advances past it, and `Read` serves it from a spool
  for callers that have no writer to hand. `index`, `info`, `name`, `size`
  and `is_dir` describe one entry; `with_progress` and `with_password` steer
  it. Every consuming call reports to the handler `with_progress` names: a
  start event, the running byte count as the destination receives it, and a
  completion event carrying the outcome.
- The per-volume writer is a plain generic. It needs neither `Box`, `Send`,
  nor `'static`, so a writer holding `&RefCell<_>` or `Rc<_>` is accepted.
- Extraction settings live on the archive: `set_verify`/`verify` and
  `set_restore_owners`/`restore_owners`, joining `set_password`. An `Entry`
  extracts under those settings, so no options value is threaded through a
  call chain.
- `ExtractOptions` gains `with_verify`, `with_password`, `with_restore_owners`
  and matching getters, and is `Clone` and `Debug`. The `Debug` form says
  whether a password is set and never prints it.
- Listing without building the whole metadata document: `len`, `is_empty`,
  `entries`, `entry_info` and `index_for_name`.
- `RarError::SolidStatePoisoned` reports a solid archive whose decoder was
  left mid-member. `RarError::MemberIndexOutOfRange` is what `by_index`
  raises for an index the archive does not list, and
  `RarError::VolumeProviderRequired` is what `copy_to_volumes` raises for a
  non-solid member taken without a provider; neither is a corruption report.

### Changed

- `RarError` is `#[non_exhaustive]`. A `match` over it outside this crate
  needs a wildcard arm; the crate's failure modes grow with the formats it
  recognises, and adding one should not be a breaking change.
- A solid member that fails partway — a decode error, or a writer that
  refuses — poisons the archive. Every later solid extraction raises
  `SolidStatePoisoned` until `reset_solid_state` clears it and extraction
  restarts from the first member. Before this, the carried-over dictionary was
  reused as if the interrupted member had completed, so the members after it
  could decode to plausible but wrong bytes. Non-solid members are unaffected.
- The `decompress`, `rar4` and `vint` modules are crate-private. An archive is
  read through `RarArchive` and its `Entry`; nothing outside this crate drove
  the decoders directly, and their surface was the crate's largest by a wide
  margin. `header` stays public — walking a RAR5 volume's headers without
  opening the archive is a real use, and its result type is public API.
- The decoder and RAR4 entry points that lost their last caller when those
  modules went private are still compiled, under one `#![allow(dead_code)]`
  per module tree (`decompress`, `rar4`). They are the 0.10.0 removal list:
  which of them is dead depends on the feature set, so removing them is a
  deliberate change rather than part of a visibility sweep.
- New non-default feature `unstable-internals` exposes `__internals`, which is
  what this crate's own bench and `probe_volumes` example reach for. It is not
  public API and carries no semver guarantee.

### Deprecated

- `extract_member`, `extract_by_name`, `extract_member_to_file`,
  `extract_member_streaming`, `extract_member_streaming_chunked`,
  `extract_member_solid_to_writer`, `extract_member_solid_chunked` and
  `skip_member_solid`. Each still behaves exactly as it did and calls the same
  engine the handle calls. They are removed in 0.10.0.

### Migration

Take a handle, then consume it. The archive holds the password, the
verification setting and the owner-restoration setting, so the
`ExtractOptions` value most call sites threaded through disappears.

- `extract_member(i, &options, progress)?.to_bytes()?` becomes
  `let mut bytes = Vec::new(); archive.by_index(i)?.copy_to(&mut bytes)?;`
  — or `read_to_end` on the entry when a `Read` is what the caller wants.
- `extract_by_name(name, &options, progress)?` becomes `archive.by_name(name)?`
  followed by the same consumption.
- `extract_member_to_file(i, &options, progress, path)?` becomes
  `archive.by_index(i)?.unpack_to(path)?`, or `.unpack_in(dir)?` to let the
  member's own sanitized name choose the file.
- `extract_member_solid_to_writer(i, &options, w)?` becomes
  `archive.by_index(i)?.copy_to(w)?`.
- `extract_member_streaming(i, &options, provider, w)?` becomes
  `archive.by_index_via(i, provider)?.copy_to(w)?`.
- `extract_member_streaming_chunked(i, &options, provider, factory)?` becomes
  `archive.by_index_via(i, provider)?.copy_to_volumes(factory)?`, and
  `extract_member_solid_chunked(i, &options, factory)?` becomes
  `archive.by_index(i)?.copy_to_volumes(factory)?`. The factory no longer has
  to return `Box<dyn Write>`: return the writer itself, and drop the
  `Rc<RefCell<_>>` or `Arc<Mutex<_>>` that boxing forced on a shared sink — a
  writer that borrows the sink is now accepted.
- `skip_member_solid(i, &options)?` becomes `archive.by_index(i)?.skip()?`.
- Options that were passed per call are set once instead: `options.verify`
  becomes `archive.set_verify(..)`, `options.password` becomes
  `archive.set_password(..)`, and `options.restore_owners` becomes
  `archive.set_restore_owners(..)`. A single entry can still override the
  password with `by_index(i)?.with_password(..)`.
- A `match` over `RarError` in another crate needs a wildcard arm.


## 0.8.0

A breaking release that removes every embedder-specific transport from the
crate. Host delegation of the two bulk primitives (AES-CBC decrypt and the
member CRC-32) now has exactly one shape — a pair of embedder-installed Rust
function pointers — and the crate no longer knows or cares whether the
embedder is a core wasm module, a WASI Preview 2 component, an Extism plugin,
or something else. The runtime escape hatches lose their former owner's name.

### Removed

- The raw wasm imports `host_aes_cbc_decrypt` and `host_crc32` that
  `crypto-host` / `crc-host` used to declare, together with the features
  that only selected their import namespace: `host-abi-extism`
  (`extism:host/user`) and the never-published `host-abi-component`. The
  guest-pointer ABI those imports encoded is a property of one particular
  embedding, not of RAR extraction; it now lives in
  `examples/wasm_extract_conformance.rs`, which is the reference embedding for
  a core module and is still driven end to end by the `wasmtime` harnesses in
  `tests/`.

### Changed

- `crypto-host` and `crc-host` delegate through the `hooks` module
  (`HostCryptoHooks`, `install_host_crypto_hooks`,
  `host_crypto_hooks_installed`, `clear_host_crypto_hooks`, `HostAesError`),
  which is present whenever either feature is enabled. The embedder installs
  the pair once at start-up and owns whatever transport sits behind it. The
  features stay wasm32-only in effect: on a native target they are accepted
  but inert, so feature unification in a mixed workspace cannot turn a native
  build into a delegating one. Every feature is additive; the crate builds
  with `--all-features`.
- The runtime override knobs are renamed from `WEAVER_*` to `UNRAR_RS_*`.
  Values and semantics are unchanged; there are no aliases.

  | 0.7.0                              | 0.8.0                           |
  |------------------------------------|---------------------------------|
  | `WEAVER_UNRAR_SHA1_HW`             | `UNRAR_RS_SHA1_HW`              |
  | `WEAVER_UNRAR_SHA1_X86`            | `UNRAR_RS_SHA1_X86`             |
  | `WEAVER_CRC32_VPCLMUL`             | `RARPAR_CRC32_VPCLMUL`          |
  | `WEAVER_RAR_DISABLE_PARALLEL`      | `UNRAR_RS_DISABLE_PARALLEL`     |
  | `WEAVER_RAR_SPOOL_THRESHOLD_BYTES` | `UNRAR_RS_SPOOL_THRESHOLD_BYTES`|
  | `WEAVER_RAR4_MT_THREADS`           | `UNRAR_RS_RAR4_MT_THREADS`      |
  | `WEAVER_RAR4_DEBUG_PPM`            | `UNRAR_RS_RAR4_DEBUG_PPM`       |
  | `WEAVER_RAR4_DEBUG_FILTERS`        | `UNRAR_RS_RAR4_DEBUG_FILTERS`   |
  | `WEAVER_RAR4_DEBUG_DUMP_PATH`      | `UNRAR_RS_RAR4_DEBUG_DUMP_PATH` |

  `RARPAR_CRC32_VPCLMUL` takes the workspace prefix because the CRC kernel it
  lives in is shared byte for byte with other crates in the workspace.
- `limits::WEAVER_MAX_MEMBER_DATA_SIZE` is renamed to
  `limits::MAX_MEMBER_DATA_SIZE`; the value is unchanged.

### Migration

- Native embedders (the default `crypto-aws-lc` or `crypto-rust` backends)
  are unaffected apart from the renames above.
- A wasm guest that built with `crypto-host` / `crc-host` and satisfied the
  raw imports from its runtime now declares those imports itself and installs
  hooks that forward to them — the `embedding` module in
  `examples/wasm_extract_conformance.rs` is a drop-in for the `host`
  namespace, and changing the `#[link(wasm_import_module = ...)]` string is
  all an Extism embedding needs. A component embedding installs hooks that
  forward to its generated imports and drops `host-abi-component` from its
  feature list.


## 0.7.0

A resource-hardening release that stops trusting an archive member's declared
expanded size as a reason to reserve disk blocks before any output is written.

### Changed

- **Breaking:** removed `RarArchive::preallocate_output_file`. It exposed the
  same eager physical-allocation policy that direct-to-file extraction used,
  and a caller could not apply it safely to an untrusted declared size before
  extraction had established how much output was actually available.

### Fixed

- Direct-to-file extraction no longer preallocates the member's declared
  expanded size. Truncated or malformed input now consumes disk space in
  proportion to bytes actually written instead of potentially reserving a
  large sparse member's full advertised size before extraction fails.


## 0.6.0

A breaking change to one field, made so an absent fact stops impersonating a
stated one.

### Changed

- **Breaking:** `RarVolumeFacts::volume_number` is now `Option<u32>`. RAR5
  states a volume number in the main header behind `MAIN_VOLNR` and RAR4
  states one only in an end record behind `VOLUME_NUMBER`; an old-numbering
  RAR4 set (`.rar`/`.rNN`) states nothing anywhere, and a RAR5 first volume
  routinely omits the field. Those volumes previously parsed as volume 0 —
  indistinguishable from a header that genuinely said 0 — which invited
  callers to adopt 0 as an identity the format never stated. `None` now means
  "the format stated nothing"; take an unnumbered volume's identity from the
  layout instead.

  Cache compatibility: facts encoded by pre-0.6 binaries carry a bare integer
  and decode as `Some(n)`. `None` encodes as nil, which pre-0.6 readers
  reject — they drop that cached row and re-parse the volume.

## 0.5.5

A correctness release from 0.5.4, plus a simpler way to extract a solid
member.

**Upgrade if you read RAR5 solid archives.** Versions 0.5.1 through 0.5.4 can
decode some of them wrongly. Extraction with `ExtractOptions::verify` set
reports the damage as a CRC or BLAKE2sp error, but with verification off the
wrong bytes are returned silently. 0.5.0 and earlier are unaffected.

### Fixed

- RAR5 members carrying filters could decode to the wrong bytes. Registering a
  filter returned the count of bytes already handed to the writer, and the
  serial decode loop assigned that back over its position in the member.
  Emission trails decoding by up to one write window, so every filter marker
  moved the position backwards — which then misplaced each later filter block
  and corrupted the output around it. Filter registration no longer returns a
  position at all, so nothing can overwrite it.

  Delta filters are what RAR emits for regular-stride binary content —
  uncompressed textures, bitmaps, PCM audio, game assets — so archives of that
  kind were the ones affected. The block-parallel decode path was never
  affected, which is why scalar decoding failed on more members than parallel
  decoding did on the same archive.

### Added

- `RarArchive::extract_member_solid_to_writer` extracts one member of a solid
  archive into a borrowed writer. It requires no `'static` bound, no `Send` or
  `Sync`, and no writer factory.

- `RarArchive::skip_member_solid` advances the solid decoder past a member
  without materialising it.

- `ExtractedMember::into_reader` returns an `ExtractedMemberReader`, reading
  from memory or streaming from the backing temporary file. A spooled member is
  no longer pulled into a `Vec` to be read, so it is not subject to the
  in-memory materialisation limit that `to_bytes` and `into_bytes` enforce.

### Runtime Behavior

- Filtered output is written whole, and the write counter advances, exactly as
  the reference implementation does. `UnpWriteData` clamps raw spans only, and
  advances its counter by the full span it was handed while the member is still
  under its declared size; filtered blocks go straight to the output. That
  counter supplies the file offset for the E8, E8E9 and ARM filters and the
  RAR4 virtual machine's `R[6]` register, so it tracks the reference exactly.

### Documentation

- The crate documentation and README lead with `extract_member` and
  `into_reader`, and cover writing a member straight into a caller's sink with
  `extract_member_streaming`. Solid and non-solid archives extract through the
  same calls; solidity determines only that members are read in ascending
  order.


## 0.5.4

This is a patch release from 0.5.3, internal only: no public item changed.

### Runtime Behavior

- RAR3 symbolic-link targets are bounded before decoding: a declared expanded
  size past the maximum path size is rejected up front, a missing expanded
  size is rejected before extraction, and oversized in-memory or
  tempfile-extracted link members are refused before materializing. Exactly
  `MAXPATHSIZE` is still admitted.

- Solid RAR4 archives no longer decode their first member twice. Solid
  dispatch is a decision about which decoder instance runs, not about state
  inheritance — inheritance is keyed on the member's own header flag inside
  the shared slot, where a non-solid member still gets a full reset
  mid-archive. Routing the (non-solid) first member of a solid archive to the
  plain path decoded it in a throwaway decoder and left the solid cursor at
  zero, so the next member re-decoded it from scratch: exactly one
  member-equivalent of redundant work per solid archive, measured at +33%
  wall on three-member PPMd fixtures. The archive-level flag is now folded
  into dispatch, which is the arrangement unrar gets for free from its single
  `Unpack` instance.
- The PPMd model keeps the previous decode's found-state symbol as a byte
  instead of re-validating the found state on every binary and escape decode:
  rescale and update relocate the found state but never change its symbol, so
  the symbol returned by decode N is exactly what decode N+1 needs. Restart
  re-seeds it from the restart-installed state. Decoded output is unchanged.

## 0.5.3

Stability patch from 0.5.2. No public item changed shape.

### Fixed

- **RAR3 recovery-volume restore no longer overflows a rayon worker's stack
  under fat LTO.** `restore_volumes_from_paths` reconstructed each byte
  column inside a `par_iter().map(..)` closure that built a fresh
  `Rar3RsCoder` (~22 KiB of GF tables) and ran a decode with ~12 KiB of scratch
  polynomials. With `lto = "fat"` / `codegen-units = 1` the optimizer inlines
  that closure into rayon's recursive splitting helper, so every recursion
  level carried a ~35 KiB frame and a default 2 MiB worker overflowed on a set
  of four 22 MiB volumes — an abort, not an error, so an embedder cannot
  contain it. A plain release build did not reproduce it, which is why it
  survived the crate's own tests. The per-column decode is now a
  `#[inline(never)]` leaf, and one boxed coder per rayon split is reused across
  its columns (the erasure pattern is identical for every column, which is the
  case the coder's cached locator polynomial exists for). Also markedly
  faster: the GF tables are built once per split rather than once per byte
  position.

### Added

- The `rar3_recovery_volumes_large` corpus set (four 1 MiB RAR 2.9-format
  volumes plus two `.rev`, `rar a -ma4 -m0 -v1m -rv2`) and a test that
  restores two missing volumes from it and checks them byte for byte against
  RARLAB's originals. The existing 1 KiB set decodes 1024 columns and cannot
  reach the recursion the fix above is about; this one decodes a million.

## 0.5.2

Security patch from 0.5.1. No public item changed shape.

### Fixed

- **Reject header-declared volume numbers above a sane ceiling instead of
  sizing an allocation with them.** RAR5 encodes the main header's volume
  number as an unbounded vint, and it was cast straight to `usize` and used to
  fill a dense volume vector one entry at a time. A 130-byte archive declaring
  volume 508_427_613_235_168_135 made `RarArchive::open` request roughly
  462,000 TiB before reading a single member byte — an allocation failure that
  aborts the process rather than unwinding, so a caller cannot contain it with
  `catch_unwind`. Availability only: no `unsafe` lies on that path. Found by
  the crate's `rar_headers` fuzz target; present since the first release.
  `RAR_MAX_VOLUME_NUMBER` (1 << 20) now bounds every header-declared volume
  number — RAR5 open, RAR5 incremental volume registration, and the RAR4/RAR14
  ENDARC number, the last already bounded by the format but routed through the
  same check so the invariant holds uniformly. Rejected rather than clamped:
  the reference implementation only ever displays this field, it never sizes a
  table with it. The ceiling cannot refuse a real set — 500 GiB of member data
  split into 512 KiB volumes is still under 1M parts.

## 0.5.1

This is a patch release from 0.5.0: additive and internal only, no public
item changed shape, staying inside the 0.5.x compatibility range.

### Runtime Behavior

- Fixed an infinite spin at 100% CPU on RAR4 archives whose compressed
  payloads carry stacked delta+x86 VM filters (typical of compressed ELF
  binaries): a head pending filter positioned ahead of the window made the
  output drain loop re-enter with byte-identical state forever. Pre-existing
  since 0.2.4. The drain now writes raw spans the way the reference
  implementation does and carries a no-progress guard, so it terminates by
  construction.
- RAR4 and RAR5 filtered output is now bounded at the write layer, matching
  the reference implementation exactly: emitted bytes are clamped while the
  written-size counter advances by the full span, so filtered blocks that
  straddle a member's declared end emit exactly the reference's bytes
  (previously clamped at decode time, which diverged on such archives). The
  decode bound is the declared size widened only by queued filter reach,
  hard-capped one dictionary past declared — archives without VM filters
  decode not one byte further than before, in both the serial and
  multi-threaded apply paths.
- RAR4 filter register sizing (`InitR[4]`) and cross-writer-version LZ state
  retention follow the reference implementation.

### Performance

- The RAR 2.9/3.x ("RAR29") key derivation — the dominant cost of opening
  encrypted RAR3/RAR4 archives — was rebuilt in three steps. The scalar
  SHA-1 fallback is fully unrolled to the reference tool's shape (1359
  instructions per block with zero branches, from ~2700 with ~400). On top
  of it, SSSE3 and AVX2 SHA-1 kernels ported from AWS-LC's perlasm
  implementation dispatch at runtime on x86-64 hosts without SHA extensions.
  The default vector tier is chosen by measurement, not ISA width: the SSSE3
  kernel outruns the AVX2 one on every no-SHA-NI part measured (Alder Lake
  and Haswell), so it is preferred, with the AVX2 kernel selectable by
  override for silicon that disagrees. Hosts with SHA extensions are
  unaffected — that path still wins outright and stays first.
  - Measured end to end on Haswell (Xeon E5-2666 v3) against reference
    UnRAR: the four encrypted RAR3/RAR4 extraction cases moved from
    0.67–0.73× to 1.28–1.34× (>1 = this crate is faster).
  - `WEAVER_UNRAR_SHA1_X86` selects within the vector module — `ssse3` and
    `avx2` force one tier so a single binary can A/B them (a named tier also
    stands the SHA-extension path down, so the A/B works on SHA-capable
    hosts), `0` stands the module down, and unknown values are ignored. The
    override widens *policy* only; the CPUID capability probe is never
    bypassed, so forcing a tier the CPU cannot execute stands the module down
    rather than issuing an undefined opcode. `WEAVER_UNRAR_SHA1_HW=0` keeps
    its existing whole-ladder meaning: plain scalar.
  - Digests are unchanged. The kernels are pinned by the RAR29 KDF
    known-answer vector under every override pin and by a multi-block
    differential of both vector kernels against the scalar path, with a
    deliberately corrupted-input negative control witnessed failing.
- BLAKE2sp member checksums on aarch64 use a group kernel arrangement,
  reducing checksum CPU on stored-payload archives.
- Further hot-path rounds landed on the no-AVX (SSSE3) and aarch64 tiers;
  per-machine results are in the workspace benchmark documentation, measured
  across eleven machines on this tree.

### Dependencies

- `aws-lc-rs` 1.16 → 1.18 and `aws-lc-sys` 0.42 → 0.44, converged on a
  single copy of the C library. The digest and HMAC surface this crate uses
  is byte-identical across the bump, and none of the upstream assembly this
  crate's hashes flow through changed on any architecture.

## 0.5.0

This release leaves the 0.4.x compatibility range because of one auto-trait
change; everything else is additive or internal.

### Migration

- `LzDecoder` is no longer `RefUnwindSafe`. The parallel LZ pipeline holds
  interior-mutable batch state, so code that placed an `LzDecoder` (or types
  containing it) across `std::panic::catch_unwind` must wrap it in
  `AssertUnwindSafe` or restructure. No other public item changed shape;
  additions are source-compatible.

### Runtime Behavior

- RAR5 LZ decoding runs a staged batch pipeline (block planning, staged
  input, bounded decode/apply overlap), replacing the worker-count-dependent
  batching that regressed low-core-count hosts, with a window-flush guard
  tied to unflushed dictionary bytes.
- RAR4 PPMd decode paths were restructured for measurable decode-time
  reduction on PPMd-heavy archives.
- Huffman, filter, window, and bitstream hot paths were tightened; benchmark
  charts in the README reflect the current tree across five platforms,
  including first AVX-512 (Zen 4) measurements.

### Documentation

- Benchmark charts regenerated with the relative-speed-ordered renderer and
  embedded with absolute URLs so crates.io and docs.rs render them; the crate
  changelog returned to the package after being dropped from 0.4.0's tree.

## 0.4.0

This is a minor release from 0.3.1.

### Public API

- `BitRead` adds `read_byte` and the hidden zero-padding helper used by range
  decoders. Both have defaults, so existing external implementations do not
  require changes.
- No existing archive, extraction, streaming-volume, or recovery API was
  intentionally removed.

### Runtime Behavior

- Recovery restoration is idempotent when every data volume is already present
  and valid, returning an empty restoration report instead of a corruption
  error.
- Solid archives now preserve decoder state from the first compressed member,
  whose per-file header cannot refer to a predecessor even though its state
  seeds later members.
- RAR4 PPMd uses validated arena spans and batched state access, tightening
  bounds handling while reducing repeated offset decoding.
- Byte-oriented range decoding now amortizes bitstream refills across
  consecutive unaligned byte reads.
- The Reed-Solomon dependency moves to 0.3.0.
