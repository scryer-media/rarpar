# par2-rs

[![crates.io](https://img.shields.io/crates/v/par2-rs.svg)](https://crates.io/crates/par2-rs)
[![docs.rs](https://docs.rs/par2-rs/badge.svg)](https://docs.rs/par2-rs)

Verify and repair files with PAR2 recovery sets, in Rust, with no C bindings
and no `par2` program needed.

```toml
[dependencies]
par2-rs = "0.14"
```

Verification uses complete per-slice CRC32 and MD5 checksums by default. Set `VerifyOptions::fast_verify` to false for whole-file MD5 verification.

## Usage

The optional Cargo feature `blake3` enables the
`Par2Creator::create_blake3` API; `Par2Creator::blake3_index_supported` says
whether a plan is within what the index covers. `Blake3IndexStream` builds the
same packet for a one-file set whose bytes arrive once, in order. It returns the ordinary creation outcome
and a `Blake3Pin`. Use `Blake3Verifier::open_unpinned` to check files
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
BLAKE3 verifies source slices and identifies damage. A missing, symlinked or
non-regular source is reported missing; a source longer than described is
verified over its described length and reported damaged. `scan_placement` and
`verify_placement` find renamed sources by their BLAKE3 digests. Before
reconstruction, `select_repair_rows` verifies only the rows a repair needs and
returns a `VerifiedRecovery` whose `access` wrapper reads them from the parity
files in place; `prepare_repair` instead copies them into memory. After
truncating any source longer than described, `verify_repaired_file` checks a
repaired file by reading only the slices the repair rewrote, given the file's
entry from the verification that planned the repair; `verify_file` reads a
whole file and checks it against its full-file digest. Its second digest covers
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

Default verification uses complete IFSC tables at every slice size. Large
slices stream through bounded buffers, including on post-repair readback.
Caller-proven slices can be skipped on this path.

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

`Par2RepairSession` is for files that are still downloading. It remembers
what it has already verified, so each new check only looks at what changed,
and repair starts from what is known. Its input can be files in a
directory, your own `FileAccess`, or a set you have already parsed; repair
always writes real files.

`verify_all` reads through the `FileAccess` trait. `DiskFileAccess` reads
files from disk; your own implementation can verify bytes that are still
arriving over the network, or that never exist as files.

For staged volume discovery, `par2_rs::par2_set::Par2FileSetScanner` keeps an
unfinished, budgeted scan. Call `scan_path` for the seed, inspect
`recovery_set_id` and `file_descriptions`, append other volumes, then `finish`.
This avoids reopening the seed and retains slice checksums whose descriptions
arrive in a later volume. Propagate scan errors; a failed scanner cannot finish.

## What it does

- Reads every PAR2 packet type, from any number of `.par2` files, as one set.
- Finds damage block by block, so one bad block does not condemn a whole
  file.
- Identifies files cheaply from their first 16 KiB, and by their full MD5
  when a set has no per-block checksums.
- Finds renamed and moved files by their content.
- Skips malformed or truncated packets instead of failing the whole set.

## Creation memory

Dense creation encodes each slice in stripes. By default
(`StripePolicy::CacheSized`) a stripe is sized so that its recovery rows and
staged sources fit about two thirds of the processor's last-level cache, as
the host reports it (8 MiB when it does not). This uses the least processor
time and memory. The sources are read once in file order to hash them, then
once more in pieces: each stripe reads its part of every slice with a short
positioned read.

`StripePolicy::SinglePass` (`rarpar par create --single-pass`) takes the
longest stripe the memory budget allows, whole slices when they fit. The
sources are then read once, in order, in slice-sized reads, and hashed from the
same bytes; worker threads divide each stripe by byte range. Prefer it when the
sources are on storage where extra or scattered reads are slow. Its default
processing budget is 512 MiB, with up to 64 MiB of headroom to finish in one
pass, and for slices of 1 MiB or larger it keeps two input batches in flight.
When the recovery rows exceed the budget, each slice is encoded in several
stripes.

Both policies write the same bytes. Callers can set an explicit memory limit
under either. Peak process RSS also includes allocations outside the encoder.

## MD5 backend

MD5 is the slowest single step in verifying, scanning and creating, so the
default backend is fast assembly:

- `crypto-native` (default): AWS-LC's MD5 assembly, built into this crate, on
  x86-64 and little-endian AArch64; RustCrypto's `md-5` elsewhere. No C
  compiler is needed. The speed figures below use it.
- `crypto-rust`: RustCrypto's `md-5` everywhere. About 25% slower on x86-64;
  the results are the same.

```toml
par2-rs = { version = "0.14", default-features = false, features = ["crypto-rust"] }
```

Strict single-read verification interleaves the independent file and slice
MD5 chains using ParPar's paired assembly when verification is confined
to one worker, on x86-64 and little-endian AArch64. x86 selects the AVX-512VL
two-chain routine or the scalar BMI1 rounds only after runtime detection; the
baseline x86 and ARM compressors need no optional instructions. AMD families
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

To compile without either handwritten MD5 assembly module:

```sh
cargo build --locked -p par2-rs --no-default-features --features crypto-rust
cargo nextest run --locked -p par2-rs --no-default-features --features crypto-rust --lib --no-fail-fast
```

This configuration uses safe RustCrypto streaming MD5, including the safe
pair-update fallback. The earlier paired scalar Rust compressor is also
retained as the independent assembly-test oracle. The native single-stream
and paired assembly modules are excluded at compile time. This is an MD5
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
OpenSSL), also under Apache-2.0. The paired MD5 instruction streams come from
[ParPar](https://github.com/animetosho/ParPar#license), Public Domain/CC0. The repository's tests adapted from par2cmdline stay GPL and are
not part of the published crate.
