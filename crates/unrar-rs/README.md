# unrar-rs

[![crates.io](https://img.shields.io/crates/v/unrar-rs.svg)](https://crates.io/crates/unrar-rs)
[![docs.rs](https://docs.rs/unrar-rs/badge.svg)](https://docs.rs/unrar-rs)

Read, extract and repair RAR archives in Rust, with no C bindings and no
`unrar` program needed.

```toml
[dependencies]
unrar-rs = "0.16"
```

It reads archives and puts damaged ones back from the recovery data RAR
wrote for them. It cannot create archives, or write or compress members, for
the licensing reason given [below](#license). Every byte it writes into an
archive is one RAR already wrote: a repair restores the bytes the recovery
data vouches for, and the one edit it makes to an existing RAR5 archive is
adding or removing a service record you name and fill
(`container::Rar5Container`), copying every member and other header
unchanged; under encrypted headers (`-hp`) the record header is encrypted
like the others, with the archive's password.

## Listing

Listing reads only the headers and decompresses nothing, so it is cheap even
for a large set of volumes.

```rust
use unrar_rs::RarArchive;

let archive = RarArchive::open(std::fs::File::open("release.part01.rar")?)?;
for member in archive.entries() {
    println!("{} ({:?} bytes)", member.name, member.unpacked_size);
}
```

## Inspecting link targets

`member_redirection(index)` borrows RAR5 redirection metadata without decoding
member data. Its type and directory-target flag are separate from the file
header's directory bit. `read_link_target(index, max_bytes)` returns untrusted
target text without creating a filesystem link:

```rust,no_run
use unrar_rs::RarArchive;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut archive = RarArchive::open(std::fs::File::open("links.rar")?)?;
if let Some(redirection) = archive.member_redirection(0)? {
    println!("{:?}, directory target: {}",
        redirection.redir_type, redirection.target_is_directory);
}
let target = archive.read_link_target(0, 16 * 1024)?;
println!("{target}");
# Ok(())
# }
```

The effective ceiling is the smaller of the caller's limit and 64 KiB.
RAR3 Unix targets require known packed and expanded sizes within that ceiling,
a present CRC, checksum-verified decoding and exact expanded length. Every
returned target must be nonempty UTF-8 without NUL. RAR5 targets come from the
existing verified header, not a separately decoded/checksummed payload;
unknown redirection types are refused. A known junction or directory target
can still be inspected, so the caller must apply its own materialization and
path policy. Solid archives retain their ascending-index consumption rules.

This additive strict contract does not replace the native filesystem
extractor's compatibility handling. See the [reference-source comparison and
intentional differences](docs/link-target-grounding.md).

## Extracting

Pick a member with `by_index` or `by_name`, then say where its bytes go:
`copy_to` a writer, `unpack_to` a path, `unpack_in` a directory, `skip` it,
or read it as a `Read`. Picking a member decodes nothing until you do one of
these.

```rust
use unrar_rs::RarArchive;

let mut archive = RarArchive::open(std::fs::File::open("release.rar")?)?;

for index in 0..archive.len() {
    let mut sink = std::io::sink();
    archive.by_index(index)?.copy_to(&mut sink)?;
}
```

`copy_to` passes the bytes straight to your writer as they are decoded,
with no buffering in memory and no temporary file.

`unpack_to` and `unpack_in` write the member to disk with what the archive
records about it: times, permissions, Windows attributes, symlinks and
hardlinks. On Unix a process that is not root does not restore
set-user-ID, or set-group-ID on a file, and a member archived on another
OS, such as Windows, keeps the mode the OS gives a new file (no `chmod`;
its read-only attribute is not mapped). `unpack_in` uses the member's own
name, cleaned so it cannot escape the directory. The folders above each
output are reached from that directory one at a time without following a
symlink, and the output is made inside them: by handle on Unix, and on
Windows with each folder held open so it cannot be renamed or replaced. A
folder swapped for a link during extraction cannot move the output
elsewhere.

```rust
use unrar_rs::RarArchive;

let mut archive = RarArchive::open(std::fs::File::open("release.rar")?)?;
archive.by_name("movie.mkv")?.unpack_to("movie.mkv".as_ref())?;
```

Every member is checked against its CRC32 or BLAKE2sp, so a damaged member
is an error, not wrong output. `set_verify(false)` turns that off. A member
split across volumes is also checked at each volume, so damage is found
where it is rather than at the end.

For an archive that is still downloading, call
`archive.set_decode_mode(unrar_rs::DecodeMode::Serial)` first. It decodes on
the calling thread, which suits waiting for input. Finished archives keep
the default, `DecodeMode::Auto`.

How many threads an extraction uses is the caller's choice.
`archive.set_max_decode_threads(NonZeroUsize::new(2))` bounds the threads
that decode a member at once; a cap of one decodes on the calling thread.
`archive.set_inline_hashing(true)` computes checksums on the thread that
produces the bytes and starts no hashing or read-ahead thread. With a cap of
one and inline hashing, an extraction starts no threads of its own.

A cap is for leaving cores to other work, not for saving energy. Decoding a
256 MiB RAR5 member on one thread took three times the energy of the default
on an Intel Core i5-1240P and about the same energy on an Apple M1 Max,
because the default finishes three to five times sooner. Inline hashing
lowers the energy of a stored extraction to files on the M1 Max by up to 10%
and lengthens it by 23 to 70%.

### Volumes that are not files yet

`by_index_via` reads a member's volumes from a `VolumeProvider` you supply,
so you can extract while volumes are still arriving, or from volumes that are
never files at all. `StaticVolumeProvider` wraps a list of paths.

```rust
use unrar_rs::{RarArchive, StaticVolumeProvider};

let path = std::path::PathBuf::from("release.rar");
let mut archive = RarArchive::open(std::fs::File::open(&path)?)?;
let provider = StaticVolumeProvider::from_ordered(vec![path]);

for index in 0..archive.len() {
    let mut sink = std::io::sink();
    archive.by_index_via(index, &provider)?.copy_to(&mut sink)?;
}
```

Volumes are numbered as the set numbers them: a member that starts in volume
5 asks the provider for volume 5.

`copy_to_volumes` gives each volume its own writer, so a member spread over
five volumes arrives as five pieces, each tagged with the volume it came
from. The writers need not be `Send` or `'static`.

### Solid archives

Everything above works on solid archives too, with one rule: their members
share one dictionary, so they must be read in order. Asking for a later
member decodes the ones before it for you; going back is refused. `skip`
passes a member without producing its bytes.

If a solid member fails partway, the members after it cannot be decoded
until `reset_solid_state` is called and extraction starts again from the
first member.

## Passwords

Both kinds of RAR encryption work: encrypted file data (`rar -p`) and
encrypted headers (`rar -hp`). Use `set_password`, `open_with_password` when
the headers are encrypted, or `with_password` for a single member.

The `crypto` module is for programs that move encrypted bytes around rather
than extract them: it derives a member's key, checks a password before
decrypting (`Verified`, `Wrong` or `Unverifiable`), and decrypts or
re-encrypts any range.

## Recovery

RAR writes two kinds of recovery data, and both are read and used, for RAR5
and RAR 2.9-4.x alike.

Recovery volumes (`.rev`, from `rar rv` or `rar a -rv`) rebuild volumes of
a set that are missing or fail their check. `restore_volumes_from_paths`
finds the set beside the paths you give it, rebuilds every missing or
invalid data volume and writes it as a file, setting an invalid one aside
as `<name>.bad`. `plan_volume_restore` says what that restore would do
without writing anything, and `test_recovery_volumes` checks `.rev` files
the way `unrar t` does. `restore_volume_set` and `assess_volume_set` do the
same for volumes that are not files, reading through a `VolumeSource` and
handing rebuilt bytes to a sink.

```rust
use unrar_rs::{RecoveryOptions, restore_volumes_from_paths};

let paths = vec![std::path::PathBuf::from("release.part01.rar")];
let report = restore_volumes_from_paths(&paths, &RecoveryOptions::default())?;
for path in &report.restored_paths {
    println!("rebuilt {}", path.display());
}
```

A recovery record (the `RR` block `rar a -rr` and `rar rr` add) is parity
a volume carries for itself, and rebuilds damaged bytes inside that one
volume with no other file needed. `locate_recovery_record` finds it,
`assess_recovery_record` checks the volume against it and says what it can
rebuild, and `repair_from_recovery_record` rebuilds every damaged unit,
each confirmed against the checksum the record keeps for it. The repair
only reads; what it returns writes the rebuilt bytes into the volume
(`write_in_place`) or into a repaired copy (`write_repaired_copy`). A
record that cannot rebuild every damaged unit is an error, and nothing is
written. The record itself is never rebuilt or rewritten.

```rust
use unrar_rs::repair_from_recovery_record;

let mut volume = std::fs::OpenOptions::new().read(true).write(true).open("release.part03.rar")?;
if let Some(repair) = repair_from_recovery_record(&mut volume, None)? {
    repair.write_in_place(&mut volume)?;
}
```

## Errors

Failures are typed (`RarError`), and the `io::Error` a reader returns carries
the original error, so `io::Error::downcast` gives back the `RarError` or the
`VolumeProviderError` behind it.

## What it reads

- RAR5 and RAR4, including the older RAR 1.5, 2.0 and 2.9 formats, and
  self-extracting archives.
- Stored and compressed members, including PPMd.
- RAR5's filters (delta, x86, ARM) and RAR4's (x86, Itanium, delta, RGB,
  audio).
- Encrypted data and headers.
- Multi-volume sets, with members that span volumes.
- Recovery volumes (`.rev`) and recovery records (`-rr`), to rebuild
  missing or damaged volumes.
- Hostile archives: names that would escape the output directory are
  cleaned, and sizes declared in headers are capped before anything is
  allocated. A hard-link or file-copy target is resolved beneath the
  output directory without following symlinks: one whose path passes
  through a symlink, junction or other reparse point, even one that points
  back inside, is refused with `RarError::UnsafeLinkTarget`, as UnRAR 7.30
  refuses it.

## Encryption backend

- `crypto-aws-lc` (default): AWS-LC. It needs a C compiler, and it is what
  the speed figures below were measured with.
- `crypto-rust`: pure Rust. Use it where AWS-LC does not build, such as
  WebAssembly. Decryption is slower; the output is the same. The AES is
  RustCrypto's, and in a WebAssembly module built with `simd128` it is
  [`aes-wasm-turbo`](https://github.com/scryer-media/aes-wasm-turbo)'s.

```toml
unrar-rs = { version = "0.16", default-features = false, features = ["crypto-rust"] }
```

Turning on neither is a compile error. With both on, AWS-LC is used.
`native-crypto` is an old name for `crypto-aws-lc`.

On WebAssembly, `crypto-host` hands decryption, and `crc-host` the CRC-32
checks, to the program that embeds the module. On other targets they do
nothing.

## WebAssembly

Build with `crypto-rust`, or with `crypto-host` and `crc-host`. Decoding
runs on one thread, and uses `simd128` when the module is built with it
(`RUSTFLAGS="-C target-feature=+simd128"`). That includes AES and BLAKE2sp;
see [the AES measurements](https://github.com/scryer-media/rarpar/blob/main/docs/unrar-wasm-aes-performance.md).

| Target | Runs under | CI |
|---|---|---|
| `wasm32-wasip1` | a WASI 0.1 runtime | runs |
| `wasm32-wasip2` | a component host | runs |
| `wasm32-unknown-emscripten` | Emscripten's JavaScript | runs |
| `wasm32-unknown-unknown` | a browser, your own host | builds |

"Runs" means CI extracts the fixture archives on that target, with and
without `simd128`, and compares each member with a native run:
`wasm32-wasip1` and `wasm32-wasip2` under wasmtime, Emscripten under Node.
"Builds" means CI compiles the crate for the target and runs nothing.

A RAR 1.4-4.x archive stores local times with no zone. Emscripten converts
them with the zone of its JavaScript host; the other three targets have no
zone to ask and read them as UTC. RAR5 times are instants everywhere.

On `wasm32-unknown-unknown` the standard library's filesystem calls all
return errors, so anything that takes a path fails there; read the archive
from memory and extract with `copy_to`.

## Speed

How many times faster than RARLAB's `unrar` a member is extracted (2.0× is
half the time):

| CPU | Arch | Instruction set | binary | text |
|---|---|---|---:|---:|
| AMD EPYC 9R14 (Zen 4) | x86-64 | GFNI + AVX-512 | 2.2× | 1.6× |
| Intel Xeon Platinum 8488C (Sapphire Rapids) | x86-64 | GFNI + AVX-512 | 2.3× | 1.5× |
| Intel Core i5-1240P (Alder Lake) | x86-64 | GFNI + AVX2 | 2.2× | 1.4× |
| Intel Xeon Platinum 8124M (Skylake-SP) | x86-64 | AVX-512 | 1.8× | 1.3× |
| AMD Ryzen 5 3600 (Zen 2) | x86-64 | AVX2 | 2.2× | 1.7× |
| Intel Xeon E5-2666 v3 (Haswell) | x86-64 | AVX2 | 1.8× | 1.3× |
| Intel Atom C3538 (Denverton) | x86-64 | SSSE3 (no AVX) | 1.8× | 1.4× |
| Apple M5 Max † | arm64 | NEON | 1.3× | 1.5× |
| Arm Cortex-A72 | arm64 | NEON | 2.3× | 1.5× |
| Arm Neoverse N1 | arm64 | NEON | 2.9× | 1.6× |
| Arm Neoverse V2 | arm64 | NEON | 3.1× | 1.7× |

† From an older release, awaiting a re-measure.

`binary` is stored, incompressible media, with and without encryption and
BLAKE2sp. `text` is compressed data, LZ and PPMd. Both are measured through the
`rarpar` command.

Every case on every machine, the method and the versions measured are in
[the rarpar benchmarks](https://github.com/scryer-media/rarpar/blob/main/docs/benchmark.md).

## Provenance

This is a Rust port of RARLAB's UnRAR, with additions of its own: SIMD
chosen at run time, streaming extraction, and assembling members across
volumes. PPMd comes from the
[`ppmd-turbo`](https://github.com/scryer-media/ppmd-turbo) crate. The RAR
format is described in RARLAB's
[technical note](https://www.rarlab.com/technote.htm).

Changes by version are in [CHANGELOG.md](https://github.com/scryer-media/rarpar/blob/main/crates/unrar-rs/CHANGELOG.md).

## License

Apache-2.0 plus the unRAR license restriction, from version 0.11.0 onward.
Releases before 0.11.0 stay under GPL-3.0-or-later with the same
restriction. The RAR engine was developed using the source code of the
unRAR program; all copyrights to the original unRAR code are owned by
Alexander Roshal, and its license restriction continues to govern the
unRAR-derived code in this crate:

> UnRAR source code may be used in any software to handle RAR archives without
> limitations free of charge, but cannot be used to develop RAR (WinRAR)
> compatible archiver and to re-create RAR compression algorithm, which is
> proprietary. Distribution of modified UnRAR source code in separate form or as
> a part of other software is permitted, provided that full text of this
> paragraph, starting from "UnRAR source code" words, is included in license, or
> in documentation if license is not available, and in source code comments of
> resulting package.

This restriction is why the crate provides no compression or archive-writing
API, and it applies to anything that links this crate. See [LICENSE](https://github.com/scryer-media/rarpar/blob/main/crates/unrar-rs/LICENSE).
