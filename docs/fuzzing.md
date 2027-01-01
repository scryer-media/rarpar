# Fuzzing

Three crates parse attacker-supplied containers — `unrar-rs` reads RAR, `par2-rs`
reads PAR2, `par3-rs` reads PAR3 — and all three are reached by ordinary users pointing the tool at a file
someone else made. That is the whole threat model, and it is why fuzzing here is
a standing job rather than something run before a release.

`blake3-scryer-media` parses nothing, but it is a hash: its output must be
BLAKE3 for every length and every way the input is fed, so it has a
differential target against the `blake3` crate.

## Targets

Eight, split by what fails rather than by crate. A parser target proves the
headers cannot crash the reader; it says nothing about what those headers then
drive, which is where the arithmetic lives.

| Target | Crate | What it reaches |
| --- | --- | --- |
| `rar_headers` | `unrar-rs` | `RarArchive::open`: signatures, header chains, volume discovery. |
| `rar_extract` | `unrar-rs` | Decompression — RAR4 and RAR5 LZ, PPMd, the filter VM, stored and solid layouts. Bounded to 32 members per input so one pathological archive cannot spend the run. |
| `rar_recovery_restore` | `unrar-rs` | `restore_volumes_from_paths`: reconstructing missing volumes from `.rev` parity. This is the path that aborted an embedder with a stack overflow before 0.5.3 — well-formed headers, wrong arithmetic behind them. |
| `par2_packets` | `par2-rs` | `scan_packets_from_path`: the packet scanner. |
| `par3_packets` | `par3-rs` | `scan_packets`: the PAR3 packet scanner — magic hunting, header and hash checks, typing File and Explicit Matrix packets by their set's Start packet, and the `ScanLimits` retention bounds. Guided by `par3.dict`; built with blake3's `pure` feature so its hashing is Rust ASan instruments. Seeded with five PAR3 files from official `par3cmdline` runs, copied byte for byte from the test corpus and never hand-assembled, so mutation starts past the header hash check. |
| `blake3_differential` | `blake3-scryer-media` | Every public entry point against the `blake3` crate: `hash`, `subtree` at an offset, `Hasher` fed with `update` and `update_rayon` mixed in any sizes on pools of one, two and three threads (two on 256 KiB stacks), as a message and as a subtree and checked after every step, and `Piece`s cut at any bytes, made side by side on a pool and joined by an `Assembler`. Messages up to 4 MiB from a seeded stream, so no two chunks repeat. No dictionary; seeds are inputs the target itself kept, minimised with `cargo fuzz cmin`. Built with blake3's `pure` feature, which both sides then use. |
| `par2_verify_repair` | `par2-rs` | Slice verification against real files plus repair *planning* — exponents, slice counts and memory reservations computed from attacker-controlled numbers. Repair is not executed: its cost is set by those same numbers, so a fuzzer would spend the run reconstructing one input. |

`rar_recovery_restore` and `par2_verify_repair` need a *set* of files rather
than one blob, so their input is length-prefixed: a `u16` big-endian length,
that many bytes, repeated. A truncated or over-long prefix simply ends the
split, so every byte string is valid framing for some set and nothing is
wasted. The framing is explicit rather than `arbitrary`-derived so a crash
artifact stays readable and a minimiser can shrink each part independently.

## Seeds and dictionaries

Both formats are almost entirely structure — a signature, then typed headers
whose lengths have to agree — so a mutator starting from nothing spends its
whole budget failing the first check. Every target therefore ships:

- **A seed corpus**, committed under `crates/<crate>/fuzz/corpus/<target>/`.
  These are real archives produced by the pinned RARLAB writers,
  par2cmdline-turbo and par3cmdline, copied from the test corpus; they are
  seeds, not fixtures, and they are not in `test-corpus/sources.json`. `cargo fuzz run <target>`
  picks the same directory up locally, so a developer reproducing a CI finding
  starts where CI started.
- **A dictionary** (`crates/<crate>/fuzz/*.dict`) of format tokens: signatures,
  header types, packet types, filter names, plausible field widths. These come
  from the published format documentation, never from reading unrar's source.

`.clusterfuzzlite/build.sh` packages both for every target
(`<target>_seed_corpus.zip` and `<target>.dict` in `$OUT`).

## Jobs

| Workflow | Trigger | Budget | Sanitizer |
| --- | --- | --- | --- |
| `cflite-pr.yml` | pull requests touching a fuzzed crate or the fuzz config | 600 s, `code-change` | address |
| `cflite-batch.yml` → `batch (address)` | nightly 02:41 UTC, or dispatch | 7200 s, `batch` | address |
| `cflite-batch.yml` → `coverage` | after the batch jobs | 600 s | coverage |
| `cflite-batch.yml` → `prune` | after coverage | 600 s | — |

The pull-request lane is a regression check on the change itself. The deep
search is the nightly job.

ClusterFuzzLite runs on x86-64, where `blake3-scryer-media` is the `blake3`
crate plus its piece assembler: its NEON and SVE2 kernels and its streaming
tree exist only on AArch64. So `ci.yml`'s `unsafe-address-linux-aarch64-blake3-scryer-media`
job also runs `blake3_differential` for 120 s under AddressSanitizer from the
committed seeds, built the same way (`cargo fuzz run -O -a`), whenever the
crate is affected.

**What a failing run leaves.** These logs are public and a failing input is a
security report (`SECURITY.md`), so a failing job says only which target
failed, in the log, in the job summary and in code scanning. The input and the
fuzzer's output are kept for 90 days as a `fuzz-failure-*` artifact, encrypted
with [age](https://age-encryption.org) to the maintainers' key. A pull request
from a fork has no key, so its failing input is not kept: reproduce it locally
with the target's own command below. To read a kept file:

```sh
age -d -i <key file> fuzz-failure-<lane>.tar.age | tar -xf -
```

It holds the log and the `artifacts` tree, with each input under its target's
name. The fuzzers run through `.github/scripts/cflite-run.sh` rather than
ClusterFuzzLite's `run_fuzzers` action, which uploads the input and prints the
trace.

**Why one sanitizer.** The fuzzed crates are pure Rust — no C, no assembly;
`par3_packets` and `blake3_differential` turn on blake3's `pure` feature to keep it that way — and Rust has no `-Zsanitizer=undefined`, so a UBSan lane would
instrument nothing in this link while looking like coverage; its first run
proved the point mechanically (cargo-fuzz builds ASan regardless, and the
bad-build check rejected every target). The arithmetic class UBSan covers in
C is caught the Rust way instead: the fuzzers build with **debug assertions
and overflow checks enabled in the optimized build** (`cargo fuzz build -O
-a`), so an overflowing index or length computation panics under the fuzzer
rather than wrapping silently.

**Why coverage and prune.** Without a coverage report the budget is spent on
faith: a target whose coverage has been flat for a month is either finished or
stuck behind a check it cannot satisfy, and those want opposite responses.
Pruning keeps the accumulated corpus minimal so the next run spends its budget
on new ground rather than re-executing thousands of inputs that reach nothing
new.

**Why nightly.** These formats' interesting states are several correct headers
deep, so a run's value keeps rising with its budget long before it plateaus, and
each night's corpus makes the next night start further in. Weekly also meant a
build breakage could sit undetected for six days — which is how the last one was
found.

**Why the batch job sets `REPORT_TIMEOUTS`.** A hang is a finding for these
formats, and CIFuzz drops hangs by default. It classifies by artifact filename:
a testcase named `timeout-*` is reportable only if `REPORT_TIMEOUTS` says so,
and it defaults to false. On 2026-08-17 that cost a real observation —
`rar_extract` spent 34 s on one unit against a 25 s limit, CIFuzz logged
"Detected bug" and then "finished running without reportable crashes", uploaded
nothing, emitted an empty SARIF, and the run went green. The reproducer went to
a container `/tmp` and died with the container.

The corpus cannot recover such a unit after the fact: libFuzzer only promotes an
input that adds coverage, and running long adds none. Replaying all 3873
retained `rar_extract` inputs takes 223 ms in total, slowest unit 19 ms — so
nothing in the corpus resembles the event, and there is no way to tell a
pathological archive from a stalled shared runner until one is captured. Hence
the flag on the nightly job. It is deliberately *not* set on the pull request
lane, where that same ambiguity would block merges on a runner hiccup.

## Running one locally

```sh
# nightly is required: -Zsanitizer
cargo +nightly fuzz run rar_extract

# reproduce a specific input
cargo +nightly fuzz run rar_extract fuzz/artifacts/rar_extract/crash-<hash>

# minimise it before filing
cargo +nightly fuzz tmin rar_extract fuzz/artifacts/rar_extract/crash-<hash>
```

Run from the crate directory (`crates/unrar-rs`, `crates/par2-rs`,
`crates/par3-rs` or `crates/blake3-scryer-media`), not the
workspace root — each crate's `fuzz/` is its own workspace.
