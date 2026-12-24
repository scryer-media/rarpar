# Native and unsafe-code validation

The memory-safety lanes in `.github/workflows/ci.yml` (`unsafe-valgrind`,
`unsafe-sanitizer`, `unsafe-miri-plan`/`unsafe-miri`, joined by
`unsafe-complete`) cover the unsafe-bearing code of the five library crates:
`reedsolomon-rs`, `unrar-rs`, `par2-rs`, `par3-rs` and `blake3-scryer-media`. The `rarpar` CLI holds
unsafe code of its own but is not in these lanes (see
[Not instrumented](#not-instrumented)); `xtask`'s only unsafe code is
`std::env::set_var`/`remove_var` in its tests.

Every lane selects library unit tests by module with a nextest `-E` filter,
so that each job runs the tests that reach the unsafe code rather than the
whole suite under an instrument that makes it 10–50× slower. A crate's step
runs only when the `changes` job marks that crate affected. New unsafe code
must extend the filters here and in `ci.yml` (and, for Miri, the policy in
`.github/scripts/miri-matrix.py`) rather than widen a lane to the whole
crate.

## Where the unsafe code is

| Crate | Unsafe-bearing code |
| --- | --- |
| `reedsolomon-rs` | GF(2^8)/GF(2^16) SIMD kernels (`gf_simd`, `gf8`, `gf_pmul`, `sve2`: SSSE3/AVX2/AVX-512/GFNI, NEON, SVE2); the FFT's shared row banks and raw row views (`fft`); the tiled inversion's byte views (`matrix_tiled`); the x86-64 XOR JIT (`xor_jit`: W^X mappings and an `asm!` trampoline); the Metal and wgpu backends (opt-in features) |
| `unrar-rs` | The LZ window and bit readers' unaligned loads and stores (`decompress::lz::window`, `block_reader`); the parallel RAR5 decoder's fast symbol path (`decompress::lz::parallel`); BLAKE2sp and AES SIMD (`crypto::`); the AWS-LC backend's FFI; member metadata FFI (`archive::member`: umask, owners, extended attributes, Windows security); `mktime` in `rar4` |
| `par2-rs` | The repair controller's interleaved output pointers and packed checksums (`repair`); MD5 SIMD (`md5_simd`); the single-stream and paired MD5 assembly (`md5_asm`, `md5_avx512_asm`, `md5_pair_asm`, reached through `checksum`); checksum tests' guard-page mmap/mprotect wrapper; the repair transform and matrix byte views; `openat`/`unlinkat` (`disk`); create's aligned encode buffers and JIT calls (`create::encode`); output-file FFI (`create::output`); the repairer's `MappedFile` mmap wrapper (`repairer`); `posix_fadvise` on Linux for sources of 64 MiB or more (`file_cache`) |
| `blake3-scryer-media` | The AArch64 NEON BLAKE3 kernel, its SVE2 build, and its tests' guard-page mapping |
| `par3-rs` | Only OS FFI: `statfs`/`GetVolumePathNameW` (`mount`), `fclonefileat`/`FICLONE`/`copy_file_range` (`repair_tree_clone`), Windows file identity (`repair_tree_windows`), `posix_fadvise` on Linux and `F_RDADVISE` on macOS for read-ahead advice (`runtime_handles`). Its threading (hash, FFT, repair and creation pools) has no unsafe code but is where a race would come from |

The `md5_simd` multi-buffer kernels (SSE2, AVX2, the 8-lane AVX-512VL and
16- and 32-lane AVX-512F kernels, the AArch64 scalar-chain, two-set NEON and
SVE2 kernels, simd128) read caller buffers through lane
plans built in safe code. Each x86 kernel is called directly by a
differential test against the scalar batch and RustCrypto MD5 over every lane
count, ragged lengths, unaligned offsets and PAR2 padding, and each test
asserts through a test-only execution counter that the kernel ran;
`dispatch_runs_the_selected_x86_kernel` asserts which kernel public dispatch
runs for every batch width. The AVX-512 tests run on hosts that advertise
AVX-512F and AVX-512VL and record a skip elsewhere. Valgrind does not
emulate AVX-512, so under Memcheck dispatch reports AVX2 and only the AVX2,
SSE2 and scalar kernels are instrumented; AddressSanitizer instruments the
AVX-512 kernels' loads on runners that have them. On AArch64,
`aarch64_kernels_match_reference` calls each lane kernel directly against
RustCrypto MD5 with the same counter check, and
`dispatch_runs_the_selected_aarch64_kernel` asserts the kernel for every
batch width; the SVE2 kernel runs where SVE2 and SHA3 are detected.

BLAKE2sp's `crypto::` tests exercise the x86 kernels available on the host,
including AVX-512VL, and the AArch64 whole-tree SVE2 bulk path when available.
The `gf_simd` tests compare four-source GF16 accumulation against independent
scalar accumulation, including unaligned starts and tails on the native kernels.

The `blake2sp_wasm_check` example exercises the SIMD128 path against the
reference digest under a WebAssembly engine.

## Lanes per crate

| Lane | `reedsolomon-rs` | `unrar-rs` | `par2-rs` | `par3-rs` | `blake3-scryer-media` |
| --- | --- | --- | --- | --- | --- |
| `unsafe-valgrind` (Memcheck, Linux x86-64 and ARM64, default features) | `gf_simd`, `gf8`, `gf_pmul`, `fft`, `matrix_tiled`, `sve2`, `decode_apply`, `threading`, `xor_jit` | `decompress::`, `crypto::`, `hash_pipeline`, `archive::member`, `rar4` (AWS-LC) | `repair`, `md5_simd`, `repair_transform`, `matrix`, `disk`, `checksum`, `create::encode`, `create::output`, the `repairer` tests that map a file or copy from a 64 MiB source, the latter reaching `file_cache`'s `posix_fadvise`; the strict single-read dispatch, verdict-differential and one-read tests in `verify` (assembly MD5) | `mount`, `repair_tree`, `session_repair`, `hash`, `fft`, `runtime`, `gf` | every test (`tests`) |
| `unsafe-sanitizer` AddressSanitizer (Linux x86-64 and ARM64, `-Zbuild-std`) | as Memcheck | as Memcheck, RustCrypto | as Memcheck, RustCrypto with the `blake3` feature | as Memcheck | as Memcheck, the portable `blake3` reference |
| `unsafe-sanitizer` ThreadSanitizer (same) | — | `decompress::lz::parallel`, `decompress::lz::tests`, `hash_pipeline`, `recovery`, RustCrypto | — | `hash`, `fft`, `runtime`, `session_repair`, `session`, `evidence`, `creation` | — |
| `unsafe-miri` (one job per discovered test, `-Zmiri-strict-provenance`) | `fft::tests`: the row-bank, known-zero-step and transform round-trip tests | `decompress::lz::window::tests`, `decompress::lz::block_reader::tests` except the exhaustive `copy_matrix_matches_reference_*` sweeps, RustCrypto | — | — | `tests::kernel_is_sound_at_each_batch_width`, on ARM64 Linux and ARM64 macOS runners, the portable `blake3` reference |
| guard pages | — | — | `checksum::tests::paired_assembly_stops_at_guard_page` (Unix, native backend, also selected by Memcheck) | — | `tests::kernel_stops_at_guard_page` (Unix, also selected by Memcheck and AddressSanitizer) |

The sanitizer lanes run on nightly `nightly-2026-11-23` with an instrumented
standard library. ARM64 ASan and TSan use `nightly-2026-10-01` because
the November runtimes crash during test discovery. The lanes use the
RustCrypto backend for `unrar-rs` and
`par2-rs`, and the portable `blake3` reference for `blake3-scryer-media`, so that
the AES, BLAKE2sp, MD5 and BLAKE3 under the code being tested are
Rust the sanitizer instruments; Memcheck uses the default backends (AWS-LC
in `unrar-rs`, the `md5_asm` assembly in `par2-rs`), because assembly is what
Memcheck can see and the sanitizers cannot. Memcheck builds the tests with the
`memcheck` profile: optimised, with debug assertions and overflow checks kept,
and with line tables, so a report names source lines and inlined calls and a
suppression can name one inlined call instead of the function around it.

The selected strict single-read tests cover both a permitted two-chain join
and a one-worker execution context, so adaptive scheduling cannot leave the
paired assembly untested. The dispatch counter assertion is native-only;
RustCrypto sanitizer runs still exercise both execution contexts for verdicts
and byte counts.

The ARM64 Memcheck runner uses `--fair-sched=yes`. Valgrind's default
non-fair guest-thread scheduler can starve the helper that cancels a CPU-bound
scan: two existing mid-scan cancellation tests completed the entire scan under
the default scheduler on A72. Both passed natively and under fair scheduling,
with unchanged assertions, polling, inputs and cancellation timing. This is a
runner setting, not a longer test deadline or a memory-error suppression. The
original failures are retained with the performance validation evidence.

Miri discovery runs `cargo miri nextest list` with the same filters the matrix
script enforces, requires named tests to stay selected, and fails if a filter
picks up a test outside the allowed modules. Miri's runtime feature detection
reports only the target's baseline features, so under Miri the portable
fallbacks run: Miri checks the pointer arithmetic, aliasing and
initialization of the scalar paths and the shared row banks, not the
dispatched SIMD kernels. The exception is the `par2-rs` BLAKE3 kernel below:
NEON is the AArch64 baseline, so on ARM64 runners Miri runs the kernel itself.

## Fail-closed MD5 assembly controls

The existing Linux x86-64 and AArch64 Memcheck jobs first run a short native
checksum/strict-verification pass from the same optimized test build. This
exposes host BMI1 before Valgrind can mask CPU features. There is no extra
matrix job. `.github/scripts/ci/par2-md5-coverage.py` checks nextest's actual
inventory: every required test must exist, be non-ignored, and match the same
filter the instrumented pass uses. A missing cfg-gated assembly test fails
the job instead of silently reducing its coverage. Runner architecture is
checked against the matrix, and negative checker self-tests run in both jobs.

| Evidence | Durable gate |
| --- | --- |
| Native default on both architectures | Native streaming test asserts the selected backend is assembly and a nonempty assembly execution counter increased; logs identify AArch64 baseline, x86 baseline, BMI1 or AVX-512VL |
| Arbitrary-state differential | 20,480 state/length/alignment cases (16,384 nonempty assembly calls) compare against independent scalar MD5 and the Rust paired oracle, including all 64-by-64 input alignments |
| x86 baseline, BMI1 and AVX-512VL | Baseline is called directly on every host, and BMI1 and AVX-512VL directly wherever runtime detection advertises them, so all three run whichever routine dispatch selects (AMD families 19h and 1Ah keep BMI1 selected). BMI1 and AVX-512VL must each execute when detected and remain unused otherwise. All three paths have counter assertions. The AVX-512VL single-stream routine is likewise called directly wherever detection advertises AVX-512VL, checked in 384 state/length/alignment cases against independent scalar MD5 and the scalar assembly, and must execute when detected; through dispatch it must run exactly where the AVX-512VL pair routine is selected and never elsewhere |
| Bounds | Guard pages precede/follow readable pages; 384 paired cases vary boundaries, alignments and block lengths. Another 192 exact-sized heap cases give Memcheck byte-exact upper redzones for unaligned streams. Both compare scalar results and assert baseline/runtime execution, and run each stream through the single-stream scalar, dispatched and AVX-512VL routines too |
| Actual Memcheck | `PAR2_CI_MD5_RUN=memcheck` makes the native streaming test require the Memcheck preload in its own Linux mappings. The preceding native pass requires its absence. These are test-only controls, with no production behavior switch |
| Both features | Existing crypto-backend job requires the native and independent Rust differential tests, then runs them. The streaming assertion continues to require native selection |
| Opt-in Rust-only | Existing crypto-backend job requires the Rust-only fallback test and absence of all native MD5 test cases. A dev LLVM IR audit requires RustCrypto evidence and rejects every handwritten MD5 module name |
| ASan wrapper/fallback on x86 and ARM | Existing Rust-only sanitizer builds must list the fallback, verdict-differential and read-count tests, with native MD5/dispatch test cases absent, before the unchanged sanitizer pass runs |

The native and Memcheck steps print successful test output, including selected
backend and execution counters. They share the same profile/build artifacts;
only the short uninstrumented checksum pass is additional execution. Existing
ARM suppression and sanitizer settings are unchanged.

Miri does **not** execute these MD5 assembly paths and no MD5 Miri coverage is
claimed. Its existing FFT/window/bit-reader gates cover their selected Rust
invariants. Rust-only MD5 wrappers/fallback receive native differential and
ASan coverage instead. ASan cannot see handwritten assembly; native guard
pages and Linux Memcheck provide that memory-bounds evidence. The IR audit
excludes handwritten **MD5** assembly, not all SIMD, unsafe code or FFI in
the crate/dependency graph.

Darwin and Windows retain their native platform unit tests. Unix guard pages
also run on Darwin; this focused inventory/IR audit and native instrumentation
are enforced on Linux. Windows guard pages and Windows native memory
instrumentation are unsupported here. A BMI1-less runner proves baseline
and records that BMI1 was unavailable, and a runner without AVX-512VL records
that the vector routine did not run; no additional hardware is provisioned.

## Fail-closed BLAKE3 kernel controls

The AArch64 BLAKE3 kernel in `blake3-scryer-media` is Rust NEON
intrinsics, so Memcheck and AddressSanitizer both see it. Non-Apple targets
also build it for SVE2; `kernel_matches_blake3_on_each_path` runs the NEON
build and, where the runner has SVE2, the SVE2 build, and requires that the
build it asked for ran. `kernel_runs_on_a_small_stack` runs each of those
builds on a thread with a 256 KiB stack, and `Hasher::update_rayon` on a pool
whose threads have one, so a frame that grows in an unoptimised build fails
there, including in the AddressSanitizer job. The crate's tests compare
every entry point with the `blake3` crate across tree shapes, subtree offsets
and stream piece sizes, on inputs in exactly sized heap allocations at six
alignments and on inputs that start and end at an inaccessible page. On
AArch64 the bounds tests also require that the kernel ran.
`every_entry_point_matches_blake3_at_each_boundary` runs every entry point
(`hash`, `subtree`, `Hasher` whole, in parts, at an offset and through
`update_rayon` on pools of one, two and three threads, and three `Piece`s
joined by an `Assembler`) at every length to two chunks and a byte, and a
byte and half a chunk either side of each chunk count to 80, each
power-of-two subtree to 1 MiB and `update_rayon`'s 64-chunk share per
thread, on each kernel build the CPU has.
`every_entry_point_matches_the_official_test_vectors` checks the same entry
points against the official BLAKE3 test vectors (`tests/test_vectors.json`,
vendored from the BLAKE3 repository). The exhaustive sweep,
`every_length_matches_blake3_exhaustively` (every length to 24 chunks and
each boundary to 4 MiB, on every pool), is behind the `slow-tests` feature
and runs in the release profile, the inlined code that ships, on the ARM64
Linux and ARM64 macOS `platform-tests` jobs.
`.github/scripts/ci/blake3-scryer-media-coverage.py` checks nextest's listing in the
`blake3-scryer-media` Memcheck and AddressSanitizer jobs on both architectures and fails
when one of those tests is missing, ignored or filtered out. On x86-64 the
same tests run against the `blake3` crate, which every entry point calls
there. Both jobs print the runner's `/proc/cpuinfo` feature line and each
test's output, so the log shows whether the SVE2 build ran or was skipped.
The ARM64 AddressSanitizer job also fuzzes the kernel for two minutes with
`blake3_differential` ([fuzzing](fuzzing.md)).

Miri interprets the kernel too. `kernel_is_sound_at_each_batch_width` hashes
inputs of sixteen, twenty and thirty-three chunks through every entry point,
which is small enough to interpret and reaches each batch width, the chunks
left over and a partial last chunk. It runs natively on an ARM64 Linux runner
and on an ARM64 macOS runner, because Apple targets compile a four-state
batch the others do not. The `blake3` crate's `pure` feature supplies the
reference, since Miri cannot call its C or assembly backends.

## Scoped out, and why

- **Guard pages beyond paired MD5.** Paired MD5 receives caller-owned
  buffers, so a direct mmap test guards both sides of each input across
  complete-block lengths and all byte alignments. Its alignment, arbitrary-state and dispatch tests also live in
  `checksum`, already included in the native Memcheck selector above. The
  LZ window, FFT row banks and repair output area allocate internally through
  `alloc_zeroed` or `Vec`; guarding them would need a global guard allocator.
  These other allocations have no guard-page tests.
- **Miri for the rest of `par2-rs`.** The repair controller rebuilds output pointers from
  `usize` (`interleaved_output_ptr` in `src/repair.rs`, `base as *mut u8`),
  which `-Zmiri-strict-provenance` rejects by design. Its tests stay under
  Memcheck and AddressSanitizer until the controller carries a pointer
  rather than an address.
- **Miri for `par3-rs`.** Its only unsafe code is OS FFI that Miri cannot
  execute; Memcheck and the sanitizers cover it.
- **Miri for the rest of `reedsolomon-rs`.** Most of its FFT tests run their
  passes on rayon, and crossbeam-epoch (under rayon) casts integers to
  pointers, which `-Zmiri-strict-provenance` rejects; the tiled inversion
  (`matrix_tiled.rs`, `*(submat_ptr as *const u16)`) does the same in its
  own code; and on ARM64 hosts some tests reach NEON intrinsics Miri cannot
  execute. Miri runs the three FFT tests that avoid all three; the rest stay
  under Memcheck and AddressSanitizer.
- **Miri beyond the window, bit readers and those FFT tests.** The SIMD
  kernels are not run by Miri (see above); the parallel decoder, the hash
  pipeline and the repair pools are too slow interpreted to fit a job. So are
  the window's three exhaustive `copy_matrix_matches_reference_*` sweeps:
  each ran past three minutes interpreted, where the rest of the window and
  bit-reader tests finish in under ninety seconds. They stay under Memcheck
  and AddressSanitizer; Miri runs the targeted copy, wrap and peek cases.
- **Where the Miri selection was measured.** The timings and results above
  are from Miri on an aarch64-apple-darwin host; the x86-64 Linux selection
  was not run locally (its C build dependencies need a Linux cross
  compiler), so the first CI run is its first run.
- **ThreadSanitizer for `reedsolomon-rs`, `par2-rs` and
  `blake3-scryer-media`.** Their threading is rayon over disjoint slices
  (in `blake3-scryer-media`, `Hasher::update_rayon`'s subtrees and `Piece`s
  made on any thread); the shared-row FFT pool in `reedsolomon-rs` is reached
  through `par3-rs`'s TSan selection (`fft`), and `update_rayon` and `Piece`
  through its `hash` and `evidence` selections.

## Not instrumented

What no lane above runs, so that a pass is not read as more than it is:

- The sanitizers cannot instrument assembly or C: AWS-LC, `par2-rs`'s
  `md5_asm` and the SVE2 `xar`/`eor3` instructions of its AArch64
  multi-buffer MD5 (built only with the assembly backend), and `asm!` in the
  XOR-JIT trampoline. AWS-LC and `md5_asm` are
  under Memcheck only. JIT-generated code runs
  under Memcheck (anonymous mappings are re-translated) but no sanitizer.
- Memcheck's CPUID hides AVX-512, so the AVX-512 and GFNI-with-AVX-512 tiers
  run under no instrument; the x86 lanes exercise AVX2 and below. SVE2 runs
  only where the ARM64 runner has it.
- The Metal and wgpu GF(2^16) backends (opt-in features) and the Windows FFI
  (`repair_tree_windows`, Windows branches of `archive::member` and
  `create::output`) are Linux-invisible; the lanes are Linux only. So is the
  WASI-only `pread`/`pwrite` FFI in `repairer` (`read_file_at`,
  `write_file_at` under `cfg(target_os = "wasi")`).
- The `rarpar` CLI's own unsafe code (`libc` FFI in `compat_7z`,
  `compat_par3`, `discovery`, `error` and `par3`: terminal state,
  directory-relative `openat`/`renameat`/`unlinkat` and friends, time
  conversion, `posix_fadvise`) is outside these lanes, which instrument the
  library crates only.
- Integration tests (`tests/`) and the fixture corpora are not under any
  instrument; only library unit tests are selected. The fuzz targets run
  under AddressSanitizer in ClusterFuzzLite (`cflite-pr.yml`,
  `cflite-batch.yml`) for `unrar-rs`, `par2-rs` and `par3-rs`.

`unsafe-complete` fails if any Valgrind, sanitizer, discovery or Miri job is
failed, cancelled or skipped while crates are affected; the Miri shards alone
may be skipped, and only when discovery found no Miri-covered crate
affected. `ci-complete` needs it, so a memory-safety failure fails the
required check. No retry or interpreter check is disabled, and
AddressSanitizer runs with no suppression. ThreadSanitizer carries one:
`.github/tsan/thread.supp`, loaded by every `unsafe-sanitizer` thread lane,
holds one `race` entry for `crossbeam_deque::deque::Stealer`. rayon's
work-stealing queue lets a thief read a slot before it confirms the steal;
the owner may write that slot in between, and the thief then drops what it
read because the confirm fails. ThreadSanitizer reports the read and the
write as a race, seen on x86-64 in
`fft::differential_tests::light_decoders_agree_on_random_losses_and_consume_every_stripe_once`
(par3-rs), with both stacks inside crossbeam-deque and no code of this
repository on either side. Remove it when crossbeam-deque's ThreadSanitizer
mode covers that read. Memcheck carries four suppressions, on ARM64 only, all
`Memcheck:Cond` entries in `.github/valgrind/aarch64-memcheck.supp`, which the
ARM64 `unsafe-valgrind` runner loads. The first, hit by the reedsolomon-rs and
par3-rs lanes, is for `reedsolomon_rs::fft::add_tile`. ARM64 Memcheck
reports a conditional jump on uninitialised values there, reached from
`transform_tiles_alone`/`transform_sum` in
`fft::tests::tiled_transforms_match_whole_row_sweeps` (reedsolomon-rs) and
`fft::lane_tests::the_four_step_gate_does_not_change_a_byte` and
`fft::lane_tests::the_byte_lane_matches_the_word_lane_bit_for_bit` (par3-rs).
It is judged a false positive: everything `add_tile` reads is initialised
(`after` is cloned from a collected vector; the tile views and `sum` are rows
of `RowBank::zeroed` or collected `Vec`s, with no `set_len` or `MaybeUninit`
in either crate's FFT), and the same tests pass under x86-64 Memcheck and
under AddressSanitizer on both architectures. Remove it when a newer Valgrind
passes those tests without it.

The other three are hit by the unrar-rs lane. Each is a place where safe Rust
tests an enum whose other variant carries no value, and ARM64 Memcheck reports
a conditional jump on the bytes that variant leaves unwritten; it gives the
stack slot the enum was built in as the origin. Safe Rust uses those bytes
only after matching the variant that writes them. The places are the ring worker's `root.filter(..)` on an
`Option<usize>` in `BlockWorker::decode_block` (15 tests in
`decompress::lz::parallel::tests`), `HeaderScan::reached_file_limit` inlined
into `walk_rar4_headers` (`rar4::tests`), and the header window's test reader
comparing against its `bad_from: Option<u64>`. The first entry names only the
inlined `Option::filter` call, so the decode loop around it stays checked; the
second covers reports whose innermost frame is the RAR4 walk itself. They are
judged false positives: no flagged frame has `unsafe`, and the same tests pass
under x86-64 Memcheck and AddressSanitizer on both architectures. Remove
each when a newer Valgrind passes its tests without it.
