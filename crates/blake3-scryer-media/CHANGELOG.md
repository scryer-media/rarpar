# Changelog

## 0.1.2

- `Assembler::at` and `Assembler::finalize_non_root`: the pieces of one
  subtree of a longer message, joined into its chaining value.
- `Piece::held_bytes` and `Assembler::held_bytes`: what each holds in memory.

## 0.1.1

- On 32-bit ARM Linux and Android, inputs of several chunks run a 4-lane NEON
  kernel when the CPU reports NEON, and the `blake3` crate otherwise.
  `RARPAR_ARM_NEON=0` pins the `blake3` crate.

## 0.1.0

- `hash`, `subtree` and `Hasher`: BLAKE3 of a whole buffer, the chaining
  value of a subtree at a byte offset of a longer message, and the same fed a
  piece at a time. On little-endian AArch64 inputs of 16 KiB or more run on a
  wide NEON kernel that compresses eight chunks at a time (sixteen on Apple
  targets); on non-Apple AArch64 a CPU with SVE2 runs the kernel built for
  SVE2, fusing each xor and rotate by 12, 8 or 7 into one `XAR`. Builds with
  debug assertions keep the quarter-round out of line, so an unoptimised
  kernel's frames stay within tens of KiB and it runs on 256 KiB thread
  stacks; builds without them inline it as before. Everything else calls the
  `blake3` crate. Moved out of `par2-rs` so `par3-rs` and other callers can
  use the kernel.
- `Hasher::update_rayon`: the same result as `update`, hashed on the current
  Rayon pool. On little-endian AArch64 it cuts the input into complete
  subtrees of at most an even share per pool thread (at least 64 KiB), hashes
  them side by side on the wide kernel and merges them in order; other targets
  call the `blake3` crate's `update_rayon`. The crate now depends on `rayon`
  and enables the `blake3` crate's `rayon` feature.
- `Piece` and `Assembler`: a message hashed in parts at any byte offsets,
  each part on any thread, and joined in order into the hash of the whole.
- Tested against the `blake3` crate at every length to two chunks and around
  each batch, tree and `update_rayon` boundary through every entry point and
  kernel build, and against the official BLAKE3 test vectors (vendored in
  `tests/`); the `slow-tests` feature runs the exhaustive sweep. A
  differential fuzz target, `blake3_differential`, compares every entry
  point with the `blake3` crate. The fuzz directory is not packaged.
- An internal crate of the scryer-media archive crates (`par2-rs`,
  `par3-rs`), published only so they can depend on it. Its API carries no
  stability promise and outside use is not supported.
