# blake3-scryer-media

**Internal crate.** It is part of the scryer-media archive crates (`par2-rs`,
`par3-rs`) and is published only so they can depend on it. Its API carries no
stability promise and outside use is not supported; use the [`blake3`] crate.

BLAKE3 over a whole buffer, as a subtree of a longer message, over a stream
of pieces, and in parts hashed apart and joined in order, built on the public
API of the [`blake3`] crate. The output is BLAKE3; only the speed differs.

On little-endian AArch64, inputs of 16 KiB or more run on a NEON kernel that
compresses several interleaved four-lane states at once: eight chunks at a
time, or sixteen on Apple targets. The `blake3` crate's NEON kernel hashes
four. Elsewhere than Apple targets, a CPU with SVE2 runs the same kernel built
for SVE2, where each xor and rotate by 12, 8 or 7 is one `XAR` instruction.
Shorter inputs, a final partial chunk and the top of the tree go to the
`blake3` crate. Every other target calls the `blake3` crate for everything.

```rust
let data = vec![7u8; 1 << 20];
assert_eq!(blake3_scryer_media::hash(&data), blake3::hash(&data));

// The chaining value of the same bytes as the subtree at offset 1 MiB of a
// longer message, fed in pieces.
let mut hasher = blake3_scryer_media::Hasher::with_input_offset(1 << 20);
for piece in data.chunks(100_000) {
    hasher.update(piece);
}
assert_eq!(hasher.finalize_non_root(), blake3_scryer_media::subtree(1 << 20, &data));
```

`Hasher::update_rayon` gives the same result as `update`, hashing the input as
subtrees side by side on the current Rayon pool. `Piece` hashes the bytes at
any offset of a message on its own, on any thread; `Assembler` joins the
pieces in order into the hash of the whole message.

`subtree` and `Hasher::with_input_offset` follow the conditions of the
`blake3` crate's `hazmat::HasherExt::set_input_offset`. This crate enables
the `blake3` crate's `rayon` feature; its other features (`pure`,
`wasm32_simd`) are chosen by the caller's own dependency on it.

`par2-rs` and `par3-rs` hash with it.

## Testing

The output is checked against the `blake3` crate, which is the reference:

- Every entry point (`hash`, `subtree`, `Hasher` whole, in parts, at an
  offset and through `update_rayon` on pools of one, two and three threads,
  and `Piece`s joined by an `Assembler`) at every length to two chunks and at
  each boundary the code switches at: the batch widths, each chunk count to
  80, each power-of-two subtree to 1 MiB and `update_rayon`'s per-thread
  share. With the `slow-tests` feature, every length to 24 chunks and each
  boundary to 4 MiB on every pool.
- The official BLAKE3 test vectors through every entry point.
- On AArch64, the NEON build and, on a CPU with SVE2, the SVE2 build, each
  required to have run; on a 256 KiB thread stack; on inputs in exactly
  sized allocations and against inaccessible pages; under Memcheck,
  AddressSanitizer and (one test) Miri.
- A differential fuzz target, `blake3_differential` (`fuzz/`), over
  fuzzed lengths, piece sizes, pools and subtree offsets.

`tests/test_vectors.json` is the official BLAKE3 test vector file, copied
unchanged from the [BLAKE3 repository](https://github.com/BLAKE3-team/BLAKE3)
(`test_vectors/test_vectors.json`, tag `1.8.9`) under CC0-1.0, or
alternatively Apache-2.0 or Apache-2.0 WITH LLVM-exception;
`tests/test_vectors.json.license` records its origin.

## License

Apache-2.0.

[`blake3`]: https://crates.io/crates/blake3
