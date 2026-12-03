# Changelog

## 0.1.0

- `hash`, `subtree` and `Hasher`: BLAKE3 of a whole buffer, the chaining
  value of a subtree at a byte offset of a longer message, and the same fed a
  piece at a time. On little-endian AArch64 inputs of 16 KiB or more run on a
  wide NEON kernel that compresses eight chunks at a time (sixteen on Apple
  targets); everything else calls the `blake3` crate. Moved out of `par2-rs`
  so `par3-rs` and other callers can use the kernel.
