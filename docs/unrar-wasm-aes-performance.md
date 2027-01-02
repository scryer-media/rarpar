# AES in WebAssembly

A `crypto-rust` build of `unrar-rs` for `wasm32` with `simd128` runs AES through `aes-wasm-turbo`, which computes it in 128-bit vectors. Before 0.17.3 that build used RustCrypto's `aes` and `cbc`. Builds without `simd128`, and native builds, are unchanged.

## Results

Instructions retired per byte and median time, from RustCrypto to `aes-wasm-turbo`. Extraction covers the whole of it: opening the archive, deriving the key, AES, decompression and the checksum. The archives are encrypted and compressed with RAR's fastest method. The first and last hold one member of 81.7 MB, the solid one members of 24.7 and 81.7 MB.

| Extraction | Engine | Instructions per byte | Time (ms) |
|---|---|---:|---:|
| RAR5, encrypted headers | Wasmtime | 87.7 → 41.5 (2.1×) | 335 → 188 (1.8×) |
| RAR5, encrypted headers | Node.js | 78.4 → 42.3 (1.9×) | 299 → 181 (1.6×) |
| RAR5, solid, two members | Wasmtime | 87.2 → 41.0 (2.1×) | 415 → 240 (1.7×) |
| RAR5, solid, two members | Node.js | 77.8 → 41.9 (1.9×) | 376 → 230 (1.6×) |
| RAR4, encrypted headers | Wasmtime | 71.5 → 35.9 (2.0×) | 309 → 179 (1.7×) |
| RAR4, encrypted headers | Node.js | 65.3 → 37.6 (1.7×) | 252 → 155 (1.6×) |

The cipher alone, over 64 MiB in 64 KiB pieces:

| Cipher | Engine | Instructions per byte | Time (ms) |
|---|---|---:|---:|
| AES-256-CBC decryption (RAR5) | Wasmtime | 77.1 → 31.0 (2.5×) | 220 → 116 (1.9×) |
| AES-256-CBC decryption (RAR5) | Node.js | 66.5 → 31.7 (2.1×) | 280 → 145 (1.9×) |
| AES-128-CBC decryption (RAR4) | Wasmtime | 58.3 → 22.8 (2.6×) | 182 → 88 (2.1×) |
| AES-128-CBC decryption (RAR4) | Node.js | 50.0 → 23.6 (2.1×) | 150 → 77 (1.9×) |
| AES-256-CBC encryption (`encrypt_cipher_range`) | Wasmtime | 285.1 → 29.1 (9.8×) | 955 → 320 (3.0×) |
| AES-256-CBC encryption (`encrypt_cipher_range`) | Node.js | 395.3 → 28.6 (13.8×) | 1061 → 306 (3.5×) |
| AES-128-CBC encryption (`encrypt_cipher_range_rar4`) | Wasmtime | 210.7 → 20.9 (10.1×) | 783 → 230 (3.4×) |
| AES-128-CBC encryption (`encrypt_cipher_range_rar4`) | Node.js | 188.7 → 20.6 (9.1×) | 769 → 217 (3.5×) |

Each block of a CBC encryption needs the one before it, so RustCrypto's AES, which works on several blocks at once, leaves most of its width unused there.

## Measurement

Apple M5 Max, `wasm32-wasip1`, the workspace release profile, Wasmtime 47.0.3 and Node.js 26.13.1, with 0.17.3 without this change as the baseline. Figures are medians of five interleaved rounds. The instructions of a run that does no work are subtracted from each. Instruction counts varied by at most 1.1% between rounds; times are indicative. The extracted members were compared with a native run's first. The archives are the fixtures `rar5_hp_large`, `rar5_solid_encrypted` and `rar4_hp_large`.
