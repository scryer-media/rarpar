# Failed experiments

Kernel and I/O experiments that were built, measured and abandoned. Read this before starting performance work so the same attempt is not repeated. The code for an abandoned experiment is removed from the tree; this file is its only record.

Each entry says what was tried, where it was measured, the numbers, and what would have to change for it to be worth trying again. Dropped items from before this file existed are in the [technology radar](technology-radar.md).

## PAR2 hashing

### AVX-512VL two-chain MD5 for paired hashing on AMD Zen 4

- **Tried:** hashing a source's whole-file MD5 and slice MD5 as two chains in one AVX-512VL routine, in place of two interleaved scalar chains with BMI1.
- **Measured:** AMD EPYC 9R14 (Zen 4), `par create --no-blake3 -s 1048576 -r 10`, four 512 MiB files, one thread, page-cached.

| Paired MD5 | Cycles | Instructions | Wall |
|---|---|---|---|
| Scalar pair with BMI1 | 31.0G | 78.8G | 8.98 s |
| AVX-512VL two-chain | 34.5G | 56.4G | 9.93 s |

- **Why it lost:** MD5 is one dependency chain with a rotate in every step, and the vector rotate has two cycles of latency on Zen 4 and Zen 5 against one on Intel cores. Fewer instructions, more cycles. At 16 threads the result was the same: 39.7G against 36.3G cycles.
- **Outcome:** the routine ships and is selected on Intel cores with AVX-512VL, where it wins. AMD families 19h and 1Ah keep the scalar pair.
- **Try again if:** a later AMD family has a one-cycle vector rotate. A design with more than two chains per vector is a different experiment and is not ruled out by this one.

### Folding source hashing into the striped encode read

- **Tried:** computing the whole-file and slice MD5 from the buffers the cache-sized-stripe encoder already reads, to remove the separate hashing read of every source.
- **Why it cannot work:** the striped encoder reads chunk *k* of every slice before chunk *k+1* of any, and a whole-file MD5 has to consume the file in order. Nothing was built.
- **What the second read costs:** about 1.1G of 31G cycles on a Sapphire Rapids core for the shape above, around 3.5%.
- **Try again if:** the encoder's read order changes to file order, or the whole-file hash is no longer needed from this pass.
