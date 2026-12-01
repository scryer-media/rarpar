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

## PAR2 repair arithmetic

The transform arm of PAR2 repair treats a syndrome row as one output of a 65,535-point DFT over GF(2^16) and factors that length the coprime way (3 × 5 × 17 × 257, no twiddle multiplies between stages), with the 257-point stage run last, over results already pruned to the missing rows. The entries below are alternatives to that arrangement taken from ecosystem prior art.

### Rader convolution with an additive-FFT leaf for the 257-point stage

- **Tried:** replacing the dense 257-point stage with a Rader convolution computed by a 512-point additive FFT over a polynomial basis. Analysed by counting region folds against the crate's own fold tests; nothing was built.
- **Why it lost:** the convolution has a fixed cost per band stripe, about 1.24 million multiplies, and produces all 257 residues of a row whether they are wanted or not. Because the 257-point stage here runs over pruned rows, the dense stage it would replace is already small: the convolution is 19 times more work at 256 missing rows, 4.7 times at 1,024 and still 3 times at 8,192. It also needs about 51 times the per-worker scratch, 1.07 GB at a 16 KiB stripe, which does not fit the 64 MiB default memory limit.
- **Where it does pay:** in a design that runs the 257-point stage first, over every source slice. There it is 92 to 95% of the transform. That ordering is the thing to avoid, not the leaf to optimise.
- **Try again if:** the stage order changes so the 257-point stage sees unpruned input.

### Conjugate-pair kernel for the 257-point stage

- **Tried:** writing GF(2^16) as a quadratic extension of GF(2^8) so that two conjugate output rows share one set of table lookups. Analysed, not built.
- **Why it lost:** the symmetry is exact, but it shares work only between row pairs that are both wanted. A pruned window of *r* rows contains about *r*²/65,535 such pairs: one pair at 256 rows.
- **Try again if:** a caller needs most of the 65,535 rows at once, which PAR2 repair does not.

### 255 × 257 split of the dense path with a GF(2^8) tower basis

- **Tried:** running the 255-point side in the tower basis GF(2^8)[t], where the 3, 5 and 17-point constants lie in GF(2^8) and each multiply acts per byte plane (two affine operations in place of four, or four nibble shuffles in place of eight). Built in full and measured.
- **Measured:** AMD Zen 4 with 512-bit GFNI and AWS Graviton with NEON, repair with more than 1,000 present slices, both arms warm and at equal cache state: 0.90× to 1.01× of the streaming dense path.
- **Why it lost:** the saved multiplies are paid back by converting sources into the tower basis per band and outputs back at the end. An early bench showed 2×; that was the order the two arms ran in, not the code.
- **What the measurement showed instead:** repair wall time at these sizes is dominated by writing the repaired file, not by the field arithmetic.
- **Try again if:** sources arrive already in the tower basis, so the conversion is not paid per band.
