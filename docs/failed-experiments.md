# Failed experiments

Kernel and I/O experiments that were built, measured and abandoned. Read this before starting performance work so the same attempt is not repeated. The code for an abandoned experiment is removed from the tree; this file is its only record.

Each entry says what was tried, where it was measured, the numbers, and what would have to change for it to be worth trying again. Dropped items from before this file existed are in the [technology radar](technology-radar.md).

## PAR3 FFT repair input banks

Three alternatives were dropped or narrowed during the 1 GiB, single-cohort
repair sweep. Times below are median process wall / CPU seconds.

| Alternative | Observation | Retained behavior |
| --- | --- | --- |
| Stage adjacent stripes with separate reads (`band`) | At four losses and 64 KiB on M5 Max, 0.522 / 1.46 versus 0.507 / 1.43 for the preceding scheduler. On i5-1240P both took 0.665 s wall. | Read the contiguous span in one operation when the repair adapter permits. |
| Limit each input bank to about 4 MiB on every CPU (`smallbank`) | At 24 losses and 1 MiB on i5-1240P, peak RSS fell from 67 to 43 MiB but wall / CPU rose from 0.916 / 5.79 to 1.031 / 7.14. | Keep wider input batches for GFNI as output fan-out grows. |
| Use long contiguous reads for multiple GFNI losses (`span`, rechecked in `retained`) | At eight losses and 64 KiB on i5-1240P, longer spans cut source reads from 6,391 to 4,343 but increased wall / CPU from 0.695 / 2.12 to 0.724 / 2.25. | Use up to four stripes per group for multiple GFNI losses. |

The [experiment medians](../crates/par3-rs/benchmarks/fft-matrix-repair-medians.csv)
identify earlier controls as `old` and the forced direct decoder as `matrix`.
The remaining stages cover the original cutoff (`baseline`), cache tiles
(`tile`), grouped GFNI (`four`), the worker cap (`sched`), combined reads
(`coalesced`, `confirm`), paired NEON (`neon`) and the combined settings
(`selected`). Revisit bank sizing with a different storage latency or cache
size and measure CPU and resident memory alongside elapsed time.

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

### Shorter scalar MD5 streams on AMD Zen 4

- **Tried:** four rewrites of the scalar MD5 routines, to get under the current single-stream and BMI1 paired streams: a BMI1 single stream with the message word and round constant added in one `lea`; a paired stream that computes that sum once and feeds both chains; the same pair reading two separate inputs; and four chains in one routine with the message ring held in memory because the registers run out.
- **Measured:** AMD EPYC 9R14 (Zen 4), 4 GiB per chain, one core. Cycles are per byte of one chain's input, for all the routine's chains together.

| Routine | Chains | Cycles/byte | Against current |
|---|---|---|---|
| Single stream (current) | 1 | 4.52 | |
| Single stream, BMI1, combined add | 1 | 4.52 | 0%, 15% fewer instructions |
| Pair with BMI1 (current) | 2 | 4.62 | |
| Pair, shared combined add | 2 | 4.72 | 2% slower |
| Pair, combined add, two inputs | 2 | 4.90 | 6% slower |
| Four chains, message ring in memory | 4 | 9.37 | 1% slower than two pairs (9.25) |

- **Why they lost:** the current streams already sit at the latency floor of the MD5 step on this core, about 4.5 cycles. Removing instructions that are not on the dependency chain changes the instruction count and nothing else.
- **What did win, and is not in the tree:** three independent chains in one routine cost 5.92 cycles per byte for all three, 35% less than a pair and a single run one after the other (9.14). Create has no caller that can feed three chains from one thread, so the routine was not kept.
- **Try again if:** create or verify hashes several files on one thread (three-chain routine); or the target has more general registers, as with APX (four-chain routine). Not measured on Zen 5 or Intel.

### Folding source hashing into the striped encode read

- **Tried:** computing the whole-file and slice MD5 from the buffers the cache-sized-stripe encoder already reads, to remove the separate hashing read of every source.
- **Why it cannot work:** the striped encoder reads chunk *k* of every slice before chunk *k+1* of any, and a whole-file MD5 has to consume the file in order. Nothing was built.
- **What the second read costs:** about 1.1G of 31G cycles on a Sapphire Rapids core for the shape above, around 3.5%.
- **Try again if:** the encoder's read order changes to file order, or the whole-file hash is no longer needed from this pass.

### Sixteen MD5 lanes as two 256-bit sets on AVX-512VL

- **Tried:** a 16-lane multi-buffer MD5 kernel built from two interleaved 8-lane `ymm` sets, as an alternative to one 16-lane `zmm` set.
- **Measured:** Intel Sapphire Rapids, one core, 16 messages of 1 MiB: 8.68 to 8.71 GB/s against 8.99 GB/s for the `zmm` kernel, about 3% slower.
- **Why it lost:** the same work in twice the instructions; the 512-bit form halves the instruction count at equal port pressure.
- **Try again if:** a core splits 512-bit operations into two 256-bit ones or lowers its clock for them enough that the `zmm` kernel loses. Not measured on AMD Zen 4.

### A 16 MiB multi-buffer MD5 batch budget

- **Tried:** raising the batch budget for multi-buffer slice hashing from 4 MiB to 16 MiB, together with growing fast-verify read spans to fill the kernel's lanes.
- **Measured:** Intel Sapphire Rapids, 2 GiB in four files. Fast verify matched span growth alone (2.233G against 2.228G cycles at 1 MiB slices). Strict verify at 16 threads rose about 2% (10.32G → 10.55G cycles at 1 MiB slices, 10.60G → 10.79G at 2 MiB), and peak memory at 16 threads rose from 23 MB to between 72 and 81 MB.
- **Why it lost:** the budget also feeds strict verify's side-by-side multi-buffer path, where a larger held batch costs cache and memory for no gain.
- **Outcome:** span growth is kept on its own, bounded at 16 MiB per span.
- **Try again if:** strict verify's multi-buffer staging streams slices rather than holding whole batches.

### AArch64 multi-buffer MD5 alternatives on Neoverse V2

Measured on AWS Graviton4 (Neoverse V2, SVE2 at 128-bit vectors), one core, 64 KiB messages, total throughput across the batch. The shipped selection is single-stream assembly for one message, paired assembly for two, scalar chains for three and four, and two interleaved 4-lane vector sets (SVE2 `xar`/`eor3` where available) for five to eight.

| Kernel | Messages | MB/s |
|---|---|---|
| One 4-lane NEON set | 1 | 226 |
| Single-stream asm | 1 | 619 |
| One 4-lane NEON set | 2 | 452 |
| Paired asm | 2 | 1174 |
| One 4-lane NEON set | 4 | 904 |
| One 4-lane SVE2 set | 4 | 959 |
| Four scalar chains | 4 | 1369 |
| Two NEON sets | 8 | 1769 |
| Two SVE2 sets | 8 | 1916 |
| NEON set + 4 scalar chains | 8 | 1723 |
| Three NEON sets | 12 | 2602 |
| Four NEON sets | 16 | 2896 |

- **One 4-lane vector set (NEON or SVE2), the previous AArch64 kernel:** a single set is one long dependency chain per lane with vector latencies; four independent scalar chains are 1.5 times faster for four messages and the paired and single-stream assembly are 2.6 to 2.7 times faster for one or two. Try again if a core has single-cycle vector add and rotate.
- **`rev32`-based rotate by 16:** no change against `shl`/`sri`; dropped to keep one rotate form.
- **Mixed vector and scalar lanes (one vector set beside scalar chains, 8, 12 and 16 messages):** 3 to 25% slower than the same number of messages in pure vector sets; the scalar chains contend for the same issue slots. Try again on a core with more integer ALUs relative to vector pipes.
- **Uniform-length 4-message fast path:** the same speed as the ragged-batch scalar chains, which handle every batch; removed as redundant.
- **Three and four interleaved vector sets (12 and 16 messages):** faster per batch, but using them means raising `max_lanes` above eight, which also widens encode grouping and the repair scanner's batches on AArch64, and fast-verify spans of 1 MiB slices would grow past 8 MiB. Not adopted and not measured end to end. Try again with a verify and create measurement at 12 and 16 lanes.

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

## PAR2 column repair

Measured on Apple M5 Max (prepared kernels) with page-cached sets at 716,800-byte slices and 10% recovery: one 16 GiB file (23,968 slices) and ten 1 GiB files plus one of 64 MiB (15,074 slices), each repaired three times and checked byte for byte.

### Column-major order for the batched accumulation

- **Tried:** sorting the accumulation's work items by column, then row, so neighbouring items on a worker reuse the same window of the batch's sources across rows, in place of row order.
- **Measured:** process CPU seconds, interleaved runs: 61.2 and 62.9 against 61.1 and 65.3 with 133 rows over full slices; 16.2 against 17.1 with 20 slices damaged across all 700 KiB; 32.0 to 32.6 against 32.1 to 32.3 with 1,297 rows over 32 KiB. Wall time within noise either way.
- **Why it lost:** a work item is one row's window of up to 32 KiB against twelve sources, and the kernel is compute-bound on it; the source window is already in the core's cache whichever row comes next.
- **Try again if:** the batch widens enough that the sources of one item no longer fit the core's cache.

### Reading through slice edges

- **Tried:** extending the first and last column window read from each source slice to the slice's start and end when the gap is under 64 KiB, so consecutive slices read without a seek.
- **Measured:** 64 ranges of 4 KiB in a 16 GiB file: 23,968 seeks became 1 and the read count was unchanged, 2.6% more bytes were read, and wall and CPU time were identical (1.65 to 1.69 s, 2.1 to 2.2 s CPU, both builds).
- **Why it lost:** the reads are positioned; a seek costs nothing on a local file, and the change only adds bytes.
- **Try again if:** a file access shows a measurable cost per seek, or a remote file system reads ahead only on strictly sequential access.

### Syndrome transform below a fourfold fold advantage

- **Tried:** using the syndrome transform whenever it needs fewer folds than per-row accumulation, in place of requiring four times fewer.
- **Measured:** 133 rows over full slices of 15,074 sources (3.6 times fewer folds): 3.5 s and 19.5 s of CPU against 4.6 s and 61 s, but 523,232 reads against 14,947, because a band of every source must be resident and the default memory limit holds 20 KiB of each. With 20 slices damaged across all 700 KiB (1.03 times fewer folds) and 33 whole slices plus 97 ranges (1.6 times): 4.1 s and 3.9 s against 2.4 s and 2.7 s wall, with 886,056 and 933,541 reads against 23,948 and 23,935.
- **Why it lost:** below the margin the transform's read count grows with the bands a slice needs, and where the fold advantage is small the extra reads and the lost overlap of reading with arithmetic cost more wall time than the folds save.
- **Try again if:** the band reads overlap the transform, and read counts matter less than CPU time for the caller; the 133-row case above would then be a 3 times CPU saving.

## PAR2 creation arithmetic

All rows: `par create --no-blake3 -s 1048576 -r 10`, four 512 MiB files, page-cached, unless a row says otherwise.

### 512-bit XOR-JIT

- **Tried:** a 512-bit width for the XOR-JIT create kernel: 1,024-byte blocks of 16 bit planes, source planes held in sixteen registers, three-way XOR folding two terms per instruction, the destination folded in as a memory operand. Built in full, byte-identical, differential tests passing.
- **Measured:** Intel Skylake-SP (AVX-512 without GFNI, the class where a JIT could be selected) and Intel Sapphire Rapids (GFNI).

| Host, threads | Selected today | AVX2-width JIT | 512-bit JIT |
|---|---|---|---|
| Skylake-SP, 1 | 17.6 s (512-bit shuffle) | 32.9 s | 34.7 s |
| Skylake-SP, 16 | 3.90 s | 7.93 s | 8.26 s |
| Sapphire Rapids, 1 | 8.8 s (GFNI) | 23.6 s | 23.8 s |
| Sapphire Rapids, 16 | 2.41 s | 5.13 s | 5.23 s |

- **Why it lost:** the JIT body streams the whole stripe once per source and output pair, so it is bound by L2 and L3 bandwidth. The 512-bit width retired 43% fewer instructions for the same cycles. This is the second 512-bit JIT measured and removed.
- **Also seen:** the existing JIT path spends about 15 s of system time at 16 threads against about 1 s for the selected kernels. Not investigated; the JIT is not selected on either host.
- **Try again if:** the JIT body is first changed to keep a destination block in registers across all sources. It then has to beat the shuffle kernel on Skylake-SP, not the AVX2-width JIT.

### Column-tiled XOR-JIT dispatch

- **Tried:** looping stripe tiles outside output rows, so source tiles stay in L2 across rows and the destination tile stays in L1 across sources, at both JIT widths.
- **Measured:** one thread. Sapphire Rapids: 512-bit 23.6 → 14.4 s with a 16 KiB tile, AVX2 width 23.3 → 17.4 s with a 64 KiB tile. Skylake-SP: 34.7 → 29.1 s and 32.9 → 30.2 s with a 16 KiB tile; at 16 threads 8.26 → 7.69 s and 7.93 → 7.55 s.
- **Why it lost:** a real gain of 6 to 40% on the JIT, still 1.65 times slower than the selected kernel at one thread and 1.97 times at 16 on the class where it would matter.
- **Try again if:** a host class is found where the JIT is the selected kernel. Tiling is then the first thing to add.

### Wider source batches and larger tiles for the folded GFNI kernel

- **Tried:** 24 and 48 sources per destination pass in place of 12; destination tiles of 8, 16 and 32 KiB in place of 4 KiB.
- **Measured:** Sapphire Rapids, one thread. Batches: 29.91G and 29.88G cycles against 29.89G, with 4 to 5 MB more memory. Tiles: 30.67G, 30.61G and 30.68G against 29.88G.
- **Why they lost:** the destination is already cache-resident and prefetched, so fewer passes over it save nothing; larger tiles push the staged sources out of the near caches.
- **Try again if:** destination traffic becomes memory-bound, as in single-pass mode, or the loop nest changes.

### A bit-plane (planar) GFNI and AVX-512 kernel for dense creation

- **Tried:** staging sources as bit planes and multiplying with a planar AVX-512 kernel in place of the split-table and folded GFNI kernels, for creation and repair.
- **Measured:** Sapphire Rapids and Zen 4, one and 16 threads. Sapphire Rapids gained a few percent of cycles. Zen 4 lost: creation with 4 MiB slices at 16 threads took 25.4G cycles and 2.75 s against 23.9G and 2.31 s, and one-thread repair used 6% more cycles.
- **Why it lost:** the plane transform costs more than the multiply saves where 512-bit operations are split into two halves, and a kernel chosen per processor family is not something this code does.
- **Try again if:** a planar form wins on every AVX-512 class measured, AMD included.

### A fixed 8 MiB encode stripe

- **Tried:** capping the cache-sized stripe at 8 MiB for every thread count. At one thread it puts the recovery rows in L2 and saves 7 to 11% of cycles.
- **Measured:** Sapphire Rapids, 16 threads: wall 2.48 → 2.72 s, system time 1.11 → 3.66 s, source read calls 9.9K → 75K. The stripe is one working set shared by all workers, so 8 MiB across 16 threads is 512 KiB each.
- **Outcome:** replaced by a bound of 8 MiB per configured worker thread on top of the cache rule, which keeps the one-thread gain and leaves 8 threads and up unchanged.
- **Try again if:** never as a fixed size. Sizes per worker other than 8 MiB are open: 2 MiB per worker was 4% better at one thread with 4 MiB slices.

### A per-slice read window for the cache-sized stripe feed

- **Tried:** reading several stripes of each source slice in one positioned read into a per-slice window, and serving the following stripes of that slice from memory, to cut the stripe feed's preads (one per slice per stripe).
- **Measured:** Intel 12th-generation mobile processor (12 MiB L3, 29760-byte stripes, 36 per 1 MiB slice), `par create -s 1048576 -r 10`, four 512 MiB files, page-cached.

| Window budget | preads | 16 threads wall / user / sys | Peak RSS |
|---|---|---|---|
| none | 74246 | 3.88 / 24.7 / 1.19 s | 47 MB |
| 128 MiB | 37382 | 3.51 / 24.6 / 1.24 s | 137 MB |
| 256 MiB | 18950 | 3.49 / 24.1 / 1.24 s | 256 MB |
| 512 MiB | 10758 | 3.71 / 24.5 / 1.46 s | 494 MB |

One CPU, 256 MiB: 11.17 s wall, 0.60 s sys, 258 MB, against 10.84 s, 0.48 s, 22 MB without.
- **Why it lost:** the window costs source_count × window bytes, so for 2048 slices even 64 MiB is under two stripes per slice. A positioned read from the page cache costs little next to the copy it does, and the window adds a second copy on the producer thread. Fewer syscalls, the same or more CPU, and several times the memory.
- **Try again if:** sources sit on storage where each read has a high fixed cost (network filesystems), measured there with I/O call counts as the primary axis.

### SVE2 carry-less-multiply input-batch kernels on Neoverse V2

- **Tried:** two SVE2 forms of the AArch64 CLMul input-batch kernel, using `PMULLB`/`PMULLT` on byte lanes through inline `asm!` in the low 128 bits of each register. The first was a faithful port of the reference's SVE2 CLMul kernel, which the reference selects on AWS Graviton4. It keeps the reference's `LD2` byte planes, six even/odd products with a Karatsuba middle term, eight sources per pass with `EOR3` merges, and a `TRN1`/`TRN2` Barrett reduction. The second was a word-layout form: plain loads with no deinterleave, four products per register (low, high and two cross terms), and the cross sum turned into the middle term once per block, run in the sixteen-wide grouping. Both were built in full and matched the scalar and NEON kernels bit for bit.
- **Measured:** AWS Graviton4 (Neoverse V2, SVE2 at 128-bit vectors), one core. This is a kernel microbenchmark, not a create run: the interleaved create layout with 16 lanes, 8 GiB of source per row, in cycles per source byte.

| Live sources, lane size | NEON EOR3 (shipped) | Reference SVE2 port | SVE2 word layout |
|---|---|---|---|
| 16, 64 KiB | 0.145 | 0.174 | 0.151 |
| 8, 64 KiB | 0.168 | 0.177 | 0.169 |
| 16, 1 MiB | 0.157 | 0.225 | 0.164 |
| 8, 1 MiB | 0.233 | 0.215 | 0.188 |

- **Create, reference port against the NEON kernel:** `--no-blake3`, page-cached, byte-identical output that the reference verifies. One thread: 1 MiB slices 100.4G → 101.8G cycles with 1.4 times the L2 refills, 4 MiB slices 35.9G → 36.4G. Sixteen threads: equal within 0.6%. Staged sixteen sources wide, the port loses more: one thread, 1 MiB slices 82.1G → 97.4G cycles, 4 MiB slices 31.7G → 35.8G.
- **Why they lost:** the port retires about the same number of instructions as the NEON kernel and takes 6 to 43% more cycles. Its eight-source rows are the like-for-like comparison, and there SVE `PMULLB`/`PMULLT` issue more slowly than NEON `PMULL`/`PMULL2` on this core. The word layout saves the `LD2` deinterleave and the per-source middle operand, but it needs eight products per block where NEON needs six, so it is 1 to 4% slower with all lanes live. The only wins are with eight live sources in a sixteen-lane stream, which create never stages.
- **Try again if:** a core issues SVE2 polynomial multiplies at the NEON rate, or a core has SVE vectors wider than 128 bits, where one `PMULLB` covers more words than one `PMULL`.

### One-pass repair, smaller tiles and an 18-source batch for large repairs

- **Tried:** three other shapes for repairs that rebuild many slices on the x86 GFNI and shuffle kernels, beside the 36-source, 16 KiB-tile batch that shipped for repairs of more than 64 slices: holding every output whole and running one pass under a 1 GiB memory limit; 2 KiB and 4 KiB tiles; and batches of 18, 24 and 48 sources.
- **Measured:** Sapphire Rapids, one thread, 512 missing 1 MiB slices rebuilt from 1536 sources, BLAKE3 extension on, page-cached. The 12-source, 8 KiB-tile baseline took 61.7G cycles at 160 MB peak RSS; the shipped shape takes 49.4G at the same memory.

| Shape | Cycles | Peak RSS |
|---|---|---|
| One pass, 1 GiB limit | 72.9G | 570 MB |
| 24 sources, 16 KiB tile | 52.0G | 160 MB |
| 48 sources, 16 KiB tile | 50.1G | 160 MB |

The 2 KiB and 4 KiB tiles and the 18-source batch were each slower than the shipped shape. Applying the 36-source batch to every repair cost 36 to 48 MB of peak RSS on a 20-slice repair for no gain in time, which is why it is limited to large repairs.
- **Why they lost:** the cost is the number of times each output tile is brought in from the outer caches, once per source batch. Whole outputs in one pass never fit the cache at all. Smaller tiles raise the per-call overhead without fewer refills, and batches wider than 36 stop paying once the staged sources outgrow the inner cache.
- **Try again if:** a kernel's per-call overhead drops enough to make smaller tiles free, or repair gains a layout where outputs stay cache-resident across batches.

### A standalone producer-hash thread model on the SSE2 tier

- **Tried:** letting the producer thread hash beside the encode bands, as a change of its own, on the SSE2 XOR-JIT width.
- **Measured:** Intel Atom C3538 (four cores, no AVX), 1 GiB of sources, 1 MiB slices, one and four threads, interleaved. It made no clear difference to create wall or processor time.
- **Why it lost:** it only moved hashing that already sat in the encode feed; the gap it aimed at came from the separate hash scan and second read, which the whole-slice batch loop removes. That loop carries the producer hashing itself.
- **Try again if:** a tier keeps the cache-sized stripes and shows producer hashing as its serial bottleneck.

### Byte-range columns in every cache-sized stripe for the folded kernels

- **Tried:** dividing every cache-sized stripe of the folded x86 GFNI and shuffle kernels among the workers by byte range, as the single-pass policy does, instead of into recovery-row bands, whatever the stripe length.
- **Measured:** `--no-blake3`, 1 MiB, 768000-byte and 4 MiB slices, ten percent recovery, page-cached, sixteen threads, byte-identical output that the reference verifies. On Sapphire Rapids (105 MiB last-level cache) wall time and processor time both fell. On an Intel Core i5-1240P (12 MiB last-level cache, a stripe of about 35 KiB per slice) wall time rose:

| i5-1240P, 16 threads | Row bands | Columns |
|---|---|---|
| 1 MiB wall | 2.6-2.8 s | 3.5 s |
| 768000 wall | 3.2-3.6 s | 4.8-5.9 s |
| 4 MiB wall | 1.4 s | 1.2-1.3 s |

- **Why it lost:** a 35 KiB stripe holds about nine 4 KiB kernel tiles, so sixteen workers get nine one-tile columns and seven sit idle, where row bands keep all sixteen busy. The shipped rule divides by byte range only when the stripe holds at least one tile per worker.
- **Try again if:** columns can be split below the kernel tile, or a worker can take a share of rows inside a column.

### Counting the hashing read's workers against the create threads

- **Tried:** while the file-order hashing read runs beside a cache-sized encode on the folded x86 kernels, starting each stripe with that many fewer workers (fewer row bands, or adjacent byte-range columns sharing a worker) and taking them back for the first stripe after the read finishes.
- **Measured:** `--no-blake3`, ten percent recovery, page-cached, byte-identical output, three runs each, wall seconds / processor seconds (user + system), against the same build without it.

| Sapphire Rapids | Without | With |
|---|---|---|
| 1 MiB, 16 threads | 0.99 / 13.1 | 1.19 / 11.2 |
| 768000, 16 threads | 1.24 / 15.9 | 1.40 / 13.3 |
| 4 MiB, 16 threads | 0.89 / 6.3 | 0.86 / 6.0 |
| 1 MiB, 12 threads | 1.00 / 12.4 | 1.29 / 9.5 |
| 768000, 12 threads | 1.31 / 14.3 | 1.61 / 11.7 |
| 1 MiB, 8 threads | 1.18 / 10.0 | 1.20 / 7.9 |
| 768000, 8 threads | 1.39 / 12.6 | 1.43 / 10.0 |
| 4 MiB, 8 threads | 0.86 / 6.0 | 0.87 / 5.2 |
| 1 MiB, 4 threads | 1.75 / 7.7 | 2.02 / 7.7 |
| 768000, 4 threads | 2.15 / 9.4 | 2.58 / 9.3 |

| Intel Core i5-1240P | Without | With |
|---|---|---|
| 1 MiB, 16 threads | 2.37 / 26.8 | 2.34 / 27.2 |
| 768000, 16 threads | 3.10 / 34.7 | 3.26 / 35.0 |
| 4 MiB, 16 threads | 1.19 / 11.1 | 1.14 / 10.9 |
| 1 MiB, 8 threads | 2.76 / 22.9 | 3.16 / 20.7 |
| 768000, 8 threads | 3.81 / 30.2 | 4.18 / 27.7 |
| 4 MiB, 8 threads | 1.11 / 9.3 | 1.41 / 8.8 |

On Zen 4 at eight threads it took 1.12 s against 0.81 s at 1 MiB and 1.66 s against 1.29 s at 768000, with equal processor time.

- **Why it lost:** it trades wall time for processor time. With the read's workers held back, the encode runs on fewer threads while the read lasts. On Sapphire Rapids at eight threads that costs no wall time, but with 1 MiB and 768000-byte slices at 4, 12 and 16 threads it costs 0.15 to 0.45 s; on the i5-1240P it is even at sixteen threads and costs 0.3 to 0.4 s at eight, and on Zen 4 it costs 0.3 to 0.4 s at eight threads without saving processor time.
- **Try again if:** the hashing read becomes short against the encode, or the encode can hand threads back mid-stripe.

### One AArch64 BLAKE3 kernel shape for Apple and Neoverse cores

- **Tried:** a single shape for the NEON BLAKE3 kernel (then `par2-rs`'s `blake3_extension::wide`, now `blake3-scryer-media`) on every AArch64 core: first four interleaved four-lane states (sixteen chunks a pass), then two; and separately one looped round body against seven unrolled rounds with constant message words.
- **Measured:** one core, whole chunks of a 716,800-byte buffer, GB/s. State counts, with looped rounds:

| Core | 1 state | 2 states | 3 states | 4 states |
|---|---|---|---|---|
| Apple M5 Max | 2.41 | 3.81 | 3.90 | 4.03 |
| Apple M1 Max | 1.80 | 2.90 | 2.96 | 3.05 |
| Graviton4 | 1.47 | 2.08 | 2.00 | 1.97 |
| Graviton3 | 1.27 | 1.80 | 1.69 | 1.66 |
| Graviton2 | 0.93 | 0.99 | 0.89 | 0.88 |

Round forms, at two states:

| Core | Looped | Unrolled |
|---|---|---|
| Apple M5 Max | 3.89 | 3.44 |
| Apple M1 Max | 2.90 | 2.45 |
| Graviton4 | 2.11 | 2.23 |
| Graviton2 | 0.98 | 1.07 |

- **Why it lost:** every choice that helps one family costs the other. Four states hold 64 state vectors against 32 registers, so the compiler spills them: Apple's cores absorb the spills and gain 5% over two states, the Neoverse cores lose 5 to 11%. Unrolled rounds gain 6 to 9% on Neoverse and lose 12 to 16% on Apple.
- **Shipped instead:** the shape is picked per target at compile time. Apple targets run four states with looped rounds; other AArch64 targets run two states with unrolled rounds.
- **Try again if:** a wider form is written that does not spill.

### SVE2 `XAR` for the BLAKE3 rotate by 16 on Neoverse V2

- **Tried:** in the SVE2 build of the AArch64 BLAKE3 kernel, one `XAR #16` for the xor and rotate by 16, emitted with `asm!`, in place of the `EOR` and `REV32` the compiler picks there. The rotates by 12, 8 and 7 are `XAR` in both forms.
- **Measured:** Neoverse V2 (8 cores), GB/s, median of 7 interleaved runs, two interleaved states:

| Shape | NEON | SVE2, `EOR`+`REV32` for 16 | SVE2, `XAR` for 16 |
|---|---|---|---|
| hash 716,800 B, 1 thread | 2.09 | 2.68 | 2.43 |
| hash 64 MiB, 1 thread | 2.09 | 2.66 | 2.38 |
| 716,800 B buffers, 8 threads | 13.7 | 18.1 | 18.7 |
| `update_rayon` 256 MiB, 8 threads | 11.7 | 15.6 | 15.6 |

- **Why it lost:** 9 to 10% slower on one thread for 3% at eight. The `EOR` and `REV32` pair is already short, and an `asm!` block is opaque to the compiler's scheduling.
- **Try again if:** Rust gains SVE intrinsics the compiler can schedule, or a core issues `XAR` faster than `REV32`.

### Interleaved-state BLAKE3 kernels for x86-64

- **Tried:** the AArch64 kernel's shape on x86-64, as Rust intrinsics: one, two, three or four interleaved states per call of eight-lane AVX2 or sixteen-lane AVX-512 vectors (8 to 64 chunks a pass), with unrolled rounds, against the `blake3` crate's assembly.
- **Measured:** GB/s, median of 7 interleaved runs. Zen 4 (8 cores) and Sapphire Rapids (4 cores, 8 threads). Whole chunks hashed by `hash` or `subtree`; "8 threads" hashes separate 716,800-byte buffers side by side, and `update_rayon` is each crate's own.

Zen 4:

| Shape | `blake3` | AVX-512, 1 state | AVX-512, 2 states | AVX2, 2 states |
|---|---|---|---|---|
| hash 716,800 B, 1 thread | 6.59 | 6.10 | 6.06 | 3.87 |
| hash 1 MiB, 1 thread | 6.57 | 6.22 | 6.19 | 3.91 |
| hash 64 MiB, 1 thread | 5.30 | 3.62 | 4.23 | 3.20 |
| subtree 16 MiB, 1 thread | 6.43 | 5.75 | 5.75 | 3.75 |
| 716,800 B buffers, 8 threads | 49.5 | 44.3 | 44.5 | 29.7 |
| `update_rayon` 256 MiB, 8 threads | 36.6 | 21.9 | 24.6 | 19.9 |

Sapphire Rapids:

| Shape | `blake3` | AVX-512, 1 state | AVX-512, 2 states | AVX2, 2 states |
|---|---|---|---|---|
| hash 716,800 B, 1 thread | 7.11 | 6.28 | 6.64 | 3.50 |
| hash 1 MiB, 1 thread | 7.20 | 6.54 | 6.97 | 3.54 |
| hash 64 MiB, 1 thread | 6.07 | 5.09 | 5.14 | 3.02 |
| subtree 16 MiB, 1 thread | 6.60 | 5.90 | 6.12 | 3.33 |
| 716,800 B buffers, 8 threads | 25.6 | 23.3 | 23.7 | 13.4 |
| `update_rayon` 256 MiB, 8 threads | 24.2 | 17.7 | 17.8 | 10.5 |

Against the `blake3` crate built without AVX-512 (its AVX2 assembly), hash 716,800 B on one thread: Zen 4 4.46 against 3.84, 3.86 and 3.58 for one, two and three AVX2 states; Sapphire Rapids 3.89 against 3.30, 3.48 and 3.22. Three and four AVX-512 states were slower than two on both cores (Zen 4: 5.82 and 5.49).

- **Why it lost:** an x86 vector already holds eight or sixteen chunks, so a second state gains at most 6% (Sapphire Rapids) and nothing on Zen 4 at 716,800 B, where a second four-lane state gains 40 to 60% on Neoverse V2 and Apple cores. The `blake3` crate's assembly stays ahead of the best width on every row, by 3 to 25% on one thread and more under `update_rayon`.
- **Try again if:** a core gains vector units that a single sixteen-lane chain cannot fill, measured as one AVX-512 state falling behind two by more than upstream's lead.

### Asking Apple's allocator to give back verification's buffers before a repair

- **Tried:** a `malloc_zone_pressure_relief` call on Apple targets beside the `malloc_trim` call that glibc builds make before the repair workspace is allocated.
- **Measured:** Apple M5 Max, 200 files of 100 MiB, 716,800-byte slices, 299 slices lost, 512 MiB repair budget. Peak resident memory in MiB, two runs each:

| Set | Without the call | With the call |
|---|---|---|
| BLAKE3 | 616, 621 | 614, 613 |
| MD5 | 700, 709 | 703, 712 |

- **Why it lost:** the freed slice-sized staging buffers sit in the allocator's small regions, and the call leaves those pages resident. The workspace itself was 511 MiB in both builds; the rest of the peak is what verification staged.
- **Shipped instead:** nothing on Apple targets. glibc builds keep `malloc_trim`.
- **Try again if:** verification stages its slices in one mapping it can unmap, which needs no allocator call at all.

### Column repair accumulation tasks split by columns, or whole windows always

- **Tried:** two task shapes for the batched column repair accumulation, against the shipped one (whole column windows when every window holds the same number of rows and there are at least as many windows as threads, otherwise rows split to four tasks per thread). One split each 32 KiB window into power-of-two column pieces of at least 4 KiB before splitting rows; the other always ran whole windows.
- **Measured:** Apple M5 Max, 18 threads, 716,800-byte slices, warm cache. Column pieces: 1,999 slices damaged at the same 32 KiB of a 16 GiB file took 14.85 s of CPU against 14.25 s for the shipped shape. Whole windows always: 224 damaged slices with a missing file in an 11 GiB set took 5.2 to 6.0 s of wall time against 4.2 to 4.8 s.
- **Why it lost:** column pieces make more kernel calls over the same bytes. Whole windows of unequal size leave threads idle at the end of each batch.
- **Shipped instead:** the shape above.
- **Try again if:** the accumulation kernel takes several rows per call, so a column piece costs one call for all its rows.

### Larger or smaller column repair solve tiles

- **Tried:** solve tiles of 2, 8 and 16 KiB of columns against the shipped 4 KiB.
- **Measured:** Apple M5 Max, 18 threads, 11 GiB set of 716,800-byte slices, 512 MiB limit, three interleaved rounds. Mean wall and CPU seconds:

| Damage | 2 KiB | 4 KiB | 8 KiB | 16 KiB |
|---|---|---|---|---|
| 1,297 slices, one window | 1.38, 6.63 | 1.32, 5.76 | 1.30, 5.48 | 1.29, 5.26 |
| 224 slices, missing file | 4.99, 56.0 | 4.93, 54.9 | 5.27, 57.3 | 5.72, 58.0 |
| 300 slices, spread | 1.25, 5.41 | 1.26, 5.28 | 1.23, 5.14 | 1.20, 5.34 |

- **Why it lost:** larger tiles help a solve over many rows and cost the missing-file case, so no single tile wins every row. The runs went in a fixed order, so the later tiles may carry some drift.
- **Shipped instead:** 4 KiB.
- **Try again if:** the tile is chosen from the class's row count.

## PAR3 creation reads

### The hashing thread as one of the creation hash pass's positioned readers

- **Tried:** under `Positioned` and `Prefetch`, the thread that drives the creation hash pass took reads from the same queue as the pool readers, one fewer pool reader was started, and the thread joined the reads before its CRCs, as it reads alone under `Sequential`. Same reads, offsets and sizes; byte-identical output.
- **Measured:** Apple M5 Max, `engine_perf create`, one page-cached 8 GiB file, 716,800-byte blocks, 600 FFT recovery blocks, 18 workers, five interleaved rounds under a load average of 9 to 12. Hash pass seconds, sequential / positioned / prefetch: 0.81 to 0.94 / 0.85 to 1.04 / 0.85 to 0.96, the same 4 to 5% gap to sequential as with pool readers only.
- **Why it lost:** no measurable change. On page-cached input the hash pass is bound by hashing, not by reading, so where the reads run does not move the wall time.
- **Shipped instead:** pool workers issue every positioned read.
- **Try again if:** a storage medium is measured where the hash pass waits on reads.

## Streaming verification on a caller's pool

### A minimum share per worker for a split fed piece

- **Tried:** when `StreamingVerifier::feed` and `Blake3FileCheck::update` hash on the caller's pool, split a piece only into shares of at least 512 KiB or 1 MiB each (BLAKE3 subtrees capped at the share, block lists chunked to it), in place of the existing even split of a piece of 1 MiB or more across every pool thread.
- **Measured:** Apple M5 Max (5 interleaved rounds, load average 8 to 14) and i5-1240P (3 rounds, whole machine and four P-cores pinned, load average 1.3 to 2.7). A 1 GiB file fed in pieces of 256 KiB to 16 MiB, pool widths 2 to all threads, 256 KiB PAR3 blocks. Through the PAR3 verifier at 1 MiB pieces on all threads, median wall / CPU (user + sys) against one thread: even split 4.35x / 2.63x and 512 KiB share 2.54x / 2.81x on the M5 Max; 2.81x / 3.47x and 1.70x / 3.61x on the i5-1240P.
- **Why it lost:** the extra CPU of a split comes from the pool's idle workers waking on each fork, so it follows the pool's width, not the number of tasks. Capping the share removed tasks but not wake-ups: wall rose and CPU stayed where it was or grew.
- **Shipped instead:** a floor per pool thread. A piece is split across the pool only when it holds at least 1 MiB per pool thread; between 1 MiB and that, the whole-file hash runs beside the piece's whole blocks as two tasks.
- **Try again if:** the pool stops waking every idle worker on a fork, so that the cost of a split follows its task count.

## RAR stored extraction

### Filling the whole buffer before writing stored data

- **Tried:** the copy of a stored member through a volume provider read until its 1 MiB buffer was full, across volume boundaries, and only then wrote.
- **Measured:** topping up a buffer that a volume boundary cut short cost about 10% more processor time on x86-64, over a 256 MiB stored set of five volumes.
- **Why it lost:** it also holds back bytes that a volume still being written already has, so a caller streaming from it receives them later.
- **Shipped instead:** bytes are written as soon as they are read. Only the size of the next read changes: it ends where the current 1 MiB span does, so the copy returns to whole spans after a short read.
- **Try again if:** the copy knows that every volume is complete, and the cost of topping up is gone.

### Returning to whole spans while a thread hashes

- **Tried:** the same shortened read after a volume boundary when the member's hash is taken on another thread, which holds more than one buffer at a time.
- **Measured:** Apple M5 Max, a 168 MB encrypted stored member in eleven 15 MB volumes, CRC32 on a hashing thread.

| Archive | Instructions | Peak heap |
|---|---|---|
| RAR5 | 601.3M → 604.4M | 5.27 → 6.31 MB |
| RAR4 | 497.1M → 500.2M | 5.27 → 6.32 MB |

With BLAKE2sp the instructions rose by 0.1%.

- **Why it lost:** the shortened read is one more buffer for the hashing thread at every boundary, and nothing is gained from whole spans there.
- **Shipped instead:** the shortened read applies only when the member is hashed on the thread that copies it.
- **Try again if:** the hashing thread takes a buffer without allocating one.

### No off-thread work at all for members with only a CRC32

- **Tried:** on paper, as the simpler way to take a lone CRC32 on the calling thread: turn off the whole off-thread path for such members. It was not built.
- **Measured:** nothing; rejected by design.
- **Why it lost:** the same switch controls the overlap of reading and writing for stored members, which would go with it.
- **Shipped instead:** only the hashing thread is skipped. Stored reads keep their read-ahead.
- **Try again if:** read-ahead and hashing have separate switches.

## RAR decryption

### Aligning the AES-CBC decryptor to keep its round keys inside one page

- **Tried:** `#[repr(align(512))]` on the structs that hold the AWS-LC CBC keys, so that the round keys could not span two pages.
- **Measured:** Apple M5 Max, an 86 MB RAR5 archive with encrypted headers, one decode thread, 25 interleaved rounds over five builds with different heap layouts. The decode takes about 777M cycles, or about 889M when a page boundary falls inside the decrypt key schedule, at 1,679M instructions either way. With the alignment, two of the five builds still had medians of 825M and 889M.
- **Why it lost:** `aws-lc-rs` 1.20 keeps the key schedules in a heap allocation of its own, so the alignment of the struct around it does not move them. The CBC loop loads round keys again for every three blocks, and a load that spans two pages is slow each time. The alignment of the data being decrypted makes no difference.
- **Shipped instead:** nothing.
- **Try again if:** `aws-lc-rs` aligns its key schedules. With 512-byte alignment there, the median was 777M to 778M cycles in each of four builds.
