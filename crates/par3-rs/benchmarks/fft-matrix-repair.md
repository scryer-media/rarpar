# PAR3 FFT-set repair spike

The fixture is one 1 GiB file split into 1,024 blocks of 1 MiB, with 103 recovery blocks. Separate FFT and Cauchy sets protect identical bytes on each host. Each trial starts a fresh `engine_perf repair` process with a 16-worker ceiling and a 512 MiB engine budget. The hosts are an Intel Core i5-1240P running Linux and an Apple M5 Max running macOS.

The Go driver copies the intact file, flips a byte 777 bytes into each selected block, and rotates decoder order. Scattered loss starts at block 29 and advances by 379 modulo 1,024. Clustered loss starts at block 311 and advances by one. Wall time covers the process from launch to exit, including carrier ingestion, source assessment, reconstruction and the engine’s output checks. Copying the fixture and the driver’s independent SHA-256 check happen outside the timer. CPU is user plus system process time. RSS is the child process’s high-water mark. The median file reports the median of those per-run peaks. Host load and cache state were uncontrolled.

[The side-by-side comparison](fft-matrix-repair-comparison.csv) gives wall time, CPU, RSS and paired win counts for the retained decoder. Each comparator uses the same series as its hybrid row. The [raw trials](fft-matrix-repair-tuning.csv) and [per-experiment medians](fft-matrix-repair-medians.csv) also cover the alternatives tested during tuning.

| Experiment | Change under test |
|---|---|
| `baseline` | Initial coefficient-based matrix decoder, repeated around the original ten-loss cutoff |
| `tile` | Cache-sized destination tiles, retained multiplication maps and wider groups of narrow input stripes |
| `four` | Four-source accumulation using GFNI on supported x86 CPUs |
| `sched` | Worker count based on cohort loss and elimination of scatter work when surviving extents are already present |
| `band` | Stage adjacent stripes of a source together while issuing separate reads |
| `coalesced` | Read adjacent stripes together, split packed extents when coverage scratch is narrower, and try the automatic route through 24 losses per cohort |
| `confirm` | Independent paired repetitions of the coalesced decoder and Cauchy |
| `smallbank` | Limit each input bank to approximately 4 MiB on wide stripes |
| `neon` | Fold two ARM NEON inputs per destination load and store |
| `span` | Extend contiguous reads for very light damage while bounding destination memory |
| `selected` | Combine the longer reads and native kernels, retaining wider GFNI input batches as the number of recovered rows grows |
| `retained` | Recheck the shorter GFNI read groups for multiple losses at 64 KiB against the longer-span control, Cauchy and the full transform |

`fft` forces the full transform on FFT sets. `matrix` forces the coefficient-based decoder on FFT sets within the spike limit. `hybrid` uses the automatic per-cohort choice on FFT sets. `cauchy` uses a separately created Cauchy set. The `old` control is the baseline matrix decoder in `four`, the preceding scheduler in `band`, and the coalesced decoder in `smallbank`. In `neon` it is the smaller-bank decoder. In `span` it is the previous native kernel with shorter reads.

## Repeating a sweep

Place the intact 1 GiB file at `$fixture/good/data.bin` and its matched recovery sets in `$fixture/fft` and `$fixture/cauchy`. Run the Go driver from the workspace root. Set `PAR3_BENCH_STRIPE_BYTES=1048576` for the wide-stripe run and `COMPARE_LAYOUT=clustered` for consecutive lost blocks.

The default comparison runs the shipping hybrid against Cauchy. For a three-way comparison, set `COMPARE_MODES=hybrid,fft,cauchy` and `COMPARE_FFT` to a full-transform build of `engine_perf` that accepts the same stripe setting. The full-transform control used in this sweep is the default at commit `9b9fd4e10435`.

```sh
cargo build --locked --release -p par3-rs --example engine_perf
PAR3_BENCH_STRIPE_BYTES=65536 go run crates/par3-rs/benchmarks/fft-matrix-sweep.go \
  ./target/release/examples/engine_perf "$fixture" 5 1 4 8 10 12 16 24 103
```
