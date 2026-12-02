# PAR3 FFT repair measurements

One 1 GiB source file was protected by 103 recovery blocks. Its 1,024 input blocks of 1 MiB formed one GF(2¹⁶) FFT cohort with capacity 128. A separate Cauchy set protected the same bytes on each host. Each trial ran a fresh `engine_perf repair` process with a 16-worker ceiling and a 512 MiB engine budget.

The driver copied the source file and flipped a byte 777 bytes into each selected block. Scattered damage started at block 29 and advanced by 379 modulo 1,024. Clustered damage started at block 311 and advanced by one. Decoder order rotated between trials. Wall time includes process startup, carrier ingestion, assessment, reconstruction and output checks. Fixture copying and an independent SHA-256 comparison were outside the timer. CPU is user plus system time. RSS is the median of per-process peaks. The driver used the existing page cache.

At 24 scattered losses the matrix and full transform had the following medians:

| CPU | Stripe | Matrix wall / CPU (s) | Full FFT wall / CPU (s) |
| --- | ---: | ---: | ---: |
| Intel Core i5-1240P | 64 KiB | 0.763 / 3.85 | 1.156 / 4.47 |
| Intel Core i5-1240P | 1 MiB | 0.878 / 5.63 | 1.256 / 7.80 |
| Apple M5 Max | 64 KiB | 0.570 / 2.75 | 0.654 / 3.01 |
| Apple M5 Max | 1 MiB | 0.569 / 2.72 | 0.605 / 2.15 |

The matrix finished sooner on both hosts at both stripe settings. On the M5 Max at 1 MiB it used 27% more CPU time. At 103 losses the hybrid ran the full FFT and beat Cauchy on wall time and CPU on both hosts at both stripes.

The [side-by-side results](fft-matrix-repair-comparison.csv) include every measured loss count, Cauchy timings, peak RSS and paired wall-time wins. The [raw trials](fft-matrix-repair-tuning.csv) and [per-experiment medians](fft-matrix-repair-medians.csv) include the [tuning experiments](../../../docs/failed-experiments.md#par3-fft-repair-input-banks).

## Wide stripes and map retention

On a Xeon Platinum 8559C with GFNI enabled, a reference-created GF16 set had
2,016 inputs, 32 recovery blocks and 1 MiB blocks. At 24 scattered losses the
direct matrix needed 8.12 MiB of maps, just over its 8 MiB retention limit.
Each row is the median of five verified engine repairs per decoder with a
16-worker ceiling and a 512 MiB budget. CPU is user plus system time.

| Stripe | Decoder | Wall (s) | CPU (s) | Peak RSS (MiB) |
| --- | --- | ---: | ---: | ---: |
| 64 KiB | Direct matrix | 3.417 | 6.836 | 20.7 |
| 64 KiB | Full FFT | 3.646 | 4.196 | 12.7 |
| 1 MiB | Direct matrix | 3.463 | 6.839 | 62.9 |
| 1 MiB | Full FFT | 3.496 | 3.428 | 103.0 |

Forcing map retention on the same wide-stripe matrix repair reduced CPU to
5.937 s and raised peak RSS to 71.1 MiB. At 1,944 inputs the same 24 losses
needed 7.83 MiB and the maps fit under the standard limit. The crossover
depends on the field map representation, the cohort and the stripe width.

## Repeating a sweep

Place the intact 1 GiB file at `$fixture/good/data.bin` and its matched recovery sets in `$fixture/fft` and `$fixture/cauchy`. Run the Go driver from the workspace root. Set `PAR3_BENCH_STRIPE_BYTES=1048576` for the wide-stripe run and `COMPARE_LAYOUT=clustered` for consecutive lost blocks.

The default comparison runs the shipping hybrid against Cauchy. For a three-way comparison, set `COMPARE_MODES=hybrid,fft,cauchy` and `COMPARE_FFT` to a full-transform build of `engine_perf` that accepts the same stripe setting. The full-transform control used in this sweep is the default at commit `9b9fd4e10435`.

```sh
cargo build --locked --release -p par3-rs --example engine_perf
PAR3_BENCH_STRIPE_BYTES=65536 go run crates/par3-rs/benchmarks/fft-matrix-sweep.go \
  ./target/release/examples/engine_perf "$fixture" 5 1 4 8 10 12 16 24 103
```
