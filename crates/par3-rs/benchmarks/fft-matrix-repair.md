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

## Tipping points

These sweeps checked the three rules that choose the matrix and its worker
count. The rules are the 24-loss cutoff, the map-spill test in the wide-stripe
rule, and the light-loss worker cap of `max(3, 2 + losses / 2)`.

Five CPUs were tested:

- Apple M5 Max.
- Sapphire Rapids with GFNI and AVX-512.
- Zen 2 with AVX2, without GFNI or AVX-512.
- Graviton4 (Neoverse V2).
- Graviton3 (Neoverse V1).

The cloud hosts had 16 vCPUs each. On the two x86 hosts these were 8 cores
with two threads each. Graviton3 ran only the cutoff, spill and cap groups.
The M5 Max had other work running during its sweep, with a load average of
8 to 14.

Each cell ran three fresh `engine_perf repair` processes with
`PAR3_BENCH_FFT_DECODER` set to `matrix`, `full` or `auto`. Unless a row says
otherwise, each repair used a 16-worker ceiling, a 512 MiB budget and a 64 KiB
stripe. The first run of each cell was compared byte for byte with the intact
file. All 4,728 runs restored it.

The [raw runs](fft-tipping-sweep.csv) record wall time, user and system CPU,
peak RSS, file-system block I/O, read and write calls and transform calls for
each run. The [per-cell medians](fft-tipping-medians.csv) add the spread
between the fastest and slowest run.

Each table cell gives the loss count from which the full FFT is at least as
fast for every larger measured count, as wall time / CPU time. A dash means
the matrix stayed faster through the largest count measured. That count was
128 for the control shape and 64 for the other shapes.

### Control shape

The control shape had 1,024 inputs of 1 MiB, capacity 128, GF16 and one
cohort.

| CPU | Wall | CPU time |
| --- | ---: | ---: |
| Apple M5 Max | 40 | 30 |
| Sapphire Rapids | 96 | 20 |
| Zen 2 | 64 | 26 |
| Graviton4 | 28 | 16 |
| Graviton3 | 18 | 16 |

On Graviton3 the two decoders were within 2% of each other in wall time from
16 to 26 losses. On the M5 Max the wall-time difference stayed inside the run
spread from 18 to 48 losses.

Sapphire Rapids also ran the control shape with each lower x86 kernel tier
selected through the existing switches:

- `RARPAR_LINEAR_GFNI=0` selects the byte-shuffle form.
- Adding `RARPAR_LINEAR_AVX512=0` also limits the kernels to 256 bits.

Both tiers moved the CPU-time crossover from 20 to 24. The matrix stayed
faster in wall time through 48 losses on every tier. At 24 losses the matrix
took 1.10 s with GFNI, 1.11 s with the shuffle form and 1.13 s with 256-bit
kernels.

### Cohort size

The cohort sweep varied the input count. Shapes named GF8 used that field;
the rest used GF16.

| Inputs, block | M5 Max | Sapphire Rapids | Zen 2 | Graviton4 |
| --- | ---: | ---: | ---: | ---: |
| 64 GF8, 1 MiB | – / – | – / 64 | – / – | – / 48 |
| 192 GF8, 1 MiB | – / 64 | – / 24 | – / – | 64 / 28 |
| 256, 1 MiB | – / 48 | – / 24 | – / 40 | 40 / 20 |
| 1,024, 1 MiB | 40 / 30 | 96 / 20 | 64 / 26 | 28 / 16 |
| 8,192, 64 KiB | 8 / 12 | 48 / 12 | 20 / 16 | 8 / 12 |
| 50,000, 16 KiB | 12 / 16 | 16 / 12 | 16 / 16 | 8 / 12 |

The 192-input set had capacity 64. Each of the other sets had capacity 128.

At 8,192 inputs even 8 losses need more than 8 MiB of maps, so the matrix
recomputes them for every stripe. At 50,000 inputs every loss count spills.
In both cohorts the full FFT used less CPU from 12 to 16 losses on every host.

### Block size

All three block-size sets had 1,024 inputs. The 1 MiB row is the control
shape.

| Block | M5 Max | Sapphire Rapids | Zen 2 | Graviton4 |
| --- | ---: | ---: | ---: | ---: |
| 64 KiB | 20 / 20 | 28 / 16 | 28 / 20 | 20 / 16 |
| 1 MiB | 40 / 30 | 96 / 20 | 64 / 26 | 28 / 16 |
| 4 MiB | 64 / 32 | – / 20 | – / 28 | 32 / 16 |

A 4 KiB block set was also swept. Its whole repair finished within the 10 ms
resolution of the timers, so it did not settle a crossover.

### Two cohorts

This set had 2,048 inputs of 512 KiB in two interleaved cohorts, with capacity
256. The damage alternated between the two cohorts, so each cohort lost half
of the listed count. The counts in this table are totals for both cohorts.

| CPU | Wall | CPU time |
| --- | ---: | ---: |
| Apple M5 Max | 96 | 64 |
| Sapphire Rapids | – | 40 |
| Zen 2 | – | 56 |
| Graviton4 | 64 | 32 |

### Wide stripes

These GF16 sets had 1 MiB blocks, capacity 32 and a 1 MiB stripe, with 8 to
24 losses. The spill test sends a repair to the full FFT when its maps would
exceed 8 MiB. That happened from 24 losses at 2,016 inputs, from 16 at 3,072
inputs and from 12 at 4,096 inputs.

The two Gravitons ran the full FFT 0% to 14% faster in wall time at every
measured point, including 1,024 inputs, where the maps fit.

On Sapphire Rapids the matrix was faster in wall time at every point by 0% to
10%. On Zen 2 it was faster below 20 losses. At 1,024 inputs the matrix was
faster on Zen 2 in wall time at every loss count.

In CPU time the full FFT won on every host. It won from 8 losses on the
Gravitons, from 8 to 12 on the M5 Max, from 12 to 16 on Sapphire Rapids and
from 20 on Zen 2.

### Worker cap

These runs used the control shape at 24 losses, where the cap allows 14
workers. Each cell shows wall time / CPU time in seconds. The 6-worker and
8-worker columns come from a build without the cap.

| CPU | Cap | 6 workers | 8 workers |
| --- | ---: | ---: | ---: |
| Apple M5 Max | 0.64 / 2.9 | 0.63 / 2.4 | 0.59 / 2.4 |
| Sapphire Rapids | 1.09 / 3.4 | 1.11 / 2.5 | 1.14 / 2.7 |
| Zen 2 | 1.30 / 5.3 | 1.33 / 3.7 | 1.29 / 4.0 |
| Graviton4 | 1.06 / 4.9 | 1.23 / 4.3 | 1.15 / 4.5 |
| Graviton3 | 1.25 / 5.8 | 1.49 / 5.3 | 1.38 / 5.4 |

The capped wall time was within 4% of the best uncapped wall time from 2 to
16 workers on every host except the M5 Max, where it was 8% slower under
load. On the two x86 hosts, 6 to 8 workers came within 5% of the capped wall
time with 21% to 30% less CPU time. On the two Gravitons, 8 workers were 8% to
10% slower than the cap. At 8,192 inputs, and at 4, 8 and 16 losses, the
capped wall time stayed within 0.1 s of the best uncapped count on every host.

### Shipping rules

These sweeps changed one rule:

- **Spill test.** A light cohort whose maps exceed 8 MiB now takes full FFT
  from 16 losses at any stripe width, if full FFT fits the budget. Before,
  only GF16 stripes wider than 64 KiB did. In the 8,192-input and
  50,000-input cohorts, whose maps spill, full FFT used less CPU time from 12
  to 16 losses on every host. It was also as fast or faster in wall time from
  8 to 20 losses on every host except Sapphire Rapids at 8,192 inputs. Below
  16 losses the rule is unchanged.

The other two rules did not change, because the hosts disagreed:

- **Cutoff.** At the control shape the CPU-time crossover ran from 16 to 30
  losses, and the wall-time crossover from 18 to 96. The crossover also moved
  with cohort size and block size.
- **Worker cap.** A lower cap saved CPU only on hosts with two threads per
  core. An explicit worker count already sets that.

## Repeating a sweep

Place the intact 1 GiB file at `$fixture/good/data.bin` and its matched recovery sets in `$fixture/fft` and `$fixture/cauchy`. Run the Go driver from the workspace root. Set `PAR3_BENCH_STRIPE_BYTES=1048576` for the wide-stripe run and `COMPARE_LAYOUT=clustered` for consecutive lost blocks.

The default comparison runs the shipping hybrid against Cauchy. For a three-way comparison, set `COMPARE_MODES=hybrid,fft,cauchy` and `COMPARE_FFT` to a full-transform build of `engine_perf` that accepts the same stripe setting. The full-transform control used in this sweep is the default at commit `9b9fd4e10435`.

```sh
cargo build --locked --release -p par3-rs --example engine_perf
PAR3_BENCH_STRIPE_BYTES=65536 go run crates/par3-rs/benchmarks/fft-matrix-sweep.go \
  ./target/release/examples/engine_perf "$fixture" 5 1 4 8 10 12 16 24 103
```

The tipping-point sweep generates its own data. For the cap group, it needs
a second `engine_perf` built with `matrix_worker_cap` returning `usize::MAX`,
passed in `ENGINE_UNCAPPED`. The `isa` group applies only on x86. At its peak the
sweep needs about 20 GiB of scratch space, most of it for the 4 MiB block
shape.

```sh
HOST=label ENGINE_UNCAPPED=./engine_perf_uncapped \
  crates/par3-rs/benchmarks/fft-tipping-sweep.sh ./target/release/examples/engine_perf \
  "$work" sweep.csv cutoff spill cap block cohort multi isa
```
