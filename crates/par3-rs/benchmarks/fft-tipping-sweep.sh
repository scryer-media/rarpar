#!/usr/bin/env bash
# FFT repair tipping-point sweep for engine_perf.
#
# Usage: fft-tipping-sweep.sh ENGINE_PERF WORK CSV GROUP...
#
# GROUP is cutoff, block, cohort, multi, spill, cap or isa (see below). Each
# shape is generated once under WORK (random bytes), protected by an FFT set
# that engine_perf creates, damaged once per loss count by flipping one byte
# 777 bytes into each selected block (scattered: start 29, step 379 modulo
# the block count), and repaired RUNS times per cell, one fresh process each,
# with the decoder order rotating between runs. The first run of each cell is
# compared byte for byte with the intact file; copying, damage and the
# comparison are outside the timer. Rows are appended to CSV.
#
# Environment: RUNS (3), WORKERS (16), MEMORY_MIB (512), HOST (label),
# ENGINE_UNCAPPED (an engine_perf built without the light-loss worker cap,
# for the cap group).
set -euo pipefail

bin=$1 work=$2 csv=$3
shift 3
runs=${RUNS:-3}
workers=${WORKERS:-16}
memory=${MEMORY_MIB:-512}
host=${HOST:-$(uname -m)}
mkdir -p "$work"

if [ "$(uname)" = Darwin ]; then
    clone() { cp -c "$1" "$2"; }
else
    clone() { cp --reflink=auto "$1" "$2"; }
fi

[ -s "$csv" ] || echo "host,group,shape,inputs,block,recovery,interleave,stripe,losses,decoder,workers,env,run,ok,wall,user,sys,rss_kib,fs_in,fs_out,repair_read_calls,file_read_calls,file_write_calls,transforms" >"$csv"

# shape NAME INPUTS BLOCK RECOVERY INTERLEAVE: data and carriers in WORK/NAME.
shape() {
    local dir=$work/$1
    if [ ! -f "$dir/ready" ]; then
        rm -rf "$dir"
        mkdir -p "$dir/good" "$dir/carriers" "$dir/scratch"
        head -c $(($2 * $3)) /dev/urandom >"$dir/good/data.bin"
        "$bin" create "$dir/good" "$dir/carriers" "$dir/scratch" "$workers" 2048 fft "$3" "$4" "$5" >"$dir/create.json"
        rm -rf "$dir/scratch"
        touch "$dir/ready"
    fi
}

# damage NAME INPUTS BLOCK LOSSES: WORK/NAME/damaged holds LOSSES flipped blocks.
damage() {
    local dir=$work/$1 file k at byte
    rm -rf "$dir/damaged"
    mkdir -p "$dir/damaged"
    file=$dir/damaged/data.bin
    clone "$dir/good/data.bin" "$file"
    for ((k = 0; k < $4; k++)); do
        at=$((((29 + 379 * k) % $2) * $3 + 777 % $3))
        byte=$(od -An -tu1 -j "$at" -N1 "$file" | tr -d ' ')
        printf "\\$(printf %03o $((byte ^ 1)))" | dd of="$file" bs=1 seek="$at" conv=notrunc status=none
    done
}

json() { sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" "$1" | head -n1; }

# measure GROUP NAME INPUTS BLOCK RECOVERY INTERLEAVE LOSSES DECODER WORKERS RUN ENV ENGINE
measure() {
    local dir=$work/$2 out=$work/$2/out log=$work/$2/run.json t=$work/$2/time.txt
    local env_text=${11} engine=${12} ok=1 wall user sys rss fin fout
    rm -rf "$out"
    mkdir -p "$out"
    # shellcheck disable=SC2086
    if [ "$(uname)" = Darwin ]; then
        env $env_text PAR3_BENCH_FFT_DECODER="${8/uncapped/auto}" /usr/bin/time -l "$engine" repair "$dir/damaged" "$dir/carriers" "$out" "$9" "$memory" >"$log" 2>"$t" || ok=0
        read -r wall _ user _ sys _ < <(grep ' real ' "$t")
        rss=$(($(awk '/maximum resident set size/ {print $1}' "$t") / 1024))
        fin=$(awk '/block input operations/ {print $1}' "$t")
        fout=$(awk '/block output operations/ {print $1}' "$t")
    else
        env $env_text PAR3_BENCH_FFT_DECODER="${8/uncapped/auto}" /usr/bin/time -f "%e %U %S %M %I %O" -o "$t" "$engine" repair "$dir/damaged" "$dir/carriers" "$out" "$9" "$memory" >"$log" 2>"$log.err" || ok=0
        read -r wall user sys rss fin fout < <(tail -n1 "$t")
    fi
    if [ "$ok" = 1 ] && [ "${10}" = 1 ] && ! cmp -s "$out/data.bin" "$dir/good/data.bin"; then
        echo "$2 $7 $8: repaired bytes differ" >&2
        exit 1
    fi
    local repair_reads
    repair_reads=$(grep '"stage":"repair"' "$log" | sed -n 's/.*"source_read_calls":\([0-9]*\).*/\1/p' || true)
    echo "$host,$1,$2,$3,$4,$5,$6,${PAR3_BENCH_STRIPE_BYTES:-65536},$7,$8,$9,${env_text// /+},${10},$ok,$wall,$user,$sys,$rss,$fin,$fout,${repair_reads:-},$(json "$log" file_read_calls),$(json "$log" file_write_calls),$(json "$log" fft_transform_calls)" >>"$csv"
}

# sweep GROUP NAME INPUTS BLOCK RECOVERY INTERLEAVE "LOSSES" "DECODERS" [ENV]
sweep() {
    local losses decoders d i
    shape "$2" "$3" "$4" "$5" "$6"
    read -r -a decoders <<<"$8"
    for losses in $7; do
        damage "$2" "$3" "$4" "$losses"
        for ((run = 1; run <= runs; run++)); do
            for ((i = 0; i < ${#decoders[@]}; i++)); do
                d=${decoders[$(((i + run) % ${#decoders[@]}))]}
                measure "$1" "$2" "$3" "$4" "$5" "$6" "$losses" "$d" "$workers" "$run" "${9:-}" "$bin"
            done
        done
    done
    # Keep only the intact data and carriers between groups.
    rm -rf "$work/$2/damaged" "$work/$2/out"
}

# Workers sweep on the uncapped engine, with the shipping engine at WORKERS.
cap_sweep() {
    local losses w
    shape "$1" "$2" "$3" "$4" 0
    for losses in $5; do
        damage "$1" "$2" "$3" "$losses"
        for ((run = 1; run <= runs; run++)); do
            measure cap "$1" "$2" "$3" "$4" 0 "$losses" auto "$workers" "$run" "" "$bin"
            for w in 2 3 4 6 8 12 16; do
                measure cap "$1" "$2" "$3" "$4" 0 "$losses" uncapped "$w" "$run" "" "$ENGINE_UNCAPPED"
            done
        done
    done
    rm -rf "$work/$1/damaged" "$work/$1/out"
}

fine="8 10 12 14 16 18 20 22 24 26 28 30 32 34 36 38 40 42 44 46 48 64 96 128"
coarse="8 12 16 20 24 28 32 40 48 64"
for group in "$@"; do
    case $group in
    cutoff) sweep cutoff c1024 1024 1048576 128 0 "$fine" "matrix full" ;;
    block)
        sweep block b4k 1024 4096 128 0 "$coarse" "matrix full"
        sweep block b64k 1024 65536 128 0 "$coarse" "matrix full"
        sweep block b4m 1024 4194304 128 0 "$coarse" "matrix full"
        ;;
    cohort)
        sweep cohort n64 64 1048576 128 0 "$coarse" "matrix full"
        sweep cohort g8n192 192 1048576 64 0 "$coarse" "matrix full"
        sweep cohort n256 256 1048576 128 0 "$coarse" "matrix full"
        sweep cohort n8192 8192 65536 128 0 "$coarse" "matrix full"
        sweep cohort n50000 50000 16384 128 0 "$coarse" "matrix full"
        ;;
    # Two interleaved cohorts; the scattered damage alternates between them,
    # so each cohort loses half the listed count.
    multi) sweep multi i2 2048 524288 256 1 "16 32 40 48 56 64 96" "matrix full" ;;
    # Wide stripes over GF16: map retention past 8 MiB decides the rule.
    spill)
        for inputs in 1024 2016 3072 4096; do
            PAR3_BENCH_STRIPE_BYTES=1048576 sweep spill "w$inputs" "$inputs" 1048576 32 0 "8 12 16 20 24" "matrix full auto"
            rm -rf "$work/w$inputs"
        done
        ;;
    cap)
        cap_sweep c1024 1024 1048576 128 "4 8 16 24"
        cap_sweep n8192 8192 65536 128 "4 8 16 24"
        ;;
    # x86 kernel tiers through the existing reedsolomon-rs switches.
    isa)
        sweep isa c1024 1024 1048576 128 0 "8 16 24 32 48" "matrix full" "RARPAR_LINEAR_GFNI=0"
        sweep isa c1024 1024 1048576 128 0 "8 16 24 32 48" "matrix full" "RARPAR_LINEAR_GFNI=0 RARPAR_LINEAR_AVX512=0"
        ;;
    *)
        echo "unknown group $group" >&2
        exit 2
        ;;
    esac
done
