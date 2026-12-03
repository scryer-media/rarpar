#!/bin/bash
set -euo pipefail

# The clusterfuzzlite builder image's bundled nightly lags the workspace MSRV
# (rust-version 1.97.1 vs the image's 1.91.0-nightly when this last failed),
# and the sanitizer build must stay on a nightly for -Zsanitizer. Install a
# current nightly at build time rather than trusting the image's. The image
# pins RUSTUP_TOOLCHAIN in the environment, which outranks `rustup default`, so
# the selection has to be made through that variable to take effect.
rustup toolchain install nightly --profile minimal
export RUSTUP_TOOLCHAIN=nightly

# Every target ships three things: the binary, the seeds it starts from, and
# the dictionary of format tokens.
#
# The seeds matter more than they look. These formats are almost all structure
# — an eight-byte signature, then typed headers whose lengths have to agree —
# and a mutator starting from nothing spends its whole budget failing the first
# check. Seeded with real archives it starts inside the format and mutates
# toward the parts that are actually hard: length arithmetic, back-references,
# filter programs, recovery-slice exponents.
#
# The seeds are committed under each crate's fuzz/corpus/<target>/, which is
# also where `cargo fuzz run <target>` picks them up locally, so a developer
# reproducing a finding starts from the same place CI does.
build_target() {
  local crate="$1" target="$2" dictionary="$3"

  cd "$SRC/rarpar/crates/$crate"
  # Keep optimized Rust fuzzing with debug assertions and overflow checks.
  # The builder's CFLAGS override cc-rs per-file optimization flags; AWS-LC's
  # jitterentropy source requires -O0. Let native build scripts choose their
  # optimization levels, preserving the supplied sanitizer/coverage flags.
  python3 - "$target" <<'PYTHON'
import os
import re
import sys

for name, flags in list(os.environ.items()):
    if re.fullmatch(r"(?:HOST_|TARGET_)?(?:C|CXX)FLAGS(?:_.*)?", name):
        os.environ[name] = re.sub(
            r"(?<!\S)-O(?:[0-9]+|s|z|g|fast)?(?=\s|$)", "", flags
        )
os.execvp("cargo", ["cargo", "fuzz", "build", "-O", "-a", sys.argv[1]])
PYTHON
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"

  if [ -d "fuzz/corpus/$target" ]; then
    # Zipped flat: ClusterFuzzLite unpacks <target>_seed_corpus.zip into the
    # starting corpus for that target and nothing else.
    (cd "fuzz/corpus/$target" && zip -q -r -j "$OUT/${target}_seed_corpus.zip" .)
    echo "seeded $target with $(ls "fuzz/corpus/$target" | wc -l) input(s)"
  else
    echo "note: $target has no seed corpus; it starts from nothing"
  fi

  if [ -f "fuzz/$dictionary" ]; then
    cp "fuzz/$dictionary" "$OUT/${target}.dict"
  fi
}

build_target unrar-rs rar_headers rar.dict
build_target unrar-rs rar_extract rar.dict
build_target unrar-rs rar_lent_window rar.dict
build_target unrar-rs rar_recovery_restore rar.dict

build_target par2-rs par2_packets par2.dict
build_target par2-rs par2_verify_repair par2.dict

build_target par3-rs par3_packets par3.dict

# No dictionary: the input is a length, a seed and piece sizes, not a format.
build_target blake3-scryer-media blake3_differential ""
