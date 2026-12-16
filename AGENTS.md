# AGENTS Instructions

This repository contains a standalone GPL tool and publishable crates for RAR
and PAR2 workflows.

## Commands

- Always pass `--locked` to Cargo commands after `Cargo.lock` exists.
- For broad test sweeps, use Cargo's `--no-fail-fast`.

## Scope

- Reusable libraries live under `crates/`.
- CLI applications live under `tools/`.
- Keep edits scoped to the package being changed unless the task explicitly
  requires a workspace-wide update.

## Licensing And Release

- PRs must carry prospective version bumps for changed publishable crates and
  CLI behavior, with matching internal dependency requirements, lockfile, and
  changelog entries. Use an existing appropriate unreleased version when one
  already covers the change; never leave new behavior at an already-published
  version. Record the version impact explicitly for documentation/CI-only PRs.
  Preparing these PR changes is authorized; publication, tags, and deployment
  still require a separate explicit operator instruction.
- `reedsolomon-rs`, `par2-rs` and `par3-rs` source are Apache-2.0.
- `rarpar` source is GPL-3.0-or-later.
- The `par2-rs` tests adapted from par2cmdline's GPL-2.0-or-later unit tests
  (`tests/par2cmdline_turbo_*.rs` and `tests/support/par2cmdline_turbo_support.rs`)
  stay GPL-3.0-or-later and are excluded from the published package. Never
  move code from them into `par2-rs/src`.
- `unrar-rs` is Apache-2.0 plus the unRAR restriction; its RAR engine is
  developed from RARLAB's unRAR source code, which remains governed by the
  unRAR license restriction documented in `crates/unrar-rs/LICENSE`. The
  combination has no SPDX expression, so the manifest uses `license-file`.
- `rarpar` carries a GPLv3 section 7 permission to combine with `unrar-rs`
  (`tools/rarpar/LICENSE`); binary distributions link `unrar-rs` and must
  preserve the unRAR restriction notice.
- Never bypass signed commit or signed tag requirements.
- Run the repo release script if one exists; do not hand-roll releases.

## RAR/PAR2 Rules

- `unrar-rs` is read/extract/recovery-only, plus service-record hooks.
- Do not add archive writer, archive builder, compressor, or member writer
  APIs, or any API that creates, rewrites or recompresses a member. The one
  allowed modification is appending or removing a caller-named service
  record with a caller-supplied payload in an existing RAR5 archive
  (`unrar-rs` `container`), copying every member and other header verbatim.
- Standard crypto must use `aws-lc-rs` in the default feature set of every
  crate and in every shipped `rarpar` artifact. No crate depends on
  `aws-lc-sys` directly: its `links` key is versioned, so a direct
  requirement that differs from what a consumer's `aws-lc-rs` links puts a
  second AWS-LC in their graph. The one exception is `par2-rs` MD5, which
  `aws-lc-rs` does not offer: on x86-64 and AArch64 it uses AWS-LC's
  single-stream assembly (`md5_asm.rs`) and the explicitly approved ParPar
  public-domain/CC0 assembly, carried into `asm!`: the paired routines
  (`md5_pair_asm.rs`) and, on x86-64, the single-stream AVX-512VL routine
  (`md5_avx512_asm.rs`), which replaces the AWS-LC one where the paired
  AVX-512VL routine is selected. Preserve their pinned origins and license
  notices. Little-endian 32-bit ARM uses the approved single-stream, paired
  and NEON multi-buffer routines in the same modules. Other targets use
  RustCrypto `md-5`; `crypto-rust` excludes every handwritten MD5 module.
  The `crypto-rust` feature is the supported opt-out for library consumers
  that cannot carry a C or assembly dependency; it must never be the default,
  never be selected by the release matrix, and never change the AWS-LC code
  path.
- Local crypto ports are allowed only for UnRAR-specific legacy algorithms that
  AWS-LC does not provide.
- `rarpar` must not claim to be official RAR, UnRAR, or PAR2 tooling.
- Do not ship binaries named `unrar`, `rar`, `par2`, or `par2repair`.

## PAR3 Rules

- `par3-rs` 0.x parses, inspects, verifies, creates and repairs PAR3 sets with
  a Cauchy matrix or an FFT matrix over GF(2^8) or GF(2^16). FFT is the
  creation default (`CreationPlan`, `rarpar par3 create`): it holds any
  recovery amount up to 32,768 recovery blocks per input block and splits a
  set into interleaved cohorts when one matrix cannot hold it. `create::create`
  and PAR-inside write Cauchy, as the reference does by default. Also in scope:
  packed chunk tails, aligned and sliding deduplication, Data and External Data
  packets, variable, uniform and size-limited recovery volumes, rebuilding a
  lost recovery volume from a captured manifest, placing moved data among
  caller-named source candidates, PAR-inside for ZIP, ZIP64 and 7z, and the
  experimental container-blind `embedded` carriers. The command-line interface
  lives in `rarpar`, not in the crate.
- Out of scope until a deliberate, separately planned step widens it: sparse
  and explicit matrices, the FFT Matrix packet's negative capacity exponent
  (the "high-rate" encoder formulation, which the reference does not
  implement), permission and link packets, incremental parent sets, recursive
  PAR-inside, and finding the source directory automatically. Widening it
  updates the README and crate docs in the same change and keeps their "not
  supported" statements accurate.
- Where the PAR3 specification draft and the `par3cmdline` reference
  implementation disagree, follow the reference: it produced the files that
  exist. Record any newly found difference in the deviation table in the crate's
  README and `lib.rs`.
- The crate is clean-room. Read the reference implementation for format facts;
  do not copy its code or its comments.
- PAR3 fixture bytes come only from official `par3cmdline` runs. Never
  hand-assemble or bit-edit a PAR3 packet, in a test or anywhere else; produce
  damage cases in memory by flipping bytes of regenerated inputs.
