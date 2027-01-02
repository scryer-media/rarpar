//! General-purpose PAR2 verification and repair engine.
//!
//! A pure-Rust implementation of PAR2 (Parity Archive Volume Set v2.0): load a
//! set, find out what is damaged, and repair it from the recovery data.
//!
//! # Verifying a set
//!
//! A PAR2 set is usually spread across several `.par2` files. Packets from all
//! of them aggregate into one [`Par2FileSet`], and verification runs against
//! that.
//!
//! ```no_run
//! use par2_rs::{DiskFileAccess, Par2FileSet, Repairability, scan_packets_from_path, verify_all};
//!
//! # fn main() -> par2_rs::Result<()> {
//! let packets = scan_packets_from_path(std::path::Path::new("release.par2"))?
//!     .into_iter()
//!     .map(|(packet, _offset)| packet)
//!     .collect();
//! let set = Par2FileSet::from_packets(packets)?;
//!
//! let access = DiskFileAccess::new("/downloads/release".into(), &set);
//! let result = verify_all(&set, &access);
//!
//! println!("{} recovery blocks available", result.recovery_blocks_available);
//! match result.repairable {
//!     Repairability::NotNeeded => println!("everything verified clean"),
//!     Repairability::Repairable { blocks_needed, .. } => {
//!         println!("repairable: {blocks_needed} blocks to rebuild")
//!     }
//!     Repairability::Insufficient { deficit, .. } => {
//!         println!("not enough recovery data: {deficit} blocks short")
//!     }
//!     other => println!("{other:?}"),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Verification is **slice-level**, using the CRC32 + MD5 pairs in IFSC packets,
//! so damage is localised to the slices that are actually wrong rather than
//! condemning the whole file. Sets carrying no IFSC data fall back to full-file
//! MD5, and [`quick_check_16k`] identifies a candidate file cheaply before
//! either.
//!
//! # Verifying bytes that are not files
//!
//! [`verify_all`] reads through the [`FileAccess`] trait, not the filesystem.
//! [`DiskFileAccess`] is the ordinary implementation; supply your own and a set
//! can be verified against bytes still arriving over a network, or assembled
//! from somewhere that has no paths at all. [`MemoryFileAccess`] is useful in
//! tests.
//!
//! # Repair
//!
//! [`Par2Repairer`] drives the whole sequence — scan, verify, solve, repair,
//! then verify again. Repair is placement-aware: files that were renamed or
//! moved are matched by content rather than by name, so a set still repairs
//! after its files have been reorganised.
//!
//! # Repairing across a whole download
//!
//! [`Par2RepairSession`] is the retained form: one session accumulates
//! evidence — per-slice verdicts, whole-file proofs — while the data is still
//! arriving, so assessment is incremental and repair runs from what is already
//! known instead of a fresh walk. Its sources may be files under a base
//! directory, or bytes served through a [`FileAccess`] handle
//! ([`Par2RepairSessionOptions::with_source_access`]) for sets that never
//! became files — and where the `.par2` volumes themselves never became files
//! either, [`Par2RepairSessionOptions::from_set`] takes the parsed set
//! directly. Repair *output* is always real files either way.
//!
//! # Repairing known damage ranges
//!
//! When the caller knows which bytes are damaged, not only which slices,
//! [`column_repair`] rebuilds just those bytes. Each 16-bit column of a slice
//! needs only as many recovery blocks as there are slices damaged at that
//! column, so scattered damage can be repaired with fewer recovery blocks than
//! damaged slices. [`column_repair_need`] says how many from the set's layout
//! alone; [`plan_column_repair`] and [`execute_column_repair`] take the same
//! [`FileAccess`] and [`RepairOptions`] as ordinary repair. Damage ranges may
//! over-report but must not under-report; every rebuilt slice is checked
//! against the set before anything is written.
//!
//! # Damaged PAR2 files
//!
//! A malformed or truncated packet does not fail the set. The scanner skips
//! forward to the next valid packet, because the recovery data that survived is
//! usually still enough — which is the entire point of parity.
//!
//! # Feature flags
//!
//! - `crypto-native` *(default)*: AWS-LC single-stream MD5 and ParPar paired
//!   and AVX-512VL single-stream MD5 assembly on x86-64 and little-endian
//!   AArch64, carried into `asm!`, and 32-bit x86 versions of the
//!   single-stream and SSE2 paired routines; see `md5_asm.rs`, `md5_pair_asm.rs` and
//!   `md5_avx512_asm.rs` for origin and licences. Paired x86 BMI1 rounds and
//!   the AVX-512VL two-chain and single-stream routines require runtime
//!   detection; baseline x86 and ARM rounds use no optional instructions. No C toolchain or crypto library is
//!   needed. Every other target uses RustCrypto `md-5`.
//! - `crypto-rust`: the portable RustCrypto (`md-5`) MD5 backend on every
//!   target. Select it with `default-features = false, features =
//!   ["crypto-rust"]`. This excludes every handwritten MD5 assembly module
//!   at compile time; other SIMD, I/O and repair code still uses unsafe Rust.
//!   It does not make this crate or its dependencies unsafe-free. Expect
//!   slower hashing on x86-64; digests are unchanged.
//! - `crypto-aws-lc`, `native-crypto`: back-compat aliases for
//!   `crypto-native`.
//!
//!   Exactly one backend is active: the assembly wins wherever it is compiled,
//!   and on x86-64 or AArch64 enabling neither feature is a compile error.
//! - `metal` / `wgpu`: GPU-accelerated repair through [`reedsolomon_rs`], with
//!   repair fallback to CPU when no suitable device or driver is present. The
//!   `metal` feature also enables policy-driven creation on native Apple
//!   Silicon through [`CreationBackend`]. `CreationBackend::Auto` keeps
//!   creation work below 16 GiB (slice size × source-slice count × recovery-
//!   slice count) on CPU; on supported native Apple Silicon at or above that
//!   threshold it preflights Metal and falls back to CPU when unavailable.
//!
//! # Benchmarks
//!
//! Heavy PAR2 repair against `par2cmdline-turbo 1.4.0`, from the deterministic
//! 43-case `rarpar-bench` corpus. Each figure is the geometric mean of
//! `reference wall time / rarpar wall time` over `par2-heavy-damage-28` and
//! `par2-heavy-damage-250`, so `2.0x` means half the time.
//!
//! | CPU | Arch | Instruction set | par2 (heavy) |
//! |---|---|---|---:|
//! | AMD EPYC 9R14 (Zen 4) | x86-64 | GFNI + AVX-512 | 1.8x |
//! | Intel Xeon Platinum 8488C (Sapphire Rapids) | x86-64 | GFNI + AVX-512 | 1.7x |
//! | Intel Core i5-1240P (Alder Lake) | x86-64 | GFNI + AVX2 | 1.9x |
//! | AMD Ryzen 5 3600 (Zen 2) | x86-64 | AVX2 | 1.5x |
//! | Intel Atom C3538 (Denverton) | x86-64 | SSSE3 (no AVX) | 1.3x |
//! | Apple M5 Max | arm64 | NEON | 7.1x |
//! | Arm Cortex-A72 | arm64 | NEON | 1.2x |
//! | Arm Neoverse N1 | arm64 | NEON | 1.4x |
//! | Arm Neoverse V2 | arm64 | NEON | 1.5x |
//!
//! The Apple row is the CPU lane, and is measured against upstream's published
//! macOS arm64 reference binary, which is much slower than the same version's
//! Linux and Windows builds; that lifts every macOS PAR2 figure.
//!
//! Per-case charts for every machine, the full methodology, and the versions
//! these numbers were measured with are in
//! [rarpar benchmarks](https://github.com/scryer-media/rarpar/blob/main/docs/benchmark.md).
//!
//! The format is specified in the [Parity Volume Set Specification 2.0](https://parchive.sourceforge.net/docs/specifications/parity-volume-spec/article-spec.html).

// A target the assembly covers must name a backend rather than silently
// taking one. Every other target has only RustCrypto, and selects it without
// being asked.
#[cfg(not(any(par2_md5_asm, par2_md5_rustcrypto)))]
compile_error!(
    "par2-rs needs an MD5 backend: enable feature `crypto-native` (default) \
     or `crypto-rust` (portable)."
);

// A wasm artifact built with `+simd128` must reach blake3's wasm SIMD kernels
// when it hashes with blake3 at all. They are behind blake3's `wasm32_simd`
// feature, which `wasm-simd` forwards. blake3 publishes its active tier as
// `MAX_SIMD_DEGREE`: four with the wasm kernels compiled in and one without.
#[cfg(all(feature = "blake3", target_arch = "wasm32", target_feature = "simd128"))]
const _: () = assert!(
    blake3::platform::MAX_SIMD_DEGREE > 1,
    "a wasm build with -C target-feature=+simd128 and par2-rs's `blake3` feature \
     must also enable par2-rs's `wasm-simd` feature, which forwards blake3's \
     `wasm32_simd`"
);

#[cfg(feature = "blake3")]
mod blake3_extension;
pub mod checksum;
pub mod column_repair;
mod cpu_repair_controller;
pub mod create;
pub mod disk;
mod displaced;
pub mod error;
pub mod evidence;
mod file_cache;
mod host_cache;
pub mod matrix;
#[cfg(par2_md5_asm)]
mod md5_asm;
#[cfg(all(par2_md5_asm, target_arch = "x86_64"))]
mod md5_avx512_asm;
#[cfg(par2_md5_asm)]
mod md5_pair_asm;
pub mod md5_simd;
pub mod packet;
pub mod par2_set;
pub mod path;
pub mod placement;
pub mod read_strategy;
mod rebuilt_check;
pub mod rename;
pub mod repair;
pub mod repair_session;
pub mod repair_transform;
pub mod repairer;
pub mod session;
pub mod types;
pub mod verify;

// Re-export key types for convenience.
#[cfg(feature = "blake3")]
pub use blake3_extension::{
    Blake3Fed, Blake3FileCheck, Blake3FileLayout, Blake3FileVerdict, Blake3Index,
    Blake3IndexBuilder, Blake3IndexStream, Blake3Pin, Blake3PositionalCheck,
    Blake3PositionalVerdict, Blake3RecoveryCheck, Blake3Verifier, POOL_HASH_BYTES, PacketOffer,
    RepairedFileCheck, VerifiedRecovery, VerifiedRecoveryAccess, blake3_index_packet_len,
};
pub use checksum::{FileHashState, SliceChecksumState};
pub use column_repair::{
    ColumnRepairNeed, ColumnRepairOutcome, ColumnRepairPlan, ColumnRepairRegion,
    ColumnRepairStrategy, DamageMap, RepairCostEstimate, SyndromeMethod, column_repair_need,
    execute_column_repair, plan_column_repair,
};
pub use create::{
    BlockSizing, CreationBackend, CreationInput, CreationOutput, CreationSource,
    CreationSourceAccess, CreationSourceId, CreationSourceSnapshot, ForwardKernel, LocalFiles,
    NamedCreationSource, OutputFile, PacketKind, Par2CreateOutcome, Par2CreatePlan, Par2Creator,
    Par2CreatorOptions, Par2MemoryPlan, Par2PacketSink, Par2StreamCreator, ReadAt, RecoveryAmount,
    RecoveryVolumePlan, StreamCreateOutcome, StreamCreatorOptions, StreamFile, StripePolicy,
    VolumeScheme,
};
pub use disk::{
    DiskFileAccess, MultiDirectoryFileAccess, PlacementFileAccess, truncate_within_base,
};
pub use displaced::{DisplacedSlices, locate_displaced_slices};
pub use error::{ForwardSourceError, Par2Error, RebuiltSliceCheck, Result};
pub use evidence::{CommittedFileEvidence, ContiguousAssemblyProof, FileStatFingerprint};
pub use file_cache::CacheEvictionDeferral;
pub use gf::{add as gf_add, input_slice_constants, inv as gf_inv, mul as gf_mul, pow as gf_pow};
pub use gf_simd::{FactorDst, mul_acc_multi_region, mul_acc_region};
pub use matrix::{Matrix, build_decode_matrix};
pub use packet::file_desc::decode_par2_name;
pub use packet::{
    CreatorPacket, DEFAULT_MAX_EXAMINED_PACKETS, DEFAULT_MAX_RETAINED_METADATA_BYTES,
    DEFAULT_MAX_RETAINED_PACKETS, FileDescriptionPacket, IfscPacket, MAX_RECOVERY_EXPONENT,
    MainPacket, Packet, PacketHeader, PacketScanBudget, PacketScanLimits, PacketSink, PacketType,
    RECOVERY_EXPONENT_DOMAIN, RecoverySliceData, RecoverySlicePacket, ScannedPacket,
    UnicodeFilenamePacket, parse_packet, scan_packets, scan_packets_bounded,
    scan_packets_from_path, scan_packets_from_path_bounded, scan_packets_from_path_with_set_ids,
    scan_packets_from_path_with_set_ids_limited, scan_packets_with_limits,
};
pub use par2_set::{
    FileDescription, MergeResult, Par2Diagnostic, Par2FileSet, Par2ParseResult, RecoverySlice,
    SetExtension, UnicodeNames,
};
pub use path::{translate_par2_name_to_local_path, translate_par2_name_to_relative};
pub use placement::{PlacementEntry, PlacementPlan, apply_placement_plan, scan_placement};
pub use read_strategy::{ReadDiagnostics, ReadStrategy};
pub use reedsolomon_rs::{gf, gf_pmul, gf_simd, matrix_tiled};
pub use rename::{
    MatchType, RenameSuggestion, SplitFileGroup, detect_split_files, identify_par2_files,
    identify_par2_files_for_set, scan_for_renames,
};
pub use repair::{
    NativeRepairSolver, RebuiltCheckMode, RepairOptions, RepairPlan, RepairProblem, RepairSolver,
    SolverError, execute_repair, execute_repair_with_options, execute_repair_with_solver,
    plan_repair, plan_repair_with_memory_limit, prepare_recovery_buffers, reconstruct_and_write,
    xor_out_slice,
};
pub use repair_session::{
    DEFAULT_RETAINED_STATE_LIMIT, Par2RepairSession, Par2RepairSessionDiagnostics,
    Par2RepairSessionOptions, Par2SessionError,
};
pub use repair_transform::{
    TransformArm, TransformArmStats, set_transform_arm_override, transform_arm_override,
    transform_arm_stats,
};
pub use repairer::{
    BlockLocation, BlockLocationKind, CarryDiagnostics, CarryRetryReason, ExternalCarryError,
    PacketDiagnostics, PacketInventory, Par2RepairOutcome, Par2RepairStatus, Par2Repairer,
    Par2RepairerOptions, ScanCarry, ScanDiagnostics, SourceBlock, SourceFileEntry, SourceLocation,
};
pub use session::{
    FeedDisposition, FeedOutcome, InStreamCrc32Proof, InStreamCrc32ProofError, SettleRead,
    SliceEvidence, SliceEvidenceStrength, VerificationMemoryBudget, VerificationSession,
    VerificationSessionOptions,
};
pub use types::{
    CancellationToken, ProgressCallback, ProgressPhase, ProgressStage, ProgressUpdate,
};
pub use types::{FileId, RecoveryExponent, RecoverySetId, SliceChecksum, SliceIndex};
pub use verify::{
    FileAccess, FileChecksumStream, FileChecksumVerdict, FileStatus, FileVerification,
    MemoryFileAccess, RecoveryBlockCheck, Repairability, VerificationResult, VerifyOptions,
    check_slices, check_slices_into, quick_check_16k, verify_all, verify_all_with_options,
    verify_full_hash, verify_selected_file_ids, verify_selected_file_ids_with_options,
    verify_slices, verify_slices_from_crcs,
};
