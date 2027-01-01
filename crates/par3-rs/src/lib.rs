//! Read, verify, create, and repair PAR3 recovery sets.
//!
//! The convenience APIs handle Cauchy sets on disk, par3cmdline's default. The
//! incremental engine adds FFT recovery (its default for creation), virtual
//! sources, streaming integrity evidence, and retained analysis as protected
//! data and recovery packets arrive.
//! Native verification/repair benchmarks exceed reference throughput aggregates
//! on the measured x86-64 and ARM64 workloads. Default ARM64 FFT creation still
//! falls short; see the
//! [performance report](https://github.com/scryer-media/rarpar/blob/main/crates/par3-rs/PERFORMANCE.md)
//! for scope, resource measurements, and reference-build qualifications.
//!
//! # Choose an API
//!
//! - **Inspect or verify:** [`scan_packets_from_path`], [`Par3Set`], [`verify_set`].
//! - **Cauchy creation and repair on disk:** [`mod@create`] and [`repair`].
//! - **Incremental or bounded execution:** [`ingest::PacketScanner`],
//!   [`Par3RepairSession`], and [`source::SourceAccess`].
//! - **Advanced creation:** [`creation::CreationPlan`], from paths, readers
//!   or streams that can be read once ([`creation::CreationInput`]) to files,
//!   an object store ([`creation::CreationOutput`]) or a stream
//!   ([`creation::CarrierSink`]).
//! - **Carrier reconstruction or PAR-inside:** [`carrier`] and [`inside`].
//!
//! All engine APIs are synchronous. The host supplies source identities and
//! generations, owns downloading and scheduling, and chooses repair outputs.
//! See the [streaming engine contract](https://github.com/scryer-media/rarpar/blob/main/crates/par3-rs/ENGINE.md)
//! for evidence replay, resource accounting, and host integration.
//!
//! # Verify a set on disk
//!
//! ```no_run
//! use par3_rs::{Par3Set, VerifyReport, scan_packets_from_path, verify_set};
//! use std::path::Path;
//!
//! # fn main() -> par3_rs::Result<()> {
//! let packets = scan_packets_from_path(Path::new("archive.par3"))?
//!     .into_iter()
//!     .map(|(_offset, packet)| packet)
//!     .collect();
//!
//! for set in Par3Set::from_packets(packets)? {
//!     println!("set {} — {} files", set.input_set_id(), set.files().len());
//!     let report: VerifyReport = verify_set(&set, Path::new("."))?;
//!     println!("{} complete, {} damaged, {} missing",
//!         report.complete_count(), report.damaged_count(), report.missing_count());
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Streaming evidence and repair
//!
//! [`evidence::StreamingVerifier`] accepts positioned decoded bytes and produces
//! sealed evidence tied to the set layout, source identity, and generation.
//! Admit it with [`Par3RepairSession::add_evidence`]. Unchanged assessments and
//! recovery-only merges retain it without rereading protected sources.
//! [`session::RecoveryRequirement`] exposes per-cohort deficits and admissible
//! recovery indices; surplus in one interleaved cohort cannot cover another. It
//! also carries a resumable continuation: declare what is being fetched with
//! [`Par3RepairSession::note_recovery_in_flight`] and the next assessment
//! reports it as `in_flight`, leaving `outstanding` and `next_indices` as the
//! part of the plan that still has to be asked for.
//!
//! Unknown ranges remain unavailable, never implicit zeroes. A checkpoint's
//! digest must be retained in trusted host metadata separately from its bytes;
//! see [`evidence::EvidenceCheckpoint`] before implementing restart replay.
//!
//! # What is in scope
//!
//! - Packet framing, authenticated scanning, and core packet parsing, retaining
//!   unknown packet types verbatim ([`scan`], [`ingest`], [`packet`]).
//! - Set resolution, shared block layouts, packed/inline tails, Data packets,
//!   protected/unprotected extents, and verification ([`set`], [`layout`], [`evidence`]).
//! - Cauchy and FFT recovery over GF(2⁸) and GF(2¹⁶) ([`cauchy`], [`fft`],
//!   [`Par3RepairSession`]). FFT holds any recovery amount up to 32,768
//!   recovery blocks per input block, below, equal to or above the input
//!   count; past 65,536 input and recovery blocks it splits the set into
//!   interleaved cohorts. Repair uses full FFT above 24 losses per cohort. At lighter
//!   damage it also selects full FFT where multiplication maps would spill and
//!   the full-width transform fits: from 16 losses when the maps exceed 8 MiB,
//!   and at any loss count for GF16 stripes wider than 64 KiB.
//!   [`runtime::ExecutionOptions::fft_decoder`] forces either decoder.
//! - Column repair of known damaged byte ranges
//!   ([`Par3RepairSession::plan_column_repair`], [`session::DamageMap`]): per
//!   cohort it needs as many recovery blocks as the most blocks damaged at one
//!   column, decodes only the damaged columns, checks each extent the damage
//!   names against its fingerprint before writing (other extents are not
//!   examined), and writes through a caller callback. [`session::ColumnRepairCost`] compares it with ordinary repair.
//! - FFT by default, with the smallest geometry that holds the requested
//!   recovery, plus aligned/sliding deduplication, Data packets, and
//!   configurable volume layouts during advanced creation ([`creation`]);
//!   [`mod@create`] writes Cauchy sets as the reference does by default.
//! - Explicit source candidates and CRC64 placement with BLAKE3 confirmation
//!   ([`placement`]). Packed tails use their own fingerprints, not an invented
//!   checksum for their shared block.
//! - Recovery-carrier reconstruction and staged Cauchy PAR-inside insertion or
//!   self-repair for supported ZIP, ZIP64, and 7z layouts ([`carrier`], [`inside`]).
//! - Experimental container-blind embedded carrier sets ([`embedded`]): one
//!   set across host files whose container format the caller knows and this
//!   crate does not; a carrier per host at a split the caller picks, behind
//!   framing the caller writes and rebuilds; insertion, verification,
//!   byte-exact self-repair of lost hosts, carriers and framing, and
//!   byte-exact removal. The carrier layout is not yet specified by PAR3 and
//!   may change in a later release. `rarpar` builds PAR-inside for RAR5 on
//!   it.
//!
//! # What is not
//!
//! - Any RAR knowledge: PAR-inside for RAR archives lives in `rarpar`, which
//!   frames carriers as RAR5 service records through `unrar-rs`. The
//!   `inside::rar5` and `inside::rar4` modules and `RarCipher` were removed
//!   in 0.8.0.
//!
//! - Sparse/explicit matrix execution and parent-set backups.
//! - Permission/link restoration, recursive PAR-inside, and automatic source
//!   directory discovery.
//! - Arbitrary unprotected creation layouts beyond supported container insertion.
//! - Inferring an unknown carrier's original byte order or missing metadata.
//!   Exact restoration requires a captured manifest; explicit replacement APIs
//!   report replacement separately from protected-data completeness.
//! - Storage barriers: outputs are flushed, never synchronized to storage.
//!   Durability is the caller's, by synchronizing the returned output paths.
//!
//! The workspace's `rarpar` binary exposes `par3 create`, `par3 verify`,
//! `par3 repair`, `par3 archive` (a 7z or ZIP archive protected in the same
//! pass), the experimental `par3 inside` for RAR5 hosts (built on [`embedded`]), and PAR3 processing in
//! `auto` mode through the session engine. Invoked as `par3`, or under its own
//! name with a par3cmdline command line, it is also a par3cmdline-compatible
//! facade for verification, listing and repair (`v`, `l`, `r` and the
//! PAR-inside `vs`/`rs` forms); par3cmdline's creation, insertion and deletion
//! commands are refused there. This crate remains a library; `par3rs` is a
//! convenience-API example.
//!
//! Ordinary repair does not silently strip embedded protection. Use [`inside`]
//! for those carriers. Repair keeps no backup of a damaged file by default:
//! [`RepairOptions::with_backup`] keeps it as `<name>.1`, or the next free
//! number, before the rebuilt file takes its place. The convenience verifier
//! reports unprotected chunks as unverifiable, and the convenience repair API
//! executes Cauchy only.
//!
//! # Format notes
//!
//! PAR3 has a published specification draft and a reference implementation that
//! disagree. Where they do, **this crate follows the reference implementation**,
//! because that is what produces the files in circulation. The differences that
//! affect parsing:
//!
//! - **Field size:** one byte, rather than the draft's two-byte field.
//! - **Start packet:** no leading random bytes. The older layout is detected by
//!   body length and preserved.
//! - **InputSetID:** an opaque grouping key; it cannot be recomputed from stored
//!   bytes as the draft describes. Both creation APIs derive it the way the
//!   reference does, from the file names, sizes, hashes and chunk layout and
//!   the Start packet body.
//! - **Metadata repetition:** a recovery volume carries one copy of every
//!   metadata packet up front and, as the reference writes it, `floor(log2(n))`
//!   further copies of all but the Creator packet spread between its `n`
//!   recovery rows; the index file carries one copy.
//! - **Storage order:** both creation APIs store the inputs as the reference
//!   does: longest file tail (size modulo block size) first, then largest file,
//!   then by name. File packets follow the same order.
//! - **Tail packing:** as the reference does, without deduplication (`-d0`) a
//!   tail goes behind the first earlier tail, in placement order, that is still
//!   the last in its block and has room; with aligned or sliding deduplication
//!   (`-d1`, `-d2`) it goes into the first block, by block index, with room.
//!   Either way it opens a new block only when nothing fits.
//! - **Shared packets:** File or Directory packets with identical contents, such
//!   as empty files of one name in two directories, are written once and listed
//!   by every parent.
//! - **Comment:** the reference writes a Comment packet only when given `-C`
//!   text. The streaming engine writes none; `create` writes one only when given
//!   comment text.
//! - **Streaming-engine data volumes:** the reference cuts every tail block's
//!   Data packet to the bytes in use and, for an interleaved set, splits data
//!   volumes and spreads their metadata copies by rows of cohort blocks. The
//!   engine stores whole blocks and counts data blocks singly. The index and
//!   recovery volumes are unaffected.
//! - **File hash:** a 16-byte BLAKE3 hash, absent from the draft, over protected
//!   chunks concatenated in file order. Unprotected bytes are omitted.
//! - **Chunks:** no per-chunk fingerprint from the draft layout.
//! - **Cauchy matrix:** `x_I = I`, rather than interleaved `x` values.
//! - **External Data:** full-size blocks only; packed tail blocks are omitted.
//! - **FFT:** Cantor-field semantics follow the pinned appendix. The FFT
//!   Matrix packet's capacity exponent is non-negative in every set the
//!   reference writes; a negative one names the "high-rate" encoder, a second
//!   formulation of the same code that the reference does not implement, and
//!   is refused.
//!   GF16 uses `0x1002D`, distinct from Cauchy's `0x1100B`.
//! - **FFT field size zero:** the reference records no field for a set with one
//!   recovery block or a capacity of one. The field still follows from the
//!   geometry: only one input (a copy) or a capacity of one (XOR) needs no
//!   transform tables.
//! - **ZIP64 insertion:** the pinned reference requires ZIP size/offset sentinel
//!   fields too; member count alone is insufficient. Corpus recipes normalize
//!   those original ZIP fields before official insertion.
//! - **PAR-inside repair:** [`inside::SelfRepairPlan`] refuses an archive whose
//!   packet gap would leave more unused than the larger of 1 GiB and the
//!   archive's protected bytes.
//!
//! Because the InputSetID cannot be recomputed, this crate never validates it —
//! it is only ever compared for equality.
//!
//! # Damage is not an error
//!
//! A `.par3` file exists to survive damage, so the scanner treats a packet whose
//! header hash does not match as noise: it is skipped and the scan resynchronises
//! on the next magic sequence. [`Par3Error`] describes inputs that cannot be
//! interpreted at all, or sets whose packets contradict each other — not bytes
//! that are merely corrupt.
//!
//! # Untrusted input
//!
//! [`runtime::ExecutionOptions`] defaults to 256 MiB shared allocation accounting
//! and 64 MiB retained state per session. Its memory, handle, and scan-work
//! budgets can be shared across operations. Provider storage and allocator
//! overhead remain outside accounting; it is not a process-RSS limit.
//! [`runtime::ExecutionDiagnostics`] and [`runtime::ProgressCallback`] expose
//! work, I/O, timings, and cooperative cancellation. Set worker limits explicitly
//! when the host runs several jobs. [`runtime::ExecutionOptions::fft_backend`]
//! selects automatic or scalar FFT butterflies.
//!
//! A resolved [`Par3Set`] stores its input-block checksums as sorted runs, and a
//! [`layout::BlockLayout`] stores a contiguous protected chunk as a run rather
//! than one materialised extent per block, sharing the set's checksums instead
//! of copying them. [`layout::FileExtent`] values are therefore produced on
//! demand — `FileLayout::extents` yields them by value — and evidence verdicts
//! are packed two bits per extent. None of this changes what a layout, an
//! extent or a verdict means, and the evidence checkpoint format is unchanged.
//!
//! Windows scanners pin a budgeted read-only carrier handle through
//! [`source::SourceAccess::pin`]. Drop the scanner and its authenticated packets
//! before replacing that carrier. Disk generations come from file identity and
//! change time on Unix and Windows; where those are unavailable they hash the
//! file, and that hashing consumes scan-work budget.
//! [`session::Par3RepairSession::validate_repair`] checks readiness and
//! configured codec/handle ceilings without staging output.
//!
//! Convenience APIs instead use [`ScanLimits`], [`SetLimits`], [`CodecLimits`],
//! [`CreateLimits`], and [`RepairLimits`]. In particular,
//! [`scan_packets_from_path`] reads an entire carrier before applying packet
//! limits; use [`ingest::PacketScanner`] when that allocation must be bounded.
//!
//! Unsafe Rust is confined to OS calls: the native Windows filesystem-security
//! and file-identity wrapper, the macOS and Linux calls staging makes (file
//! clones, no-replace renames, directory opens that follow no link, mode
//! changes, and the Linux in-kernel copy), the mount-type probe, and read-ahead
//! advice (`posix_fadvise` on Linux, `F_RDADVISE` on macOS). Each sits behind
//! a scoped `allow` under a crate-wide `deny(unsafe_code)`.
//! Shared arithmetic uses CPU-specific kernels.
//! Set construction bounds directory expansion and rejects cycles. Parsed path
//! components reject traversal names and separators, and a name the host would
//! not read as a plain component is never opened. These are lexical checks,
//! not a filesystem sandbox: callers must control destination links and changes
//! to the tree during verification or repair.

#![deny(unsafe_code)]
#![warn(missing_docs)]

// A wasm artifact built with `+simd128` must reach blake3's wasm SIMD kernels.
// They live behind blake3's own `wasm32_simd` feature, which this crate's
// `wasm-simd` feature forwards, because Cargo cannot key a feature on a
// `target_feature`. Checking the outcome rather than the spelling is the point:
// blake3 publishes its active tier as `MAX_SIMD_DEGREE`, which is four with the
// wasm SIMD kernels compiled in and one without, so this fails the build of a
// simd128 artifact that would otherwise hash at the portable rate — the exact
// regression it exists to catch. A wasm build without simd128 is untouched.
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
const _: () = assert!(
    blake3::platform::MAX_SIMD_DEGREE > 1,
    "a wasm build with -C target-feature=+simd128 must also enable par3-rs's \
     `wasm-simd` feature, which forwards blake3's `wasm32_simd`"
);

pub mod carrier;
pub mod cauchy;
pub mod checksums;
pub mod create;
pub mod creation;
mod creation_forward;
mod creation_input;
mod creation_output;
pub mod embedded;
pub mod error;
pub mod evidence;
pub mod fft;
pub mod gf;
pub mod hash;
pub mod ingest;
pub mod inside;
pub mod layout;
pub mod mount;
pub mod placement;
#[cfg(not(any(target_os = "wasi", target_os = "unknown")))]
mod repair_tree;
#[cfg(any(target_os = "wasi", target_os = "unknown"))]
#[path = "repair_tree_wasi.rs"]
mod repair_tree;
pub mod runtime;
pub mod session;
pub mod session_repair;
pub mod source;

// Share the embedded official reference packets with crate-local regressions.
#[cfg(test)]
extern crate self as par3_rs;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_reference;

pub use session::Par3RepairSession;
pub mod packet;
pub mod paths;
pub mod repair;
pub mod scan;
pub mod set;
pub mod verify;

pub use cauchy::{CodecLimits, Decoder, Encoder, Geometry, RecoveredBlock, RecoveryRow};
pub use checksums::BlockChecksums;
pub use create::{
    CreateLimits, CreateOptions, CreateReport, InputSpec, RecoveryAmount, create,
    suggest_block_size,
};
pub use error::{Par3Error, Result};
pub use gf::{AnyField, Field, Gf8, Gf16};
pub use hash::{
    FINGERPRINT_LEN, Fingerprint, FingerprintHasher, POOL_HASH_BYTES, QUICK_HASH_LEN,
    RollingHasher, TAIL_HASH_LEN, fingerprint, quick_rolling_hash, rolling_hash,
};
pub use packet::{
    BlockChecksum, ChunkDescription, ChunkTail, CommentPacket, CreatorPacket, DataPacket,
    DirectoryPacket, ExternalDataPacket, FilePacket, GaloisField, HEADER_SIZE, InputSetId, MAGIC,
    Packet, PacketBody, PacketHeader, PacketType, ParseContext, RecoveryDataPacket,
    RecoveryExternalDataPacket, RootPacket, StartPacket,
};
pub use paths::{MAX_COMPONENT_BYTES, MAX_PATH_BYTES, PathRule, PathViolation};
pub use repair::{
    RepairLimits, RepairOptions, RepairPlan, RepairReport, RepairedFile, plan_repair,
    plan_repair_files, repair_set, repair_set_files,
};
pub use scan::{
    ScanLimits, scan_packets, scan_packets_from_file, scan_packets_from_file_with_limits,
    scan_packets_from_path, scan_packets_from_path_with_limits, scan_packets_with_limits,
};
pub use set::{Par3Directory, Par3File, Par3Set, RecoveryBlock, SetLimits};
pub use verify::{
    FileReport, FileVerdict, VerifyReport, verify_file, verify_file_at_path, verify_open_file,
    verify_set, verify_set_files,
};
