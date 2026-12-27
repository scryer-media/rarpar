use std::cell::Cell;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
#[cfg(test)]
use std::io::Write;
#[cfg(windows)]
use std::mem::MaybeUninit;
use std::mem::size_of;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::checksum::Md5State;
use crate::error::{Par2Error, Result};
use crate::packet::encode::{encode_header, encode_packet, start_streamed_hash};
use crate::packet::header::{HEADER_SIZE, TYPE_CREATOR};
use crate::types::{CancellationToken, RecoveryExponent, RecoverySetId};

use super::destination::{CreationOutput, OutputFile};
use super::encode::ForwardRecoverySink;
use super::metal::{SelectedBackend, selected_policy};
use super::options::{CreationBackend, Par2CreatorOptions};
use super::plan::Par2CreatePlan;
use super::run::{RecoveryTarget, encode_set};
use super::source::{CreationSource, SourceIdentities};
use super::volume::RecoveryVolumePlan;

const CREATOR_ID: &[u8] = b"par2-rs";

/// The [`CancellationToken::identity`] of the one creation to cancel after
/// its validation scan, or zero. Tests run concurrently, so the hook names
/// its creation instead of taking whichever reaches the checkpoint first.
#[cfg(test)]
static CANCEL_AFTER_VALIDATION_SCAN: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn validation_checkpoint(cancellation: &CancellationToken) {
    use std::sync::atomic::Ordering;

    let identity = cancellation.identity();
    if CANCEL_AFTER_VALIDATION_SCAN
        .compare_exchange(identity, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        cancellation.cancel();
    }
}

#[cfg(not(test))]
fn validation_checkpoint(_: &CancellationToken) {}

/// The [`CancellationToken::identity`] of the one creation to cancel just
/// before its first output is linked, or zero; named for the same reason as
/// [`CANCEL_AFTER_VALIDATION_SCAN`].
#[cfg(test)]
static CANCEL_AT_FIRST_PUBLISH: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn publish_checkpoint(cancellation: &CancellationToken) {
    use std::sync::atomic::Ordering;

    let identity = cancellation.identity();
    if CANCEL_AT_FIRST_PUBLISH
        .compare_exchange(identity, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        cancellation.cancel();
    }
}

#[cfg(not(test))]
fn publish_checkpoint(_: &CancellationToken) {}

pub(crate) fn estimate_critical_packet_bytes(sources: &[CreationSource]) -> Result<usize> {
    let main_body = 12usize
        .checked_add(sources.len().checked_mul(16).ok_or_else(|| {
            Par2Error::ResourceLimitExceeded {
                reason: "Main packet memory estimate overflows".to_string(),
            }
        })?)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "Main packet memory estimate overflows".to_string(),
        })?;
    let mut total = encoded_packet_len(main_body)?;
    for source in sources {
        let description_body = 56usize.checked_add(source.par2_name.len()).ok_or_else(|| {
            Par2Error::ResourceLimitExceeded {
                reason: "FileDesc memory estimate overflows".to_string(),
            }
        })?;
        let checksum_body = 16usize
            .checked_add(
                source
                    .slice_checksums
                    .len()
                    .checked_mul(20)
                    .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                        reason: "IFSC memory estimate overflows".to_string(),
                    })?,
            )
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "IFSC memory estimate overflows".to_string(),
            })?;
        total = checked_memory_add(
            total,
            encoded_packet_len(description_body)?,
            "critical packet memory estimate overflows",
        )?;
        total = checked_memory_add(
            total,
            encoded_packet_len(checksum_body)?,
            "critical packet memory estimate overflows",
        )?;
    }
    Ok(total)
}

pub(crate) fn estimate_packet_build_workspace_bytes(sources: &[CreationSource]) -> Result<usize> {
    let mut largest_body = 0usize;
    for source in sources {
        let description_body = 56usize
            .checked_add(source.par2_name.len())
            .and_then(|length| length.checked_add(3))
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "FileDesc packet workspace estimate overflows".to_string(),
            })?;
        let checksum_body = 16usize
            .checked_add(
                source
                    .slice_checksums
                    .len()
                    .checked_mul(20)
                    .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                        reason: "IFSC packet workspace estimate overflows".to_string(),
                    })?,
            )
            .and_then(|length| length.checked_add(3))
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "IFSC packet workspace estimate overflows".to_string(),
            })?;
        largest_body = largest_body.max(description_body).max(checksum_body);
    }
    checked_memory_add(
        size_of::<Vec<u8>>(),
        largest_body,
        "critical packet workspace estimate overflows",
    )
}

pub(crate) fn estimate_transaction_workspace_bytes(
    base_path: &Path,
    output_stem: &Path,
    main_path: &Path,
    output_paths: &[PathBuf],
    volumes: &[RecoveryVolumePlan],
    sources: &[CreationSource],
    recovery_count: u32,
) -> Result<usize> {
    let critical_count = 1usize
        .checked_add(sources.len().checked_mul(2).ok_or_else(|| {
            Par2Error::ResourceLimitExceeded {
                reason: "critical packet controller estimate overflows".to_string(),
            }
        })?)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "critical packet controller estimate overflows".to_string(),
        })?;
    let mut total = checked_memory_product(
        critical_count,
        size_of::<(ExpectedPacket, Vec<u8>)>(),
        "critical packet controller estimate overflows",
    )?;
    total = checked_memory_add(
        total,
        encoded_packet_len(CREATOR_ID.len())?,
        "creation transaction estimate overflows",
    )?;
    total = checked_memory_add(
        total,
        checked_memory_product(
            output_paths.len(),
            size_of::<VolumeState>() + size_of::<VolumeState<Box<dyn OutputFile>>>(),
            "staged volume estimate overflows",
        )?,
        "creation transaction estimate overflows",
    )?;
    total = checked_memory_add(
        total,
        checked_memory_product(
            recovery_count as usize,
            size_of::<RecoveryLocation>(),
            "recovery location estimate overflows",
        )?,
        "creation transaction estimate overflows",
    )?;

    for (index, volume) in volumes.iter().enumerate() {
        let expected_count = expected_packet_count(volume.recovery_count, critical_count)?;
        let expected_capacity = allocation_capacity_upper_bound(expected_count)?;
        let slot_capacity = allocation_capacity_upper_bound(volume.recovery_count as usize)?;
        total = checked_memory_add(
            total,
            checked_memory_product(
                expected_capacity,
                size_of::<ExpectedPacket>(),
                "expected packet estimate overflows",
            )?,
            "creation transaction estimate overflows",
        )?;
        total = checked_memory_add(
            total,
            checked_memory_product(
                slot_capacity,
                size_of::<RecoverySlot>(),
                "recovery slot estimate overflows",
            )?,
            "creation transaction estimate overflows",
        )?;
        let path = output_paths
            .get(index)
            .ok_or_else(|| Par2Error::InvalidCreationOptions {
                reason: "creation plan volume paths are inconsistent".to_string(),
            })?;
        total = checked_memory_add(
            total,
            path_memory_bytes(path).checked_add(128).ok_or_else(|| {
                Par2Error::ResourceLimitExceeded {
                    reason: "staged path estimate overflows".to_string(),
                }
            })?,
            "creation transaction estimate overflows",
        )?;
        total = checked_memory_add(
            total,
            volume.filename.len().checked_add(64).ok_or_else(|| {
                Par2Error::ResourceLimitExceeded {
                    reason: "volume filename estimate overflows".to_string(),
                }
            })?,
            "creation transaction estimate overflows",
        )?;
    }

    for bytes in [
        checked_memory_product(sources.len(), 128, "source provider estimate overflows")?,
        checked_memory_product(
            recovery_count as usize,
            size_of::<RecoveryExponent>(),
            "encoder exponent estimate overflows",
        )?,
        checked_memory_product(
            volumes.len(),
            size_of::<RecoveryVolumePlan>(),
            "volume plan estimate overflows",
        )?,
        checked_memory_product(
            output_paths.len(),
            size_of::<PathBuf>(),
            "output path estimate overflows",
        )?,
    ] {
        total = checked_memory_add(total, bytes, "creation transaction estimate overflows")?;
    }
    for path in output_paths {
        total = checked_memory_add(
            total,
            path_memory_bytes(path).checked_add(128).ok_or_else(|| {
                Par2Error::ResourceLimitExceeded {
                    reason: "output path estimate overflows".to_string(),
                }
            })?,
            "output path estimate overflows",
        )?;
    }
    for path in [base_path, output_stem, main_path] {
        total = checked_memory_add(
            total,
            path_memory_bytes(path).checked_add(128).ok_or_else(|| {
                Par2Error::ResourceLimitExceeded {
                    reason: "creation path estimate overflows".to_string(),
                }
            })?,
            "creation path estimate overflows",
        )?;
    }
    let cloned_path_capacity = allocation_capacity_upper_bound(output_paths.len())?;
    for (count, element_size) in [
        (cloned_path_capacity, size_of::<PathBuf>()),
        (cloned_path_capacity, size_of::<TargetSnapshot>()),
        (cloned_path_capacity, size_of::<BackupEntry>()),
        (cloned_path_capacity, size_of::<InstalledTarget>()),
    ] {
        total = checked_memory_add(
            total,
            checked_memory_product(
                count,
                element_size,
                "transaction metadata estimate overflows",
            )?,
            "creation transaction estimate overflows",
        )?;
    }
    for path in output_paths {
        let path_copy_bytes = path_memory_bytes(path).checked_add(256).ok_or_else(|| {
            Par2Error::ResourceLimitExceeded {
                reason: "transaction path capacity estimate overflows".to_string(),
            }
        })?;
        total = checked_memory_add(
            total,
            checked_memory_product(
                6,
                path_copy_bytes,
                "transaction path capacity estimate overflows",
            )?,
            "creation transaction estimate overflows",
        )?;
    }
    total = checked_memory_add(
        total,
        size_of::<StagedOutputs>(),
        "creation transaction estimate overflows",
    )?;
    Ok(total)
}

fn expected_packet_count(recovery_count: u32, critical_count: usize) -> Result<usize> {
    let recovery_count_usize = recovery_count as usize;
    if recovery_count == 0 {
        return critical_count
            .checked_add(1)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "expected packet estimate overflows".to_string(),
            });
    }
    let copies = bit_length(recovery_count) as usize;
    let mut pending = 0u64;
    let mut total =
        recovery_count_usize
            .checked_add(1)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "expected packet estimate overflows".to_string(),
            })?;
    for _ in 0..recovery_count {
        pending = pending
            .checked_add(
                (copies as u64)
                    .checked_mul(critical_count as u64)
                    .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                        reason: "expected packet estimate overflows".to_string(),
                    })?,
            )
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "expected packet estimate overflows".to_string(),
            })?;
        while pending >= recovery_count as u64 {
            total = total
                .checked_add(1)
                .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                    reason: "expected packet estimate overflows".to_string(),
                })?;
            pending -= recovery_count as u64;
        }
    }
    Ok(total)
}

fn allocation_capacity_upper_bound(length: usize) -> Result<usize> {
    if length == 0 {
        Ok(0)
    } else {
        length
            .checked_next_power_of_two()
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "transaction allocation estimate overflows".to_string(),
            })
    }
}

fn checked_memory_product(left: usize, right: usize, reason: &'static str) -> Result<usize> {
    left.checked_mul(right)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: reason.to_string(),
        })
}

fn checked_memory_add(left: usize, right: usize, reason: &'static str) -> Result<usize> {
    left.checked_add(right)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: reason.to_string(),
        })
}

fn encoded_packet_len(body_len: usize) -> Result<usize> {
    let padded = body_len
        .checked_add(3)
        .map(|length| length / 4 * 4)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "packet memory estimate overflows".to_string(),
        })?;
    HEADER_SIZE
        .checked_add(padded)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "packet memory estimate overflows".to_string(),
        })
}

fn path_memory_bytes(path: &Path) -> usize {
    path.as_os_str().len()
}

/// Files produced by a successful creation transaction.
#[derive(Debug, Clone)]
pub struct Par2CreateOutcome {
    /// Recovery-set identifier shared by all packets.
    pub recovery_set_id: RecoverySetId,
    /// Main output path.
    pub main_path: PathBuf,
    /// Recovery volume paths.
    pub volume_paths: Vec<PathBuf>,
    /// All committed output paths, with the main file first.
    pub output_paths: Vec<PathBuf>,
    /// Total number of source slices.
    pub source_slice_count: u32,
    /// Total number of recovery slices.
    pub recovery_count: u32,
    /// Total bytes committed across all output files.
    pub bytes_written: u64,
    /// True when no output files were written.
    pub dry_run: bool,
    /// Backend policy requested by the creator.
    pub requested_backend: CreationBackend,
    /// Backend selected after preflight.
    pub selected_backend: CreationBackend,
}

#[derive(Clone)]
pub(crate) enum ExpectedPacket {
    Main,
    FileDescription,
    InputFileSliceChecksum,
    Recovery,
    Creator,
    /// The BLAKE3 index, appended to every output.
    #[cfg(feature = "blake3")]
    Blake3Index,
}

struct RecoverySlot {
    /// The encoder's output index this slot stores.
    output_index: usize,
    exponent: RecoveryExponent,
    header_offset: u64,
    data_offset: u64,
    bytes_written: u64,
    hasher: Md5State,
}

/// The writes of one volume, wherever its bytes go.
trait VolumeFile: Send + Sync + Sized {
    fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()>;

    /// Give up volumes that were not published.
    fn discard(volumes: Vec<VolumeState<Self>>);
}

impl VolumeFile for File {
    fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        crate::repairer::write_all_file_at(self, data, offset).map_err(Par2Error::Io)
    }

    fn discard(volumes: Vec<VolumeState>) {
        cleanup_stage_files(volumes);
    }
}

/// A destination removes its own files, when it is told to abort.
impl VolumeFile for Box<dyn OutputFile> {
    fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.write_at(offset, data)
    }

    fn discard(volumes: Vec<VolumeState<Self>>) {
        drop(volumes);
    }
}

/// One output of a set: a stage file about to be published, or, while the set
/// is written, a file of the [`CreationOutput`], whose name both paths hold.
struct VolumeState<F: VolumeFile = File> {
    stage_path: PathBuf,
    target_path: PathBuf,
    file: F,
    /// Every packet staged into this volume, in file order, with its length.
    expected: Vec<(ExpectedPacket, u64)>,
    recovery_slots: Vec<RecoverySlot>,
}

#[derive(Clone, Copy)]
struct RecoveryLocation {
    volume_index: usize,
    slot_index: usize,
}

/// Where one copy of one critical packet was staged.
///
/// Critical packets are laid out before the recovery data is encoded, but
/// their bodies carry the source content hashes, which the encoder's own feed
/// produces (see `CreationSource`). The layout does not depend on the hash
/// VALUES — a planned source already carries a correctly sized placeholder for
/// every one of them — so the packets are staged at their final size and
/// rewritten in place once the encode has produced the real bytes.
#[derive(Clone, Copy)]
struct CriticalLocation {
    volume_index: usize,
    offset: u64,
    critical_index: usize,
    len: usize,
}

struct StagedOutputs<F: VolumeFile = File> {
    volumes: Vec<VolumeState<F>>,
    locations: Vec<RecoveryLocation>,
    /// Every staged copy of every critical packet, in write order.
    critical_offsets: Vec<CriticalLocation>,
    planned_targets: Vec<TargetSnapshot>,
    /// One pin per planned target that already existed when the transaction
    /// started, `None` where the path was absent.
    ///
    /// The planning snapshot is compared again at commit time, and that
    /// comparison is forgeable by inode reuse exactly like the rollback one: a
    /// delete-and-replace between planning and commit reproduces
    /// `(device, inode)` and the birth time on a recycling filesystem. Pinning
    /// the planned object is what makes "unchanged since planning" mean the
    /// same object rather than the same numbers.
    planned_pins: Vec<Option<InodePin>>,
    committed: bool,
}

/// A retained open handle on a file this transaction owns.
///
/// # Why a handle and not a fingerprint
///
/// `(device, inode)` is forgeable by inode reuse: ext4 and overlayfs hand a
/// just-freed inode to the very next creation, so a foreign file written over a
/// removed target collides with the removed target's identity. Measured, not
/// assumed: on overlayfs six delete+recreate rounds returned inode 100104 every
/// time.
///
/// Timestamps cannot break the tie either. Birth time is the only field that
/// survives the transaction's own renames — `ctime` moves on rename, and the
/// post-rename comparison in [`quarantine_owned_target_with_hook`] is exactly
/// where the check has to hold — but Linux stamps file times from a coarse
/// clock, so a delete+recreate inside one tick reproduces the birth time as
/// well. Measured: consecutive creations on overlayfs differed by 1-3 ms, and a
/// `remove_file` immediately followed by a `write` lands well inside that.
///
/// An open handle settles it. The kernel cannot recycle an inode that is still
/// referenced, so while this handle lives no other file can carry our inode
/// number, and `(device, inode)` becomes unforgeable. The handle follows the
/// file through renames, which is what makes it usable on both sides of the
/// quarantine rename.
///
/// # Windows: the same machinery, a different forgery
///
/// NTFS does not hand back a whole file id the way ext4 hands back an inode
/// number. `GetFileInformationByHandle`'s 64-bit file index is a 48-bit MFT
/// record number plus a 16-bit sequence number that the volume bumps every time
/// the record is recycled, so a delete-and-recreate produces a *different*
/// index: measured on NTFS, 0 of 20 rounds repeated it (the record number
/// repeated all 20 times; the sequence number moved every time).
///
/// The hazard transposes anyway, from the other direction. NTFS **file
/// tunneling** replays a removed file's creation time onto a file recreated
/// with the same name in the same directory inside the tunnel window — measured
/// 10 of 10 same-directory rounds, and 0 of 10 when the recreate landed in a
/// different directory. Every comparison site in this module is a same-name,
/// same-directory site, which is precisely the case tunneling covers. So on
/// Windows the timestamp is not merely coincidentally forgeable the way a
/// coarse-clock birth time is on Linux; the filesystem forges it deliberately,
/// every time, exactly here.
///
/// A retained handle settles it on Windows for the same reason it does on Unix:
/// while this handle lives the MFT record cannot be recycled, so no other file
/// can present our `(volume, index)`, and the handle follows the file through
/// the transaction's renames. The share mode Rust opens with permits the
/// deletes and renames the transaction performs on its own files — verified,
/// not assumed: unlink-while-pinned, recreate-while-pinned, publish-unlink of an
/// adopted stage handle, and quarantine rename under a pin all succeed.
///
/// # Deliberately stronger than the reference tools
///
/// The reference implementation has none of this. par2cmdline repairs purely
/// by name and would happily write through an inode swap. This machinery exists to
/// serve the never-lose-data invariant, not to match oracle shape, so do not
/// "simplify" it back toward the reference behavior.
#[derive(Debug)]
struct InodePin {
    #[cfg(any(unix, windows))]
    handle: File,
}

impl InodePin {
    /// Pin the file at `path` by holding an open descriptor on it.
    ///
    /// `O_RDONLY` rather than `O_PATH`: `fstat` works on both, but `O_PATH`
    /// is Linux-only, and the pin has to behave the same on macOS, the BSDs and
    /// wasi-adjacent Unixes. A read handle costs the same one descriptor.
    ///
    /// The same call serves Windows: `File::open` there asks for read access
    /// under the full sharing mode, which is what keeps the transaction's own
    /// unlinks and renames working while the record stays pinned.
    #[cfg(any(unix, windows))]
    fn open(path: &Path, set_size: usize) -> Result<Self> {
        match File::open(path) {
            Ok(handle) => Ok(Self { handle }),
            Err(error) => Err(open_pin_error(path, set_size, &error)),
        }
    }

    /// Adopt an already-open handle, which is what the staged outputs do: the
    /// stage file is published with `hard_link`, so the write handle already
    /// references the very inode the published target names.
    ///
    /// Identical on Windows, where a hard link is likewise a second name for
    /// one MFT record: the retained stage handle reports the published target's
    /// `(volume, index)` before and after the stage name is unlinked.
    #[cfg(any(unix, windows))]
    fn adopt(handle: File) -> Self {
        Self { handle }
    }

    /// Is `path` still the object this pin holds?
    ///
    /// `fstat` on the pinned descriptor against `lstat` on the path. While the
    /// pin lives its inode cannot be reused, so agreement here means the same
    /// object and not merely the same numbers.
    #[cfg(unix)]
    fn still_at(&self, path: &Path) -> std::io::Result<bool> {
        use std::os::unix::fs::MetadataExt;

        let pinned = self.handle.metadata()?;
        match fs::symlink_metadata(path) {
            Ok(current) => Ok(current.is_file()
                && current.dev() == pinned.dev()
                && current.ino() == pinned.ino()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Is `path` still the object this pin holds?
    ///
    /// `GetFileInformationByHandle` on the retained handle against a fresh
    /// resolution of `path`, routed through [`target_file_identity`] so this
    /// check inherits the same regular-file and reparse-point guards every
    /// other identity read in this module uses, and so a comparison-site fix
    /// can never apply to one of the two and not the other. A path that is gone
    /// resolves to `None` and answers `false`, mirroring the Unix arm's
    /// `NotFound` case.
    ///
    /// While the pin lives the MFT record cannot be recycled, so agreement here
    /// means the same object and not merely the same numbers — which is the
    /// whole point, because the creation time carried alongside the index is
    /// the field NTFS tunneling replays onto a same-name replacement.
    #[cfg(windows)]
    fn still_at(&self, path: &Path) -> std::io::Result<bool> {
        let pinned = FileIdentity::from_file(&self.handle)?;
        Ok(target_file_identity(path)? == Some(pinned))
    }

    /// Targets with neither `unix` nor `windows` file identity keep the previous
    /// behavior explicitly rather than by accident.
    ///
    /// wasip1 has no `RLIMIT_NOFILE` and no stable descriptor-identity story, so
    /// it keeps the `(device, inode)` check it already had and is not pinned.
    /// This arm is the honest statement of that: it cannot answer the question,
    /// so the recorded [`FileIdentity`] remains the only authority there.
    #[cfg(not(any(unix, windows)))]
    fn open(_path: &Path, _set_size: usize) -> Result<Self> {
        Ok(Self {})
    }

    /// The handle is dropped here rather than retained: without a
    /// record-reference guarantee there is nothing for it to pin, and holding it
    /// would only keep a descriptor open for no benefit.
    #[cfg(not(any(unix, windows)))]
    fn adopt(_handle: File) -> Self {
        Self {}
    }

    #[cfg(not(any(unix, windows)))]
    fn still_at(&self, _path: &Path) -> std::io::Result<bool> {
        Ok(true)
    }
}

/// EMFILE and friends are a loud refusal: a transaction that cannot pin every
/// file it owns has no way to tell its own outputs from a foreign file that
/// took their inode, and a partially pinned set is that bug wearing a
/// different hat.
#[cfg(any(unix, windows))]
fn open_pin_error(path: &Path, set_size: usize, error: &std::io::Error) -> Par2Error {
    let limit = open_file_limit_description();
    Par2Error::CreationValidation {
        path: path.display().to_string(),
        reason: format!(
            "cannot pin output for the transaction ({error}); \
             the transaction owns {set_size} files and needs one open descriptor per file, {limit}"
        ),
    }
}

#[cfg(unix)]
fn open_file_limit_description() -> String {
    match open_file_limits() {
        Some((soft, hard)) => {
            format!("RLIMIT_NOFILE soft={soft} hard={hard}")
        }
        None => "RLIMIT_NOFILE could not be read".to_string(),
    }
}

/// Windows has no `RLIMIT_NOFILE` analogue worth quoting: handles are bounded by
/// a per-process quota far above any recovery-volume count and by kernel pool,
/// neither of which reads back as a soft/hard pair. Saying so beats inventing a
/// number, and it points the reader at what a refusal here actually is.
#[cfg(windows)]
fn open_file_limit_description() -> String {
    "and Windows imposes no per-process descriptor limit at this scale, so this is a \
     sharing or access denial rather than exhaustion"
        .to_string()
}

#[cfg(unix)]
fn open_file_limits() -> Option<(u64, u64)> {
    // SAFETY: `getrlimit` fills a caller-provided `rlimit` and reports failure
    // through its return value; the struct is zeroed POD.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return None;
        }
        Some((limit.rlim_cur as u64, limit.rlim_max as u64))
    }
}

/// Raise the soft descriptor limit toward the hard limit, once per process.
///
/// Standard practice for a process that holds one descriptor per owned file:
/// the soft limit is a courtesy default (1024 on most Linux distributions, 256
/// on macOS) while the hard limit is the real ceiling, and raising the soft
/// limit needs no privilege. Failure is deliberately silent — the transaction
/// still refuses loudly if a pin cannot be opened, which is the check that
/// matters; this only widens the headroom before that happens.
#[cfg(unix)]
fn raise_open_file_limit() {
    static RAISED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    RAISED.get_or_init(|| {
        // SAFETY: both calls take a caller-provided `rlimit` and report failure
        // through their return value.
        unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                return;
            }
            if limit.rlim_cur >= limit.rlim_max {
                return;
            }
            // `rlim_cur = rlim_max` is the obvious move and it is wrong on
            // macOS, where the hard limit reads back as RLIM_INFINITY while the
            // kernel still refuses anything above `kern.maxfilesperproc`
            // (EINVAL, and no raise at all). Walk a ladder down from the hard
            // limit instead and keep the first value the kernel accepts.
            let hard = limit.rlim_max;
            let start = limit.rlim_cur;
            for candidate in [hard, 262_144, 65_536, 10_240, 4_096, 1_024] {
                if candidate <= start {
                    break;
                }
                let candidate = candidate.min(hard);
                let mut attempt = limit;
                attempt.rlim_cur = candidate;
                if libc::setrlimit(libc::RLIMIT_NOFILE, &attempt) == 0 {
                    return;
                }
            }
        }
    });
}

/// Nothing to raise off Unix. Windows pins handles rather than descriptors and
/// its per-process quota is orders of magnitude above any output set this
/// transaction can produce; wasip1 pins nothing at all.
#[cfg(not(unix))]
fn raise_open_file_limit() {}

struct InstalledTarget {
    path: PathBuf,
    identity: Option<FileIdentity>,
    /// The authority for "is this still our file". `None` only for targets
    /// this transaction never managed to pin, which cannot happen on the
    /// publish path -- a published target is a hard link to the staged inode
    /// the transaction still holds open.
    pin: Option<InodePin>,
}

struct BackupEntry {
    target: PathBuf,
    backup: PathBuf,
    namespace: PathBuf,
    identity: FileIdentity,
    /// Pinned before the backup rename, so the restore can prove it is moving
    /// back the same object it moved aside.
    pin: InodePin,
}

#[derive(Debug)]
enum PublishError {
    NotInstalled(std::io::Error),
    Installed {
        identity: FileIdentity,
        error: std::io::Error,
    },
}

impl PublishError {
    #[cfg(test)]
    fn into_io_error(self) -> std::io::Error {
        match self {
            Self::NotInstalled(error) | Self::Installed { error, .. } => error,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RollbackTarget {
    Missing,
    OwnedQuarantined(PathBuf),
    Unchanged,
}

impl RollbackTarget {
    fn can_restore_backup(&self) -> bool {
        matches!(self, Self::Missing | Self::OwnedQuarantined(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileIdentity {
    #[cfg(unix)]
    Unix {
        device: u64,
        inode: u64,
        // (device, inode) alone is forgeable by immediate inode reuse: ext4
        // hands a just-freed inode to the next creation, so a foreign file
        // written over a removed target can collide. Birth time
        // disambiguates recreation while surviving the transaction's own
        // renames (ctime would not). None where the filesystem cannot
        // report it, which degrades to the previous (device, inode) check.
        birth: Option<std::time::SystemTime>,
    },
    #[cfg(windows)]
    Windows {
        volume: u32,
        index: u64,
        // The counterpart of `birth`, added for the same reason and with the
        // same honest limit. `GetFileInformationByHandle` reports the creation
        // time in the very call that reports the index, so it costs nothing to
        // carry, and it discriminates a replacement the index pair alone would
        // not — but only outside NTFS file tunneling, which replays a removed
        // file's creation time onto a same-name, same-directory recreate
        // (measured 10/10 same-directory, 0/10 cross-directory). Every
        // comparison site here is same-name and same-directory, so this field
        // hardens the no-pin fallback and never stands in for the pin.
        //
        // Kept as raw FILETIME ticks (100 ns since 1601-01-01) rather than
        // converted to `SystemTime`: the only operation performed on it is
        // equality, and the conversion would add arithmetic that can only lose.
        // `None` where the volume reports no creation time at all (a zero
        // FILETIME), which degrades to the previous (volume, index) check
        // exactly as `birth` degrades on a filesystem without a birth time.
        birth: Option<u64>,
    },
    // wasip1 is not `unix`, and `std::os::wasi::fs::MetadataExt` (the stdlib
    // route to `dev`/`ino`) is still unstable behind `wasi_ext`, which this
    // crate's pinned stable toolchain cannot use. Without an identity the
    // publish step hard-errors with "staged output identity is unavailable",
    // which is what made PAR2 creation impossible on wasm. `libc` — already a
    // dependency — exposes `stat` on wasip1 and reports both fields, so the
    // same (device, inode) guarantee holds here. wasi's `filestat` has no
    // birth time, so `birth` is the documented degraded `None` case.
    #[cfg(target_os = "wasi")]
    Wasi {
        device: u64,
        inode: u64,
        birth: Option<std::time::SystemTime>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetSnapshot {
    Absent,
    File(FileIdentity),
    Directory,
    Symlink,
    Special,
}

#[cfg(windows)]
#[repr(C)]
struct WindowsFileTime {
    low_date_time: u32,
    high_date_time: u32,
}

// The layout must match `BY_HANDLE_FILE_INFORMATION` exactly, so the fields this
// module does not read are still declared. Only `creation_time`,
// `volume_serial_number` and the two `file_index_*` halves are consumed.
#[cfg(windows)]
#[repr(C)]
#[allow(dead_code)]
struct WindowsByHandleFileInformation {
    file_attributes: u32,
    creation_time: WindowsFileTime,
    last_access_time: WindowsFileTime,
    last_write_time: WindowsFileTime,
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[cfg(windows)]
#[allow(non_snake_case)]
unsafe extern "system" {
    fn GetFileInformationByHandle(
        file: std::os::windows::io::RawHandle,
        information: *mut WindowsByHandleFileInformation,
    ) -> i32;
}

impl FileIdentity {
    /// wasip1 identity via `libc::lstat`, mirroring the `unix` arm's
    /// `symlink_metadata` (lstat) semantics so a symlink is never followed.
    ///
    /// The caller has already established through `symlink_metadata` that the
    /// path is a regular file; this second call only retrieves the two fields
    /// stable Rust will not hand over on this target.
    #[cfg(target_os = "wasi")]
    fn from_wasi_path(path: &Path, metadata: &fs::Metadata) -> Option<Self> {
        let raw = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
        // SAFETY: `raw` is a valid NUL-terminated C string that outlives the
        // call, and `stat` is zero-initialized POD that `lstat` fully writes on
        // success. Failure is handled by returning `None`.
        let stat = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            if libc::lstat(raw.as_ptr(), &mut stat) != 0 {
                return None;
            }
            stat
        };
        Some(Self::Wasi {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
            birth: metadata.created().ok(),
        })
    }

    #[cfg(unix)]
    fn from_metadata(metadata: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;

        Some(Self::Unix {
            device: metadata.dev(),
            inode: metadata.ino(),
            birth: metadata.created().ok(),
        })
    }

    #[cfg(windows)]
    pub(crate) fn from_file(file: &File) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;

        let mut information = MaybeUninit::<WindowsByHandleFileInformation>::uninit();
        let succeeded =
            unsafe { GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) }
                != 0;
        if !succeeded {
            return Err(std::io::Error::last_os_error());
        }
        let information = unsafe { information.assume_init() };
        let birth = (u64::from(information.creation_time.high_date_time) << 32)
            | u64::from(information.creation_time.low_date_time);
        Ok(Self::Windows {
            volume: information.volume_serial_number,
            index: (u64::from(information.file_index_high) << 32)
                | u64::from(information.file_index_low),
            // A zero FILETIME is how a volume says it has no creation time to
            // report; the documented degraded case, not a valid timestamp.
            birth: (birth != 0).then_some(birth),
        })
    }
}

/// How many bytes each output of `plan` holds, the main file first.
fn output_lengths(
    plan: &Par2CreatePlan,
    critical: &[(ExpectedPacket, Vec<u8>)],
    creator: &[u8],
    index_len: u64,
) -> Result<Vec<u64>> {
    let critical_bytes: u64 = critical.iter().map(|(_, packet)| packet.len() as u64).sum();
    let tail = (creator.len() as u64).checked_add(index_len);
    let packet = recovery_packet_len(plan.slice_size)?;
    std::iter::once(0)
        .chain(plan.volumes.iter().map(|volume| volume.recovery_count))
        .map(|rows| {
            critical_copies(rows)
                .checked_mul(critical_bytes)
                .and_then(|bytes| bytes.checked_add(u64::from(rows).checked_mul(packet)?))
                .and_then(|bytes| bytes.checked_add(tail?))
                .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                    reason: "output byte count overflows".to_string(),
                })
        })
        .collect()
}

/// How often a volume of `rows` recovery packets repeats the critical packets.
fn critical_copies(rows: u32) -> u64 {
    u64::from(bit_length(rows)).max(1)
}

fn recovery_packet_len(slice_size: u64) -> Result<u64> {
    (HEADER_SIZE as u64 + 4)
        .checked_add(slice_size)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "recovery packet length overflows".to_string(),
        })
}

impl StagedOutputs<Box<dyn OutputFile>> {
    /// Open every output of `plan` with its length in `lengths` and write all
    /// but the recovery payloads.
    fn create(
        plan: &Par2CreatePlan,
        critical: &[(ExpectedPacket, Vec<u8>)],
        creator: &[u8],
        output: &AbortUnlessCommitted<'_>,
        lengths: &[u64],
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let mut volumes = Vec::with_capacity(plan.output_paths.len());
        for (path, &len) in plan.output_paths.iter().zip(lengths) {
            check_cancel(cancellation)?;
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| Par2Error::InvalidCreationOptions {
                    reason: "creation plan output has no file name".to_string(),
                })?;
            volumes.push(VolumeState {
                stage_path: path.clone(),
                target_path: path.clone(),
                file: output.create(name, len)?,
                expected: Vec::new(),
                recovery_slots: Vec::new(),
            });
        }
        let mut staged = Self {
            volumes,
            locations: Vec::with_capacity(plan.recovery_count as usize),
            critical_offsets: Vec::new(),
            planned_targets: Vec::new(),
            planned_pins: Vec::new(),
            committed: false,
        };

        let mut offset = 0;
        for critical_index in 0..critical.len() {
            check_cancel(cancellation)?;
            append_critical_packet(&mut staged, 0, &mut offset, critical_index, critical)?;
        }
        check_cancel(cancellation)?;
        append_packet(
            &mut staged.volumes[0],
            &mut offset,
            ExpectedPacket::Creator,
            creator,
        )?;

        for (volume_offset, volume_plan) in plan.volumes.iter().enumerate() {
            check_cancel(cancellation)?;
            let volume_index = volume_offset + 1;
            let mut offset = 0;
            if volume_plan.recovery_count == 0 {
                for critical_index in 0..critical.len() {
                    check_cancel(cancellation)?;
                    append_critical_packet(
                        &mut staged,
                        volume_index,
                        &mut offset,
                        critical_index,
                        critical,
                    )?;
                }
            } else {
                let copies = critical_copies(volume_plan.recovery_count);
                let critical_count = critical.len() as u64;
                let mut packet_count = 0u64;
                let mut next_critical = 0usize;
                for row in 0..volume_plan.recovery_count {
                    check_cancel(cancellation)?;
                    let exponent = volume_plan.first_exponent + row;
                    let global_index = staged.locations.len();
                    append_recovery_slot(
                        &mut staged,
                        volume_index,
                        &mut offset,
                        global_index,
                        exponent,
                        plan,
                        cancellation,
                    )?;
                    packet_count = packet_count
                        .checked_add(copies.checked_mul(critical_count).ok_or_else(|| {
                            Par2Error::ResourceLimitExceeded {
                                reason: "critical packet interleaving count overflows".to_string(),
                            }
                        })?)
                        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                            reason: "critical packet interleaving count overflows".to_string(),
                        })?;
                    while packet_count >= volume_plan.recovery_count as u64 {
                        check_cancel(cancellation)?;
                        append_critical_packet(
                            &mut staged,
                            volume_index,
                            &mut offset,
                            next_critical,
                            critical,
                        )?;
                        next_critical = (next_critical + 1) % critical.len();
                        packet_count -= volume_plan.recovery_count as u64;
                    }
                }
            }
            check_cancel(cancellation)?;
            append_packet(
                &mut staged.volumes[volume_index],
                &mut offset,
                ExpectedPacket::Creator,
                creator,
            )?;
        }
        Ok(staged)
    }

    /// Forget the recovery data written so far; the same files take it again
    /// at the same offsets.
    fn restart_recovery(&mut self, set_id: RecoverySetId) {
        for slot in self
            .volumes
            .iter_mut()
            .flat_map(|volume| &mut volume.recovery_slots)
        {
            slot.bytes_written = 0;
            slot.hasher = recovery_hasher(set_id, slot.exponent);
        }
    }

    /// Append the same packet to every output.
    #[cfg(feature = "blake3")]
    fn append_to_every_output(
        &mut self,
        expected: ExpectedPacket,
        packet: &[u8],
        cancellation: &CancellationToken,
    ) -> Result<()> {
        for volume in &mut self.volumes {
            check_cancel(cancellation)?;
            let mut end = volume_len(volume)?;
            append_packet(volume, &mut end, expected.clone(), packet)?;
        }
        Ok(())
    }

    /// Check every output against the layout it was written from, without
    /// reading it back, then finish it.
    ///
    /// Every packet was built in memory with its MD5 taken from the same
    /// bytes handed to the writer (critical packets when encoded, recovery
    /// packets as their chunks were stored), and every write either wrote
    /// all its bytes or failed the creation. What remains to prove is that
    /// those writes add up to the planned volume: each recovery payload
    /// received exactly `slice_size` bytes in order (`place_recovery_chunk`
    /// refuses any other chunk), and the packets back to back are the length
    /// the output was opened with.
    fn finish(
        mut self,
        slice_size: u64,
        lengths: &[u64],
        cancellation: &CancellationToken,
    ) -> Result<()> {
        for (volume, &length) in std::mem::take(&mut self.volumes).into_iter().zip(lengths) {
            check_cancel(cancellation)?;
            validate_staged_layout(&volume, slice_size, length)?;
            volume.file.finish()?;
        }
        validation_checkpoint(cancellation);
        check_cancel(cancellation)
    }
}

fn volume_len<F: VolumeFile>(volume: &VolumeState<F>) -> Result<u64> {
    volume
        .expected
        .iter()
        .try_fold(0u64, |end, (_, length)| end.checked_add(*length))
        .ok_or_else(|| validation_error(&volume.stage_path, "packet offsets overflow".to_string()))
}

impl<F: VolumeFile> StagedOutputs<F> {
    /// Replace every staged critical packet with the one built from the
    /// hydrated sources.
    ///
    /// Same packets, same order, same offsets: only the bodies' hash bytes and
    /// the headers' packet MD5s were unknown when the layout was written. The
    /// length equality is checked rather than assumed, because a length change
    /// would mean the layout itself was built from something other than the
    /// sources being written, and that must be an error, not a silent overlap.
    fn rewrite_critical_packets(
        &mut self,
        critical: &[(ExpectedPacket, Vec<u8>)],
        cancellation: &CancellationToken,
    ) -> Result<()> {
        for location in &self.critical_offsets {
            check_cancel(cancellation)?;
            let (_, packet) = critical.get(location.critical_index).ok_or_else(|| {
                Par2Error::CreationValidation {
                    path: self.volumes[location.volume_index]
                        .stage_path
                        .display()
                        .to_string(),
                    reason: "critical packet set changed after staging".to_string(),
                }
            })?;
            let volume = &self.volumes[location.volume_index];
            if packet.len() != location.len {
                return Err(Par2Error::CreationValidation {
                    path: volume.stage_path.display().to_string(),
                    reason: "critical packet length changed after staging".to_string(),
                });
            }
            volume.file.write_all_at(location.offset, packet)?;
        }
        Ok(())
    }

    fn finish_recovery_headers(
        &mut self,
        slice_size: usize,
        set_id: RecoverySetId,
        cancellation: &CancellationToken,
        observer: Option<&dyn super::CreateByteObserver>,
        mut packed: impl Iterator<Item = [u8; 16]>,
    ) -> Result<()> {
        for volume in &mut self.volumes {
            for slot in &mut volume.recovery_slots {
                check_cancel(cancellation)?;
                if slot.bytes_written != slice_size as u64 {
                    return Err(Par2Error::CreationValidation {
                        path: volume.stage_path.display().to_string(),
                        reason: format!(
                            "recovery exponent {} received {} of {} bytes",
                            slot.exponent, slot.bytes_written, slice_size
                        ),
                    });
                }
                let packet_length = recovery_packet_len(slice_size as u64)?;
                // Packed groups follow the global output order, including across
                // volume boundaries. Any trailing rows use their streaming state.
                let hash = packed.next().unwrap_or_else(|| {
                    std::mem::replace(&mut slot.hasher, Md5State::new()).finalize()
                });
                if let Some(observer) = observer {
                    observer.recovery_header(slot.exponent, hash)?;
                }
                let header = encode_header(
                    crate::packet::header::TYPE_RECOVERY,
                    set_id,
                    packet_length,
                    hash,
                )?;
                volume.file.write_all_at(slot.header_offset, &header)?;
            }
        }
        Ok(())
    }
}

impl StagedOutputs {
    fn commit(self, overwrite: bool, cancellation: &CancellationToken) -> Result<()> {
        self.commit_with_publish_hook(overwrite, cancellation, |_, _| {
            publish_checkpoint(cancellation)
        })
    }

    fn commit_with_publish_hook<F>(
        self,
        overwrite: bool,
        cancellation: &CancellationToken,
        before_publish: F,
    ) -> Result<()>
    where
        F: FnMut(&Path, &Path),
    {
        self.commit_with_transaction_hooks(overwrite, cancellation, |_, _| {}, before_publish)
    }

    fn commit_with_transaction_hooks<F, G>(
        mut self,
        overwrite: bool,
        cancellation: &CancellationToken,
        mut before_backup_rename: F,
        mut before_publish: G,
    ) -> Result<()>
    where
        F: FnMut(&Path, &Path),
        G: FnMut(&Path, &Path),
    {
        // No storage barrier anywhere in the transaction: durability of the
        // published set is the caller's to arrange, by syncing the outputs
        // (and their directory) after `create` returns.
        let volumes = std::mem::take(&mut self.volumes);
        let stage_paths = volumes
            .iter()
            .map(|volume| volume.stage_path.clone())
            .collect::<Vec<_>>();
        let targets = volumes
            .iter()
            .map(|volume| volume.target_path.clone())
            .collect::<Vec<_>>();
        // The write handles are NOT dropped here any more. Publishing hard
        // links the stage onto the target, so each of these handles already
        // references the inode the published target names -- the pin the
        // rollback path needs, for free, with no second open.
        let mut stage_handles = volumes
            .into_iter()
            .map(|volume| Some(volume.file))
            .collect::<Vec<_>>();
        let planned_targets = std::mem::take(&mut self.planned_targets);
        let planned_pins = std::mem::take(&mut self.planned_pins);

        let mut backups = Vec::<BackupEntry>::new();
        let mut installed = Vec::<InstalledTarget>::new();
        let result = (|| {
            if planned_targets.len() != targets.len() {
                return Err(Par2Error::InvalidCreationOptions {
                    reason: "creation target snapshot count is inconsistent".to_string(),
                });
            }
            if overwrite {
                for (index, target) in targets.iter().enumerate() {
                    if cancellation.is_cancelled() {
                        return Err(Par2Error::Cancelled);
                    }
                    let planned = planned_targets[index];
                    let current = capture_target_snapshot(target).map_err(Par2Error::Io)?;
                    // Numbers first, then the pin: the snapshot catches a
                    // type change (file -> directory), and the pin catches a
                    // same-numbers replacement the snapshot cannot see.
                    let pinned_object_intact =
                        match planned_pins.get(index).and_then(Option::as_ref) {
                            Some(pin) => pin.still_at(target).map_err(Par2Error::Io)?,
                            None => true,
                        };
                    if current != planned || !pinned_object_intact {
                        return Err(Par2Error::CreationValidation {
                            path: target.display().to_string(),
                            reason: "output target changed after planning".to_string(),
                        });
                    }
                    if matches!(planned, TargetSnapshot::Directory) {
                        return Err(Par2Error::UnsafeCreationOutput {
                            path: target.display().to_string(),
                            reason: "output path is a directory".to_string(),
                        });
                    }
                    if matches!(planned, TargetSnapshot::Absent) {
                        continue;
                    }
                    let TargetSnapshot::File(_) = planned else {
                        return Err(Par2Error::UnsafeCreationOutput {
                            path: target.display().to_string(),
                            reason: "output path is not a regular file".to_string(),
                        });
                    };
                    // Pinned before the rename, so the handle follows the file
                    // into the backup name and the restore can prove it is
                    // moving back the same object.
                    let pin = InodePin::open(target, targets.len())?;
                    let (namespace, backup) = reserve_backup_namespace(target, index)?;
                    before_backup_rename(target, &backup);
                    if let Err(error) = fs::rename(target, &backup) {
                        let _ = fs::remove_dir(&namespace);
                        return Err(Par2Error::Io(error));
                    }
                    let moved = capture_target_snapshot(&backup).map_err(Par2Error::Io)?;
                    if moved != planned {
                        match restore_moved_target(&backup, target, moved) {
                            Ok(true) => {
                                fs::remove_dir(&namespace).map_err(|error| {
                                    backup_recovery_error(
                                        target,
                                        &backup,
                                        format!("output backup cleanup failed: {error}"),
                                    )
                                })?;
                            }
                            Ok(false) => {
                                return Err(backup_recovery_error(
                                    target,
                                    &backup,
                                    "output restore found an occupied target".to_string(),
                                ));
                            }
                            Err(error) => {
                                return Err(backup_recovery_error(
                                    target,
                                    &backup,
                                    format!("output restore failed: {error}"),
                                ));
                            }
                        }
                        return Err(Par2Error::CreationValidation {
                            path: target.display().to_string(),
                            reason: "output target changed while reserving backup".to_string(),
                        });
                    }
                    let TargetSnapshot::File(identity) = moved else {
                        return Err(Par2Error::CreationValidation {
                            path: target.display().to_string(),
                            reason: "output identity is unavailable".to_string(),
                        });
                    };
                    backups.push(BackupEntry {
                        target: target.clone(),
                        backup,
                        namespace,
                        identity,
                        pin,
                    });
                }
            }
            // The last point a cancel is honoured. Once the first output is
            // linked the loop runs to the end: stopping part way would leave
            // the installed outputs in quarantine, which a cancel must not.
            if cancellation.is_cancelled() {
                return Err(Par2Error::Cancelled);
            }
            for (index, (stage, target)) in stage_paths.iter().zip(targets.iter()).enumerate() {
                let pin = stage_handles
                    .get_mut(index)
                    .and_then(|slot| slot.take())
                    .map(InodePin::adopt);
                let identity = match publish_no_replace_with_tracking(stage, target, || {
                    before_publish(stage, target)
                }) {
                    Ok(identity) => identity,
                    Err(PublishError::Installed { identity, error }) => {
                        installed.push(InstalledTarget {
                            path: target.clone(),
                            identity: Some(identity),
                            pin,
                        });
                        return Err(Par2Error::Io(error));
                    }
                    Err(PublishError::NotInstalled(error)) => {
                        if error.kind() == std::io::ErrorKind::AlreadyExists {
                            return Err(Par2Error::CreationOutputExists {
                                path: target.display().to_string(),
                            });
                        }
                        return Err(Par2Error::Io(error));
                    }
                };
                installed.push(InstalledTarget {
                    path: target.clone(),
                    identity: Some(identity),
                    pin,
                });
            }
            Ok(())
        })();

        if let Err(error) = result {
            let mut restorable_targets = Vec::new();
            let mut rollback_error = None;
            for installed_target in installed.iter().rev() {
                match quarantine_owned_target(installed_target) {
                    Ok(rollback) => {
                        if rollback.can_restore_backup() {
                            restorable_targets.push(installed_target.path.clone());
                        }
                    }
                    Err(error) => {
                        if rollback_error.is_none() {
                            rollback_error = Some(error);
                        }
                    }
                }
            }
            if overwrite {
                for backup_entry in backups.iter().rev() {
                    if !installed
                        .iter()
                        .any(|installed_target| installed_target.path == backup_entry.target)
                        || restorable_targets
                            .iter()
                            .any(|restorable| restorable == &backup_entry.target)
                    {
                        // Restore without replacement. Rollback keeps the
                        // private backup recoverable because stable Rust has
                        // no cross-platform handle-bound unlink primitive.
                        // Pin first, recorded identity second: the pin cannot
                        // be fooled by a foreign file that inherited the
                        // backup's inode number.
                        let backup_is_ours = backup_entry
                            .pin
                            .still_at(&backup_entry.backup)
                            .unwrap_or(false);
                        let identity = target_file_identity(&backup_entry.backup);
                        if !backup_is_ours
                            || !matches!(identity, Ok(Some(identity)) if identity == backup_entry.identity)
                        {
                            if rollback_error.is_none() {
                                rollback_error = Some(match identity {
                                    Err(error) => Par2Error::Io(error),
                                    Ok(_) => Par2Error::CreationValidation {
                                        path: backup_entry.target.display().to_string(),
                                        reason: "backup identity changed during restore"
                                            .to_string(),
                                    },
                                });
                            }
                            continue;
                        }
                        match restore_moved_target(
                            &backup_entry.backup,
                            &backup_entry.target,
                            TargetSnapshot::File(backup_entry.identity),
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                if rollback_error.is_none() {
                                    rollback_error = Some(backup_recovery_error(
                                        &backup_entry.target,
                                        &backup_entry.backup,
                                        "output restore lost a replacement race".to_string(),
                                    ));
                                }
                            }
                            Err(error) => {
                                if rollback_error.is_none() {
                                    rollback_error = Some(backup_recovery_error(
                                        &backup_entry.target,
                                        &backup_entry.backup,
                                        format!("output restore failed: {error}"),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            for backup_entry in &backups {
                if !backup_entry.backup.exists() {
                    let _ = fs::remove_dir(&backup_entry.namespace);
                }
            }
            for stage in &stage_paths {
                let _ = fs::remove_file(stage);
            }
            return Err(rollback_error.unwrap_or(error));
        }
        let mut cleanup_error = None;
        for backup_entry in backups {
            match target_file_identity(&backup_entry.backup) {
                Ok(Some(identity)) if identity == backup_entry.identity => {
                    if let Err(error) = fs::remove_file(&backup_entry.backup) {
                        if cleanup_error.is_none() {
                            cleanup_error = Some(backup_recovery_error(
                                &backup_entry.target,
                                &backup_entry.backup,
                                format!("output backup cleanup failed: {error}"),
                            ));
                        }
                    } else if let Err(error) = fs::remove_dir(&backup_entry.namespace)
                        && cleanup_error.is_none()
                    {
                        cleanup_error = Some(backup_recovery_error(
                            &backup_entry.target,
                            &backup_entry.namespace,
                            format!("output backup namespace cleanup failed: {error}"),
                        ));
                    }
                }
                Ok(_) => {
                    if cleanup_error.is_none() {
                        cleanup_error = Some(backup_recovery_error(
                            &backup_entry.target,
                            &backup_entry.backup,
                            "output backup changed before cleanup".to_string(),
                        ));
                    }
                }
                Err(error) => {
                    if cleanup_error.is_none() {
                        cleanup_error = Some(backup_recovery_error(
                            &backup_entry.target,
                            &backup_entry.backup,
                            format!("output backup cleanup could not be verified: {error}"),
                        ));
                    }
                }
            }
        }
        self.committed = true;
        cleanup_error.map_or(Ok(()), Err)
    }
}

impl<F: VolumeFile> Drop for StagedOutputs<F> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        F::discard(std::mem::take(&mut self.volumes));
    }
}

fn cleanup_stage_files(volumes: Vec<VolumeState>) {
    let stage_paths = volumes
        .iter()
        .map(|volume| volume.stage_path.clone())
        .collect::<Vec<_>>();
    drop(volumes);
    for stage_path in stage_paths {
        let _ = fs::remove_file(stage_path);
    }
}

/// Create `plan` into `output`: every file opened and laid out before the
/// encode, filled in place by it, and committed once all of them are whole.
pub(super) fn write_outputs(
    plan: &Par2CreatePlan,
    sources: Vec<CreationSource>,
    identities: &SourceIdentities,
    options: &Par2CreatorOptions,
    mut backend: SelectedBackend,
    observer: Option<&dyn super::CreateByteObserver>,
    output: &dyn CreationOutput,
) -> Result<Par2CreateOutcome> {
    check_cancel(&options.cancellation)?;
    let output = AbortUnlessCommitted {
        output,
        created: Cell::new(false),
        committed: Cell::new(false),
    };
    let bytes_written = write_set(
        plan,
        sources,
        identities,
        options,
        &mut backend,
        observer,
        &output,
    )?;
    output.commit()?;
    Ok(Par2CreateOutcome {
        recovery_set_id: plan.recovery_set_id,
        main_path: plan.main_path.clone(),
        volume_paths: plan.volume_paths.clone(),
        output_paths: plan.output_paths.clone(),
        source_slice_count: plan.source_slice_count,
        recovery_count: plan.recovery_count,
        bytes_written,
        dry_run: false,
        requested_backend: plan.backend,
        selected_backend: selected_policy(&backend),
    })
}

/// Write and finish every output of `plan`; returns their bytes.
fn write_set(
    plan: &Par2CreatePlan,
    mut sources: Vec<CreationSource>,
    identities: &SourceIdentities,
    options: &Par2CreatorOptions,
    backend: &mut SelectedBackend,
    observer: Option<&dyn super::CreateByteObserver>,
    output: &AbortUnlessCommitted<'_>,
) -> Result<u64> {
    let cancellation = &options.cancellation;
    let slice_size =
        usize::try_from(plan.slice_size).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "slice size exceeds addressable memory".to_string(),
        })?;
    let mut writer = RecoveryWriter {
        plan,
        output,
        cancellation,
        slice_size,
        observer,
        lengths: Vec::new(),
        staged: None,
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        row_hashes: Vec::new(),
    };
    let hashed_late = encode_set(
        plan,
        &mut sources,
        identities,
        options,
        backend,
        observer,
        &mut writer,
    )?;
    let RecoveryWriter {
        lengths, staged, ..
    } = writer;
    let mut staged = staged.ok_or_else(not_opened)?;
    if hashed_late {
        // Same packets at the same offsets, now with the hashes the
        // encode produced; the staged layout never depended on their
        // values.
        let critical = build_critical_packets(plan, &sources)?;
        staged.rewrite_critical_packets(&critical, cancellation)?;
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    let packed = writer
        .row_hashes
        .into_iter()
        .flat_map(RecoveryGroup::finish);
    #[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
    let packed = std::iter::empty();
    staged.finish_recovery_headers(
        slice_size,
        plan.recovery_set_id,
        cancellation,
        observer,
        packed,
    )?;

    #[cfg(feature = "blake3")]
    if let Some(observer) = observer {
        check_cancel(cancellation)?;
        if staged
            .volumes
            .iter()
            .map(|volume| volume.expected.len() + 1)
            .sum::<usize>()
            > crate::blake3_extension::MAX_PACKETS
        {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "BLAKE3 index output exceeds one million packets".into(),
            });
        }
        // Every digest the index records is final once the recovery
        // headers are written.
        let metadata = build_critical_packets(plan, &sources)?;
        let packet =
            observer.finish_attempt(&mut metadata.iter().map(|(_, bytes)| bytes.as_slice()))?;
        // The same bytes end the index file and every recovery volume, so
        // any one output carries a usable copy. Written before the layout
        // check, which covers them.
        staged.append_to_every_output(ExpectedPacket::Blake3Index, &packet, cancellation)?;
    }
    #[cfg(test)]
    if validation_fault::armed() {
        staged.append_stray_byte_to_a_recovery_volume()?;
    }
    staged.finish(plan.slice_size, &lengths, cancellation)?;
    lengths
        .iter()
        .try_fold(0u64, |total, length| total.checked_add(*length))
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "output byte count overflows".to_string(),
        })
}

/// A creation's destination, told to abort when the creation ends, however it
/// ends, after opening a file and before committing.
struct AbortUnlessCommitted<'a> {
    output: &'a dyn CreationOutput,
    created: Cell<bool>,
    committed: Cell<bool>,
}

impl AbortUnlessCommitted<'_> {
    fn create(&self, name: &str, len: u64) -> Result<Box<dyn OutputFile>> {
        self.created.set(true);
        self.output.create(name, len)
    }

    fn commit(&self) -> Result<()> {
        self.committed.set(true);
        self.output.commit()
    }
}

impl Drop for AbortUnlessCommitted<'_> {
    fn drop(&mut self) {
        if self.created.get() && !self.committed.get() {
            self.output.abort();
        }
    }
}

/// Files staged beside their targets on the local filesystem and published
/// together; those not published are removed when this is dropped.
#[derive(Default)]
pub(super) struct LocalTransaction {
    stages: Vec<LocalStage>,
}

struct LocalStage {
    stage_path: PathBuf,
    target_path: PathBuf,
    /// What the target was when it was approved, and the pin on it.
    planned: TargetSnapshot,
    pin: Option<InodePin>,
    /// The written file, once finished.
    finished: Arc<Mutex<Option<File>>>,
}

struct StagedFile {
    file: File,
    stage_path: PathBuf,
    len: u64,
    finished: Arc<Mutex<Option<File>>>,
}

impl OutputFile for StagedFile {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.file.write_all_at(offset, data)
    }

    fn finish(self: Box<Self>) -> Result<()> {
        let length = self.file.metadata().map_err(Par2Error::Io)?.len();
        if length != self.len {
            return Err(validation_error(
                &self.stage_path,
                format!(
                    "packet stream ends at {}, file length is {length}",
                    self.len
                ),
            ));
        }
        *lock(&self.finished) = Some(self.file);
        Ok(())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Pin what stands at `target`, one of `count` outputs.
fn pin_target(target: &Path, planned: TargetSnapshot, count: usize) -> Result<Option<InodePin>> {
    match planned {
        TargetSnapshot::Absent => Ok(None),
        _ => InodePin::open(target, count).map(Some),
    }
}

impl LocalTransaction {
    /// Stage a file of `len` bytes for `target`, where `planned` was found.
    pub(super) fn stage(
        &mut self,
        target: PathBuf,
        planned: TargetSnapshot,
        len: u64,
    ) -> Result<Box<dyn OutputFile>> {
        raise_open_file_limit();
        let pin = pin_target(&target, planned, self.stages.len() + 1)?;
        self.stage_pinned(target, planned, pin, len)
    }

    fn stage_pinned(
        &mut self,
        target_path: PathBuf,
        planned: TargetSnapshot,
        pin: Option<InodePin>,
        len: u64,
    ) -> Result<Box<dyn OutputFile>> {
        let (stage_path, file) = create_stage_file(&target_path, self.stages.len())?;
        let finished = Arc::new(Mutex::new(None));
        self.stages.push(LocalStage {
            stage_path: stage_path.clone(),
            target_path,
            planned,
            pin,
            finished: Arc::clone(&finished),
        });
        Ok(Box::new(StagedFile {
            file,
            stage_path,
            len,
            finished,
        }))
    }

    /// Give every staged file its name.
    pub(super) fn publish(
        mut self,
        overwrite: bool,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let files = self
            .stages
            .iter()
            .map(|stage| {
                lock(&stage.finished).take().ok_or_else(|| {
                    validation_error(&stage.stage_path, "output was not finished".to_string())
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut staged = StagedOutputs {
            volumes: Vec::with_capacity(files.len()),
            locations: Vec::new(),
            critical_offsets: Vec::new(),
            planned_targets: Vec::with_capacity(files.len()),
            planned_pins: Vec::with_capacity(files.len()),
            committed: false,
        };
        for (stage, file) in std::mem::take(&mut self.stages).into_iter().zip(files) {
            staged.planned_targets.push(stage.planned);
            staged.planned_pins.push(stage.pin);
            staged.volumes.push(VolumeState {
                stage_path: stage.stage_path,
                target_path: stage.target_path,
                file,
                expected: Vec::new(),
                recovery_slots: Vec::new(),
            });
        }
        staged.commit(overwrite, cancellation)
    }
}

impl Drop for LocalTransaction {
    fn drop(&mut self) {
        for stage in std::mem::take(&mut self.stages) {
            // The handle goes before the name it is open under.
            drop(lock(&stage.finished).take());
            let _ = fs::remove_file(&stage.stage_path);
        }
    }
}

/// The outputs of a plan at the local paths it settled.
pub(super) struct PlannedFiles<'a> {
    overwrite: bool,
    cancellation: &'a CancellationToken,
    state: Mutex<PlannedState>,
}

struct PlannedState {
    /// The planned outputs not opened yet, in the plan's order.
    targets: std::vec::IntoIter<(PathBuf, TargetSnapshot, Option<InodePin>)>,
    transaction: LocalTransaction,
}

impl<'a> PlannedFiles<'a> {
    pub(super) fn new(
        plan: &Par2CreatePlan,
        overwrite: bool,
        cancellation: &'a CancellationToken,
    ) -> Result<Self> {
        // One descriptor per owned file is held for the whole transaction (see
        // `InodePin`), so widen the soft limit toward the hard one before the
        // first is opened.
        raise_open_file_limit();
        // Pinned before anything is staged: a target that vanishes between here
        // and the commit check must not be able to hand its inode to a
        // replacement that then reads as "unchanged since planning".
        let targets = plan
            .output_paths
            .iter()
            .zip(&plan.target_snapshots)
            .map(|(target, &planned)| {
                let pin = pin_target(target, planned, plan.output_paths.len())?;
                Ok((target.clone(), planned, pin))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            overwrite,
            cancellation,
            state: Mutex::new(PlannedState {
                targets: targets.into_iter(),
                transaction: LocalTransaction::default(),
            }),
        })
    }
}

impl CreationOutput for PlannedFiles<'_> {
    fn create(&self, name: &str, len: u64) -> Result<Box<dyn OutputFile>> {
        let mut state = lock(&self.state);
        let (target, planned, pin) = state
            .targets
            .next()
            .ok_or_else(|| validation_error(Path::new(name), "output was not planned".into()))?;
        state.transaction.stage_pinned(target, planned, pin, len)
    }

    fn commit(&self) -> Result<()> {
        std::mem::take(&mut lock(&self.state).transaction)
            .publish(self.overwrite, self.cancellation)
    }

    fn abort(&self) {
        drop(std::mem::take(&mut lock(&self.state).transaction));
    }
}

fn build_critical_packets(
    plan: &Par2CreatePlan,
    sources: &[CreationSource],
) -> Result<Vec<(ExpectedPacket, Vec<u8>)>> {
    critical_packets_for(plan.slice_size, plan.recovery_set_id, sources)
}

/// The main, file description and slice checksum packets of a set whose
/// `sources` are in file-identifier order.
pub(crate) fn critical_packets_for(
    slice_size: u64,
    recovery_set_id: RecoverySetId,
    sources: &[CreationSource],
) -> Result<Vec<(ExpectedPacket, Vec<u8>)>> {
    let mut main_body = Vec::with_capacity(12 + sources.len() * 16);
    main_body.extend_from_slice(&slice_size.to_le_bytes());
    main_body.extend_from_slice(&(sources.len() as u32).to_le_bytes());
    for source in sources {
        main_body.extend_from_slice(source.file_id.as_bytes());
    }
    let mut packets = Vec::with_capacity(1 + sources.len() * 2);
    packets.push((
        ExpectedPacket::Main,
        encode_packet(
            crate::packet::header::TYPE_MAIN,
            recovery_set_id,
            &main_body,
        )?,
    ));
    for source in sources {
        let mut body = Vec::with_capacity(56 + source.par2_name.len() + 3);
        body.extend_from_slice(source.file_id.as_bytes());
        body.extend_from_slice(&source.hash_full);
        body.extend_from_slice(&source.hash_16k);
        body.extend_from_slice(&source.file_length.to_le_bytes());
        body.extend_from_slice(source.par2_name.as_bytes());
        pad_body(&mut body)?;
        packets.push((
            ExpectedPacket::FileDescription,
            encode_packet(
                crate::packet::header::TYPE_FILE_DESC,
                recovery_set_id,
                &body,
            )?,
        ));
    }
    for source in sources {
        let mut body = Vec::with_capacity(16 + source.slice_checksums.len() * 20);
        body.extend_from_slice(source.file_id.as_bytes());
        for checksum in &source.slice_checksums {
            body.extend_from_slice(&checksum.md5);
            body.extend_from_slice(&checksum.crc32.to_le_bytes());
        }
        pad_body(&mut body)?;
        packets.push((
            ExpectedPacket::InputFileSliceChecksum,
            encode_packet(crate::packet::header::TYPE_IFSC, recovery_set_id, &body)?,
        ));
    }
    Ok(packets)
}

pub(crate) fn encode_creator_packet(set_id: RecoverySetId) -> Result<Vec<u8>> {
    let mut body = CREATOR_ID.to_vec();
    pad_body(&mut body)?;
    encode_packet(TYPE_CREATOR, set_id, &body)
}

/// Stage one copy of one critical packet and remember where it landed.
fn append_critical_packet<F: VolumeFile>(
    staged: &mut StagedOutputs<F>,
    volume_index: usize,
    end: &mut u64,
    critical_index: usize,
    critical: &[(ExpectedPacket, Vec<u8>)],
) -> Result<()> {
    let (expected, packet) = &critical[critical_index];
    let volume =
        staged
            .volumes
            .get_mut(volume_index)
            .ok_or_else(|| Par2Error::CreationValidation {
                path: "critical packet output".to_string(),
                reason: "critical packet volume index is out of range".to_string(),
            })?;
    let offset = *end;
    append_packet(volume, end, expected.clone(), packet)?;
    staged.critical_offsets.push(CriticalLocation {
        volume_index,
        offset,
        critical_index,
        len: packet.len(),
    });
    Ok(())
}

/// Write `packet` at `end`, where the volume's packets end so far, and move
/// `end` behind it.
fn append_packet<F: VolumeFile>(
    volume: &mut VolumeState<F>,
    end: &mut u64,
    expected: ExpectedPacket,
    packet: &[u8],
) -> Result<()> {
    volume.file.write_all_at(*end, packet)?;
    *end += packet.len() as u64;
    volume.expected.push((expected, packet.len() as u64));
    Ok(())
}

fn recovery_hasher(set_id: RecoverySetId, exponent: RecoveryExponent) -> Md5State {
    let mut hasher = start_streamed_hash(set_id, crate::packet::header::TYPE_RECOVERY);
    hasher.update(&exponent.to_le_bytes());
    hasher
}

fn append_recovery_slot<F: VolumeFile>(
    staged: &mut StagedOutputs<F>,
    volume_index: usize,
    end: &mut u64,
    global_index: usize,
    exponent: RecoveryExponent,
    plan: &Par2CreatePlan,
    cancellation: &CancellationToken,
) -> Result<()> {
    check_cancel(cancellation)?;
    let packet_length = recovery_packet_len(plan.slice_size)?;
    let volume =
        staged
            .volumes
            .get_mut(volume_index)
            .ok_or_else(|| Par2Error::CreationValidation {
                path: plan.output_paths.get(volume_index).map_or_else(
                    || "recovery output".to_string(),
                    |path| path.display().to_string(),
                ),
                reason: "recovery volume index is out of range".to_string(),
            })?;
    let header_offset = *end;
    let mut prologue = [0u8; HEADER_SIZE + 4];
    prologue[..HEADER_SIZE].copy_from_slice(&encode_header(
        crate::packet::header::TYPE_RECOVERY,
        plan.recovery_set_id,
        packet_length,
        [0; 16],
    )?);
    prologue[HEADER_SIZE..].copy_from_slice(&exponent.to_le_bytes());
    volume.file.write_all_at(header_offset, &prologue)?;
    let data_offset = header_offset + prologue.len() as u64;
    // The payload is left for the encode to write: `place_recovery_chunk`
    // admits only the chunk that starts at `bytes_written`, and
    // `finish_recovery_headers` refuses a slot short of `slice_size`, so every
    // payload byte is written before the output is finished. Every volume
    // ends with a creator packet, so no payload is ever the end of the file.
    *end = header_offset.checked_add(packet_length).ok_or_else(|| {
        Par2Error::ResourceLimitExceeded {
            reason: "recovery payload offset overflows".to_string(),
        }
    })?;
    check_cancel(cancellation)?;
    volume
        .expected
        .push((ExpectedPacket::Recovery, packet_length));
    let slot_index = volume.recovery_slots.len();
    volume.recovery_slots.push(RecoverySlot {
        output_index: global_index,
        exponent,
        header_offset,
        data_offset,
        bytes_written: 0,
        hasher: recovery_hasher(plan.recovery_set_id, exponent),
    });
    if global_index != staged.locations.len() {
        return Err(Par2Error::CreationValidation {
            path: volume.stage_path.display().to_string(),
            reason: "recovery output order is inconsistent".to_string(),
        });
    }
    staged.locations.push(RecoveryLocation {
        volume_index,
        slot_index,
    });
    Ok(())
}

fn validate_staged_layout<F: VolumeFile>(
    volume: &VolumeState<F>,
    slice_size: u64,
    length: u64,
) -> Result<()> {
    for slot in &volume.recovery_slots {
        if slot.bytes_written != slice_size {
            return Err(validation_error(
                &volume.stage_path,
                format!(
                    "recovery exponent {} received {} of {slice_size} bytes",
                    slot.exponent, slot.bytes_written
                ),
            ));
        }
    }
    let layout_end = volume_len(volume)?;
    if length != layout_end {
        return Err(validation_error(
            &volume.stage_path,
            format!("packet stream ends at {layout_end}, output length is {length}"),
        ));
    }
    Ok(())
}

#[cfg(any(test, all(target_arch = "wasm32", target_feature = "simd128")))]
/// Four equally striped packet digests. The 36-byte prefix leaves 28 bytes
/// to complete the first MD5 block. Keep only the partial block between
/// stripes and lend all intervening whole blocks directly to the kernel.
struct RecoveryGroup {
    stream: crate::md5_simd::Md5MultiStream,
    heads: [[u8; 64]; 4],
    held: usize,
}

#[cfg(any(test, all(target_arch = "wasm32", target_feature = "simd128")))]
impl RecoveryGroup {
    fn new(set: RecoverySetId, exponents: [RecoveryExponent; 4]) -> Self {
        let heads = exponents.map(|exponent| {
            let mut head = [0; 64];
            head[..16].copy_from_slice(set.as_bytes());
            head[16..32].copy_from_slice(crate::packet::header::TYPE_RECOVERY);
            head[32..36].copy_from_slice(&exponent.to_le_bytes());
            head
        });
        Self {
            stream: crate::md5_simd::Md5MultiStream::new(4),
            heads,
            held: 36,
        }
    }

    fn update(&mut self, mut data: [&[u8]; 4]) {
        debug_assert!(data.iter().all(|part| part.len() == data[0].len()));
        if self.held > 0 {
            let take = (64 - self.held).min(data[0].len());
            for (head, part) in self.heads.iter_mut().zip(&mut data) {
                head[self.held..self.held + take].copy_from_slice(&part[..take]);
                *part = &part[take..];
            }
            self.held += take;
            if self.held < 64 {
                return;
            }
            self.stream
                .update(&self.heads.each_ref().map(|head| head.as_slice()));
        }
        let full = data[0].len() / 64 * 64;
        if full != 0 {
            self.stream.update(&data.map(|part| &part[..full]));
        }
        self.held = data[0].len() - full;
        for (head, part) in self.heads.iter_mut().zip(data) {
            head[..self.held].copy_from_slice(&part[full..]);
        }
    }

    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    fn write_band<'d>(
        groups: &mut Vec<Self>,
        outputs: &mut StagedOutputs<Box<dyn OutputFile>>,
        set_id: RecoverySetId,
        slice_size: usize,
        cancellation: &CancellationToken,
        (chunks, chunk): RecoveryBand<'_, 'd>,
        observer: Option<&dyn super::CreateByteObserver>,
    ) -> Result<()> {
        let mut rows = outputs.locations.chunks_exact(4);
        for (index, group) in rows.by_ref().enumerate() {
            if index == groups.len() {
                let exponents = std::array::from_fn(|i| chunk(index * 4 + i, 0).0);
                groups.push(Self::new(set_id, exponents));
            }
            for at in 0..chunks {
                let mut data = [&[][..]; 4];
                for (lane, location) in group.iter().enumerate() {
                    check_cancel(cancellation)?;
                    let volume = &mut outputs.volumes[location.volume_index];
                    let slot = &mut volume.recovery_slots[location.slot_index];
                    let (exponent, offset, bytes) = chunk(slot.output_index, at);
                    check_chunk_bounds(slice_size, offset, bytes)?;
                    if let Some(observer) = observer {
                        observer.recovery_bytes(exponent, offset, bytes)?;
                    }
                    place_recovery_chunk(
                        slot,
                        &volume.file,
                        &volume.stage_path,
                        exponent,
                        offset,
                        bytes,
                    )?;
                    data[lane] = bytes;
                }
                groups[index].update(data);
            }
        }
        for location in rows.remainder() {
            let volume = &mut outputs.volumes[location.volume_index];
            let slot = &mut volume.recovery_slots[location.slot_index];
            store_slot_chunks(
                slot,
                &volume.file,
                &volume.stage_path,
                slice_size,
                cancellation,
                (chunks, chunk),
                observer,
            )?;
        }
        Ok(())
    }

    fn finish(self) -> [[u8; 16]; 4] {
        let mut hashes = [[0; 16]; 4];
        self.stream.finish(
            &self.heads.each_ref().map(|head| &head[..self.held]),
            None,
            &mut hashes,
        );
        hashes
    }
}

/// The outputs of a creation as the target of its recovery rows.
struct RecoveryWriter<'a> {
    plan: &'a Par2CreatePlan,
    output: &'a AbortUnlessCommitted<'a>,
    cancellation: &'a CancellationToken,
    slice_size: usize,
    observer: Option<&'a dyn super::CreateByteObserver>,
    /// The bytes of each output, and the outputs, once opened.
    lengths: Vec<u64>,
    staged: Option<StagedOutputs<Box<dyn OutputFile>>>,
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    row_hashes: Vec<RecoveryGroup>,
}

fn not_opened() -> Par2Error {
    Par2Error::CreationValidation {
        path: "recovery output".to_string(),
        reason: "recovery data arrived before the outputs were opened".to_string(),
    }
}

fn opened(
    staged: &mut Option<StagedOutputs<Box<dyn OutputFile>>>,
) -> Result<&mut StagedOutputs<Box<dyn OutputFile>>> {
    staged.as_mut().ok_or_else(not_opened)
}

impl RecoveryWriter<'_> {
    /// The length of the index packet that will end every output.
    fn index_len(&self) -> Result<u64> {
        #[cfg(feature = "blake3")]
        if self.observer.is_some() {
            return crate::blake3_extension::blake3_index_packet_len(
                self.plan.sources.len(),
                self.plan.source_slice_count as usize,
                self.plan.recovery_count as usize,
            )
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "BLAKE3 index packet is too large".to_string(),
            });
        }
        Ok(0)
    }
}

impl RecoveryTarget for RecoveryWriter<'_> {
    fn begin(&mut self, sources: &[CreationSource]) -> Result<()> {
        let critical = build_critical_packets(self.plan, sources)?;
        if let Some(staged) = &mut self.staged {
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            self.row_hashes.clear();
            staged.restart_recovery(self.plan.recovery_set_id);
            return staged.rewrite_critical_packets(&critical, self.cancellation);
        }
        let creator = encode_creator_packet(self.plan.recovery_set_id)?;
        self.lengths = output_lengths(self.plan, &critical, &creator, self.index_len()?)?;
        self.staged = Some(StagedOutputs::create(
            self.plan,
            &critical,
            &creator,
            self.output,
            &self.lengths,
            self.cancellation,
        )?);
        Ok(())
    }
}

impl ForwardRecoverySink for RecoveryWriter<'_> {
    fn write_recovery_chunk(
        &mut self,
        output_index: usize,
        exponent: RecoveryExponent,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        if data.is_empty() {
            return Ok(());
        }
        check_chunk_bounds(self.slice_size, offset, data)?;
        let outputs = opened(&mut self.staged)?;
        let location =
            *outputs
                .locations
                .get(output_index)
                .ok_or_else(|| Par2Error::CreationValidation {
                    path: "recovery output".to_string(),
                    reason: "encoder supplied an unknown output index".to_string(),
                })?;
        let volume = outputs
            .volumes
            .get_mut(location.volume_index)
            .ok_or_else(|| Par2Error::CreationValidation {
                path: "recovery output".to_string(),
                reason: "recovery volume index is out of range".to_string(),
            })?;
        let slot = volume
            .recovery_slots
            .get_mut(location.slot_index)
            .ok_or_else(|| Par2Error::CreationValidation {
                path: volume.stage_path.display().to_string(),
                reason: "recovery slot index is out of range".to_string(),
            })?;
        if let Some(observer) = self.observer {
            observer.recovery_bytes(exponent, offset, data)?;
        }
        store_recovery_chunk(
            slot,
            &volume.file,
            &volume.stage_path,
            exponent,
            offset,
            data,
        )
    }

    /// Every slot's chunks of the band, slots in parallel: the packet MD5 and
    /// the copy into the page cache are the serial tail of each encode
    /// pass, and slots share nothing but their volume's handle, which a
    /// positional write does not move.
    fn write_recovery_band<'d>(
        &mut self,
        rows: usize,
        chunks: usize,
        chunk: &(dyn Fn(usize, usize) -> (RecoveryExponent, u64, &'d [u8]) + Sync),
    ) -> Result<()> {
        // A pinned single thread keeps the caller's own thread, as `validate`
        // does: handing the band to a pool worker would only add that worker's
        // stack and allocator arena to the peak.
        let outputs = opened(&mut self.staged)?;
        if outputs.locations.len() != rows {
            return Err(Par2Error::CreationValidation {
                path: "recovery output".to_string(),
                reason: "encoder band does not cover every recovery output".to_string(),
            });
        }
        let slice_size = self.slice_size;
        let cancellation = self.cancellation;
        let observer = self.observer;
        if !reedsolomon_rs::threading::parallel_enabled()
            || super::encode::configured_create_threads() == 1
        {
            // Keep the extra state bounded to 64 four-row groups. Smaller
            // packets spend little of the creation time in this hash.
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            if (4..=256).contains(&rows) && slice_size >= 32 * 1024 {
                return RecoveryGroup::write_band(
                    &mut self.row_hashes,
                    outputs,
                    self.plan.recovery_set_id,
                    slice_size,
                    cancellation,
                    (chunks, chunk),
                    observer,
                );
            }
            for volume in &mut outputs.volumes {
                for pair in volume.recovery_slots.chunks_mut(2) {
                    store_slot_pair_chunks(
                        pair,
                        &volume.file,
                        &volume.stage_path,
                        slice_size,
                        cancellation,
                        (chunks, chunk),
                        observer,
                    )?;
                }
            }
            return Ok(());
        }
        use rayon::prelude::*;
        // Any one failure stops the band; nothing here is collected, so the
        // pool's threads allocate nothing.
        outputs.volumes.par_iter_mut().try_for_each(|volume| {
            let VolumeState {
                file,
                stage_path,
                recovery_slots,
                ..
            } = volume;
            let (file, stage_path) = (&*file, &*stage_path);
            recovery_slots
                .par_chunks_mut(2)
                .with_min_len(8)
                .try_for_each(|pair| {
                    store_slot_pair_chunks(
                        pair,
                        file,
                        stage_path,
                        slice_size,
                        cancellation,
                        (chunks, chunk),
                        observer,
                    )
                })
        })
    }
}

type RecoveryBand<'a, 'd> = (
    usize,
    &'a (dyn Fn(usize, usize) -> (RecoveryExponent, u64, &'d [u8]) + Sync),
);

/// Every chunk of two neighbouring slots' bands, in order, with the two
/// packet digests advanced together: the slots of a band take equally long
/// chunks at the same offsets, which is what the paired MD5 kernel needs. A
/// lone slot at the end of a volume takes the single-stream path.
fn store_slot_pair_chunks<'d, F: VolumeFile>(
    pair: &mut [RecoverySlot],
    file: &F,
    stage_path: &Path,
    slice_size: usize,
    cancellation: &CancellationToken,
    (chunks, chunk): RecoveryBand<'_, 'd>,
    observer: Option<&dyn super::CreateByteObserver>,
) -> Result<()> {
    let [left, right] = pair else {
        for slot in pair {
            store_slot_chunks(
                slot,
                file,
                stage_path,
                slice_size,
                cancellation,
                (chunks, chunk),
                observer,
            )?;
        }
        return Ok(());
    };
    for at in 0..chunks {
        if cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        let (left_exponent, left_offset, left_data) = chunk(left.output_index, at);
        let (right_exponent, right_offset, right_data) = chunk(right.output_index, at);
        check_chunk_bounds(slice_size, left_offset, left_data)?;
        check_chunk_bounds(slice_size, right_offset, right_data)?;
        if let Some(observer) = observer {
            observer.recovery_bytes(left_exponent, left_offset, left_data)?;
            observer.recovery_bytes(right_exponent, right_offset, right_data)?;
        }
        place_recovery_chunk(
            left,
            file,
            stage_path,
            left_exponent,
            left_offset,
            left_data,
        )?;
        place_recovery_chunk(
            right,
            file,
            stage_path,
            right_exponent,
            right_offset,
            right_data,
        )?;
        left.hasher
            .update_two(&mut right.hasher, left_data, right_data);
    }
    Ok(())
}

/// Every chunk of one slot's band, in order. Cancellation is polled before
/// each chunk, as the sequential arm's `write_recovery_chunk` polls it, so
/// both arms stop within one chunk of a cancel.
fn store_slot_chunks<'d, F: VolumeFile>(
    slot: &mut RecoverySlot,
    file: &F,
    stage_path: &Path,
    slice_size: usize,
    cancellation: &CancellationToken,
    (chunks, chunk): RecoveryBand<'_, 'd>,
    observer: Option<&dyn super::CreateByteObserver>,
) -> Result<()> {
    for at in 0..chunks {
        if cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        let (exponent, offset, data) = chunk(slot.output_index, at);
        check_chunk_bounds(slice_size, offset, data)?;
        if let Some(observer) = observer {
            observer.recovery_bytes(exponent, offset, data)?;
        }
        store_recovery_chunk(slot, file, stage_path, exponent, offset, data)?;
    }
    Ok(())
}

fn check_chunk_bounds(slice_size: usize, offset: u64, data: &[u8]) -> Result<()> {
    if data.len() > slice_size
        || usize::try_from(offset)
            .ok()
            .and_then(|start| start.checked_add(data.len()))
            .is_none_or(|end| end > slice_size)
    {
        return Err(Par2Error::CreationValidation {
            path: "recovery output".to_string(),
            reason: "encoder supplied a chunk outside the slice".to_string(),
        });
    }
    Ok(())
}

/// Append one in-order chunk to a recovery slot: write it in place and fold it
/// into the packet digest.
fn store_recovery_chunk<F: VolumeFile>(
    slot: &mut RecoverySlot,
    file: &F,
    stage_path: &Path,
    exponent: RecoveryExponent,
    offset: u64,
    data: &[u8],
) -> Result<()> {
    place_recovery_chunk(slot, file, stage_path, exponent, offset, data)?;
    slot.hasher.update(data);
    Ok(())
}

/// Write one in-order chunk of a recovery slot in place. The caller folds the
/// same bytes into the slot's packet digest.
fn place_recovery_chunk<F: VolumeFile>(
    slot: &mut RecoverySlot,
    file: &F,
    stage_path: &Path,
    exponent: RecoveryExponent,
    offset: u64,
    data: &[u8],
) -> Result<()> {
    if slot.exponent != exponent || slot.bytes_written != offset {
        return Err(Par2Error::CreationValidation {
            path: stage_path.display().to_string(),
            reason: "encoder recovery chunks are out of order".to_string(),
        });
    }
    let write_offset =
        slot.data_offset
            .checked_add(offset)
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: "recovery write offset overflows".to_string(),
            })?;
    file.write_all_at(write_offset, data)?;
    slot.bytes_written = slot
        .bytes_written
        .checked_add(data.len() as u64)
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: "recovery byte count overflows".to_string(),
        })?;
    Ok(())
}

fn target_file_identity(path: &Path) -> std::io::Result<Option<FileIdentity>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        Ok(FileIdentity::from_metadata(&metadata))
    }
    #[cfg(windows)]
    {
        match File::open(path) {
            Ok(file) => match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    FileIdentity::from_file(&file).map(Some)
                }
                Ok(_) => Ok(None),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
    #[cfg(target_os = "wasi")]
    {
        Ok(FileIdentity::from_wasi_path(path, &metadata))
    }
    #[cfg(not(any(unix, windows, target_os = "wasi")))]
    {
        let _ = path;
        Ok(None)
    }
}

pub(crate) fn capture_target_snapshot(path: &Path) -> std::io::Result<TargetSnapshot> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Ok(TargetSnapshot::Symlink),
        Ok(metadata) if metadata.is_dir() => Ok(TargetSnapshot::Directory),
        Ok(metadata) if metadata.is_file() => target_file_identity(path)?
            .map(TargetSnapshot::File)
            .ok_or_else(|| std::io::Error::other("output identity is unavailable")),
        Ok(_) => Ok(TargetSnapshot::Special),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(TargetSnapshot::Absent),
        Err(error) => Err(error),
    }
}

fn quarantine_owned_target(target: &InstalledTarget) -> Result<RollbackTarget> {
    quarantine_owned_target_with_hook(target, || {})
}

fn quarantine_owned_target_with_hook<F: FnOnce()>(
    target: &InstalledTarget,
    before_move: F,
) -> Result<RollbackTarget> {
    let Some(expected) = target.identity else {
        return Ok(RollbackTarget::Unchanged);
    };
    let (namespace, quarantine) = reserve_quarantine_namespace(&target.path, 0)?;
    // The pin is the authority; the recorded `FileIdentity` is kept for the
    // diagnostic and for platforms with no pinning. `still_at` cannot be fooled
    // by inode reuse, because the reused inode is the one this handle holds.
    let still_ours = match target.pin.as_ref() {
        Some(pin) => pin.still_at(&target.path).map_err(Par2Error::Io)?,
        None => matches!(
            target_file_identity(&target.path).map_err(Par2Error::Io)?,
            Some(identity) if identity == expected
        ),
    };
    if !still_ours {
        let _ = fs::remove_dir(&namespace);
        return match fs::symlink_metadata(&target.path) {
            // Gone entirely: nothing of ours to quarantine.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(RollbackTarget::Missing)
            }
            Err(error) => Err(Par2Error::Io(error)),
            // Something else occupies the path. Never touch it.
            Ok(_) => Err(Par2Error::CreationValidation {
                path: target.path.display().to_string(),
                reason: "installed output identity changed before rollback".to_string(),
            }),
        };
    }
    before_move();
    match fs::rename(&target.path, &quarantine) {
        Ok(()) => {
            // The same question on the far side of the rename, which is the
            // site no timestamp scheme could serve: `ctime` moves on rename and
            // birth time repeats inside one coarse clock tick. The pinned
            // handle followed the file, so it answers here unchanged.
            let moved_is_ours = match target.pin.as_ref() {
                Some(pin) => pin.still_at(&quarantine).map_err(Par2Error::Io)?,
                None => target_file_identity(&quarantine).map_err(Par2Error::Io)? == Some(expected),
            };
            if moved_is_ours {
                // The owned object remains recoverable in its private
                // namespace. Stable Rust has no cross-platform handle-bound
                // unlink primitive that can safely delete it after a race.
                Ok(RollbackTarget::OwnedQuarantined(namespace))
            } else {
                let moved = capture_target_snapshot(&quarantine).map_err(Par2Error::Io)?;
                match restore_moved_target(&quarantine, &target.path, moved) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(backup_recovery_error(
                            &target.path,
                            &quarantine,
                            "installed output restore found an occupied target".to_string(),
                        ));
                    }
                    Err(error) => {
                        return Err(backup_recovery_error(
                            &target.path,
                            &quarantine,
                            format!("installed output restore failed: {error}"),
                        ));
                    }
                }
                fs::remove_dir(&namespace).map_err(|error| {
                    backup_recovery_error(
                        &target.path,
                        &quarantine,
                        format!("installed output quarantine cleanup failed: {error}"),
                    )
                })?;
                Err(Par2Error::CreationValidation {
                    path: target.path.display().to_string(),
                    reason: "installed output identity changed during rollback".to_string(),
                })
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let _ = fs::remove_dir(&namespace);
            Ok(RollbackTarget::Missing)
        }
        Err(error) => {
            let _ = fs::remove_dir(&namespace);
            Err(Par2Error::Io(error))
        }
    }
}

fn backup_recovery_error(target: &Path, backup: &Path, reason: String) -> Par2Error {
    Par2Error::CreationValidation {
        path: target.display().to_string(),
        reason: format!("{reason}; recovery path: {}", backup.display()),
    }
}

fn restore_moved_target(
    source: &Path,
    target: &Path,
    moved: TargetSnapshot,
) -> std::io::Result<bool> {
    if matches!(moved, TargetSnapshot::Absent) {
        return Ok(true);
    }
    match rename_no_replace(source, target) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) if no_replace_unavailable(&error) => {
            if matches!(moved, TargetSnapshot::Directory) {
                return Err(error);
            }
            match fs::hard_link(source, target) {
                Ok(()) => match fs::remove_file(source) {
                    Ok(()) => Ok(true),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
                    Err(error) => Err(error),
                },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

fn no_replace_unavailable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput
    )
}

#[cfg(target_os = "linux")]
fn rename_no_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // Raw syscall rather than `libc::renameat2`: the libc crate declares the
    // wrapper only for the gnu flavor, so the wrapper breaks musl builds
    // (bitten twice by static bench bundles). `SYS_renameat2` is declared for
    // both; the kernel call is identical (Linux 3.15+), and the existing
    // ENOSYS/EINVAL fallback path continues to cover older kernels.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_no_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    let source = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let result = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn rename_no_replace(source: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    let source = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let target = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let result =
        unsafe { move_file_ex_w(source.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if result != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "MoveFileExW"]
    fn move_file_ex_w(source: *const u16, target: *const u16, flags: u32) -> i32;
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn rename_no_replace(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(not(any(unix, windows)))]
fn rename_no_replace(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(test)]
fn publish_no_replace(stage: &Path, target: &Path) -> std::io::Result<Option<FileIdentity>> {
    publish_no_replace_with_hook(stage, target, || {})
}

#[cfg(test)]
fn publish_no_replace_with_hook<F: FnOnce()>(
    stage: &Path,
    target: &Path,
    before_publish: F,
) -> std::io::Result<Option<FileIdentity>> {
    publish_no_replace_with_tracking(stage, target, before_publish)
        .map(Some)
        .map_err(PublishError::into_io_error)
}

fn publish_no_replace_with_tracking<F: FnOnce()>(
    stage: &Path,
    target: &Path,
    before_publish: F,
) -> std::result::Result<FileIdentity, PublishError> {
    publish_no_replace_with_tracking_hooks(stage, target, before_publish, || {})
}

fn publish_no_replace_with_tracking_hooks<F: FnOnce(), G: FnOnce()>(
    stage: &Path,
    target: &Path,
    before_publish: F,
    after_link: G,
) -> std::result::Result<FileIdentity, PublishError> {
    let stage_identity = match target_file_identity(stage) {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            return Err(PublishError::NotInstalled(std::io::Error::other(
                "staged output identity is unavailable",
            )));
        }
        Err(error) => return Err(PublishError::NotInstalled(error)),
    };
    before_publish();
    // The stage and target are deliberately in the same directory. A hard
    // link is an atomic create-without-replace operation on supported local
    // filesystems; unlike rename, it cannot clobber a target created after
    // planning. There is intentionally no replacing fallback.
    fs::hard_link(stage, target).map_err(PublishError::NotInstalled)?;
    after_link();
    if let Err(error) = fs::remove_file(stage) {
        return Err(PublishError::Installed {
            identity: stage_identity,
            error,
        });
    }
    Ok(stage_identity)
}

/// A per-process token that keeps transaction scratch names distinct between
/// concurrent creators writing into the same directory.
///
/// Native keeps `std::process::id()` exactly as before — same value, same
/// filenames, no behavior change. wasm has no process ids: `std::process::id()`
/// is `unsupported` there and **panics** ("no pids on this platform"), which
/// made PAR2 creation abort on `wasm32-wasip1` the moment it tried to stage an
/// output. A process-lifetime token derived once from the startup clock stands
/// in.
///
/// Uniqueness never rested on this value alone in either case: the generated
/// name also carries a nanosecond stamp, the output index, and an attempt
/// counter, and the file/directory is created with `create_new` (or a failing
/// `create_dir`), so a collision retries the loop instead of clobbering.
fn process_token() -> u32 {
    #[cfg(not(target_family = "wasm"))]
    {
        std::process::id()
    }
    #[cfg(target_family = "wasm")]
    {
        static TOKEN: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        *TOKEN.get_or_init(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.subsec_nanos())
                .unwrap_or(0)
        })
    }
}

fn create_stage_file(target: &Path, index: usize) -> Result<(PathBuf, File)> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    for attempt in 0..100u32 {
        let name = format!(
            ".par2-create-{}-{stamp}-{index}-{attempt}.tmp",
            process_token()
        );
        let path = parent.join(name);
        // Existing stage files are never reused; create_new makes crash
        // residue inert and preserves concurrent transactions.
        match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(Par2Error::Io(error)),
        }
    }
    Err(Par2Error::ResourceLimitExceeded {
        reason: "could not allocate a unique staged output path".to_string(),
    })
}

fn reserve_backup_namespace(target: &Path, index: usize) -> Result<(PathBuf, PathBuf)> {
    reserve_private_namespace(target, index, "backup")
}

fn reserve_quarantine_namespace(target: &Path, index: usize) -> Result<(PathBuf, PathBuf)> {
    reserve_private_namespace(target, index, "quarantine")
}

fn reserve_private_namespace(
    target: &Path,
    index: usize,
    kind: &str,
) -> Result<(PathBuf, PathBuf)> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let target_name = target
        .file_name()
        .ok_or_else(|| Par2Error::UnsafeCreationOutput {
            path: target.display().to_string(),
            reason: "output path has no filename".to_string(),
        })?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    for attempt in 0..100u32 {
        let namespace = parent.join(format!(
            ".par2-create-{kind}-{}-{stamp}-{index}-{attempt}.tmp",
            process_token()
        ));
        match create_private_directory(&namespace) {
            Ok(()) => return Ok((namespace.clone(), namespace.join(target_name))),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(Par2Error::Io(error)),
        }
    }
    Err(Par2Error::ResourceLimitExceeded {
        reason: "could not allocate a unique transaction path".to_string(),
    })
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir(path)
}

fn check_cancel(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() {
        Err(Par2Error::Cancelled)
    } else {
        Ok(())
    }
}

fn pad_body(body: &mut Vec<u8>) -> Result<()> {
    let padding = (4 - body.len() % 4) % 4;
    body.try_reserve(padding)
        .map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "packet body allocation failed".to_string(),
        })?;
    body.resize(body.len() + padding, 0);
    Ok(())
}

/// Packets a BLAKE3 set of `plan` holds across its index file and volumes,
/// the index packet in each included: what the writer lays out, counted from
/// the plan so the limit is known before anything is encoded.
#[cfg(feature = "blake3")]
pub(crate) fn blake3_output_packets(plan: &Par2CreatePlan) -> u64 {
    // The main packet, then a description and a checksum packet per file.
    let critical = 1 + 2 * plan.sources.len() as u64;
    // Each output ends with the creator and the index packet.
    let index_file = critical + 2;
    plan.volumes.iter().fold(index_file, |total, volume| {
        let rows = u64::from(volume.recovery_count);
        let copies = critical_copies(volume.recovery_count);
        total
            .saturating_add(rows)
            .saturating_add(copies.saturating_mul(critical))
            .saturating_add(2)
    })
}

fn bit_length(value: u32) -> u32 {
    u32::BITS - value.leading_zeros()
}

/// Append one stray byte to a staged recovery volume after its packets are
/// written, to pin that the layout check refuses a volume whose length is not
/// the packets it staged.
#[cfg(test)]
pub(crate) mod validation_fault {
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn with<T>(body: impl FnOnce() -> T) -> T {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                ARMED.with(|armed| armed.set(self.0));
            }
        }
        let _restore = Restore(ARMED.with(|armed| armed.replace(true)));
        body()
    }

    pub(super) fn armed() -> bool {
        ARMED.with(Cell::get)
    }
}

#[cfg(test)]
impl<F: VolumeFile> StagedOutputs<F> {
    fn append_stray_byte_to_a_recovery_volume(&mut self) -> Result<()> {
        let volume = self
            .volumes
            .iter_mut()
            .find(|volume| !volume.recovery_slots.is_empty())
            .expect("a staged recovery slot");
        volume.file.write_all_at(volume_len(volume)?, &[0])
    }
}

fn validation_error(path: &Path, reason: String) -> Par2Error {
    Par2Error::CreationValidation {
        path: path.display().to_string(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_groups_match_scalar_packets_across_stripes() {
        let set = RecoverySetId::from_bytes([0x52; 16]);
        let exponents = [0, 1, 257, 65535];
        let data = exponents.map(|exponent| {
            (0..8192u32)
                .map(|i| (i.wrapping_mul(71) ^ (i >> 8) ^ exponent) as u8)
                .collect::<Vec<_>>()
        });
        // The 36-byte header leaves 28 bytes to the next block and 20
        // to the MD5 padding boundary. Split on both sides of each.
        for len in [0, 16, 20, 24, 28, 32, 64, 92, 8192] {
            let expected = std::array::from_fn(|lane| {
                let mut hash = recovery_hasher(set, exponents[lane]);
                hash.update(&data[lane][..len]);
                hash.finalize()
            });
            for stripe in [1, 20, 27, 28, 29, 63, 64, 65, 4096, 8192] {
                let mut group = RecoveryGroup::new(set, exponents);
                for start in (0..len).step_by(stripe) {
                    let end = (start + stripe).min(len);
                    group.update(data.each_ref().map(|bytes| &bytes[start..end]));
                }
                assert_eq!(group.finish(), expected, "length {len}, stripe {stripe}");
            }
        }
    }

    /// The parallel band arm polls cancellation before every chunk of a slot,
    /// as the sequential arm does through `write_recovery_chunk`: a cancel
    /// raised while chunk 3 is produced stops the slot before chunk 4.
    #[test]
    fn a_parallel_band_slot_stops_within_one_chunk_of_a_cancel() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let directory = tempfile::tempdir().unwrap();
        let stage_path = directory.path().join("stage.par2");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&stage_path)
            .unwrap();
        let mut slot = RecoverySlot {
            output_index: 0,
            exponent: 7,
            header_offset: 0,
            data_offset: 0,
            bytes_written: 0,
            hasher: Md5State::new(),
        };
        let cancellation = CancellationToken::new();
        let data = [0xa5u8; 16];
        let calls = AtomicUsize::new(0);
        let chunk = |_: usize, at: usize| {
            calls.fetch_add(1, Ordering::Relaxed);
            if at == 3 {
                cancellation.cancel();
            }
            (7, (at * data.len()) as u64, &data[..])
        };
        let error = store_slot_chunks(
            &mut slot,
            &file,
            &stage_path,
            8 * data.len(),
            &cancellation,
            (8, &chunk),
            None,
        )
        .unwrap_err();
        assert!(matches!(error, Par2Error::Cancelled));
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        assert_eq!(slot.bytes_written, 4 * data.len() as u64);
    }

    #[test]
    fn the_staged_layout_check_rejects_a_volume_longer_than_its_packets() {
        use crate::create::{BlockSizing, Par2Creator, Par2CreatorOptions, RecoveryAmount};

        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.bin");
        fs::write(
            &source,
            (0..40_000u32)
                .map(|value| value.wrapping_mul(2_654_435_761) as u8)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut options =
            Par2CreatorOptions::new(Some(directory.path().to_path_buf()), vec![source]);
        options.output = Some(directory.path().join("set.par2"));
        options.block_sizing = BlockSizing::Bytes(4_096);
        options.recovery_amount = RecoveryAmount::Count(4);
        let creator = Par2Creator::new(options);
        let plan = creator.plan().unwrap();

        let error = validation_fault::with(|| creator.create(&plan)).unwrap_err();

        assert!(
            matches!(error, Par2Error::CreationValidation { .. }),
            "unexpected error: {error:?}"
        );
        #[cfg(feature = "blake3")]
        {
            struct FailedExtension;

            impl super::super::CreateByteObserver for FailedExtension {
                fn begin_attempt(&self) -> Result<()> {
                    Ok(())
                }

                fn source_bytes(&self, _: usize, _: usize, _: &[u8]) -> Result<()> {
                    Ok(())
                }

                fn recovery_bytes(&self, _: u32, _: u64, _: &[u8]) -> Result<()> {
                    Ok(())
                }

                fn recovery_header(&self, _: u32, _: [u8; 16]) -> Result<()> {
                    Ok(())
                }

                fn finish_attempt(&self, _: &mut dyn Iterator<Item = &[u8]>) -> Result<Vec<u8>> {
                    Err(Par2Error::Io(std::io::Error::other(
                        "simulated extension failure",
                    )))
                }
            }

            let error = creator
                .create_inner(&plan, Some(&FailedExtension))
                .unwrap_err();
            assert!(
                matches!(error, Par2Error::Io(error) if error.to_string() == "simulated extension failure")
            );
        }
        let leftovers = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != "source.bin")
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "outputs left behind: {leftovers:?}");
    }

    #[test]
    fn cleanup_stage_files_drops_handles_before_removal() {
        let directory = tempfile::tempdir().unwrap();
        let stage_path = directory.path().join("stage.tmp");
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&stage_path)
            .unwrap();
        cleanup_stage_files(vec![VolumeState {
            stage_path: stage_path.clone(),
            target_path: directory.path().join("target.par2"),
            file,
            expected: Vec::new(),
            recovery_slots: Vec::new(),
        }]);
        assert!(!stage_path.exists());
    }

    #[test]
    fn no_replace_publication_rejects_a_deterministic_target_race() {
        let directory = tempfile::tempdir().unwrap();
        let stage = directory.path().join("stage.tmp");
        let target = directory.path().join("set.par2");
        fs::write(&stage, b"staged").unwrap();

        let error = publish_no_replace_with_hook(&stage, &target, || {
            fs::write(&target, b"foreign").unwrap();
        })
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&stage).unwrap(), b"staged");
        assert_eq!(fs::read(&target).unwrap(), b"foreign");
    }

    #[test]
    fn published_target_is_tracked_when_stage_unlink_fails() {
        let directory = tempfile::tempdir().unwrap();
        let stage = directory.path().join("stage.tmp");
        let target = directory.path().join("set.par2");
        fs::write(&stage, b"staged").unwrap();

        let error = publish_no_replace_with_tracking_hooks(
            &stage,
            &target,
            || {},
            || {
                fs::remove_file(&stage).unwrap();
                fs::create_dir(&stage).unwrap();
            },
        )
        .unwrap_err();

        assert!(matches!(error, PublishError::Installed { .. }));
        assert_eq!(fs::read(&target).unwrap(), b"staged");
        assert!(stage.is_dir());
    }

    #[test]
    fn rollback_boundary_swap_preserves_a_foreign_target() {
        let directory = tempfile::tempdir().unwrap();
        let stage = directory.path().join("stage.tmp");
        let target = directory.path().join("set.par2");
        fs::write(&stage, b"staged").unwrap();
        let identity = publish_no_replace(&stage, &target)
            .unwrap()
            .expect("local test files have a strong identity");

        let installed = InstalledTarget {
            path: target.clone(),
            identity: Some(identity),
            pin: Some(InodePin::open(&target, 1).unwrap()),
        };

        // Delete and recreate inside one clock tick. On an inode-recycling
        // filesystem the foreign file inherits the removed file's inode number
        // *and* its birth time, so only the pinned handle can tell them apart.
        let error = quarantine_owned_target_with_hook(&installed, || {
            fs::remove_file(&target).unwrap();
            fs::write(&target, b"foreign").unwrap();
        })
        .unwrap_err();
        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert_eq!(fs::read(&target).unwrap(), b"foreign");
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".par2-create-quarantine-")
        }));
    }

    /// Inode reuse cannot forge a pinned identity, and the test does not
    /// depend on the filesystem actually reusing the inode.
    ///
    /// The pin makes the answer the same either way: while the handle lives the
    /// kernel cannot hand its inode to the replacement, so a recycling
    /// filesystem (overlayfs, ext4) and a non-recycling one (APFS) both end at
    /// "not our file". NTFS is a third shape again — it recycles the MFT record
    /// but bumps the sequence number in the same 64-bit index, so the numbers
    /// move even unpinned — and it lands on the same answer. The diagnostic line
    /// records which case ran, so a container run can show the hostile one was
    /// really exercised.
    #[test]
    fn pinned_identity_refuses_a_recreated_file_even_when_the_inode_is_reused() {
        let directory = tempfile::tempdir().unwrap();

        // Control first: the same delete+recreate with nothing pinned, which is
        // what the pre-fix check faced. On a recycling filesystem the
        // replacement inherits the inode number outright, so `(device, inode)`
        // -- and the birth time, stamped from the same coarse clock tick --
        // report the foreign file as ours.
        let control = directory.path().join("unpinned.par2");
        fs::write(&control, b"ours").unwrap();
        let control_before = file_identity_numbers(&control);
        fs::remove_file(&control).unwrap();
        fs::write(&control, b"foreign").unwrap();
        let control_after = file_identity_numbers(&control);
        eprintln!(
            "unpinned reuse: {} (before={control_before:?} after={control_after:?})",
            match reuse_verdict(control_before, control_after) {
                "YES" => "YES -- the pre-fix identity was forged",
                "no" => "no -- this filesystem did not recycle here",
                other => other,
            }
        );

        let path = directory.path().join("owned.par2");
        fs::write(&path, b"ours").unwrap();
        let before = file_identity_numbers(&path);
        let pin = InodePin::open(&path, 1).unwrap();
        assert!(pin.still_at(&path).unwrap());

        // Same tick, same directory, same filesystem -- but pinned.
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"foreign").unwrap();
        let after = file_identity_numbers(&path);

        // The pin is why this reads "no" on a filesystem that recycled in the
        // control above: a referenced inode cannot be handed to a new file.
        eprintln!(
            "pinned reuse:   {} (before={before:?} after={after:?})",
            reuse_verdict(before, after)
        );
        assert!(
            !pin.still_at(&path).unwrap(),
            "a recreated file must never satisfy the pin"
        );
    }

    /// The same scenario through the rollback entry point, which is where a
    /// wrong answer would move a foreign file into quarantine.
    #[test]
    fn rollback_refuses_a_recreated_target_on_a_recycling_filesystem() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("set.par2");
        fs::write(&path, b"ours").unwrap();
        let identity = target_file_identity(&path).unwrap().unwrap();
        let before = file_identity_numbers(&path);
        let installed = InstalledTarget {
            path: path.clone(),
            identity: Some(identity),
            pin: Some(InodePin::open(&path, 1).unwrap()),
        };

        fs::remove_file(&path).unwrap();
        fs::write(&path, b"foreign").unwrap();
        eprintln!(
            "inode reuse: {}",
            reuse_verdict(before, file_identity_numbers(&path))
        );

        let error = quarantine_owned_target(&installed).unwrap_err();
        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        // The foreign file is left exactly where it was.
        assert_eq!(fs::read(&path).unwrap(), b"foreign");
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".par2-create-quarantine-")
        }));
    }

    /// NTFS file tunneling forges the creation time, and the pin refuses anyway.
    ///
    /// The Windows counterpart of the inode-reuse case above, and the reason
    /// `FileIdentity::Windows`'s `birth` field is documented as insufficient on
    /// its own. NTFS replays a removed file's creation time onto a file
    /// recreated with the same name in the same directory, so the control arm
    /// here is a deliberate, filesystem-provided forgery rather than a
    /// clock-granularity accident — and the shape it forges is exactly the shape
    /// this module's comparison sites see. Every one of them is a same-name,
    /// same-directory comparison.
    ///
    /// The forgery is reported, not asserted: a volume with tunneling disabled
    /// (`MaximumTunnelEntries = 0`) or a non-NTFS volume just prints the weaker
    /// control line. The pinned assertion is the one that must hold everywhere.
    #[cfg(windows)]
    #[test]
    fn a_pin_refuses_a_recreated_file_whose_creation_time_ntfs_replayed() {
        let directory = tempfile::tempdir().unwrap();

        // Control first, unpinned: what the recorded identity alone would face.
        let control = directory.path().join("unpinned.par2");
        fs::write(&control, b"ours").unwrap();
        let birth_before = file_creation_ticks(&control);
        let numbers_before = file_identity_numbers(&control);
        fs::remove_file(&control).unwrap();
        fs::write(&control, b"foreign").unwrap();
        let birth_after = file_creation_ticks(&control);
        let numbers_after = file_identity_numbers(&control);
        eprintln!(
            "ntfs creation-time replay: {} (before={birth_before:?} after={birth_after:?})",
            if birth_before.is_some() && birth_before == birth_after {
                "YES -- tunneling forged the timestamp; a birth field alone would have been fooled"
            } else {
                "no -- tunneling is disabled or unsupported on this volume"
            }
        );
        eprintln!(
            "ntfs file-index repeat: {} (before={numbers_before:?} after={numbers_after:?})",
            reuse_verdict(numbers_before, numbers_after)
        );

        // The same delete-and-recreate against a live pin, which must refuse it
        // whatever the two control lines above reported.
        let path = directory.path().join("owned.par2");
        fs::write(&path, b"ours").unwrap();
        let pin = InodePin::open(&path, 1).unwrap();
        assert!(pin.still_at(&path).unwrap());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"foreign").unwrap();
        assert!(
            !pin.still_at(&path).unwrap(),
            "a recreated file must never satisfy the pin"
        );
        assert_eq!(fs::read(&path).unwrap(), b"foreign");
    }

    /// Creation-time ticks for the tunneling diagnostic above.
    #[cfg(windows)]
    fn file_creation_ticks(path: &Path) -> Option<u64> {
        match target_file_identity(path) {
            Ok(Some(FileIdentity::Windows { birth, .. })) => birth,
            _ => None,
        }
    }

    /// `(device, inode)` for the diagnostic in the two tests above.
    #[cfg(unix)]
    fn file_identity_numbers(path: &Path) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;

        fs::symlink_metadata(path)
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()))
    }

    /// `(volume, index)` — the same diagnostic on Windows. Before this existed
    /// the helper returned `None` on every non-Unix target, so the reuse line
    /// compared `None` against `None` and printed "YES" on a run where nothing
    /// had been measured at all. A diagnostic that reports a forgery it never
    /// observed is worse than no diagnostic.
    #[cfg(windows)]
    fn file_identity_numbers(path: &Path) -> Option<(u64, u64)> {
        match target_file_identity(path) {
            Ok(Some(FileIdentity::Windows { volume, index, .. })) => {
                Some((u64::from(volume), index))
            }
            _ => None,
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn file_identity_numbers(_path: &Path) -> Option<(u64, u64)> {
        None
    }

    /// Reuse verdict for the diagnostics, with "the numbers were unavailable"
    /// kept distinct from "the numbers matched" — see `file_identity_numbers`.
    fn reuse_verdict(before: Option<(u64, u64)>, after: Option<(u64, u64)>) -> &'static str {
        match (before, after) {
            (Some(before), Some(after)) if before == after => "YES",
            (Some(_), Some(_)) => "no",
            _ => "unknown -- this target reports no file identity numbers",
        }
    }

    #[test]
    fn overwrite_backup_boundary_restores_a_directory() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("set.par2");
        fs::write(&target, b"planned").unwrap();
        let staged = test_staged_outputs(&directory, &["set"]);

        let error = staged
            .commit_with_transaction_hooks(
                true,
                &CancellationToken::new(),
                |target, _| {
                    fs::remove_file(target).unwrap();
                    fs::create_dir(target).unwrap();
                    fs::write(target.join("foreign"), b"foreign directory material").unwrap();
                },
                |_, _| {},
            )
            .unwrap_err();

        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert!(target.is_dir());
        assert_eq!(
            fs::read(target.join("foreign")).unwrap(),
            b"foreign directory material"
        );
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".par2-create-backup-")
        }));
    }

    #[cfg(unix)]
    #[test]
    fn overwrite_backup_boundary_restores_a_symlink() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("set.par2");
        let referent = directory.path().join("foreign.bin");
        fs::write(&target, b"planned").unwrap();
        fs::write(&referent, b"foreign symlink material").unwrap();
        let staged = test_staged_outputs(&directory, &["set"]);

        let error = staged
            .commit_with_transaction_hooks(
                true,
                &CancellationToken::new(),
                |target, _| {
                    fs::remove_file(target).unwrap();
                    symlink(&referent, target).unwrap();
                },
                |_, _| {},
            )
            .unwrap_err();

        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert!(
            fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&target).unwrap(), referent);
        assert_eq!(fs::read(&target).unwrap(), b"foreign symlink material");
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".par2-create-backup-")
        }));
    }

    fn test_staged_outputs(directory: &tempfile::TempDir, names: &[&str]) -> StagedOutputs {
        let volumes: Vec<VolumeState> = names
            .iter()
            .map(|name| {
                let stage_path = directory.path().join(format!(".{name}.stage"));
                let target_path = directory.path().join(format!("{name}.par2"));
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .open(&stage_path)
                    .unwrap();
                file.write_all(format!("staged-{name}").as_bytes()).unwrap();
                VolumeState {
                    stage_path,
                    target_path,
                    file,
                    expected: Vec::new(),
                    recovery_slots: Vec::new(),
                }
            })
            .collect();
        let planned_targets: Vec<TargetSnapshot> = volumes
            .iter()
            .map(|volume| capture_target_snapshot(&volume.target_path).unwrap())
            .collect();
        // Same pinning the production constructor does, so the tests exercise
        // the shipped comparison and not a weaker one.
        let planned_pins = volumes
            .iter()
            .zip(planned_targets.iter())
            .map(|(volume, snapshot)| match snapshot {
                TargetSnapshot::Absent => None,
                _ => Some(InodePin::open(&volume.target_path, volumes.len()).unwrap()),
            })
            .collect();
        StagedOutputs {
            critical_offsets: Vec::new(),
            volumes,
            locations: Vec::new(),
            planned_targets,
            planned_pins,
            committed: false,
        }
    }

    #[test]
    fn overwrite_rejects_a_file_that_appears_after_absent_planning() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("set.par2");
        let staged = test_staged_outputs(&directory, &["set"]);
        fs::write(&target, b"foreign").unwrap();

        let error = staged.commit(true, &CancellationToken::new()).unwrap_err();

        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert_eq!(fs::read(&target).unwrap(), b"foreign");
    }

    #[test]
    fn overwrite_rejects_a_replacement_of_the_planned_target() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("set.par2");
        fs::write(&target, b"planned").unwrap();
        let staged = test_staged_outputs(&directory, &["set"]);
        fs::remove_file(&target).unwrap();
        fs::write(&target, b"foreign replacement").unwrap();

        let error = staged.commit(true, &CancellationToken::new()).unwrap_err();

        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert_eq!(fs::read(&target).unwrap(), b"foreign replacement");
    }

    #[test]
    fn overwrite_rejects_a_directory_that_appears_after_absent_planning() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("set.par2");
        let staged = test_staged_outputs(&directory, &["set"]);
        fs::create_dir(&target).unwrap();
        fs::write(target.join("foreign"), b"foreign directory material").unwrap();

        let error = staged.commit(true, &CancellationToken::new()).unwrap_err();

        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert_eq!(
            fs::read(target.join("foreign")).unwrap(),
            b"foreign directory material"
        );
    }

    #[test]
    fn no_overwrite_failure_after_an_earlier_output_keeps_foreign_output_and_quarantines_owned() {
        let directory = tempfile::tempdir().unwrap();
        let second = directory.path().join("second.par2");
        fs::write(&second, b"foreign").unwrap();

        let staged = test_staged_outputs(&directory, &["first", "second"]);
        let error = staged.commit(false, &CancellationToken::new()).unwrap_err();

        assert!(matches!(error, Par2Error::CreationOutputExists { .. }));
        assert!(!directory.path().join("first.par2").exists());
        assert_eq!(fs::read(&second).unwrap(), b"foreign");
        assert!(fs::read_dir(directory.path()).unwrap().any(|entry| {
            let path = entry.unwrap().path();
            path.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .starts_with(".par2-create-quarantine-")
            }) && path.join("first.par2").is_file()
        }));
    }

    #[test]
    fn overwrite_failure_after_an_earlier_output_restores_owned_and_preserves_foreign() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.par2");
        let second = directory.path().join("second.par2");
        fs::write(&first, b"old-first").unwrap();
        fs::write(&second, b"old-second").unwrap();

        let staged = test_staged_outputs(&directory, &["first", "second"]);
        let error = staged
            .commit_with_publish_hook(true, &CancellationToken::new(), |_, target| {
                if target == second.as_path() {
                    fs::write(target, b"foreign").unwrap();
                }
            })
            .unwrap_err();

        assert!(matches!(error, Par2Error::CreationValidation { .. }));
        assert_eq!(fs::read(&first).unwrap(), b"old-first");
        assert_eq!(fs::read(&second).unwrap(), b"foreign");
        assert!(fs::read_dir(directory.path()).unwrap().any(|entry| {
            let path = entry.unwrap().path();
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".par2-create-backup-"))
                && path.join("second.par2").is_file()
        }));
    }

    #[test]
    fn cancellation_during_staged_validation_cleans_every_stage() {
        use std::sync::atomic::Ordering;

        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.bin");
        let output = directory.path().join("cancelled");
        fs::write(&source, b"staged validation cancellation").unwrap();

        let cancellation = CancellationToken::new();
        let mut options = Par2CreatorOptions::with_output(
            output.clone(),
            Some(directory.path().to_path_buf()),
            vec![source],
        );
        options.recovery_amount = super::super::options::RecoveryAmount::Count(0);
        options.cancellation = cancellation.clone();
        let creator = crate::create::Par2Creator::new(options);
        let plan = creator.plan().unwrap();

        CANCEL_AFTER_VALIDATION_SCAN.store(cancellation.identity(), Ordering::Relaxed);
        let error = creator.create(&plan).unwrap_err();

        assert!(matches!(error, Par2Error::Cancelled));
        assert!(!output.with_extension("par2").exists());
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".par2-create-")
        }));
    }

    fn no_transaction_entries(directory: &Path) -> bool {
        fs::read_dir(directory).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".par2-create-")
        })
    }

    /// Create a three-output set over the same source in `directory`,
    /// cancelling at the first publish when `cancel_at_publish` is set.
    fn create_three_outputs(
        directory: &Path,
        cancel_at_publish: bool,
    ) -> (Result<Par2CreateOutcome>, Vec<PathBuf>) {
        use super::super::options::{BlockSizing, RecoveryAmount, VolumeScheme};
        use std::sync::atomic::Ordering;

        let source = directory.join("source.bin");
        let data = (0..4_000usize)
            .map(|offset| (offset.wrapping_mul(31) ^ (offset >> 3)) as u8)
            .collect::<Vec<_>>();
        fs::write(&source, data).unwrap();
        let cancellation = CancellationToken::new();
        let mut options = Par2CreatorOptions::with_output(
            directory.join("set"),
            Some(directory.to_path_buf()),
            vec![source],
        );
        options.block_sizing = BlockSizing::Bytes(400);
        options.recovery_amount = RecoveryAmount::Count(3);
        options.volume_scheme = VolumeScheme::Variable;
        options.cancellation = cancellation.clone();
        let creator = crate::create::Par2Creator::new(options);
        let plan = creator.plan().unwrap();
        if cancel_at_publish {
            CANCEL_AT_FIRST_PUBLISH.store(cancellation.identity(), Ordering::Relaxed);
        }
        let result = creator.create(&plan);
        assert_eq!(cancellation.is_cancelled(), cancel_at_publish);
        (result, plan.output_paths.clone())
    }

    #[test]
    fn a_cancel_after_publishing_begins_completes_the_set() {
        let reference = tempfile::tempdir().unwrap();
        let (expected, expected_paths) = create_three_outputs(reference.path(), false);
        expected.unwrap();

        let directory = tempfile::tempdir().unwrap();
        let (result, paths) = create_three_outputs(directory.path(), true);
        let outcome = result.unwrap();

        assert!(paths.len() >= 2, "{paths:?}");
        assert_eq!(outcome.output_paths, paths);
        assert_eq!(paths.len(), expected_paths.len());
        for (path, expected_path) in paths.iter().zip(&expected_paths) {
            assert_eq!(path.file_name(), expected_path.file_name());
            assert_eq!(fs::read(path).unwrap(), fs::read(expected_path).unwrap());
        }
        assert!(no_transaction_entries(directory.path()));
    }

    #[test]
    fn a_cancel_before_publishing_leaves_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let staged = test_staged_outputs(&directory, &["first", "second"]);
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        let error = staged.commit(false, &cancellation).unwrap_err();

        assert!(matches!(error, Par2Error::Cancelled));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_cancel_after_the_backups_restores_every_target() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.par2");
        let second = directory.path().join("second.par2");
        fs::write(&first, b"old-first").unwrap();
        fs::write(&second, b"old-second").unwrap();
        let staged = test_staged_outputs(&directory, &["first", "second"]);
        let cancellation = CancellationToken::new();

        // Cancelled as the last backup is taken: the backup loop finishes
        // and the check before publishing sees it.
        let error = staged
            .commit_with_transaction_hooks(
                true,
                &cancellation,
                |target, _| {
                    if target == second.as_path() {
                        cancellation.cancel();
                    }
                },
                |_, _| {},
            )
            .unwrap_err();

        assert!(matches!(error, Par2Error::Cancelled));
        assert_eq!(fs::read(&first).unwrap(), b"old-first");
        assert_eq!(fs::read(&second).unwrap(), b"old-second");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_cancel_at_the_first_publish_over_existing_targets_installs_the_set() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.par2");
        let second = directory.path().join("second.par2");
        fs::write(&first, b"old-first").unwrap();
        fs::write(&second, b"old-second").unwrap();
        let staged = test_staged_outputs(&directory, &["first", "second"]);
        let cancellation = CancellationToken::new();

        staged
            .commit_with_publish_hook(true, &cancellation, |_, target| {
                if target == first.as_path() {
                    cancellation.cancel();
                }
            })
            .unwrap();

        assert!(cancellation.is_cancelled());
        assert_eq!(fs::read(&first).unwrap(), b"staged-first");
        assert_eq!(fs::read(&second).unwrap(), b"staged-second");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn backup_namespace_is_atomically_reserved_and_cleanable() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("set.par2");
        fs::write(&target, b"old").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let (first, second) = std::thread::scope(|scope| {
            let first_barrier = std::sync::Arc::clone(&barrier);
            let first_target = target.clone();
            let first = scope.spawn(move || {
                first_barrier.wait();
                reserve_backup_namespace(&first_target, 0).unwrap()
            });
            let second_barrier = std::sync::Arc::clone(&barrier);
            let second_target = target.clone();
            let second = scope.spawn(move || {
                second_barrier.wait();
                reserve_backup_namespace(&second_target, 0).unwrap()
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        let (namespace, backup) = first;
        let (second_namespace, second_backup) = second;
        assert!(namespace.is_dir());
        assert!(second_namespace.is_dir());
        assert_ne!(namespace, second_namespace);
        assert!(!backup.exists());
        assert!(!second_backup.exists());
        fs::rename(&target, &backup).unwrap();
        assert!(!target.exists());
        fs::rename(&backup, &target).unwrap();
        fs::remove_dir(&namespace).unwrap();
        fs::remove_dir(&second_namespace).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"old");
    }
}
