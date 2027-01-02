use std::cell::RefCell;
use std::io::{BufReader, BufWriter, Write};
use std::rc::Rc;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use tracing::debug;
use zeroize::Zeroize;

use super::store_copy::{FinishSpan, STORE_READ_AHEAD_CHUNKS, StoreSpans, copy_overlapped};
use super::*;
use crate::FileCopySourceError;
use crate::crypto::Blake2spHasher;
use crate::hash_pipeline::{SegmentCrcs, SharedHashStream};
use crate::volume::VolumeProvider;

const STREAMING_STORE_CHUNK_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Span of a hashed store copy: the read buffer is the chunk a pipeline
/// receives, so it is sized to the pipeline's flush span (1 MiB). That keeps
/// each span inside a small core's L2 between the read and the write, and
/// stays at or above [`OUTPUT_WRITE_BUFFER_BYTES`] so writes bypass the
/// `BufWriter`.
const STORE_HASHED_CHUNK_BYTES: usize = crate::hash_pipeline::PENDING_FLUSH_BYTES;
// A staged encrypted copy decrypts each span on its own, so a span must hold
// whole cipher blocks. A full one does without cutting a tail off it.
const _: () = assert!(STORE_HASHED_CHUNK_BYTES.is_multiple_of(crate::crypto::AES_BLOCK));
/// The most of a decoded member that is written at a time. The decoder passes
/// on up to 4 MiB at once, and a writer that keeps what it is given, or queues
/// it, would hold that much for each write. Not below
/// [`OUTPUT_WRITE_BUFFER_BYTES`], so that the spans still bypass the
/// `BufWriter`.
const DECODED_WRITE_BYTES: usize = 1024 * 1024;
const _: () = assert!(DECODED_WRITE_BYTES >= OUTPUT_WRITE_BUFFER_BYTES);
/// Output buffer for member extraction, deliberately smaller than the spans the
/// producers hand down (unhashed store copies at
/// [`STREAMING_STORE_CHUNK_BUFFER_BYTES`], hashed ones at
/// [`STORE_HASHED_CHUNK_BYTES`], LZ window flushes at up to 4 MiB). `BufWriter`
/// bypasses its buffer only for a single write at or above capacity, so a
/// capacity above the flush span would memcpy every output byte for no
/// reduction in syscalls; below it, large spans go straight to `write` and
/// only the small ones (per-filter subranges) are coalesced.
const OUTPUT_WRITE_BUFFER_BYTES: usize = 512 * 1024;
/// Input buffer for the volume-chained decode streams, the read-side twin of
/// [`OUTPUT_WRITE_BUFFER_BYTES`] and deliberately smaller than the spans the
/// decoders ask for (`StreamingBitReader` fills 512 KiB at a time on the RAR4
/// and RAR5 single-thread paths; the RAR5 staged path reads up to 4 MiB).
/// `BufReader` bypasses its buffer only when its buffer is empty *and* the
/// request is at or above capacity, so the previous 1 MiB capacity memcpy'd
/// every compressed byte of a 512 KiB request instead of reading straight into
/// the decoder's buffer. At 256 KiB every decoder-sized request passes through,
/// while short reads — notably the shrinking tail of the RAR5 staged refill
/// loop — stay buffered. A member with less packed data than this gets a
/// small one; see [`decode_input_buffer_bytes`].
const DECODE_INPUT_BUFFER_BYTES: usize = 256 * 1024;

/// Input buffer for a member with fewer packed bytes than
/// [`DECODE_INPUT_BUFFER_BYTES`].
const SMALL_DECODE_INPUT_BUFFER_BYTES: usize = 4096;

/// Capacity of the input buffer for a member whose known segments are
/// `segments`, of which more follow in later volumes if `split_after`.
///
/// A member with fewer packed bytes than the full buffer fits in the decoder's
/// own input buffer, whose reads bypass a small one here. They need not bypass
/// a full one, and `BufReader` clears a new buffer before it first fills it,
/// which costs a short member more than the read.
fn decode_input_buffer_bytes(segments: &[DataSegment], split_after: bool) -> usize {
    let packed = segments
        .iter()
        .fold(0u64, |sum, segment| sum.saturating_add(segment.data_size));
    if split_after || packed >= DECODE_INPUT_BUFFER_BYTES as u64 {
        DECODE_INPUT_BUFFER_BYTES
    } else {
        SMALL_DECODE_INPUT_BUFFER_BYTES
    }
}

const MAX_LINK_TARGET_BYTES: usize = 0x10000;
const MAX_COMMENT_BYTES: u64 = 0x1000000;

/// How much to reserve up front for a compressed service's packed bytes read
/// into memory (`CMT`, `UOW` and the other services
/// `read_service_subdata_to_memory` loads). This is a reservation hint, not a
/// limit: `read_to_end` grows the buffer past it on demand, and the
/// "read N packed bytes, expected M" check after the read is what rejects a
/// header whose declared packed size is larger than the bytes behind it.
///
/// The declared packed size comes from the header before a byte is read, so
/// reserving it whole let a tiny archive declaring hundreds of GiB abort the
/// process on the allocation. The hint is the service's unpacked ceiling,
/// `MAX_COMMENT_BYTES` (checked first, so every payload that gets here is at
/// most that unpacked). A legitimate compressed payload is about its unpacked
/// size or smaller, so its reservation stays exact and it reads with one
/// allocation as before; one that compressed a little past the hint still
/// reads in full, with `read_to_end` growing the buffer.
fn service_packed_reserve(packed_len: usize) -> usize {
    packed_len.min(MAX_COMMENT_BYTES as usize)
}

/// `std::fs::copy`'s destination step: create or truncate `to` with the
/// source's mode, and set that mode again when `to` is an existing regular
/// file.
#[cfg(all(unix, not(target_os = "android")))]
fn open_filecopy_destination(
    to: &std::path::Path,
    source: &std::fs::Metadata,
) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let permissions = source.permissions();
    let writer = std::fs::OpenOptions::new()
        .mode(permissions.mode())
        .write(true)
        .create(true)
        .truncate(true)
        .open(to)?;
    let writer_metadata = writer.metadata()?;
    if writer_metadata.is_file() {
        writer.set_permissions(permissions)?;
    }
    Ok((writer, writer_metadata))
}

/// `std::fs::copy` from an already-open regular file `reader` whose metadata
/// is `source`, through the same calls `std::fs::copy` makes.
#[cfg(target_vendor = "apple")]
fn filecopy_from_handle(
    reader: &std::fs::File,
    source: &std::fs::Metadata,
    to: &std::path::Path,
) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    struct FreeOnDrop(libc::copyfile_state_t);
    impl Drop for FreeOnDrop {
        fn drop(&mut self) {
            // SAFETY: only ever built from a non-null `copyfile_state_alloc`.
            unsafe {
                libc::copyfile_state_free(self.0);
            }
        }
    }

    let to_c = std::ffi::CString::new(to.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file name contained an unexpected NUL byte",
        )
    })?;
    // SAFETY: `reader` is an open descriptor and `to_c` a NUL-terminated
    // path that outlives the call.
    if unsafe { libc::fclonefileat(reader.as_raw_fd(), libc::AT_FDCWD, to_c.as_ptr(), 0) } == 0 {
        return Ok(source.len());
    }
    let error = std::io::Error::last_os_error();
    // Not APFS, an existing destination or another device: copy instead.
    if !matches!(
        error.raw_os_error(),
        Some(libc::ENOTSUP) | Some(libc::EEXIST) | Some(libc::EXDEV)
    ) {
        return Err(error);
    }

    let (writer, writer_metadata) = open_filecopy_destination(to, source)?;
    // SAFETY: allocation is checked for null before use.
    let state = unsafe {
        let state = libc::copyfile_state_alloc();
        if state.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        FreeOnDrop(state)
    };
    let flags = if writer_metadata.is_file() {
        libc::COPYFILE_METADATA | libc::COPYFILE_DATA
    } else {
        libc::COPYFILE_DATA
    };
    // SAFETY: both descriptors are open and `state` is a live copyfile state.
    if unsafe { libc::fcopyfile(reader.as_raw_fd(), writer.as_raw_fd(), state.0, flags) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut copied: libc::off_t = 0;
    // SAFETY: `COPYFILE_STATE_COPIED` writes one `off_t` to the pointer.
    if unsafe {
        libc::copyfile_state_get(
            state.0,
            libc::COPYFILE_STATE_COPIED as u32,
            (&raw mut copied).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(copied as u64)
}

/// `std::fs::copy` from an already-open regular file `reader` whose metadata
/// is `source`: `copy_file_range`, then `sendfile`, then a read/write loop,
/// falling back on the same errors `std` does. Calling the kernel directly
/// keeps the copy from re-reading both files' metadata, which `io::copy` on
/// two plain `File`s does on Linux.
#[cfg(target_os = "linux")]
fn filecopy_from_handle(
    reader: &std::fs::File,
    source: &std::fs::Metadata,
    to: &std::path::Path,
) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;

    let (mut writer, _) = open_filecopy_destination(to, source)?;
    let (input, output) = (reader.as_raw_fd(), writer.as_raw_fd());
    let mut written = 0u64;
    let mut kernel_copy = true;
    while kernel_copy {
        // SAFETY: both descriptors are open; null offsets use and advance
        // the file positions.
        let result = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                input,
                std::ptr::null_mut::<libc::loff_t>(),
                output,
                std::ptr::null_mut::<libc::loff_t>(),
                0x4000_0000usize,
                0u32,
            )
        };
        match result {
            0 if written == 0 => kernel_copy = false,
            0 => return Ok(written),
            copied if copied > 0 => written += copied as u64,
            _ => {
                let error = std::io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EOVERFLOW) => kernel_copy = false,
                    Some(
                        libc::ENOSYS
                        | libc::EXDEV
                        | libc::EINVAL
                        | libc::EPERM
                        | libc::EOPNOTSUPP
                        | libc::EBADF,
                    ) if written == 0 => kernel_copy = false,
                    _ => return Err(error),
                }
            }
        }
    }

    let mut send = true;
    while send {
        // SAFETY: both descriptors are open; a null offset uses and advances
        // the input's file position.
        let result =
            unsafe { libc::sendfile(output, input, std::ptr::null_mut(), 0x7fff_f000usize) };
        match result {
            0 => return Ok(written),
            copied if copied > 0 => written += copied as u64,
            _ => {
                let error = std::io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::ENOSYS | libc::EPERM | libc::EINVAL | libc::EOVERFLOW) => {
                        send = false
                    }
                    _ => return Err(error),
                }
            }
        }
    }

    /// Hides the `File` from `io::copy`'s kernel-copy specialisation, which
    /// would stat both descriptors only to fail the calls above again.
    struct Plain<'a>(&'a std::fs::File);
    impl std::io::Read for Plain<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.0, buf)
        }
    }
    Ok(written + std::io::copy(&mut Plain(reader), &mut writer)?)
}

/// `std::fs::copy` from an already-open regular file `reader` whose metadata
/// is `source`. Off Linux and Apple, `std` copies with a plain `io::copy`.
#[cfg(all(
    unix,
    not(target_os = "android"),
    not(target_os = "linux"),
    not(target_vendor = "apple")
))]
fn filecopy_from_handle(
    reader: &std::fs::File,
    source: &std::fs::Metadata,
    to: &std::path::Path,
) -> std::io::Result<u64> {
    let (mut writer, _) = open_filecopy_destination(to, source)?;
    let mut reader = reader;
    std::io::copy(&mut reader, &mut writer)
}

/// The held parent directories of a member's output, from
/// `RarArchive::prepare_output_parent_for_member`.
#[cfg(unix)]
type OutputParent = super::link_anchor::MemberParent;
#[cfg(windows)]
type OutputParent = WindowsOutputParent;
#[cfg(not(any(unix, windows)))]
type OutputParent = ();

/// Windows: every directory from the extraction root to a member's output,
/// held open without delete sharing while the output is created.
#[cfg(windows)]
struct WindowsOutputParent {
    _held: Vec<std::fs::File>,
}

/// How often one parent component is looked at again when it changes between
/// a look and its repair. Only a concurrent writer does that; the bound keeps
/// one from looping extraction.
#[cfg(windows)]
const OUTPUT_PARENT_ATTEMPTS: usize = 4;
#[cfg(test)]
const WINDOWS_IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
#[cfg(any(windows, test))]
const WINDOWS_IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
#[cfg(any(windows, test))]
const WINDOWS_SYMLINK_FLAG_RELATIVE: u32 = 1;
#[cfg(any(windows, test))]
const WINDOWS_FILE_ATTRIBUTE_READONLY: u32 = 0x1;
/// A member's ciphertext as its decrypting reader takes it.
type StoreCiphertext<'r> = Box<dyn Read + Send + 'r>;

/// Finishes the spans of a stored member: checksums them. The span that shows a
/// segment of the member to be damaged is not written.
struct HashStoredSpans<'a>(&'a SharedHashStream);

impl FinishSpan for HashStoredSpans<'_> {
    fn finish(&mut self, span: &mut Vec<u8>) -> RarResult<()> {
        self.0.update(span).map_err(|error| {
            span.clear();
            error.into()
        })
    }
}

#[cfg(test)]
const WINDOWS_FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
#[cfg(any(windows, test))]
const WINDOWS_FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
#[cfg(any(windows, test))]
const WINDOWS_FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
#[cfg(any(windows, test))]
const WINDOWS_OWNER_SECURITY_INFORMATION: u32 = 0x1;
#[cfg(any(windows, test))]
const WINDOWS_GROUP_SECURITY_INFORMATION: u32 = 0x2;
#[cfg(any(windows, test))]
const WINDOWS_DACL_SECURITY_INFORMATION: u32 = 0x4;
#[cfg(any(windows, test))]
const WINDOWS_SACL_SECURITY_INFORMATION: u32 = 0x8;
/// The most bytes an NTFS ACL service is decoded into memory for; see
/// `RarArchive::ntfs_acl_declared_too_large`.
#[cfg(any(windows, test))]
const MAX_NTFS_ACL_BYTES: u64 = 1 << 20;

#[cfg(windows)]
struct WindowsHostMetadata {
    attributes: u32,
    mtime: Option<std::time::SystemTime>,
    ctime: Option<std::time::SystemTime>,
    atime: Option<std::time::SystemTime>,
}

struct Rar5ReaderCrypto {
    key: [u8; 32],
    hash_key: [u8; 32],
    iv: [u8; 16],
}

impl Drop for Rar5ReaderCrypto {
    fn drop(&mut self) {
        self.key.zeroize();
        self.hash_key.zeroize();
        self.iv.zeroize();
    }
}

#[derive(Debug)]
struct Rar3UnixLinkTarget {
    #[cfg_attr(not(unix), allow(dead_code))]
    raw: Vec<u8>,
    safety_target: String,
}

#[derive(Clone, Copy)]
enum StoreCopyLimit {
    Exact(u64),
    AtMost(u64),
}

impl StoreCopyLimit {
    fn bytes(self) -> u64 {
        match self {
            Self::Exact(bytes) | Self::AtMost(bytes) => bytes,
        }
    }

    fn is_exact(self) -> bool {
        matches!(self, Self::Exact(_))
    }

    fn is_ceiling(self) -> bool {
        matches!(self, Self::AtMost(_))
    }

    fn next_read_len(self, written: u64, buffer_len: usize) -> usize {
        let remaining = self.bytes().saturating_sub(written);
        buffer_len.min(remaining.min(usize::MAX as u64) as usize)
    }
}

/// The `UOW` payloads a RAR4 facts cursor's walks have read, by the service
/// header that locates each: what the payload parsed to, nothing when it
/// named no owner.
#[derive(Debug, Default)]
pub(super) struct Rar4OwnerPayloads {
    read: std::collections::HashMap<Rar4PayloadKey, Option<crate::types::UnixOwnerInfo>>,
}

/// A service as far as reading its payload goes: where its header and bytes
/// are and how much the payload holds.
type Rar4PayloadKey = (u64, Option<u64>, Vec<(usize, u64, u64)>);

impl Rar4OwnerPayloads {
    fn key(service: &ServiceEntry) -> Rar4PayloadKey {
        (
            service.header_offset,
            service.file_header.unpacked_size,
            service
                .segments
                .iter()
                .map(|segment| (segment.volume_index, segment.data_offset, segment.data_size))
                .collect(),
        )
    }
}

/// How many `UOW` payloads this thread's facts walks read.
#[cfg(test)]
pub(super) mod uow_reads {
    use std::cell::Cell;

    thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
    }

    pub(in crate::archive) fn add() {
        READS.with(|reads| reads.set(reads.get() + 1));
    }

    pub(in crate::archive) fn take() -> usize {
        READS.with(|reads| reads.replace(0))
    }
}

impl RarArchive {
    /// Read the archive comment (`CMT` service), if present.
    ///
    /// The archive comment is a `CMT` service ahead of the first file header,
    /// where RAR writes it. A `CMT` service after a file header is that
    /// file's comment (`rar cf`), not the archive's: reference UnRAR marks
    /// an archive commented only for a `CMT` service it reads before the
    /// first file header (archive.cpp `IsArchive`).
    pub fn comment(&mut self) -> RarResult<Option<String>> {
        let Some(service) = self.archive_comment_service().cloned() else {
            return Ok(None);
        };

        let _execution = self.execution.enter();
        let payload = self.read_service_subdata_to_memory(&service)?;
        let comment = if Self::rar4_comment_is_raw_unicode(&service) {
            Self::decode_raw_utf16le_comment(&payload)
        } else {
            Self::decode_rar5_comment_text(&payload)
        };
        Ok((!comment.is_empty()).then_some(comment))
    }

    /// The first `CMT` service whose data lies before the first file
    /// member's: a header ahead of a file header has its data ahead of that
    /// file's data, and one after it has its data after.
    fn archive_comment_service(&self) -> Option<&ServiceEntry> {
        let position = |segment: &DataSegment| (segment.volume_index, segment.data_offset);
        let first_file = self
            .members
            .iter()
            .filter_map(|member| member.segments.first().map(position))
            .min();
        self.services.iter().find(|service| {
            service.file_header.name == "CMT"
                && match (first_file, service.segments.first().map(position)) {
                    (None, _) => true,
                    (Some(file), Some(comment)) => comment < file,
                    (Some(_), None) => false,
                }
        })
    }

    fn rar4_comment_is_raw_unicode(service: &ServiceEntry) -> bool {
        service.file_header.compression.format.is_rar4_family()
            && service.file_header.name == "CMT"
            && (service.file_header.attributes.0 & 0x0001) != 0
    }

    fn decode_rar5_comment_text(payload: &[u8]) -> String {
        crate::header::common::decode_utf8_prefix_until_nul(payload)
    }

    fn decode_raw_utf16le_comment(payload: &[u8]) -> String {
        let mut units = Vec::with_capacity(payload.len() / 2);
        for chunk in payload.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        String::from_utf16_lossy(&units)
    }

    fn read_service_subdata_to_memory(&mut self, service: &ServiceEntry) -> RarResult<Vec<u8>> {
        let fh = &service.file_header;
        let unpacked_size = fh.unpacked_size.ok_or_else(|| RarError::CorruptArchive {
            detail: format!("RAR service {} has unknown unpacked size", fh.name),
        })?;
        if unpacked_size > MAX_COMMENT_BYTES {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::Comment,
                unpacked_size,
                MAX_COMMENT_BYTES,
                Some(fh.name.to_string()),
            ));
        }
        let packed_len = service.segments.iter().try_fold(0u64, |total, segment| {
            total.checked_add(segment.data_size).ok_or_else(|| {
                RarError::corrupt(format!("RAR service {} packed size overflows u64", fh.name))
            })
        })?;
        if packed_len == 0 && !fh.split_after {
            return Ok(Vec::new());
        }

        let expected_crc = fh.data_crc32;
        let expected_blake = match service.hash.as_ref() {
            Some(FileHash::Blake2sp(expected)) => Some(*expected),
            _ => None,
        };
        let use_hash_mac = service
            .file_encryption
            .as_ref()
            .is_some_and(|enc| enc.use_hash_mac);
        let service_password = if service.is_encrypted {
            Some(
                self.password
                    .as_deref()
                    .ok_or_else(|| RarError::EncryptedMember {
                        member: fh.name.clone(),
                    })?
                    .to_owned(),
            )
        } else {
            None
        };
        let rar5_crypto = if service.is_encrypted && fh.compression.format == ArchiveFormat::Rar5 {
            let password =
                service_password
                    .as_deref()
                    .ok_or_else(|| RarError::EncryptedMember {
                        member: fh.name.clone(),
                    })?;
            Some(self.prepare_rar5_encrypted_member(
                &fh.name,
                password,
                service.file_encryption.as_ref(),
            )?)
        } else {
            None
        };

        if service.is_encrypted
            && fh.compression.format != ArchiveFormat::Rar5
            && !fh.compression.format.is_rar4_family()
        {
            return Err(RarError::EncryptedMember {
                member: fh.name.clone(),
            });
        }

        let base_reader =
            ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &service.segments, &fh.name)
                .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));
        let reader: Box<dyn Read + '_> = if let Some(crypto) = rar5_crypto.as_ref() {
            Box::new(crate::crypto::DecryptingReader::new_rar5(
                base_reader,
                &crypto.key,
                &crypto.iv,
            ))
        } else if let Some(password) = service_password.as_deref() {
            Box::new(Self::wrap_rar4_encrypted_reader(
                &self.kdf_cache,
                base_reader,
                fh,
                password,
                service.rar4_salt,
            )?)
        } else {
            Box::new(base_reader)
        };

        let (output, written, actual_crc, actual_blake) =
            if fh.compression.method == CompressionMethod::Store {
                let mut output = Vec::with_capacity(unpacked_size as usize);
                let mut hash_writer = HashingWriter::new(
                    &mut output,
                    expected_crc.is_some(),
                    expected_blake.is_some(),
                );
                let written = {
                    Self::copy_reader_to_writer(
                        reader,
                        &mut hash_writer,
                        StoreCopyLimit::Exact(unpacked_size),
                        &fh.name,
                    )?
                };
                hash_writer.flush().map_err(RarError::from)?;
                let actual_crc = expected_crc.map(|_| hash_writer.finalize_crc());
                let actual_blake = expected_blake.map(|_| hash_writer.finalize_blake2());
                (output, written, actual_crc, actual_blake)
            } else {
                if packed_len > self.limits.max_data_segment {
                    return Err(RarError::resource_limit(
                        crate::error::LimitKind::DataSegment,
                        packed_len,
                        self.limits.max_data_segment,
                        Some(fh.name.to_string()),
                    ));
                }

                let packed_capacity = usize::try_from(packed_len).map_err(|_| {
                    RarError::resource_limit(
                        crate::error::LimitKind::AddressSpace,
                        packed_len,
                        usize::MAX as u64,
                        Some(fh.name.to_string()),
                    )
                })?;
                let mut packed = Vec::with_capacity(service_packed_reserve(packed_capacity));
                let mut reader = reader;
                reader.read_to_end(&mut packed).map_err(RarError::from)?;
                if packed.len() as u64 != packed_len {
                    return Err(RarError::CorruptArchive {
                        detail: format!(
                            "RAR service {} read {} packed bytes, expected {}",
                            fh.name,
                            packed.len(),
                            packed_len
                        ),
                    });
                }
                if fh.compression.format == ArchiveFormat::Rar14
                    && fh.name == "CMT"
                    && fh.compression.method != CompressionMethod::Store
                {
                    crate::crypto::decrypt_rar14_packed_comment(&mut packed);
                }

                let output = crate::decompress::decompress_with_limits(
                    &packed,
                    unpacked_size,
                    &fh.compression,
                    None,
                    &self.limits,
                )?;
                let written = output.len() as u64;
                let actual_crc = expected_crc.map(|_| crate::crc::hash(&output));
                let actual_blake = expected_blake.map(|_| {
                    let mut hasher = Blake2spHasher::new();
                    hasher.update(&output);
                    hasher.finalize()
                });
                (output, written, actual_crc, actual_blake)
            };

        if written != unpacked_size {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR service {} produced {} bytes, expected {}",
                    fh.name, written, unpacked_size
                ),
            });
        }
        if let Some(expected) = service.comment_crc16 {
            let actual = (crate::crc::hash(&output) & 0xffff) as u16;
            if actual != expected {
                return Err(RarError::DataCrcMismatch {
                    member: fh.name.clone(),
                    expected: expected as u32,
                    actual: actual as u32,
                });
            }
        }

        Self::verify_member_crc32(
            &fh.name,
            expected_crc,
            actual_crc,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            expected_blake,
            actual_blake,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(output)
    }

    fn restore_ntfs_streams_for_member(
        &mut self,
        member_index: usize,
        options: &ExtractOptions,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        let services = self.member_services_named(member_index, "STM");

        for service in services {
            let Some(stream_name) = Self::ntfs_stream_name_from_service(&service) else {
                continue;
            };
            if Self::is_broken_ntfs_stream_name(&stream_name) {
                if Self::broken_ntfs_stream_name_is_fatal() {
                    return Err(Self::broken_ntfs_stream_name_error(
                        &self.members[member_index].file_header.name,
                        &stream_name,
                    ));
                }
                debug!(
                    member = %self.members[member_index].file_header.name,
                    stream = %stream_name,
                    "skipping broken NTFS alternate stream name on non-Windows target"
                );
                continue;
            }
            if Self::is_prohibited_ntfs_stream_name(&stream_name) {
                debug!(
                    member = %self.members[member_index].file_header.name,
                    stream = %stream_name,
                    "skipping prohibited NTFS alternate stream type"
                );
                continue;
            }
            debug_assert!(Self::is_allowed_ntfs_stream_name(&stream_name));
            self.restore_ntfs_stream(&service, options, out_path, &stream_name)?;
        }

        Ok(())
    }

    fn ntfs_stream_name_from_service(service: &ServiceEntry) -> Option<String> {
        service.ntfs_stream_name.clone().or_else(|| {
            service
                .file_header
                .service_subdata
                .as_deref()
                .map(crate::header::common::decode_utf8_prefix_until_nul)
        })
    }

    fn is_allowed_ntfs_stream_name(stream_name: &str) -> bool {
        !Self::is_broken_ntfs_stream_name(stream_name)
            && !Self::is_prohibited_ntfs_stream_name(stream_name)
    }

    fn is_broken_ntfs_stream_name(stream_name: &str) -> bool {
        !stream_name.starts_with(':') || stream_name.contains(['\\', '/'])
    }

    fn is_prohibited_ntfs_stream_name(stream_name: &str) -> bool {
        stream_name.chars().filter(|ch| *ch == ':').count() > 1
    }

    fn broken_ntfs_stream_name_is_fatal() -> bool {
        cfg!(windows)
    }

    fn broken_ntfs_stream_name_error(member_name: &str, stream_name: &str) -> RarError {
        RarError::CorruptArchive {
            detail: format!(
                "broken NTFS alternate stream name {stream_name:?} for member {member_name:?}"
            ),
        }
    }

    fn restore_ntfs_acl_for_member(
        &mut self,
        member_index: usize,
        options: &ExtractOptions,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        if !options.restore_owners {
            return Ok(());
        }

        let services = self.member_services_named(member_index, "ACL");

        for service in services {
            self.restore_ntfs_acl(&service, options, out_path)?;
        }

        Ok(())
    }

    #[cfg(windows)]
    fn restore_ntfs_acl(
        &mut self,
        service: &ServiceEntry,
        options: &ExtractOptions,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        if Self::ntfs_acl_declared_too_large(&service.file_header) {
            debug!(
                member = %service.file_header.name,
                path = %out_path.display(),
                declared = service.file_header.unpacked_size,
                "could not restore NTFS ACL service data: larger than any security descriptor"
            );
            return Ok(());
        }
        let mut payload = Vec::new();
        let written = self.write_service_subdata_to_writer(service, options, &mut payload)?;
        if written == 0 {
            return Ok(());
        }

        let read_sacl = Self::set_ntfs_acl_privileges();
        let security_information = Self::ntfs_acl_security_information(read_sacl);
        let set_ok =
            Self::set_ntfs_acl_security(out_path, security_information, payload.as_mut_ptr());
        if set_ok == 0 {
            debug!(
                member = %service.file_header.name,
                path = %out_path.display(),
                error = %std::io::Error::last_os_error(),
                "could not restore NTFS ACL service data"
            );
        }

        Ok(())
    }

    #[cfg(windows)]
    fn set_ntfs_acl_security(
        out_path: &std::path::Path,
        security_information: u32,
        security_descriptor: *mut u8,
    ) -> i32 {
        let path = Self::windows_path_to_wide_nul(out_path);
        let set_ok = unsafe {
            windows_sys::Win32::Security::SetFileSecurityW(
                path.as_ptr(),
                security_information,
                security_descriptor.cast(),
            )
        };
        if set_ok != 0 {
            return set_ok;
        }

        let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
            return set_ok;
        };
        unsafe {
            windows_sys::Win32::Security::SetFileSecurityW(
                long_path.as_ptr(),
                security_information,
                security_descriptor.cast(),
            )
        }
    }

    #[cfg(windows)]
    fn windows_long_path_to_wide_nul(path: &std::path::Path) -> Option<Vec<u16>> {
        let src = path.as_os_str().to_string_lossy();
        let cur_dir = std::env::current_dir().ok()?;
        let cur_dir = cur_dir.as_os_str().to_string_lossy();
        Self::windows_long_path_string(&src, &cur_dir)
            .map(|path| Self::windows_string_to_wide_nul(&path))
    }

    #[cfg(any(windows, test))]
    fn windows_long_path_string(src: &str, cur_dir: &str) -> Option<String> {
        if src.is_empty() {
            return None;
        }
        let src = src.replace('/', "\\");
        let cur_dir = cur_dir.replace('/', "\\");
        const PREFIX: &str = "\\\\?\\";

        if src.starts_with(PREFIX) {
            return Some(src);
        }
        if Self::windows_path_has_drive_root(&src) {
            return Some(format!("{PREFIX}{src}"));
        }
        if src.starts_with("\\\\") {
            return Some(format!("{PREFIX}UNC{}", &src[1..]));
        }
        if let Some(rest) = src.strip_prefix('\\') {
            let drive = cur_dir.get(..2)?;
            return Some(format!("{PREFIX}{drive}\\{rest}"));
        }

        let relative = src.strip_prefix(".\\").unwrap_or(&src);
        Some(format!(
            "{PREFIX}{}\\{}",
            cur_dir.trim_end_matches('\\'),
            relative
        ))
    }

    #[cfg(any(windows, test))]
    fn windows_path_has_drive_root(path: &str) -> bool {
        path.len() >= 3
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.as_bytes()[1] == b':'
            && path.as_bytes()[2] == b'\\'
    }

    /// Whether an NTFS ACL service declares more bytes than any security
    /// descriptor holds, so it is skipped before a byte is decoded into
    /// memory, the way one `SetFileSecurityW` rejects is (logged, and the
    /// member extracted with its default security).
    ///
    /// The service is one self-relative security descriptor as
    /// `GetFileSecurityW` returns it: a 20-byte header, an owner and a group
    /// SID of at most `SECURITY_MAX_SID_SIZE` (68) bytes each, and a DACL and
    /// a SACL whose `AclSize` is a 16-bit field, so 65,535 bytes each at most:
    /// 131,226 bytes in all. `MAX_NTFS_ACL_BYTES` is eight times that, so no
    /// ACL a Windows system can produce reaches it; only a forged size does,
    /// and before this check its decoded bytes all went into one buffer. An
    /// unknown size keeps the error the service reader gives it.
    #[cfg(any(windows, test))]
    fn ntfs_acl_declared_too_large(fh: &FileHeader) -> bool {
        matches!(fh.unpacked_size, Some(size) if size > MAX_NTFS_ACL_BYTES)
    }

    #[cfg(any(windows, test))]
    fn ntfs_acl_security_information(read_sacl: bool) -> u32 {
        let base = WINDOWS_OWNER_SECURITY_INFORMATION
            | WINDOWS_GROUP_SECURITY_INFORMATION
            | WINDOWS_DACL_SECURITY_INFORMATION;
        if read_sacl {
            base | WINDOWS_SACL_SECURITY_INFORMATION
        } else {
            base
        }
    }

    #[cfg(windows)]
    fn set_ntfs_acl_privileges() -> bool {
        static READ_SACL: OnceLock<bool> = OnceLock::new();
        *READ_SACL.get_or_init(|| {
            let read_sacl =
                Self::enable_windows_privilege(windows_sys::Win32::Security::SE_SECURITY_NAME);
            let _ = Self::enable_windows_privilege(windows_sys::Win32::Security::SE_RESTORE_NAME);
            read_sacl
        })
    }

    #[cfg(windows)]
    fn enable_windows_privilege(privilege_name: windows_sys::core::PCWSTR) -> bool {
        let mut token = std::ptr::null_mut();
        let opened = unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            )
        };
        if opened == 0 {
            return false;
        }

        struct Token(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for Token {
            fn drop(&mut self) {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.0);
                }
            }
        }
        let token = Token(token);

        let mut privileges = windows_sys::Win32::Security::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [windows_sys::Win32::Security::LUID_AND_ATTRIBUTES {
                Luid: windows_sys::Win32::Foundation::LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                Attributes: windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED,
            }],
        };
        let looked_up = unsafe {
            windows_sys::Win32::Security::LookupPrivilegeValueW(
                std::ptr::null(),
                privilege_name,
                &mut privileges.Privileges[0].Luid,
            )
        };
        if looked_up == 0 {
            return false;
        }

        unsafe {
            windows_sys::Win32::Foundation::SetLastError(0);
        }
        let adjusted = unsafe {
            windows_sys::Win32::Security::AdjustTokenPrivileges(
                token.0,
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        adjusted != 0 && unsafe { windows_sys::Win32::Foundation::GetLastError() } == 0
    }

    #[cfg(not(windows))]
    fn restore_ntfs_acl(
        &mut self,
        service: &ServiceEntry,
        options: &ExtractOptions,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        let _ = self;
        let _ = service;
        let _ = options;
        let _ = out_path;
        Ok(())
    }

    #[cfg(windows)]
    fn restore_ntfs_stream(
        &mut self,
        service: &ServiceEntry,
        options: &ExtractOptions,
        out_path: &std::path::Path,
        stream_name: &str,
    ) -> RarResult<()> {
        let host_metadata = Self::capture_windows_host_metadata(out_path)?;
        Self::clear_windows_readonly_for_stream_write(out_path, &host_metadata)?;

        let stream_path = Self::ntfs_stream_output_path(out_path, stream_name);
        let write_result = (|| {
            let file = std::fs::File::create(stream_path).map_err(RarError::from)?;
            let mut writer = BufWriter::new(file);
            self.write_service_subdata_to_writer(service, options, &mut writer)?;
            writer.flush().map_err(RarError::from)
        })();
        let restore_result = Self::restore_windows_host_metadata(out_path, &host_metadata);
        write_result?;
        restore_result
    }

    #[cfg(windows)]
    fn capture_windows_host_metadata(
        out_path: &std::path::Path,
    ) -> RarResult<Option<WindowsHostMetadata>> {
        let attributes = Self::get_windows_file_attributes(out_path);
        if attributes == u32::MAX {
            return Ok(None);
        }

        let metadata = std::fs::metadata(out_path).map_err(RarError::from)?;
        Ok(Some(WindowsHostMetadata {
            attributes,
            mtime: metadata.modified().ok(),
            ctime: metadata.created().ok(),
            atime: metadata.accessed().ok(),
        }))
    }

    #[cfg(windows)]
    fn clear_windows_readonly_for_stream_write(
        out_path: &std::path::Path,
        metadata: &Option<WindowsHostMetadata>,
    ) -> RarResult<()> {
        let Some(metadata) = metadata else {
            return Ok(());
        };
        let attributes = Self::windows_attributes_without_readonly(metadata.attributes);
        if attributes == metadata.attributes {
            return Ok(());
        }
        Self::set_windows_file_attributes(out_path, attributes)
    }

    #[cfg(any(windows, test))]
    fn windows_attributes_without_readonly(attributes: u32) -> u32 {
        attributes & !WINDOWS_FILE_ATTRIBUTE_READONLY
    }

    // The `std::fs` path timestamp setters are not in the minimum supported Rust.
    #[allow(deprecated)]
    #[cfg(windows)]
    fn restore_windows_host_metadata(
        out_path: &std::path::Path,
        metadata: &Option<WindowsHostMetadata>,
    ) -> RarResult<()> {
        let Some(metadata) = metadata else {
            return Ok(());
        };

        if let Some(mtime) = metadata.mtime {
            filetime::set_file_mtime(out_path, filetime::FileTime::from_system_time(mtime))
                .map_err(RarError::from)?;
        }
        if let Some(atime) = metadata.atime {
            filetime::set_file_atime(out_path, filetime::FileTime::from_system_time(atime))
                .map_err(RarError::from)?;
        }
        Self::apply_creation_time(metadata.ctime, out_path)?;
        Self::set_windows_file_attributes(out_path, metadata.attributes)
    }

    #[cfg(windows)]
    fn set_windows_file_attributes(out_path: &std::path::Path, attributes: u32) -> RarResult<()> {
        if Self::set_windows_file_attributes_raw(out_path, attributes) {
            return Ok(());
        }
        Err(RarError::Io(std::io::Error::last_os_error()))
    }

    #[cfg(windows)]
    fn get_windows_file_attributes(out_path: &std::path::Path) -> u32 {
        let path = Self::windows_path_to_wide_nul(out_path);
        let attributes =
            unsafe { windows_sys::Win32::Storage::FileSystem::GetFileAttributesW(path.as_ptr()) };
        if attributes != u32::MAX {
            return attributes;
        }

        let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
            return attributes;
        };
        unsafe { windows_sys::Win32::Storage::FileSystem::GetFileAttributesW(long_path.as_ptr()) }
    }

    #[cfg(windows)]
    fn set_windows_file_attributes_raw(out_path: &std::path::Path, attributes: u32) -> bool {
        let path = Self::windows_path_to_wide_nul(out_path);
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(path.as_ptr(), attributes)
        };
        if ok != 0 {
            return true;
        }

        let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
            return false;
        };
        unsafe {
            windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(
                long_path.as_ptr(),
                attributes,
            ) != 0
        }
    }

    #[cfg(not(windows))]
    fn restore_ntfs_stream(
        &mut self,
        service: &ServiceEntry,
        options: &ExtractOptions,
        out_path: &std::path::Path,
        stream_name: &str,
    ) -> RarResult<()> {
        let _ = self;
        let _ = service;
        let _ = options;
        let _ = out_path;
        let _ = stream_name;
        Ok(())
    }

    #[cfg(windows)]
    fn ntfs_stream_output_path(
        out_path: &std::path::Path,
        stream_name: &str,
    ) -> std::path::PathBuf {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStrExt;

        let mut base =
            if out_path.parent().is_none() && out_path.as_os_str().encode_wide().count() == 1 {
                let mut prefixed = OsString::from(".\\");
                prefixed.push(out_path.as_os_str());
                prefixed
            } else {
                out_path.as_os_str().to_os_string()
            };
        base.push(stream_name);
        std::path::PathBuf::from(base)
    }

    #[cfg(any(windows, test))]
    fn write_service_subdata_to_writer(
        &mut self,
        service: &ServiceEntry,
        options: &ExtractOptions,
        writer: &mut dyn Write,
    ) -> RarResult<u64> {
        let fh = &service.file_header;
        let unpacked_size = fh.unpacked_size.ok_or_else(|| RarError::CorruptArchive {
            detail: format!("RAR service {} has unknown unpacked size", fh.name),
        })?;
        let packed_len = service.segments.iter().try_fold(0u64, |total, segment| {
            total.checked_add(segment.data_size).ok_or_else(|| {
                RarError::corrupt(format!("RAR service {} packed size overflows u64", fh.name))
            })
        })?;
        if packed_len == 0 && !fh.split_after {
            return Ok(0);
        }

        let expected_crc = fh.data_crc32;
        let expected_blake = match service.hash.as_ref() {
            Some(FileHash::Blake2sp(expected)) => Some(*expected),
            _ => None,
        };
        let use_hash_mac = service
            .file_encryption
            .as_ref()
            .is_some_and(|enc| enc.use_hash_mac);
        let service_password = if service.is_encrypted {
            Some(
                options
                    .password
                    .as_deref()
                    .or(self.password.as_deref())
                    .ok_or_else(|| RarError::EncryptedMember {
                        member: fh.name.clone(),
                    })?
                    .to_owned(),
            )
        } else {
            None
        };
        let rar5_crypto = if service.is_encrypted && fh.compression.format == ArchiveFormat::Rar5 {
            let password =
                service_password
                    .as_deref()
                    .ok_or_else(|| RarError::EncryptedMember {
                        member: fh.name.clone(),
                    })?;
            Some(self.prepare_rar5_encrypted_member(
                &fh.name,
                password,
                service.file_encryption.as_ref(),
            )?)
        } else {
            None
        };

        if service.is_encrypted
            && fh.compression.format != ArchiveFormat::Rar5
            && !fh.compression.format.is_rar4_family()
        {
            return Err(RarError::EncryptedMember {
                member: fh.name.clone(),
            });
        }

        let base_reader =
            ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &service.segments, &fh.name)
                .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));
        let reader: Box<dyn Read + '_> = if let Some(crypto) = rar5_crypto.as_ref() {
            Box::new(crate::crypto::DecryptingReader::new_rar5(
                base_reader,
                &crypto.key,
                &crypto.iv,
            ))
        } else if let Some(password) = service_password.as_deref() {
            Box::new(Self::wrap_rar4_encrypted_reader(
                &self.kdf_cache,
                base_reader,
                fh,
                password,
                service.rar4_salt,
            )?)
        } else {
            Box::new(base_reader)
        };

        let mut hash_writer =
            HashingWriter::new(writer, expected_crc.is_some(), expected_blake.is_some());
        let written = if fh.compression.method == CompressionMethod::Store {
            Self::copy_reader_to_writer(
                reader,
                &mut hash_writer,
                StoreCopyLimit::Exact(unpacked_size),
                &fh.name,
            )?
        } else if fh.compression.format == ArchiveFormat::Rar5 {
            let written = crate::decompress::lz::decompress_lz_reader_to_writer_with_window(
                reader,
                unpacked_size,
                &fh.compression,
                &mut hash_writer,
                &self.limits.window_source(),
            )?;
            self.enforce_unknown_lz_output_limit(fh, written)?;
            written
        } else if fh.compression.format.is_rar4_family() {
            let written = crate::decompress::rar4_old::decompress_rar4_reader_to_writer(
                reader,
                unpacked_size,
                fh.compression.version,
                fh.compression.method.code(),
                fh.compression.dict_size,
                &mut hash_writer,
                self.limits.max_ppmd_arena_size,
                &self.limits.window_source(),
            )?;
            self.enforce_unknown_lz_output_limit(fh, written)?;
            written
        } else {
            return Err(RarError::UnsupportedFormat {
                version: match fh.compression.format {
                    ArchiveFormat::Rar14 => 14,
                    ArchiveFormat::Rar4 => 4,
                    ArchiveFormat::Rar5 => 5,
                },
            });
        };
        hash_writer.flush().map_err(RarError::from)?;

        if written != unpacked_size {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR service {} produced {} bytes, expected {}",
                    fh.name, written, unpacked_size
                ),
            });
        }

        let actual_crc = expected_crc.map(|_| hash_writer.finalize_crc());
        let actual_blake = expected_blake.map(|_| hash_writer.finalize_blake2());
        Self::verify_member_crc32(
            &fh.name,
            expected_crc,
            actual_crc,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            expected_blake,
            actual_blake,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(written)
    }

    pub(super) fn hydrate_rar4_uowner_payloads(&mut self) {
        if !self.format.is_rar4_family() {
            return;
        }

        if !self
            .services
            .iter()
            .any(|service| service.file_header.name == "UOW")
        {
            return;
        }
        let targets: Vec<(usize, usize)> = self
            .services
            .iter()
            .enumerate()
            .filter(|(_, service)| service.file_header.name == "UOW")
            .filter_map(|(service_idx, _)| {
                let member_idx = self.service_parent(service_idx)?;
                self.members[member_idx]
                    .owner
                    .is_none()
                    .then_some((service_idx, member_idx))
            })
            .collect();

        for (service_idx, member_idx) in targets {
            let service = self.services[service_idx].clone();
            match self.read_service_subdata_to_memory(&service) {
                Ok(payload) => {
                    if let Some(owner) = crate::rar4::parse_rar4_uowner_subdata(&payload) {
                        self.members[member_idx].owner = Some(owner);
                    }
                }
                Err(err) => {
                    debug!(
                        service = %service.file_header.name,
                        member = %self.members[member_idx].file_header.name,
                        error = %err,
                        "ignoring unreadable optional RAR4 UOW service payload"
                    );
                }
            }
        }
    }

    /// The owner each file of one RAR4 volume has once its `UOW` services are
    /// read: what [`Self::open_rar4_parsed`] leaves on its members, without
    /// building that archive. A service belongs to the file whose data starts
    /// last before its own, the later file when two start together, as
    /// [`Self::service_parent`] answers; a file whose header names its owner
    /// keeps it, and of several payloads for one file the last that parses
    /// wins.
    ///
    /// `payloads` holds what earlier walks of the same volume read. A payload
    /// held there is not read again, and one read now is kept when its bytes
    /// end at or before the offset given with it, where the caller vouches
    /// they do not change. A read that fails is never kept: its bytes may
    /// still arrive.
    pub(super) fn rar4_member_owners(
        reader: Box<dyn ReadSeek>,
        password: Option<&str>,
        kdf_cache: &std::sync::Arc<crate::crypto::KdfCache>,
        format: ArchiveFormat,
        parsed: &crate::rar4::Rar4ParsedVolume,
        mut payloads: Option<(&mut Rar4OwnerPayloads, u64)>,
    ) -> Vec<Option<crate::types::UnixOwnerInfo>> {
        let mut owners: Vec<_> = parsed.files.iter().map(|fh| fh.owner.clone()).collect();
        let has_payload = parsed.services.iter().any(|service| service.name == "UOW")
            || parsed.old_services.iter().any(|service| {
                matches!(
                    &service.data,
                    crate::rar4::types::Rar4OldServiceData::UnixOwner
                )
            });
        if !has_payload {
            return owners;
        }
        let mut services = Vec::new();
        Self::integrate_service_entries(
            &mut services,
            0,
            Self::rar4_service_entries(parsed, format),
        );

        // Every file's data sits in volume 0 at its header's offset.
        let mut starts: Vec<(u64, usize)> = parsed
            .files
            .iter()
            .enumerate()
            .map(|(index, fh)| (fh.data_offset, index))
            .collect();
        starts.sort_unstable();
        let parent = |service: &ServiceEntry| {
            let start = service.segments.first()?;
            if start.volume_index != 0 {
                return None;
            }
            let before = starts.partition_point(|(offset, _)| *offset < start.data_offset);
            before.checked_sub(1).map(|at| starts[at].1)
        };
        let targets: Vec<(&ServiceEntry, usize)> = services
            .iter()
            .filter(|service| service.file_header.name == "UOW")
            .filter_map(|service| {
                let member = parent(service)?;
                owners[member].is_none().then_some((service, member))
            })
            .collect();

        let mut reader = Some(reader);
        let mut archive: Option<Self> = None;
        for (service, member) in targets {
            let key = Rar4OwnerPayloads::key(service);
            let held = payloads
                .as_ref()
                .and_then(|(held, _)| held.read.get(&key).cloned());
            let owner = match held {
                Some(owner) => owner,
                None => {
                    if archive.is_none()
                        && let Some(reader) = reader.take()
                    {
                        archive = Some(Self::rar4_payload_reader(
                            reader,
                            password,
                            std::sync::Arc::clone(kdf_cache),
                            format,
                        ));
                    }
                    let Some(archive) = archive.as_mut() else {
                        break;
                    };
                    #[cfg(test)]
                    uow_reads::add();
                    let fixed = payloads.as_ref().is_some_and(|(_, through)| {
                        service.segments.iter().all(|segment| {
                            segment
                                .data_offset
                                .checked_add(segment.data_size)
                                .is_some_and(|end| end <= *through)
                        })
                    });
                    let read = archive.read_service_subdata_to_memory(service);
                    // A whole unsplit payload checked against its CRC fails
                    // the same way on every read of the same bytes; a read
                    // that fails short of the end may not.
                    let settled = match &read {
                        Ok(_) => true,
                        Err(RarError::DataCrcMismatch { .. }) => {
                            !service.file_header.split_after && service.segments.len() == 1
                        }
                        Err(_) => false,
                    };
                    let owner = match read {
                        Ok(payload) => crate::rar4::parse_rar4_uowner_subdata(&payload),
                        Err(err) => {
                            debug!(
                                service = %service.file_header.name,
                                member = %parsed.files[member].name,
                                error = %err,
                                "ignoring unreadable optional RAR4 UOW service payload"
                            );
                            None
                        }
                    };
                    if fixed
                        && settled
                        && let Some((held, _)) = payloads.as_mut()
                    {
                        held.read.insert(key, owner.clone());
                    }
                    owner
                }
            };
            if let Some(owner) = owner {
                owners[member] = Some(owner);
            }
        }
        owners
    }

    /// The member service `service_idx` belongs to: the member with the
    /// data segment closest before the service's first segment, the last such
    /// member when several share that segment.
    pub(super) fn service_parent(&self, service_idx: usize) -> Option<usize> {
        let parent = self
            .catalog
            .parents(&self.members, &self.services)
            .parent(service_idx);
        #[cfg(test)]
        assert_eq!(
            parent,
            self.services
                .get(service_idx)
                .and_then(|service| self.rar4_service_parent_member_index(service)),
            "the service parent index is stale"
        );
        parent
    }

    /// The services named `name` that belong to `member_index`, in catalog
    /// order.
    pub(super) fn member_services_named(
        &self,
        member_index: usize,
        name: &str,
    ) -> Vec<ServiceEntry> {
        let services: Vec<ServiceEntry> = self
            .catalog
            .parents(&self.members, &self.services)
            .children(member_index)
            .map(|service_idx| &self.services[service_idx])
            .filter(|service| service.file_header.name == name)
            .cloned()
            .collect();
        #[cfg(test)]
        assert_eq!(
            format!("{services:?}"),
            format!(
                "{:?}",
                self.services
                    .iter()
                    .filter(|service| service.file_header.name == name)
                    .filter(|service| {
                        self.rar4_service_parent_member_index(service) == Some(member_index)
                    })
                    .collect::<Vec<_>>()
            ),
            "the service parent index is stale"
        );
        services
    }

    /// The old whole-catalog walk `service_parent` answers from its index;
    /// kept as the reference tests compare against.
    #[cfg(test)]
    pub(super) fn rar4_service_parent_member_index(&self, service: &ServiceEntry) -> Option<usize> {
        let service_segment = service.segments.first()?;
        self.members
            .iter()
            .enumerate()
            .filter_map(|(idx, member)| {
                let key = member
                    .segments
                    .iter()
                    .filter_map(|segment| {
                        (segment.volume_index < service_segment.volume_index
                            || (segment.volume_index == service_segment.volume_index
                                && segment.data_offset < service_segment.data_offset))
                            .then_some((segment.volume_index, segment.data_offset))
                    })
                    .max()?;
                Some((idx, key))
            })
            .max_by_key(|(_, key)| *key)
            .map(|(idx, _)| idx)
    }

    /// Inspect RAR5 redirection semantics without decoding a payload.
    ///
    /// In particular, a junction and a directory-target flag are distinct
    /// from the member header's directory bit. Callers that materialize only
    /// regular-file copies must reject those directory-link semantics.
    pub fn member_redirection(&self, index: usize) -> RarResult<Option<&header::Redirection>> {
        self.members
            .get(index)
            .map(|entry| entry.redirection.as_ref())
            .ok_or(RarError::MemberIndexOutOfRange {
                index,
                len: self.len(),
            })
    }

    fn strict_link_target_text(member: &str, bytes: &[u8], limit: usize) -> RarResult<String> {
        if bytes.len() > limit {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::LinkTarget,
                bytes.len() as u64,
                limit as u64,
                Some(member.to_string()),
            ));
        }
        if bytes.is_empty() || bytes.contains(&0) {
            return Err(RarError::CorruptArchive {
                detail: "Strict link target is empty or contains NUL".into(),
            });
        }
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| RarError::CorruptArchive {
                detail: "Strict link target is not valid UTF-8".into(),
            })
    }

    /// Read a link target without creating a filesystem object.
    ///
    /// RAR5 header targets have already passed header verification. RAR3 Unix
    /// symlink payloads are decoded with checksum verification and a caller
    /// limit checked against both packed and expanded sizes before decoding.
    /// The effective limit never exceeds the crate's link-target ceiling.
    ///
    /// This strict inspection API rejects empty, NUL-containing and invalid
    /// UTF-8 targets. It deliberately does not change the compatibility rules
    /// of filesystem extraction. Returned paths are untrusted: callers must
    /// still resolve them against an allowed inventory before materialization.
    /// Solid archives retain their normal ascending-index consumption rules:
    /// a RAR3 payload read consumes its solid member, and a read that fails
    /// after that member's decode began poisons the archive as a failed
    /// [`Entry`](crate::Entry) consumption does.
    ///
    /// A RAR5 target is the text the header parser kept, decoded as the
    /// reference reader decodes it: it ends at the first NUL or malformed
    /// UTF-8 sequence of the stored name, and it is the target filesystem
    /// extraction would use. Stored bytes past that point are not seen by
    /// these checks. A redirection restored without its raw bytes is checked
    /// as the decoded target text.
    pub fn read_link_target(&mut self, index: usize, max_bytes: usize) -> RarResult<String> {
        let _decode = self.execution.enter();
        let limit = max_bytes.min(MAX_LINK_TARGET_BYTES);
        if let Some(redirection) = self.member_redirection(index)? {
            if matches!(redirection.redir_type, header::RedirectionType::Unknown(_)) {
                return Err(RarError::UnsupportedLinkType {
                    member: self.members[index].file_header.name.clone(),
                    link_type: "unknown redirection".into(),
                });
            }
            // The reference reader keeps only the decoded name and links to
            // its re-encoding (ulinks.cpp ExtractUnixLink50: WideToChar of
            // RedirName). Without raw bytes, the decoded target is that name.
            let bytes = redirection
                .target_raw
                .as_deref()
                .unwrap_or(redirection.target.as_bytes());
            return Self::strict_link_target_text(
                &self.members[index].file_header.name,
                bytes,
                limit,
            );
        }
        let info = self
            .member_info(index)
            .ok_or(RarError::MemberIndexOutOfRange {
                index,
                len: self.len(),
            })?;
        if !info.is_symlink && !info.is_hardlink && !info.is_file_copy {
            return Err(RarError::UnsupportedLinkType {
                member: info.name,
                link_type: "member is not a link".into(),
            });
        }
        if !info.is_symlink || !self.format.is_rar4_family() {
            return Err(RarError::UnsupportedLinkType {
                member: info.name.clone(),
                link_type: "link target is unavailable".into(),
            });
        }
        let fh = self.members[index].file_header.clone();
        let declared = fh.unpacked_size.ok_or_else(|| RarError::CorruptArchive {
            detail: "Strict link target declares no expanded size".into(),
        })?;
        let packed = self.link_packed_size(index, &fh)?;
        for size in [packed, declared] {
            if size > limit as u64 {
                return Err(RarError::resource_limit(
                    crate::error::LimitKind::LinkTarget,
                    size,
                    limit as u64,
                    Some(info.name.clone()),
                ));
            }
        }
        if fh.data_crc32.is_none() {
            return Err(RarError::CorruptArchive {
                detail: "Strict link target has no payload checksum".into(),
            });
        }
        let options = ExtractOptions {
            verify: true,
            password: self.password.clone(),
            restore_owners: false,
        };
        // A solid member decodes on the shared decoder state: refuse it once
        // that state is poisoned, and poison it when this decode fails part
        // way, exactly as an `Entry` consumption does.
        self.check_solid_poison_at(index)?;
        let extracted =
            self.extract_member_with_link_policy(index, &options, None, true, Some(limit as u64));
        let extracted = super::entry::poison_on_error(self, index, extracted)?;
        if extracted.len() as u64 != declared {
            return Err(RarError::CorruptArchive {
                detail: "Strict link payload length differs from its bounded header".into(),
            });
        }
        let payload = extracted.into_bytes()?;
        if payload.len() as u64 != declared {
            return Err(RarError::CorruptArchive {
                detail: "Strict link payload length changed during materialization".into(),
            });
        }
        Self::strict_link_target_text(&info.name, &payload, limit)
    }

    // What a link's payload stores across every volume it spans. A header's
    // `data_size` is its own volume's part only, so a link split over volumes
    // is admitted on the sum of its parts, never on the first alone.
    fn link_packed_size(&self, index: usize, fh: &FileHeader) -> RarResult<u64> {
        let Some(member) = self.members.get(index) else {
            return Ok(fh.data_size);
        };
        let stored = member.segments.iter().try_fold(0u64, |total, segment| {
            total.checked_add(segment.data_size).ok_or_else(|| {
                RarError::corrupt(format!("RAR link {} packed size overflows u64", fh.name))
            })
        })?;
        Ok(stored.max(fh.data_size))
    }

    fn link_target_from_rar3_payload(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        fh: &FileHeader,
    ) -> RarResult<Rar3UnixLinkTarget> {
        // Admission is decided from the header alone, before a byte of the
        // member is read or decoded. Both sizes matter and they bound
        // different things: `data_size` is what the archive stores, and
        // `unpacked_size` is what decoding it would produce. A link whose
        // packed payload is small but whose declared expanded size is large
        // passes the first check and fails the second — without it, such a
        // member would decode under the *general* member ceiling
        // (`limits.max_unpacked_size`, megabytes) and only meet MAXPATHSIZE
        // once it was already materialized.
        let packed = self.link_packed_size(index, fh)?;
        if packed > MAX_LINK_TARGET_BYTES as u64 {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::LinkTarget,
                packed,
                MAX_LINK_TARGET_BYTES as u64,
                Some(fh.name.to_string()),
            ));
        }

        // A link payload with no declared expanded size fails closed. Every
        // RAR3 decode route stops at the target size this crate derives from
        // the header, and `target_unpacked_size` falls back to the general
        // member ceiling when the header declares nothing — which is exactly
        // the bound a link must not be given. Ordinary members keep that
        // fallback; a symlink target that does not say how long it is has no
        // legitimate shape.
        let Some(declared_unpacked_size) = fh.unpacked_size else {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR3 Unix symlink target for {} declares no expanded size; \
                     refusing to extract an unbounded link payload",
                    fh.name
                ),
            });
        };
        if declared_unpacked_size > MAX_LINK_TARGET_BYTES as u64 {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::LinkTarget,
                declared_unpacked_size,
                MAX_LINK_TARGET_BYTES as u64,
                Some(fh.name.to_string()),
            ));
        }

        let link_options = ExtractOptions {
            verify: false,
            password: options.password.clone(),
            restore_owners: false,
        };
        let extracted = self.extract_member_with_link_policy(
            index,
            &link_options,
            None,
            true,
            Some(MAX_LINK_TARGET_BYTES as u64),
        )?;
        // Length before materialization: `ExtractedMember::len()` answers for
        // both variants without touching the payload, so a result that
        // overran its declared size is rejected while a tempfile-backed one is
        // still on disk, rather than after `into_bytes()` has read and
        // allocated it. Defence in depth — the decode routes are bounded by
        // the declared size admitted above — but the cheap check is the one
        // that runs before the expensive read.
        Self::ensure_link_payload_within_limit(fh, extracted.len())?;
        let payload = extracted.into_bytes()?;
        Self::ensure_link_payload_within_limit(fh, payload.len())?;

        Self::decode_rar3_unix_link_target_payload(fh, &payload, options.verify)
    }

    /// The length gate applied to a link payload, before and after
    /// materialization.
    ///
    /// `ExtractedMember::len()` answers for an in-memory and a tempfile-backed
    /// result alike without touching either, so calling this first is what
    /// keeps an oversized tempfile from being read and allocated by
    /// `into_bytes()`. Calling it again on the materialized bytes is defence
    /// in depth against a future variant whose `len()` and contents disagree.
    fn ensure_link_payload_within_limit(fh: &FileHeader, len: usize) -> RarResult<()> {
        if len > MAX_LINK_TARGET_BYTES {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::LinkTarget,
                len as u64,
                MAX_LINK_TARGET_BYTES as u64,
                Some(fh.name.to_string()),
            ));
        }
        Ok(())
    }

    fn decode_rar3_unix_link_target_payload(
        fh: &FileHeader,
        payload: &[u8],
        verify: bool,
    ) -> RarResult<Rar3UnixLinkTarget> {
        let nul_pos = payload
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(payload.len());
        let target_bytes = &payload[..nul_pos];
        if verify && let Some(expected) = fh.data_crc32 {
            let actual = crate::crc::hash(target_bytes);
            if actual != expected {
                return Err(RarError::DataCrcMismatch {
                    member: fh.name.clone(),
                    expected,
                    actual,
                });
            }
        }

        if target_bytes.is_empty() {
            return Err(RarError::CorruptArchive {
                detail: format!("RAR3 Unix symlink target for {} is empty", fh.name),
            });
        }

        let safety_target = Self::decode_rar3_unix_link_target_for_safety(fh, target_bytes)?;
        Ok(Rar3UnixLinkTarget {
            raw: target_bytes.to_vec(),
            safety_target,
        })
    }

    fn decode_rar3_unix_link_target_for_safety(
        fh: &FileHeader,
        target_bytes: &[u8],
    ) -> RarResult<String> {
        let Some(target) = Self::decode_rar_lenient_utf8_for_link_safety(target_bytes) else {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR3 Unix symlink target for {} is not valid UTF-8",
                    fh.name
                ),
            });
        };

        let raw_path_chars = target_bytes
            .iter()
            .filter(|byte| matches!(byte, b'/' | b'.'))
            .count();
        let decoded_path_chars = target.chars().filter(|ch| matches!(ch, '/' | '.')).count();
        if raw_path_chars != decoded_path_chars {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR3 Unix symlink target for {} changes path metacharacters when decoded",
                    fh.name
                ),
            });
        }

        Ok(target)
    }

    fn decode_rar_lenient_utf8_for_link_safety(bytes: &[u8]) -> Option<String> {
        let mut out = String::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let byte = bytes[pos];
            if byte == 0 {
                break;
            }
            pos += 1;

            let decoded = if byte < 0x80 {
                u32::from(byte)
            } else if byte >> 5 == 6 {
                let b0 = *bytes.get(pos)?;
                if b0 & 0xc0 != 0x80 {
                    return None;
                }
                pos += 1;
                (u32::from(byte & 0x1f) << 6) | u32::from(b0 & 0x3f)
            } else if byte >> 4 == 14 {
                let b0 = *bytes.get(pos)?;
                let b1 = *bytes.get(pos + 1)?;
                if b0 & 0xc0 != 0x80 || b1 & 0xc0 != 0x80 {
                    return None;
                }
                pos += 2;
                (u32::from(byte & 0x0f) << 12) | (u32::from(b0 & 0x3f) << 6) | u32::from(b1 & 0x3f)
            } else if byte >> 3 == 30 {
                let b0 = *bytes.get(pos)?;
                let b1 = *bytes.get(pos + 1)?;
                let b2 = *bytes.get(pos + 2)?;
                if b0 & 0xc0 != 0x80 || b1 & 0xc0 != 0x80 || b2 & 0xc0 != 0x80 {
                    return None;
                }
                pos += 3;
                (u32::from(byte & 0x07) << 18)
                    | (u32::from(b0 & 0x3f) << 12)
                    | (u32::from(b1 & 0x3f) << 6)
                    | u32::from(b2 & 0x3f)
            } else {
                return None;
            };

            let ch = if (0xd800..=0xdfff).contains(&decoded) {
                char::REPLACEMENT_CHARACTER
            } else {
                char::from_u32(decoded)?
            };
            out.push(ch);
        }

        Some(out)
    }

    fn remove_existing_link_output(out_path: &std::path::Path) -> RarResult<()> {
        match std::fs::symlink_metadata(out_path) {
            Ok(metadata) => {
                if metadata.file_type().is_dir() {
                    return Err(RarError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "link output path {} is an existing directory",
                            out_path.display()
                        ),
                    )));
                }
                Self::clear_windows_readonly_before_delete(out_path)?;
                Self::remove_output_file(out_path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(RarError::from(err)),
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn remove_existing_regular_output_symlink(out_path: &std::path::Path) -> RarResult<()> {
        match std::fs::symlink_metadata(out_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Self::clear_windows_readonly_before_delete(out_path)?;
                Self::remove_output_file(out_path)?;
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(RarError::from(err)),
        }
        Ok(())
    }

    fn clear_windows_readonly_before_delete(out_path: &std::path::Path) -> RarResult<()> {
        Self::clear_windows_readonly_attribute(out_path)
    }

    #[cfg(any(not(unix), test))]
    fn clear_windows_readonly_before_overwrite(out_path: &std::path::Path) -> RarResult<()> {
        Self::clear_windows_readonly_attribute(out_path)
    }

    fn remove_output_file(out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(windows)]
        {
            let path = Self::windows_path_to_wide_nul(out_path);
            let ok = unsafe { windows_sys::Win32::Storage::FileSystem::DeleteFileW(path.as_ptr()) };
            if ok != 0 {
                return Ok(());
            }

            let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
                return Err(RarError::Io(std::io::Error::last_os_error()));
            };
            let ok =
                unsafe { windows_sys::Win32::Storage::FileSystem::DeleteFileW(long_path.as_ptr()) };
            if ok == 0 {
                return Err(RarError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        #[cfg(not(windows))]
        {
            std::fs::remove_file(out_path).map_err(RarError::from)
        }
    }

    #[cfg(windows)]
    fn remove_output_dir(out_path: &std::path::Path) -> RarResult<()> {
        let path = Self::windows_path_to_wide_nul(out_path);
        let ok =
            unsafe { windows_sys::Win32::Storage::FileSystem::RemoveDirectoryW(path.as_ptr()) };
        if ok != 0 {
            return Ok(());
        }

        let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
            return Err(RarError::Io(std::io::Error::last_os_error()));
        };
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::RemoveDirectoryW(long_path.as_ptr())
        };
        if ok == 0 {
            return Err(RarError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn windows_output_path_exists(out_path: &std::path::Path) -> bool {
        Self::get_windows_file_attributes(out_path) != u32::MAX
    }

    #[cfg(windows)]
    fn windows_output_path_is_dir(out_path: &std::path::Path) -> bool {
        let attributes = Self::get_windows_file_attributes(out_path);
        attributes != u32::MAX && attributes & WINDOWS_FILE_ATTRIBUTE_DIRECTORY != 0
    }

    #[cfg(any(windows, test))]
    fn windows_path_ends_with_dot_or_space(out_path: &std::path::Path) -> bool {
        out_path
            .as_os_str()
            .to_string_lossy()
            .chars()
            .next_back()
            .is_some_and(|ch| ch == '.' || ch == ' ')
    }

    #[cfg(not(unix))]
    fn create_output_dir(out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(windows)]
        {
            let special = Self::windows_path_ends_with_dot_or_space(out_path);
            if !special {
                let path = Self::windows_path_to_wide_nul(out_path);
                let ok = unsafe {
                    windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(
                        path.as_ptr(),
                        std::ptr::null(),
                    )
                };
                if ok != 0 {
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                if Self::windows_output_path_exists(out_path) {
                    return Err(RarError::from(err));
                }
            }

            let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
                return Err(RarError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "could not build long Windows path for {}",
                        out_path.display()
                    ),
                )));
            };
            let ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(
                    long_path.as_ptr(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(RarError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        #[cfg(not(windows))]
        {
            std::fs::create_dir(out_path).map_err(RarError::from)
        }
    }

    fn create_output_dir_all(out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(windows)]
        {
            if out_path.as_os_str().is_empty() || Self::windows_output_path_is_dir(out_path) {
                return Ok(());
            }
            if Self::windows_output_path_exists(out_path) {
                return Err(RarError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "output directory path {} exists and is not a directory",
                        out_path.display()
                    ),
                )));
            }
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
                && parent != out_path
            {
                Self::create_output_dir_all(parent)?;
            }
            match Self::create_output_dir(out_path) {
                Ok(()) => Ok(()),
                Err(_) if Self::windows_output_path_is_dir(out_path) => Ok(()),
                Err(err) => Err(err),
            }
        }

        #[cfg(not(windows))]
        {
            std::fs::create_dir_all(out_path).map_err(RarError::from)
        }
    }

    fn clear_windows_readonly_attribute(out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(windows)]
        {
            let attributes = Self::get_windows_file_attributes(out_path);
            if attributes != u32::MAX && attributes & WINDOWS_FILE_ATTRIBUTE_READONLY != 0 {
                Self::set_windows_file_attributes(
                    out_path,
                    Self::windows_attributes_without_readonly(attributes),
                )?;
            }
        }

        #[cfg(not(windows))]
        {
            let _ = out_path;
        }

        Ok(())
    }

    /// Makes the directories above a member's output and returns them held,
    /// so the output is then created in exactly the directories checked.
    ///
    /// The extraction root (the output path less the member path) is the
    /// caller's choice and is made and followed by path. Beneath it, each
    /// parent component of the member name is reached from the previous one:
    /// a missing one is made, a symlink one is replaced by a real directory,
    /// and any other non-directory refuses with `AlreadyExists`. On Unix the
    /// walk is by descriptor (`openat` with `O_NOFOLLOW | O_DIRECTORY`) and
    /// the output is made relative to the last one. On Windows each parent is
    /// opened without following a reparse point and held without delete
    /// sharing, so none can be renamed, removed or replaced by a junction
    /// until the output exists; the output itself is still made by path
    /// through them. An output path that does not end in the member path has
    /// no archive-controlled parents: its parent is made by path.
    ///
    /// This runs once per member, at create time; writes go to the handle
    /// the create returned.
    fn prepare_output_parent_for_member(
        member_name: &str,
        out_path: &std::path::Path,
    ) -> RarResult<OutputParent> {
        let member_path = std::path::Path::new(member_name);
        let (root, walk): (std::path::PathBuf, Vec<&std::ffi::OsStr>) =
            if member_name.is_empty() || !out_path.ends_with(member_path) {
                let parent = out_path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(""));
                (parent.to_path_buf(), Vec::new())
            } else {
                let walk = member_path
                    .parent()
                    .map(|parent| {
                        parent
                            .components()
                            .filter_map(|component| match component {
                                std::path::Component::Normal(part) => Some(part),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                (Self::redirection_target_root(member_name, out_path), walk)
            };
        if !root.as_os_str().is_empty() {
            Self::create_output_dir_all(&root)?;
        }

        #[cfg(unix)]
        {
            super::link_anchor::MemberParent::prepare(&root, &walk, out_path)
                .map_err(RarError::from)
        }

        #[cfg(windows)]
        {
            Self::pin_windows_output_parents(&root, &walk)
        }

        #[cfg(not(any(unix, windows)))]
        {
            Self::walk_output_parents_by_path(root, &walk)
        }
    }

    /// Windows: the parent walk of [`Self::prepare_output_parent_for_member`].
    #[cfg(windows)]
    fn pin_windows_output_parents(
        root: &std::path::Path,
        walk: &[&std::ffi::OsStr],
    ) -> RarResult<OutputParent> {
        let opened_root = if root.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            root
        };
        // The root is the caller's choice and may be a junction itself.
        let (root_handle, _) = Self::pin_windows_dir(opened_root, true)?;
        let mut held = vec![root_handle];
        let mut current = root.to_path_buf();
        for part in walk {
            current.push(part);
            let mut attempts = 0;
            loop {
                attempts += 1;
                if attempts > OUTPUT_PARENT_ATTEMPTS {
                    return Err(RarError::Io(std::io::Error::other(format!(
                        "output parent path {} kept changing",
                        current.display()
                    ))));
                }
                match Self::pin_windows_dir(&current, false) {
                    Ok((dir, metadata)) if metadata.file_type().is_symlink() => {
                        drop(dir);
                        Self::clear_windows_readonly_before_delete(&current)?;
                        Self::remove_output_file(&current)?;
                        Self::create_output_dir(&current)?;
                    }
                    Ok((dir, metadata)) if metadata.is_dir() => {
                        held.push(dir);
                        break;
                    }
                    Ok(_) => {
                        return Err(RarError::Io(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!(
                                "output parent path {} exists and is not a directory",
                                current.display()
                            ),
                        )));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        // Made by another writer meanwhile: look again.
                        if let Err(err) = Self::create_output_dir(&current)
                            && !Self::windows_output_path_exists(&current)
                        {
                            return Err(err);
                        }
                    }
                    Err(err) => return Err(RarError::from(err)),
                }
            }
        }
        Ok(WindowsOutputParent { _held: held })
    }

    /// Windows: opens `path` for its attributes only, without delete
    /// sharing, and judges it through the handle. Without `follow` a
    /// reparse point is opened itself rather than its target.
    #[cfg(windows)]
    fn pin_windows_dir(
        path: &std::path::Path,
        follow: bool,
    ) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
        if !follow {
            flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        }
        let handle = Self::open_windows_file_with_long_path_fallback(
            path,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            flags,
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `handle` is a valid handle we now own.
        let file = unsafe { std::fs::File::from_raw_handle(handle as _) };
        let metadata = file.metadata()?;
        Ok((file, metadata))
    }

    /// Other targets: the parent walk of
    /// [`Self::prepare_output_parent_for_member`], by path.
    #[cfg(not(any(unix, windows)))]
    fn walk_output_parents_by_path(
        mut current: std::path::PathBuf,
        walk: &[&std::ffi::OsStr],
    ) -> RarResult<OutputParent> {
        for part in walk {
            current.push(part);
            match std::fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    Self::remove_output_file(&current)?;
                    Self::create_output_dir(&current)?;
                }
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(RarError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "output parent path {} exists and is not a directory",
                            current.display()
                        ),
                    )));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Self::create_output_dir(&current)?;
                }
                Err(err) => return Err(RarError::from(err)),
            }
        }
        Ok(())
    }

    /// Makes the directories above a member's output for a caller that
    /// resolves the output's directory itself (hard links and file copies).
    fn ensure_output_parent_dir_for_member(
        member_name: &str,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        Self::prepare_output_parent_for_member(member_name, out_path).map(drop)
    }

    /// Makes the directory output and, on Unix when `open_handle` asks,
    /// opens it through the held parent without following a link, for its
    /// metadata. `None` when not asked, off Unix, or when the open fails
    /// (an unreadable directory, say): the caller then sets it by path, as
    /// before.
    fn ensure_output_directory_at_member_path(
        member_name: &str,
        out_path: &std::path::Path,
        open_handle: bool,
    ) -> RarResult<Option<std::fs::File>> {
        // An output path with no final name (`.`, `..`, `/`, a path ending in
        // `..`) is a directory the caller named, with no member-controlled
        // component to anchor: it is made or accepted by path, and its
        // metadata set by path, as before the anchored walk.
        #[cfg(unix)]
        if out_path.file_name().is_none() {
            std::fs::create_dir_all(out_path).map_err(RarError::from)?;
            return Ok(None);
        }
        let parent = Self::prepare_output_parent_for_member(member_name, out_path)?;
        #[cfg(unix)]
        {
            parent.ensure_dir().map_err(RarError::from)?;
            Ok(open_handle.then(|| parent.open_dir().ok()).flatten())
        }
        #[cfg(not(unix))]
        {
            let _ = open_handle;
            // Held until the directory exists.
            let _parent = parent;
            Self::ensure_output_directory_by_path(out_path).map(|()| None)
        }
    }

    #[cfg(not(unix))]
    fn ensure_output_directory_by_path(out_path: &std::path::Path) -> RarResult<()> {
        match std::fs::symlink_metadata(out_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Self::clear_windows_readonly_before_delete(out_path)?;
                Self::remove_output_file(out_path)?;
                Self::create_output_dir(out_path)?;
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(RarError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "directory output path {} exists and is not a directory",
                        out_path.display()
                    ),
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Self::create_output_dir(out_path)?;
            }
            Err(err) => return Err(RarError::from(err)),
        }
        Ok(())
    }

    #[cfg(test)]
    fn ensure_output_directory_for_member(
        member_name: &str,
        out_path: &std::path::Path,
    ) -> RarResult<std::path::PathBuf> {
        Self::ensure_output_directory_with_handle_for_member(member_name, out_path, false)
            .map(|(path, _)| path)
    }

    /// The directory output's path and, when `open_handle` asks and it could
    /// be opened, its handle (see [`Self::ensure_output_directory_at_member_path`]).
    fn ensure_output_directory_with_handle_for_member(
        member_name: &str,
        out_path: &std::path::Path,
        open_handle: bool,
    ) -> RarResult<(std::path::PathBuf, Option<std::fs::File>)> {
        match Self::ensure_output_directory_at_member_path(member_name, out_path, open_handle) {
            Ok(handle) => Ok((out_path.to_path_buf(), handle)),
            Err(original_err) => {
                if let Some((fallback_member_name, fallback_path)) =
                    Self::unix_windows_share_fallback_output_path(member_name, out_path)
                {
                    tracing::debug!(
                        original = %out_path.display(),
                        fallback = %fallback_path.display(),
                        "retrying directory creation with Windows-share-compatible RAR name"
                    );
                    let handle = Self::ensure_output_directory_at_member_path(
                        &fallback_member_name,
                        &fallback_path,
                        open_handle,
                    )?;
                    Ok((fallback_path, handle))
                } else {
                    Err(original_err)
                }
            }
        }
    }

    fn ensure_safe_link_target(
        member_name: &str,
        target: &str,
        raw_member_name: &str,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        if !crate::path::is_safe_symlink_target_for_member(
            member_name,
            raw_member_name,
            target,
            true,
        ) {
            return Err(RarError::UnsafeLinkTarget {
                member: raw_member_name.to_string(),
                target: target.to_string(),
            });
        }
        if Self::link_target_has_parent_traversal(target, true)
            && Self::source_path_has_existing_link_or_non_dir(member_name, out_path)?
        {
            return Err(RarError::UnsafeLinkTarget {
                member: raw_member_name.to_string(),
                target: target.to_string(),
            });
        }
        Ok(())
    }

    fn ensure_safe_symlink_target(
        fh: &FileHeader,
        member_name: &str,
        target: &str,
        raw_member_name: &str,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        if !crate::path::is_safe_symlink_target_for_archive_member(
            fh.compression.format,
            member_name,
            raw_member_name,
            target,
        ) {
            return Err(RarError::UnsafeLinkTarget {
                member: raw_member_name.to_string(),
                target: target.to_string(),
            });
        }
        if Self::link_target_has_parent_traversal(target, cfg!(windows))
            && Self::source_path_has_existing_link_or_non_dir(member_name, out_path)?
        {
            return Err(RarError::UnsafeLinkTarget {
                member: raw_member_name.to_string(),
                target: target.to_string(),
            });
        }
        Ok(())
    }

    fn link_target_has_parent_traversal(target: &str, backslash_is_separator: bool) -> bool {
        if backslash_is_separator {
            target
                .replace('\\', "/")
                .split('/')
                .any(|part| part == "..")
        } else {
            target.split('/').any(|part| part == "..")
        }
    }

    fn source_path_has_existing_link_or_non_dir(
        member_name: &str,
        out_path: &std::path::Path,
    ) -> RarResult<bool> {
        let parent_depth = member_name
            .split('/')
            .filter(|part| !part.is_empty())
            .count()
            .saturating_sub(1);
        let mut current = out_path.parent();

        for _ in 0..parent_depth {
            let Some(path) = current else {
                break;
            };
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    let file_type = metadata.file_type();
                    if file_type.is_symlink() || !file_type.is_dir() {
                        return Ok(true);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(RarError::from(err)),
            }
            current = path.parent();
        }

        Ok(false)
    }

    fn normalize_windows_redirection_target(target: &str) -> String {
        let target = target
            .strip_prefix("\\??\\")
            .or_else(|| target.strip_prefix("/??/"))
            .unwrap_or(target);
        target.replace('\\', "/")
    }

    fn normalize_file_redirection_target(target: &str) -> String {
        crate::path::sanitize_file_redirection_path(target)
    }

    fn normalized_rar5_redirection_target(
        redir_type: header::RedirectionType,
        target: &str,
    ) -> String {
        match redir_type {
            header::RedirectionType::UnixSymlink => target.to_string(),
            header::RedirectionType::WindowsSymlink | header::RedirectionType::WindowsJunction => {
                Self::normalize_windows_redirection_target(target)
            }
            header::RedirectionType::Hardlink | header::RedirectionType::FileCopy => {
                Self::normalize_file_redirection_target(target)
            }
            header::RedirectionType::Unknown(_) => target.to_string(),
        }
    }

    fn redirection_target_root(
        member_name: &str,
        out_path: &std::path::Path,
    ) -> std::path::PathBuf {
        let member_path = std::path::Path::new(member_name);
        if !member_name.is_empty() && out_path.ends_with(member_path) {
            let mut root = out_path;
            for _ in member_path.components() {
                root = root.parent().unwrap_or_else(|| std::path::Path::new(""));
            }
            root.to_path_buf()
        } else {
            out_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new(""))
                .to_path_buf()
        }
    }

    fn redirection_target_path(
        member_name: &str,
        target: &str,
        out_path: &std::path::Path,
    ) -> std::path::PathBuf {
        Self::redirection_target_root(member_name, out_path)
            .join(crate::path::sanitize_file_redirection_path(target))
    }

    fn unix_windows_share_fallback_output_path(
        member_name: &str,
        out_path: &std::path::Path,
    ) -> Option<(String, std::path::PathBuf)> {
        #[cfg(unix)]
        {
            let fallback_member_name =
                crate::path::make_unix_windows_share_member_name_compatible(member_name);
            if fallback_member_name == member_name {
                return None;
            }
            let member_path = std::path::Path::new(member_name);
            if member_name.is_empty() || !out_path.ends_with(member_path) {
                return None;
            }
            let fallback_path =
                Self::redirection_target_root(member_name, out_path).join(&fallback_member_name);
            if fallback_path == out_path {
                None
            } else {
                Some((fallback_member_name, fallback_path))
            }
        }

        #[cfg(not(unix))]
        {
            let _ = (member_name, out_path);
            None
        }
    }

    /// Opens `out_path` empty for writing. With `replace` the name gets a new
    /// file instead of truncating the one there, which a hard link made
    /// earlier gives another name.
    fn create_regular_output_file_at_member_path(
        member_name: &str,
        out_path: &std::path::Path,
        replace: bool,
    ) -> RarResult<std::fs::File> {
        let parent = Self::prepare_output_parent_for_member(member_name, out_path)?;
        // On Unix a symlink at the output name is removed and the file is
        // then created relative to the held parent with `O_NOFOLLOW`, so one
        // planted after the removal fails the open (`ELOOP`) instead of
        // truncating the file it points to.
        #[cfg(unix)]
        {
            if replace {
                return parent.replace_file().map_err(RarError::from);
            }
            parent.remove_final_symlink()?;
            parent.open_file().map_err(RarError::from)
        }
        #[cfg(not(unix))]
        {
            // Held until the file is open.
            let _parent = parent;
            if replace {
                Self::remove_existing_link_output(out_path)?;
                return std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(out_path)
                    .map_err(RarError::from);
            }
            Self::remove_existing_regular_output_symlink(out_path)?;
            Self::clear_windows_readonly_before_overwrite(out_path)?;
            Self::open_regular_output_file(out_path)
        }
    }

    /// Creates or truncates `out_path` for writing, by path through the
    /// parents [`Self::prepare_output_parent_for_member`] holds.
    #[cfg(not(unix))]
    fn open_regular_output_file(out_path: &std::path::Path) -> RarResult<std::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        options.open(out_path).map_err(RarError::from)
    }

    fn create_regular_output_file_for_member(
        member_name: &str,
        out_path: &std::path::Path,
        outputs: &super::outputs::WrittenOutputs,
    ) -> RarResult<(std::fs::File, std::path::PathBuf)> {
        match Self::create_regular_output_file_at_member_path(
            member_name,
            out_path,
            outputs.is_shared(out_path),
        ) {
            Ok(file) => Ok((file, out_path.to_path_buf())),
            Err(original_err) => {
                if let Some((fallback_member_name, fallback_path)) =
                    Self::unix_windows_share_fallback_output_path(member_name, out_path)
                {
                    tracing::debug!(
                        original = %out_path.display(),
                        fallback = %fallback_path.display(),
                        "retrying file creation with Windows-share-compatible RAR name"
                    );
                    let file = Self::create_regular_output_file_at_member_path(
                        &fallback_member_name,
                        &fallback_path,
                        outputs.is_shared(&fallback_path),
                    )?;
                    Ok((file, fallback_path))
                } else {
                    Err(original_err)
                }
            }
        }
    }

    /// Reserve no more output space than the stored bytes currently readable
    /// from this member's open volumes. A truncated or overstated header cannot
    /// reserve its declared size before the input exists.
    fn stored_preallocation_bound(&mut self, index: usize, fh: &FileHeader) -> Option<u64> {
        const MIN_BYTES: u64 = 8 * 1024 * 1024;
        if fh.compression.method != CompressionMethod::Store || self.member_is_solid(fh) {
            return None;
        }
        let declared = fh.unpacked_size?;
        if declared < MIN_BYTES {
            return None;
        }
        let segments = self.members.get(index)?.segments.clone();
        let mut available = 0u64;
        for segment in segments {
            let reader = &mut self.volumes.get_mut(segment.volume_index)?.as_mut()?.reader;
            let position = reader.stream_position().ok()?;
            let end = reader.seek(SeekFrom::End(0));
            reader.seek(SeekFrom::Start(position)).ok()?;
            let present = end
                .ok()?
                .saturating_sub(segment.data_offset)
                .min(segment.data_size);
            available = available.checked_add(present)?;
        }
        let bound = declared.min(available);
        (bound >= MIN_BYTES && bound <= i64::MAX as u64).then_some(bound)
    }

    fn preallocate_stored_output_file(file: &std::fs::File, bytes: u64) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            // KEEP_SIZE reserves blocks without changing the logical file size.
            // The 64-bit call takes the whole length on 32-bit targets too; a
            // length past its range reserves nothing.
            if let Ok(len) = libc::off64_t::try_from(bytes) {
                let _ = unsafe {
                    libc::fallocate64(file.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE, 0, len)
                };
            }
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let mut store = libc::fstore_t {
                fst_flags: libc::F_ALLOCATECONTIG,
                fst_posmode: libc::F_PEOFPOSMODE,
                fst_offset: 0,
                fst_length: bytes as libc::off_t,
                fst_bytesalloc: 0,
            };
            let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
            if result == -1 {
                store.fst_flags = libc::F_ALLOCATEALL;
                let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        let _ = (file, bytes);
    }

    #[allow(clippy::too_many_arguments)]
    fn create_symlink_output(
        fh: &FileHeader,
        owner: Option<&crate::types::UnixOwnerInfo>,
        options: &ExtractOptions,
        member_name: &str,
        raw_member_name: &str,
        target: &str,
        target_raw: Option<&[u8]>,
        windows_reparse_target: &str,
        target_is_directory: bool,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        let parent = Self::prepare_output_parent_for_member(member_name, out_path)?;
        Self::ensure_safe_symlink_target(fh, member_name, target, raw_member_name, out_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            let _ = windows_reparse_target;
            let _ = target_is_directory;
            let target = target_raw
                .map(std::ffi::OsStr::from_bytes)
                .unwrap_or_else(|| std::ffi::OsStr::new(target));
            parent.remove_link_output()?;
            parent.symlink(target)?;
            drop(parent);
            Self::apply_symlink_times(fh, out_path)?;
            if options.restore_owners {
                Self::apply_unix_owner(owner, out_path, false)?;
            }
            Ok(0)
        }

        #[cfg(windows)]
        {
            let _ = owner;
            let _ = options;
            let _ = target_raw;

            Self::remove_existing_link_output(out_path)?;
            Self::ensure_safe_windows_reparse_target(windows_reparse_target, raw_member_name)?;
            Self::create_windows_symlink_reparse_point(
                windows_reparse_target,
                out_path,
                fh.is_directory || target_is_directory,
            )?;
            drop(parent);
            Self::apply_symlink_times(fh, out_path)?;
            Ok(0)
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = parent;
            Self::remove_existing_link_output(out_path)?;
            let _ = fh;
            let _ = owner;
            let _ = options;
            let _ = target;
            let _ = target_raw;
            let _ = windows_reparse_target;
            let _ = target_is_directory;
            let _ = out_path;
            Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "symlink".to_string(),
            })
        }
    }

    #[cfg(windows)]
    fn create_windows_symlink_reparse_point(
        target: &str,
        out_path: &std::path::Path,
        is_directory: bool,
    ) -> RarResult<()> {
        let buffer = Self::windows_symlink_reparse_buffer(target)?;
        Self::create_windows_reparse_point(out_path, is_directory, buffer)
    }

    #[cfg(any(windows, test))]
    fn ensure_safe_windows_reparse_target(target: &str, member: &str) -> RarResult<()> {
        if Self::windows_reparse_target_is_absolute(target) {
            return Err(RarError::UnsafeLinkTarget {
                member: member.to_string(),
                target: target.to_string(),
            });
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    fn windows_reparse_target_is_absolute(target: &str) -> bool {
        target.starts_with('\\')
            || target.starts_with('/')
            || (target.len() >= 3
                && target.as_bytes()[0].is_ascii_alphabetic()
                && target.as_bytes()[1] == b':'
                && matches!(target.as_bytes()[2], b'\\' | b'/'))
    }

    #[cfg(windows)]
    fn create_windows_reparse_point(
        out_path: &std::path::Path,
        is_directory: bool,
        buffer: Vec<u8>,
    ) -> RarResult<()> {
        Self::ensure_windows_reparse_privileges();

        if is_directory {
            Self::create_windows_reparse_directory_placeholder(out_path)?;
        } else {
            Self::create_windows_reparse_file_placeholder(out_path)?;
        }

        let handle = Self::open_windows_file_with_long_path_fallback(
            out_path,
            windows_sys::Win32::Foundation::GENERIC_READ
                | windows_sys::Win32::Foundation::GENERIC_WRITE,
            windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT
                | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            Self::remove_failed_windows_reparse_placeholder(out_path, is_directory);
            return Err(RarError::from(err));
        }

        struct Handle(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for Handle {
            fn drop(&mut self) {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.0);
                }
            }
        }
        let handle = Handle(handle);

        let mut returned = 0u32;
        let ok = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                handle.0,
                windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            drop(handle);
            Self::remove_failed_windows_reparse_placeholder(out_path, is_directory);
            return Err(RarError::from(err));
        }

        Ok(())
    }

    #[cfg(windows)]
    fn create_windows_reparse_directory_placeholder(out_path: &std::path::Path) -> RarResult<()> {
        let path = Self::windows_path_to_wide_nul(out_path);
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(
                path.as_ptr(),
                std::ptr::null(),
            )
        };
        if ok != 0 {
            return Ok(());
        }

        let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
            return Err(RarError::Io(std::io::Error::last_os_error()));
        };
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(
                long_path.as_ptr(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(RarError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn create_windows_reparse_file_placeholder(out_path: &std::path::Path) -> RarResult<()> {
        let handle = Self::create_windows_file_with_long_path_fallback(
            out_path,
            windows_sys::Win32::Foundation::GENERIC_WRITE,
            0,
            windows_sys::Win32::Storage::FileSystem::CREATE_NEW,
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(RarError::Io(std::io::Error::last_os_error()));
        }

        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(handle);
        }
        Ok(())
    }

    #[cfg(windows)]
    fn ensure_windows_reparse_privileges() {
        static ENABLED: OnceLock<()> = OnceLock::new();
        ENABLED.get_or_init(|| {
            // Best-effort privilege enabling before creating Windows symlink or
            // junction reparse points. Missing privileges are reported by the
            // later FSCTL_SET_REPARSE_POINT call.
            Self::try_enable_windows_privilege(windows_sys::Win32::Security::SE_RESTORE_NAME);
            Self::try_enable_windows_privilege(
                windows_sys::Win32::Security::SE_CREATE_SYMBOLIC_LINK_NAME,
            );
        });
    }

    #[cfg(windows)]
    fn try_enable_windows_privilege(privilege_name: windows_sys::core::PCWSTR) {
        let mut token = windows_sys::Win32::Foundation::HANDLE::default();
        let opened = unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                windows_sys::Win32::Security::TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            )
        };
        if opened == 0 {
            return;
        }

        struct TokenHandle(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for TokenHandle {
            fn drop(&mut self) {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.0);
                }
            }
        }
        let token = TokenHandle(token);

        let mut privileges = windows_sys::Win32::Security::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [windows_sys::Win32::Security::LUID_AND_ATTRIBUTES {
                Luid: windows_sys::Win32::Foundation::LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                Attributes: windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED,
            }],
        };

        let looked_up = unsafe {
            windows_sys::Win32::Security::LookupPrivilegeValueW(
                std::ptr::null(),
                privilege_name,
                &mut privileges.Privileges[0].Luid,
            )
        };
        if looked_up == 0 {
            return;
        }

        unsafe {
            windows_sys::Win32::Security::AdjustTokenPrivileges(
                token.0,
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }

    #[cfg(windows)]
    fn remove_failed_windows_reparse_placeholder(out_path: &std::path::Path, is_directory: bool) {
        let _ = if is_directory {
            Self::remove_output_dir(out_path)
        } else {
            Self::remove_output_file(out_path)
        };
    }

    /// Junction members are always refused; this builds a junction only so
    /// Windows tests can plant one in the output tree as a hostile condition.
    #[cfg(test)]
    fn windows_junction_reparse_buffer(target: &str) -> RarResult<Vec<u8>> {
        let substitute_name = Self::windows_junction_substitute_name(target);
        let print_name = Self::windows_reparse_print_name(&substitute_name);
        let substitute = Self::windows_string_to_wide_nul(&substitute_name);
        let print = Self::windows_string_to_wide_nul(&print_name);

        let substitute_len = (substitute.len().saturating_sub(1))
            .checked_mul(2)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows junction target is too long".into(),
            })?;
        let print_offset = substitute
            .len()
            .checked_mul(2)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows junction target is too long".into(),
            })?;
        let print_len = (print.len().saturating_sub(1))
            .checked_mul(2)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows junction target is too long".into(),
            })?;

        let path_bytes = substitute
            .len()
            .checked_add(print.len())
            .and_then(|value| value.checked_mul(2))
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows junction target is too long".into(),
            })?;
        let reparse_data_len = u16::try_from(8usize.checked_add(path_bytes).ok_or_else(|| {
            RarError::CorruptArchive {
                detail: "RAR5: Windows junction target is too long".into(),
            }
        })?)
        .map_err(|_| RarError::CorruptArchive {
            detail: "RAR5: Windows junction target is too long".into(),
        })?;

        let mut buffer = Vec::with_capacity(8 + usize::from(reparse_data_len));
        buffer.extend_from_slice(&WINDOWS_IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buffer.extend_from_slice(&reparse_data_len.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&substitute_len.to_le_bytes());
        buffer.extend_from_slice(&print_offset.to_le_bytes());
        buffer.extend_from_slice(&print_len.to_le_bytes());
        for unit in substitute.iter().chain(print.iter()) {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        Ok(buffer)
    }

    #[cfg(any(windows, test))]
    fn windows_symlink_reparse_buffer(target: &str) -> RarResult<Vec<u8>> {
        let substitute_name = target.replace('/', "\\");
        let print_name = Self::windows_reparse_print_name(&substitute_name);
        let substitute = Self::windows_string_to_wide_nul(&substitute_name);
        let print = Self::windows_string_to_wide_nul(&print_name);

        let substitute_len = (substitute.len().saturating_sub(1))
            .checked_mul(2)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows symlink target is too long".into(),
            })?;
        let print_offset = substitute
            .len()
            .checked_mul(2)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows symlink target is too long".into(),
            })?;
        let print_len = (print.len().saturating_sub(1))
            .checked_mul(2)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows symlink target is too long".into(),
            })?;

        let path_bytes = substitute
            .len()
            .checked_add(print.len())
            .and_then(|value| value.checked_mul(2))
            .ok_or_else(|| RarError::CorruptArchive {
                detail: "RAR5: Windows symlink target is too long".into(),
            })?;
        let reparse_data_len = u16::try_from(12usize.checked_add(path_bytes).ok_or_else(|| {
            RarError::CorruptArchive {
                detail: "RAR5: Windows symlink target is too long".into(),
            }
        })?)
        .map_err(|_| RarError::CorruptArchive {
            detail: "RAR5: Windows symlink target is too long".into(),
        })?;

        let flags = if Self::windows_reparse_target_is_absolute(&substitute_name) {
            0
        } else {
            WINDOWS_SYMLINK_FLAG_RELATIVE
        };

        let mut buffer = Vec::with_capacity(8 + usize::from(reparse_data_len));
        buffer.extend_from_slice(&WINDOWS_IO_REPARSE_TAG_SYMLINK.to_le_bytes());
        buffer.extend_from_slice(&reparse_data_len.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&substitute_len.to_le_bytes());
        buffer.extend_from_slice(&print_offset.to_le_bytes());
        buffer.extend_from_slice(&print_len.to_le_bytes());
        buffer.extend_from_slice(&flags.to_le_bytes());
        for unit in substitute.iter().chain(print.iter()) {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        Ok(buffer)
    }

    #[cfg(test)]
    fn windows_junction_substitute_name(target: &str) -> String {
        if let Some(rest) = target.strip_prefix("/??/") {
            format!("\\??\\{}", rest.replace('/', "\\"))
        } else {
            target.replace('/', "\\")
        }
    }

    #[cfg(test)]
    fn windows_junction_print_name(substitute_name: &str) -> String {
        Self::windows_reparse_print_name(substitute_name)
    }

    #[cfg(any(windows, test))]
    fn windows_reparse_print_name(substitute_name: &str) -> String {
        let print = substitute_name
            .strip_prefix("\\??\\")
            .unwrap_or(substitute_name);
        if let Some(rest) = print.strip_prefix("UNC\\") {
            format!("\\{rest}")
        } else {
            print.to_string()
        }
    }

    #[cfg(any(windows, test))]
    fn windows_string_to_wide_nul(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[cfg(windows)]
    fn windows_path_to_wide_nul(path: &std::path::Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;

        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[cfg(windows)]
    fn open_windows_file_with_long_path_fallback(
        out_path: &std::path::Path,
        desired_access: u32,
        share_mode: u32,
        flags_and_attributes: u32,
    ) -> windows_sys::Win32::Foundation::HANDLE {
        Self::create_windows_file_with_long_path_fallback(
            out_path,
            desired_access,
            share_mode,
            windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
            flags_and_attributes,
        )
    }

    #[cfg(windows)]
    fn create_windows_file_with_long_path_fallback(
        out_path: &std::path::Path,
        desired_access: u32,
        share_mode: u32,
        creation_disposition: u32,
        flags_and_attributes: u32,
    ) -> windows_sys::Win32::Foundation::HANDLE {
        let path = Self::windows_path_to_wide_nul(out_path);
        let handle = unsafe {
            windows_sys::Win32::Storage::FileSystem::CreateFileW(
                path.as_ptr(),
                desired_access,
                share_mode,
                std::ptr::null(),
                creation_disposition,
                flags_and_attributes,
                std::ptr::null_mut(),
            )
        };
        if handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return handle;
        }

        let Some(long_path) = Self::windows_long_path_to_wide_nul(out_path) else {
            return handle;
        };
        unsafe {
            windows_sys::Win32::Storage::FileSystem::CreateFileW(
                long_path.as_ptr(),
                desired_access,
                share_mode,
                std::ptr::null(),
                creation_disposition,
                flags_and_attributes,
                std::ptr::null_mut(),
            )
        }
    }

    fn create_rar3_unix_symlink_output(
        fh: &FileHeader,
        owner: Option<&crate::types::UnixOwnerInfo>,
        options: &ExtractOptions,
        member_name: &str,
        raw_member_name: &str,
        target: &Rar3UnixLinkTarget,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        let parent = Self::prepare_output_parent_for_member(member_name, out_path)?;
        Self::ensure_safe_symlink_target(
            fh,
            member_name,
            &target.safety_target,
            raw_member_name,
            out_path,
        )?;

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;

            let raw_target = std::ffi::OsStr::from_bytes(&target.raw);
            parent.remove_link_output()?;
            parent.symlink(raw_target)?;
            drop(parent);
            Self::apply_symlink_times(fh, out_path)?;
            if options.restore_owners {
                Self::apply_unix_owner(owner, out_path, false)?;
            }
            Ok(0)
        }

        #[cfg(not(unix))]
        {
            let _parent = parent;
            Self::remove_existing_link_output(out_path)?;
            let _ = fh;
            let _ = owner;
            let _ = options;
            let _ = member_name;
            Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "RAR3 Unix symlink".to_string(),
            })
        }
    }

    // The `std::fs` path timestamp setters are not in the minimum supported Rust.
    #[allow(deprecated)]
    #[cfg(unix)]
    fn apply_symlink_times(fh: &FileHeader, out_path: &std::path::Path) -> RarResult<()> {
        if let Some((atime, mtime)) =
            Self::unix_regular_file_times(fh.mtime, fh.atime, std::time::SystemTime::now())
        {
            // Unix support here is Darwin and Linux; filetime maps both to
            // the platform no-follow symlink timestamp APIs.
            if let Err(error) = filetime::set_symlink_file_times(out_path, atime, mtime) {
                debug!(
                    path = %out_path.display(),
                    ?error,
                    "failed to restore symlink timestamps"
                );
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn apply_symlink_times(fh: &FileHeader, out_path: &std::path::Path) -> RarResult<()> {
        let has_mtime = fh.mtime.is_some();
        let has_atime = fh.atime.is_some();
        let has_ctime = fh.ctime.is_some();
        if !has_mtime && !has_atime && !has_ctime {
            return Ok(());
        }

        let to_filetime = |time: std::time::SystemTime| -> RarResult<_> {
            let intervals = Self::windows_filetime_intervals(time)?;
            Ok(windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: intervals as u32,
                dwHighDateTime: (intervals >> 32) as u32,
            })
        };
        let ctime = fh.ctime.map(to_filetime).transpose()?;
        let atime = fh.atime.map(to_filetime).transpose()?;
        let mtime = fh.mtime.map(to_filetime).transpose()?;

        let handle = Self::open_windows_file_with_long_path_fallback(
            out_path,
            windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES,
            windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT
                | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let error = std::io::Error::last_os_error();
            debug!(
                path = %out_path.display(),
                ?error,
                "failed to open symlink for timestamp restore"
            );
            return Ok(());
        }

        struct Handle(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for Handle {
            fn drop(&mut self) {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.0);
                }
            }
        }
        let handle = Handle(handle);

        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::SetFileTime(
                handle.0,
                ctime
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value as *const _),
                atime
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value as *const _),
                mtime
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value as *const _),
            )
        };
        if ok == 0 {
            let error = std::io::Error::last_os_error();
            debug!(
                path = %out_path.display(),
                ?error,
                "failed to restore symlink timestamps"
            );
        }
        Ok(())
    }

    // The `std::fs` path timestamp setters are not in the minimum supported Rust.
    #[allow(deprecated)]
    fn apply_output_times(fh: &FileHeader, out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(unix)]
        {
            if let Some((atime, mtime)) =
                Self::unix_regular_file_times(fh.mtime, fh.atime, std::time::SystemTime::now())
                && let Err(error) = filetime::set_file_times(out_path, atime, mtime)
            {
                debug!(
                    path = %out_path.display(),
                    ?error,
                    "failed to restore output timestamps"
                );
            }
        }

        #[cfg(windows)]
        {
            let result = match (fh.mtime, fh.atime) {
                (Some(mtime), Some(atime)) => filetime::set_file_times(
                    out_path,
                    filetime::FileTime::from_system_time(atime),
                    filetime::FileTime::from_system_time(mtime),
                )
                .map_err(RarError::from),
                (Some(mtime), None) => {
                    filetime::set_file_mtime(out_path, filetime::FileTime::from_system_time(mtime))
                        .map_err(RarError::from)
                }
                (None, Some(atime)) => {
                    filetime::set_file_atime(out_path, filetime::FileTime::from_system_time(atime))
                        .map_err(RarError::from)
                }
                (None, None) => Ok(()),
            };
            if let Err(error) = result {
                debug!(
                    path = %out_path.display(),
                    ?error,
                    "failed to restore output timestamps"
                );
            }
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = fh;
            let _ = out_path;
        }

        Self::apply_creation_time(fh.ctime, out_path)
    }

    #[cfg(any(unix, test))]
    fn unix_regular_file_times(
        mtime: Option<std::time::SystemTime>,
        atime: Option<std::time::SystemTime>,
        now: std::time::SystemTime,
    ) -> Option<(filetime::FileTime, filetime::FileTime)> {
        if mtime.is_none() && atime.is_none() {
            return None;
        }

        let atime = atime.unwrap_or(now);
        let mtime = mtime.unwrap_or(now);
        Some((
            filetime::FileTime::from_system_time(atime),
            filetime::FileTime::from_system_time(mtime),
        ))
    }

    #[cfg(windows)]
    fn apply_creation_time(
        ctime: Option<std::time::SystemTime>,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        let Some(ctime) = ctime else {
            return Ok(());
        };
        let intervals = Self::windows_filetime_intervals(ctime)?;
        let creation = windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: intervals as u32,
            dwHighDateTime: (intervals >> 32) as u32,
        };

        let handle = Self::open_windows_file_with_long_path_fallback(
            out_path,
            windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES,
            windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let error = std::io::Error::last_os_error();
            debug!(
                path = %out_path.display(),
                ?error,
                "failed to open output for creation timestamp restore"
            );
            return Ok(());
        }

        struct Handle(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for Handle {
            fn drop(&mut self) {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.0);
                }
            }
        }
        let handle = Handle(handle);

        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::SetFileTime(
                handle.0,
                &creation,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            let error = std::io::Error::last_os_error();
            debug!(
                path = %out_path.display(),
                ?error,
                "failed to restore output creation timestamp"
            );
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn apply_creation_time(
        ctime: Option<std::time::SystemTime>,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        let _ = ctime;
        let _ = out_path;
        Ok(())
    }

    #[cfg(any(windows, test))]
    fn windows_filetime_intervals(time: std::time::SystemTime) -> RarResult<u64> {
        const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
        let windows_epoch =
            std::time::UNIX_EPOCH - std::time::Duration::from_secs(WINDOWS_TO_UNIX_EPOCH_SECS);
        let duration =
            time.duration_since(windows_epoch)
                .map_err(|_| RarError::CorruptArchive {
                    detail: "RAR timestamp predates Windows FILETIME epoch".into(),
                })?;
        duration
            .as_secs()
            .checked_mul(10_000_000)
            .and_then(|value| value.checked_add(u64::from(duration.subsec_nanos() / 100)))
            .ok_or_else(|| RarError::corrupt("RAR timestamp overflows Windows FILETIME"))
    }

    fn apply_unix_permissions(fh: &FileHeader, out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(unix)]
        {
            if let Some(mode) = Self::unix_output_mode(fh) {
                use std::os::unix::fs::PermissionsExt;

                let mut permissions = std::fs::metadata(out_path)
                    .map_err(RarError::from)?
                    .permissions();
                permissions.set_mode(mode);
                std::fs::set_permissions(out_path, permissions).map_err(RarError::from)?;
            }
        }

        #[cfg(not(unix))]
        {
            let _ = fh;
            let _ = out_path;
        }

        Ok(())
    }

    #[cfg(any(windows, test))]
    fn windows_output_attributes(fh: &FileHeader) -> u32 {
        match fh.host_os {
            crate::types::HostOs::Windows => fh.attributes.0 as u32,
            // Only Windows, Unix/Linux, and Darwin behavior is mapped. On
            // Windows extraction maps non-Windows archive origins to normal
            // Win32 directory/file attributes instead of treating their mode
            // bits as native Windows flags.
            crate::types::HostOs::Unix
            | crate::types::HostOs::Darwin
            | crate::types::HostOs::Unknown(_) => {
                if fh.is_directory {
                    WINDOWS_FILE_ATTRIBUTE_DIRECTORY
                } else {
                    WINDOWS_FILE_ATTRIBUTE_ARCHIVE
                }
            }
        }
    }

    fn apply_windows_attributes(fh: &FileHeader, out_path: &std::path::Path) -> RarResult<()> {
        #[cfg(windows)]
        {
            let attributes = Self::windows_output_attributes(fh);
            Self::set_windows_file_attributes(out_path, attributes)?;
        }

        #[cfg(not(windows))]
        {
            let _ = fh;
            let _ = out_path;
        }

        Ok(())
    }

    fn apply_unix_owner(
        owner: Option<&crate::types::UnixOwnerInfo>,
        out_path: &std::path::Path,
        follow_links: bool,
    ) -> RarResult<()> {
        #[cfg(unix)]
        {
            let Some(owner) = owner else {
                return Ok(());
            };
            let Some((uid, gid)) = Self::resolve_unix_owner(owner)? else {
                return Ok(());
            };
            let chown_follows_links = Self::unix_owner_chown_follows_links(follow_links);
            match Self::path_owner_matches(out_path, uid, gid, chown_follows_links) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(error) => {
                    debug!(
                        path = %out_path.display(),
                        error = %error,
                        "failed to inspect Unix owner before restore"
                    );
                }
            }
            // `chown` may clear set-user-ID and set-group-ID, so a followed
            // restore puts the mode back afterwards. `lchown` changes the
            // link itself and leaves its target, mode included, alone.
            let original_mode = if chown_follows_links {
                Self::unix_followed_mode(out_path)
            } else {
                None
            };

            use std::os::unix::ffi::OsStrExt;

            let path = std::ffi::CString::new(out_path.as_os_str().as_bytes()).map_err(|_| {
                RarError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("output path {} contains NUL byte", out_path.display()),
                ))
            })?;
            let uid_arg = uid.unwrap_or(!0 as libc::uid_t);
            let gid_arg = gid.unwrap_or(!0 as libc::gid_t);
            let result = unsafe {
                if chown_follows_links {
                    libc::chown(path.as_ptr(), uid_arg, gid_arg)
                } else {
                    libc::lchown(path.as_ptr(), uid_arg, gid_arg)
                }
            };
            if result != 0 {
                debug!(
                    path = %out_path.display(),
                    error = %std::io::Error::last_os_error(),
                    "failed to restore Unix owner"
                );
                return Ok(());
            }
            if let Some(mode) = original_mode
                && let Err(error) = Self::restore_unix_followed_mode(out_path, mode)
            {
                debug!(
                    path = %out_path.display(),
                    error = %error,
                    "failed to restore Unix mode after owner restore"
                );
            }
        }

        #[cfg(not(unix))]
        {
            let _ = owner;
            let _ = out_path;
            let _ = follow_links;
        }

        Ok(())
    }

    /// Whether an owner restore follows a link at the output path: only when
    /// the caller asks (regular files and folders). A symlink member's owner
    /// is set with `lchown` on every Unix, Apple targets included.
    ///
    /// This deliberately departs from RAR on macOS, whose extractor calls
    /// `chown` there and so hands the symlink's target, which may sit
    /// outside the extraction root, to the archive's owner. macOS has
    /// `lchown`, so the link itself gets the owner instead.
    #[cfg(any(unix, test))]
    fn unix_owner_chown_follows_links(follow_links: bool) -> bool {
        follow_links
    }

    #[cfg(unix)]
    fn unix_followed_mode(out_path: &std::path::Path) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt;

        std::fs::metadata(out_path)
            .ok()
            .map(|metadata| metadata.permissions().mode())
    }

    #[cfg(unix)]
    fn restore_unix_followed_mode(out_path: &std::path::Path, mode: u32) -> RarResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = std::fs::metadata(out_path)
            .map_err(RarError::from)?
            .permissions();
        permissions.set_mode(mode);
        std::fs::set_permissions(out_path, permissions).map_err(RarError::from)
    }

    #[cfg(unix)]
    fn resolve_unix_owner(
        owner: &crate::types::UnixOwnerInfo,
    ) -> RarResult<Option<(Option<libc::uid_t>, Option<libc::gid_t>)>> {
        let mut uid = owner.uid.map(Self::uid_from_archive).transpose()?;
        let mut gid = owner.gid.map(Self::gid_from_archive).transpose()?;

        if let Some(name) = owner.user_name_bytes().filter(|name| !name.is_empty()) {
            match Self::lookup_uid_by_name(name)? {
                Some(resolved) => uid = Some(resolved),
                None if uid.is_none() => return Ok(None),
                None => {}
            }
        }

        if let Some(name) = owner.group_name_bytes().filter(|name| !name.is_empty()) {
            match Self::lookup_gid_by_name(name)? {
                Some(resolved) => gid = Some(resolved),
                None if gid.is_none() => return Ok(None),
                None => {}
            }
        }

        if uid.is_none() && gid.is_none() {
            Ok(None)
        } else {
            Ok(Some((uid, gid)))
        }
    }

    #[cfg(unix)]
    fn uid_from_archive(uid: u64) -> RarResult<libc::uid_t> {
        libc::uid_t::try_from(uid).map_err(|_| RarError::CorruptArchive {
            detail: format!("Unix owner id {uid} exceeds platform uid_t"),
        })
    }

    #[cfg(unix)]
    fn gid_from_archive(gid: u64) -> RarResult<libc::gid_t> {
        libc::gid_t::try_from(gid).map_err(|_| RarError::CorruptArchive {
            detail: format!("Unix group id {gid} exceeds platform gid_t"),
        })
    }

    #[cfg(unix)]
    fn lookup_uid_by_name(name: &[u8]) -> RarResult<Option<libc::uid_t>> {
        let name = match std::ffi::CString::new(name) {
            Ok(name) => name,
            Err(_) => return Ok(None),
        };
        let passwd = unsafe { libc::getpwnam(name.as_ptr()) };
        if passwd.is_null() {
            Ok(None)
        } else {
            Ok(Some(unsafe { (*passwd).pw_uid }))
        }
    }

    #[cfg(unix)]
    fn lookup_gid_by_name(name: &[u8]) -> RarResult<Option<libc::gid_t>> {
        let name = match std::ffi::CString::new(name) {
            Ok(name) => name,
            Err(_) => return Ok(None),
        };
        let group = unsafe { libc::getgrnam(name.as_ptr()) };
        if group.is_null() {
            Ok(None)
        } else {
            Ok(Some(unsafe { (*group).gr_gid }))
        }
    }

    #[cfg(unix)]
    fn path_owner_matches(
        out_path: &std::path::Path,
        uid: Option<libc::uid_t>,
        gid: Option<libc::gid_t>,
        follow_links: bool,
    ) -> RarResult<bool> {
        use std::os::unix::fs::MetadataExt;

        let metadata = if follow_links {
            std::fs::metadata(out_path).map_err(RarError::from)?
        } else {
            std::fs::symlink_metadata(out_path).map_err(RarError::from)?
        };
        let uid_matches = uid.is_none_or(|uid| u64::from(metadata.uid()) == uid as u64);
        let gid_matches = gid.is_none_or(|gid| u64::from(metadata.gid()) == gid as u64);
        Ok(uid_matches && gid_matches)
    }

    /// The mode an extracted member is given on disk: the header's mode,
    /// with set-user-ID and set-group-ID dropped unless the process runs as
    /// root, or `None` (no `chmod` at all) for a member archived on another
    /// OS. Every place a header mode reaches `chmod` or `fchmod`, including
    /// the hard-link path, goes through here.
    #[cfg(unix)]
    fn unix_output_mode(fh: &FileHeader) -> Option<u32> {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        Self::unix_header_mode(fh)
            .map(|mode| Self::strip_privileged_mode_bits(mode, fh.is_directory, is_root))
    }

    /// Drops set-user-ID and set-group-ID from a file mode, and set-user-ID
    /// from a directory mode, for a process that is not root. A directory
    /// keeps set-group-ID, which only makes new entries inherit the
    /// directory's group. RAR's own extractor applies the same rule.
    #[cfg(unix)]
    fn strip_privileged_mode_bits(mode: u32, is_directory: bool, is_root: bool) -> u32 {
        const SET_USER_ID: u32 = 0o4000;
        const SET_GROUP_ID: u32 = 0o2000;
        if is_root {
            mode
        } else if is_directory {
            mode & !SET_USER_ID
        } else {
            mode & !(SET_USER_ID | SET_GROUP_ID)
        }
    }

    #[cfg(unix)]
    fn unix_header_mode(fh: &FileHeader) -> Option<u32> {
        match fh.host_os {
            crate::types::HostOs::Unix => {
                let mode = fh.attributes.unix_mode() & 0o7777;
                Some(mode)
            }
            crate::types::HostOs::Darwin if !fh.compression.format.is_rar4_family() => {
                let mode = fh.attributes.unix_mode() & 0o7777;
                Some(mode)
            }
            // Windows, unknown hosts and the RAR4 `HSYS_MACOS` legacy marker
            // store no POSIX mode. The member keeps the mode the OS gave it
            // at creation (0o666 or 0o777 less the process umask), with no
            // `chmod`: converting their attributes would mean reading the
            // umask, which `umask(2)` only allows by setting it, racing
            // other threads that create files. RAR stopped converting them
            // for the same reason.
            crate::types::HostOs::Windows
            | crate::types::HostOs::Darwin
            | crate::types::HostOs::Unknown(_) => None,
        }
    }

    fn apply_output_metadata(
        fh: &FileHeader,
        owner: Option<&crate::types::UnixOwnerInfo>,
        options: &ExtractOptions,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        if options.restore_owners {
            Self::apply_unix_owner(owner, out_path, true)?;
        }
        Self::apply_output_times(fh, out_path)?;
        Self::apply_unix_permissions(fh, out_path)?;
        Self::apply_windows_attributes(fh, out_path)
    }

    /// [`Self::apply_output_metadata`] through the output's own open handle
    /// on Unix: `fchown`, `futimens` and `fchmod` on the file or directory
    /// the extraction created, in the same order and with the same values and
    /// error handling, so a name swapped after the output was made (another
    /// process writing to the output tree) cannot redirect them to another
    /// file. `out_path` only labels log lines. Creation time and Windows
    /// attributes are no-ops on Unix, as in the path form.
    #[cfg(unix)]
    fn apply_output_metadata_to_handle(
        fh: &FileHeader,
        owner: Option<&crate::types::UnixOwnerInfo>,
        options: &ExtractOptions,
        file: &std::fs::File,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        if options.restore_owners {
            Self::apply_unix_owner_to_handle(owner, file, out_path)?;
        }
        if let Some((atime, mtime)) =
            Self::unix_regular_file_times(fh.mtime, fh.atime, std::time::SystemTime::now())
            && let Err(error) = file.set_times(
                std::fs::FileTimes::new()
                    .set_accessed(atime.into())
                    .set_modified(mtime.into()),
            )
        {
            debug!(
                path = %out_path.display(),
                ?error,
                "failed to restore output timestamps"
            );
        }
        if let Some(mode) = Self::unix_output_mode(fh) {
            use std::os::unix::fs::PermissionsExt;

            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(RarError::from)?;
        }
        Ok(())
    }

    /// Whether [`Self::apply_output_metadata_to_handle`] has anything to do
    /// for this member, so a directory is opened for it only when it does.
    #[cfg(unix)]
    fn output_metadata_needs_handle(fh: &FileHeader, options: &ExtractOptions) -> bool {
        options.restore_owners
            || fh.mtime.is_some()
            || fh.atime.is_some()
            || Self::unix_header_mode(fh).is_some()
    }

    /// [`Self::apply_unix_owner`] with links followed, through `file`. The
    /// owner check and the mode put back after `fchown` both come from one
    /// `fstat`, where the path form took two `stat`s of the same file.
    #[cfg(unix)]
    fn apply_unix_owner_to_handle(
        owner: Option<&crate::types::UnixOwnerInfo>,
        file: &std::fs::File,
        out_path: &std::path::Path,
    ) -> RarResult<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let Some(owner) = owner else {
            return Ok(());
        };
        let Some((uid, gid)) = Self::resolve_unix_owner(owner)? else {
            return Ok(());
        };
        let original_mode = match file.metadata() {
            Ok(metadata) => {
                let uid_matches = uid.is_none_or(|uid| u64::from(metadata.uid()) == uid as u64);
                let gid_matches = gid.is_none_or(|gid| u64::from(metadata.gid()) == gid as u64);
                if uid_matches && gid_matches {
                    return Ok(());
                }
                Some(metadata.permissions().mode())
            }
            Err(error) => {
                debug!(
                    path = %out_path.display(),
                    error = %error,
                    "failed to inspect Unix owner before restore"
                );
                None
            }
        };
        let uid_arg = uid.unwrap_or(!0 as libc::uid_t);
        let gid_arg = gid.unwrap_or(!0 as libc::gid_t);
        // SAFETY: `file` is an open descriptor for the duration of the call.
        if unsafe { libc::fchown(file.as_raw_fd(), uid_arg, gid_arg) } != 0 {
            debug!(
                path = %out_path.display(),
                error = %std::io::Error::last_os_error(),
                "failed to restore Unix owner"
            );
            return Ok(());
        }
        // `fchown` may clear set-user-ID and set-group-ID; put the mode back.
        if let Some(mode) = original_mode
            && let Err(error) = file.set_permissions(std::fs::Permissions::from_mode(mode))
        {
            debug!(
                path = %out_path.display(),
                error = %error,
                "failed to restore Unix mode after owner restore"
            );
        }
        Ok(())
    }

    /// Makes `out_path` a hard link to `target`. `target_was_extracted` says
    /// whether this archive wrote the file at that path. Both names share one
    /// file, so any other file is linked as it is and keeps its mode and
    /// attributes; one this archive wrote takes the link member's.
    fn create_hardlink_output(
        fh: &FileHeader,
        member_name: &str,
        raw_member_name: &str,
        target: &str,
        target_was_extracted: bool,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        Self::ensure_output_parent_dir_for_member(member_name, out_path)?;
        Self::ensure_safe_link_target(member_name, target, raw_member_name, out_path)?;

        // The target is resolved beneath the extraction root without
        // following a symlink or reparse point, and the link is made through
        // the handles that resolution holds (see `link_anchor`). Attributes
        // are set after creation, on the file just linked, because deleting
        // or replacing the output link can affect the shared target metadata.
        #[cfg(any(unix, windows))]
        {
            let anchor_error = |error| Self::link_anchor_error(error, raw_member_name, target);
            let root = Self::redirection_target_root(member_name, out_path);
            let relative = crate::path::sanitize_file_redirection_path(target);
            let anchored = super::link_anchor::AnchoredTarget::resolve(&root, &relative)
                .map_err(anchor_error)?;
            Self::remove_existing_link_output(out_path)?;
            #[cfg(unix)]
            {
                let out = super::link_anchor::OutputDir::open(&root, member_name, out_path)
                    .map_err(anchor_error)?;
                anchored
                    .hard_link_into(
                        &out,
                        target_was_extracted
                            .then(|| Self::unix_output_mode(fh))
                            .flatten(),
                    )
                    .map_err(anchor_error)?;
            }
            #[cfg(windows)]
            anchored
                .hard_link_to(
                    out_path,
                    target_was_extracted.then(|| Self::windows_output_attributes(fh)),
                )
                .map_err(anchor_error)?;
            Ok(0)
        }

        #[cfg(not(any(unix, windows)))]
        {
            Self::remove_existing_link_output(out_path)?;
            let target_path = Self::redirection_target_path(member_name, target, out_path);
            std::fs::hard_link(&target_path, out_path).map_err(RarError::from)?;
            if target_was_extracted {
                Self::apply_unix_permissions(fh, out_path)?;
                Self::apply_windows_attributes(fh, out_path)?;
            }
            Ok(0)
        }
    }

    #[cfg(any(unix, windows))]
    fn link_anchor_error(
        error: super::link_anchor::AnchorError,
        raw_member_name: &str,
        target: &str,
    ) -> RarError {
        match error {
            super::link_anchor::AnchorError::Unsafe => RarError::UnsafeLinkTarget {
                member: raw_member_name.to_string(),
                target: target.to_string(),
            },
            super::link_anchor::AnchorError::Io(error) => RarError::from(error),
        }
    }

    /// Copies a file-copy source resolved by `link_anchor` into a new
    /// `out_path`, reading through the checked handle.
    #[cfg(any(unix, windows))]
    fn copy_anchored_filecopy_source(
        source: &super::link_anchor::AnchoredTarget,
        raw_member_name: &str,
        target: &str,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        let mut input = source
            .open_read()
            .map_err(|error| Self::link_anchor_error(error, raw_member_name, target))?;
        let permissions = input.metadata().map_err(RarError::from)?.permissions();
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Owner-only until the bytes are in and the source mode is applied,
        // so a restrictive source is never readable by others mid-copy.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut output = options.open(out_path).map_err(RarError::from)?;
        let copied = std::io::copy(&mut input, &mut output)
            .and_then(|written| output.set_permissions(permissions).map(|()| written));
        match copied {
            Ok(written) => Ok(written),
            Err(error) => {
                drop(output);
                let _ = std::fs::remove_file(out_path);
                Err(RarError::from(error))
            }
        }
    }

    fn filecopy_source_not_a_file(source_path: &std::path::Path) -> RarError {
        RarError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "RAR file-copy source {} is not a regular file",
                source_path.display()
            ),
        ))
    }

    #[cfg(not(all(unix, not(target_os = "android"))))]
    fn copy_existing_filecopy_source(
        source_path: &std::path::Path,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        let metadata = std::fs::metadata(source_path).map_err(RarError::from)?;
        if !metadata.is_file() {
            return Err(Self::filecopy_source_not_a_file(source_path));
        }
        std::fs::copy(source_path, out_path).map_err(RarError::from)
    }

    /// Copies the extracted file-copy source at `source_path` to `out_path`
    /// as `std::fs::copy` does, but from one handle opened without
    /// following a symlink: a link swapped in at the temporary name fails
    /// the open instead of copying whatever it points at, and a FIFO there
    /// cannot block the open. The handle's own metadata replaces the path
    /// stat that used to precede the copy, so the copy does one stat fewer.
    ///
    /// The destination is created, truncated and given the source's mode,
    /// and the bytes move with the same kernel calls `std::fs::copy` uses
    /// (`fclonefileat`, then `fcopyfile`, on Apple; `copy_file_range`, then
    /// `sendfile`, on Linux), so the output's content, mode and times are
    /// as before.
    #[cfg(all(unix, not(target_os = "android")))]
    fn copy_existing_filecopy_source(
        source_path: &std::path::Path,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        use std::os::unix::fs::OpenOptionsExt;

        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(source_path)
            .map_err(RarError::from)?;
        let metadata = reader.metadata().map_err(RarError::from)?;
        if !metadata.is_file() {
            return Err(Self::filecopy_source_not_a_file(source_path));
        }
        filecopy_from_handle(&reader, &metadata, out_path).map_err(RarError::from)
    }

    fn unique_filecopy_temp_path(out_path: &std::path::Path, index: usize) -> std::path::PathBuf {
        let base = out_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        base.join(format!(
            ".weaver-unrar-filecopy-{}-{index}-{stamp}.tmp",
            std::process::id()
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn create_filecopy_output(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        fh: &FileHeader,
        owner: Option<&crate::types::UnixOwnerInfo>,
        member_name: &str,
        raw_member_name: &str,
        target: &str,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        Self::ensure_output_parent_dir_for_member(member_name, out_path)?;
        Self::ensure_safe_link_target(member_name, target, raw_member_name, out_path)?;
        let target_path = Self::redirection_target_path(member_name, target, out_path);
        if target_path == out_path {
            return Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "self-referential file copy".to_string(),
            });
        }

        // An on-disk source is resolved beneath the extraction root without
        // following a symlink or reparse point, as hard-link targets are;
        // a missing one falls back to the archive member it names.
        #[cfg(any(unix, windows))]
        {
            let root = Self::redirection_target_root(member_name, out_path);
            let relative = crate::path::sanitize_file_redirection_path(target);
            match super::link_anchor::AnchoredTarget::resolve(&root, &relative) {
                Ok(source) => {
                    Self::remove_existing_link_output(out_path)?;
                    let written = Self::copy_anchored_filecopy_source(
                        &source,
                        raw_member_name,
                        target,
                        out_path,
                    )?;
                    Self::apply_output_metadata(fh, owner, options, out_path)?;
                    return Ok(written);
                }
                Err(super::link_anchor::AnchorError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(Self::link_anchor_error(error, raw_member_name, target)),
            }
        }

        #[cfg(not(any(unix, windows)))]
        if target_path.exists() {
            Self::remove_existing_link_output(out_path)?;
            let written = Self::copy_existing_filecopy_source(&target_path, out_path)?;
            Self::apply_output_metadata(fh, owner, options, out_path)?;
            return Ok(written);
        }

        let target_member_name = crate::path::sanitize_file_redirection_path(target);
        if target_member_name == member_name {
            return Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "self-referential file copy".to_string(),
            });
        }

        let source_index = self
            .find_member_sanitized(&target_member_name)
            .ok_or_else(|| {
                RarError::from(FileCopySourceError::NotFound {
                    target: target.to_string(),
                })
            })?;

        if source_index == index {
            return Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "self-referential file copy".to_string(),
            });
        }
        if source_index > index {
            return Err(RarError::from(FileCopySourceError::AppearsLater {
                target: target.to_string(),
                member: raw_member_name.to_string(),
            }));
        }

        if self.members[source_index].file_header.is_directory {
            return Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "file-copy source directory".to_string(),
            });
        }

        if let Some(redirection) = &self.members[source_index].redirection
            && !matches!(redirection.redir_type, header::RedirectionType::Hardlink)
        {
            return Err(RarError::UnsupportedLinkType {
                member: raw_member_name.to_string(),
                link_type: "file-copy source redirection".to_string(),
            });
        }

        let temp_path = Self::unique_filecopy_temp_path(out_path, index);
        let extract_result =
            self.extract_member_to_file_core(source_index, options, None, &temp_path);
        self.outputs.forget_file(&temp_path);
        if let Err(error) = extract_result {
            let _ = Self::remove_output_file(&temp_path);
            return Err(error);
        }

        Self::remove_existing_link_output(out_path)?;
        let copy_result = Self::copy_existing_filecopy_source(&temp_path, out_path);
        let remove_result = Self::remove_output_file(&temp_path);
        match (copy_result, remove_result) {
            (Ok(written), Ok(())) => {
                Self::apply_output_metadata(fh, owner, options, out_path)?;
                Ok(written)
            }
            (Err(error), _) => Err(error),
            (Ok(_), Err(error)) => Err(error),
        }
    }

    fn extract_link_member_to_file(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        fh: &FileHeader,
        owner: Option<&crate::types::UnixOwnerInfo>,
        redirection: Option<header::Redirection>,
        out_path: &std::path::Path,
    ) -> RarResult<Option<u64>> {
        let member_name = crate::path::sanitize_member_path(self.format, fh.host_os, &fh.name);

        if let Some(redir) = redirection {
            let link_type = format!("{:?}", redir.redir_type);
            let target = Self::normalized_rar5_redirection_target(redir.redir_type, &redir.target);
            let target_raw = if matches!(redir.redir_type, header::RedirectionType::UnixSymlink) {
                redir.target_raw.as_deref()
            } else {
                None
            };
            return match redir.redir_type {
                header::RedirectionType::UnixSymlink | header::RedirectionType::WindowsSymlink => {
                    let climbed = self.check_symlink_target(fh, &target, out_path)?;
                    let written = Self::create_symlink_output(
                        fh,
                        owner,
                        options,
                        &member_name,
                        &fh.name,
                        &target,
                        target_raw,
                        &redir.target,
                        redir.target_is_directory,
                        out_path,
                    )?;
                    self.outputs.record_replaced(&member_name, out_path);
                    self.outputs.record_link(out_path, climbed);
                    Ok(Some(written))
                }
                // Every junction is refused before anything is created, on
                // every host. A junction is absolute in practice, and a
                // relative one does not resolve once created, so there is
                // no safe one to extract; RAR refuses them too unless
                // absolute links are allowed, which unrar-rs never allows.
                header::RedirectionType::WindowsJunction => Err(RarError::UnsafeLinkTarget {
                    member: fh.name.clone(),
                    target: redir.target.clone(),
                }),
                header::RedirectionType::Hardlink => {
                    let target_path =
                        Self::redirection_target_path(&member_name, &target, out_path);
                    let target_was_extracted = self.outputs.wrote_file(&target_path);
                    self.outputs.record_shared(out_path, &target_path);
                    let written = Self::create_hardlink_output(
                        fh,
                        &member_name,
                        &fh.name,
                        &target,
                        target_was_extracted,
                        out_path,
                    )?;
                    self.outputs.record_replaced(&member_name, out_path);
                    self.outputs
                        .record_hard_link(out_path, target_was_extracted);
                    Ok(Some(written))
                }
                header::RedirectionType::FileCopy => {
                    let written = self.create_filecopy_output(
                        index,
                        options,
                        fh,
                        owner,
                        &member_name,
                        &fh.name,
                        &target,
                        out_path,
                    )?;
                    self.outputs.record_replaced(&member_name, out_path);
                    self.outputs.record_file(out_path);
                    Ok(Some(written))
                }
                header::RedirectionType::Unknown(_) => Err(RarError::UnsupportedLinkType {
                    member: fh.name.clone(),
                    link_type,
                }),
            };
        }

        let rar3_unix_symlink = self.format.is_rar4_family()
            && matches!(fh.host_os, crate::types::HostOs::Unix)
            && (fh.attributes.0 & 0xF000) == 0xA000;
        if rar3_unix_symlink {
            let target = self.link_target_from_rar3_payload(index, options, fh)?;
            let climbed = self.check_symlink_target(fh, &target.safety_target, out_path)?;
            let written = Self::create_rar3_unix_symlink_output(
                fh,
                owner,
                options,
                &member_name,
                &fh.name,
                &target,
                out_path,
            )?;
            self.outputs.record_replaced(&member_name, out_path);
            self.outputs.record_link(out_path, climbed);
            return Ok(Some(written));
        }

        Ok(None)
    }

    /// Refuses a symlink that would step outside the output through another
    /// symlink this archive created (see [`WrittenOutputs::climbed_by`]), and
    /// otherwise returns what to record once it is created.
    ///
    /// [`WrittenOutputs::climbed_by`]: super::outputs::WrittenOutputs::climbed_by
    fn check_symlink_target(
        &self,
        fh: &FileHeader,
        target: &str,
        out_path: &std::path::Path,
    ) -> RarResult<Vec<u64>> {
        self.outputs
            .climbed_by(out_path, target, cfg!(windows))
            .ok_or_else(|| RarError::UnsafeLinkTarget {
                member: fh.name.clone(),
                target: target.to_string(),
            })
    }

    fn unsupported_non_file_link_type(
        &self,
        entry: &MemberEntry,
        fh: &FileHeader,
    ) -> Option<String> {
        if let Some(redirection) = &entry.redirection {
            return Some(format!("{:?}", redirection.redir_type));
        }

        let rar3_unix_symlink = self.format.is_rar4_family()
            && matches!(fh.host_os, crate::types::HostOs::Unix)
            && (fh.attributes.0 & 0xF000) == 0xA000;
        rar3_unix_symlink.then(|| "RAR3 Unix symlink".to_string())
    }

    fn reject_link_member_without_file_target(
        &self,
        entry: &MemberEntry,
        fh: &FileHeader,
    ) -> RarResult<()> {
        if let Some(link_type) = self.unsupported_non_file_link_type(entry, fh) {
            return Err(RarError::UnsupportedLinkType {
                member: fh.name.clone(),
                link_type: format!("{link_type} requires extract_member_to_file"),
            });
        }

        Ok(())
    }

    fn advance_solid_cursor_to(
        &mut self,
        index: usize,
        fh: &FileHeader,
        password: Option<&str>,
    ) -> RarResult<()> {
        let effective_password = password
            .map(str::to_owned)
            .or_else(|| self.password.clone());

        if index < self.solid_next_index {
            return Err(RarError::SolidOrderViolation {
                required: format!("member index {}", self.solid_next_index),
                requested: fh.name.clone(),
            });
        }

        while self.solid_next_index < index {
            let skip_idx = self.solid_next_index;
            let skip_entry = self.members[skip_idx].clone();
            let skip_fh = skip_entry.file_header;
            self.enforce_archive_member_limits(&skip_fh)?;

            if skip_fh.compression.method != CompressionMethod::Store {
                let skip_unpacked = self.target_unpacked_size(&skip_fh);
                let rar5_crypto = if skip_entry.is_encrypted && self.format == ArchiveFormat::Rar5 {
                    let password =
                        effective_password
                            .as_deref()
                            .ok_or_else(|| RarError::EncryptedMember {
                                member: skip_fh.name.clone(),
                            })?;
                    Some(self.prepare_rar5_encrypted_member(
                        &skip_fh.name,
                        password,
                        skip_entry.file_encryption.as_ref(),
                    )?)
                } else {
                    None
                };
                let base_reader = ArchiveSegmentReader::new(
                    &mut self.volumes,
                    &self.limits,
                    &skip_entry.segments,
                    &skip_fh.name,
                )
                .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));

                if skip_entry.is_encrypted {
                    let password = effective_password
                        .as_deref()
                        .ok_or_else(|| RarError::EncryptedMember {
                            member: skip_fh.name.clone(),
                        })?
                        .to_owned();

                    if self.format.is_rar4_family() {
                        let reader = Self::wrap_rar4_encrypted_reader(
                            &self.kdf_cache,
                            base_reader,
                            &skip_fh,
                            &password,
                            skip_entry.rar4_salt,
                        )?;
                        let written = Self::solid_decode_reader_to_sink(
                            &mut self.solid_decoder_rar4,
                            &mut self.solid_decoder,
                            &self.limits,
                            reader,
                            skip_unpacked,
                            &skip_fh,
                        )?;
                        self.enforce_unknown_lz_output_limit(&skip_fh, written)?;
                    } else {
                        let crypto =
                            rar5_crypto
                                .as_ref()
                                .ok_or_else(|| RarError::CorruptArchive {
                                    detail: format!(
                                        "member {} is missing RAR5 crypto material",
                                        skip_fh.name
                                    ),
                                })?;
                        let reader = crate::crypto::DecryptingReader::new_rar5(
                            base_reader,
                            &crypto.key,
                            &crypto.iv,
                        );
                        let written = Self::solid_decode_reader_to_sink(
                            &mut self.solid_decoder_rar4,
                            &mut self.solid_decoder,
                            &self.limits,
                            reader,
                            skip_unpacked,
                            &skip_fh,
                        )?;
                        self.enforce_unknown_lz_output_limit(&skip_fh, written)?;
                    }
                } else {
                    let written = Self::solid_decode_reader_to_sink(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        base_reader,
                        skip_unpacked,
                        &skip_fh,
                    )?;
                    self.enforce_unknown_lz_output_limit(&skip_fh, written)?;
                }
            }

            self.solid_next_index += 1;
        }

        Ok(())
    }

    /// A member's segments in volume order, alongside the volume its data
    /// starts in.
    ///
    /// Both stay in the volume set's own absolute numbering — the same
    /// numbering [`RarArchive::member_segments`], [`RarArchive::add_volume`],
    /// [`RarArchive::attach_volume_reader`] and [`VolumeProvider::get_volume`]
    /// speak. The streaming paths hand these straight to a provider, so a
    /// member that starts in volume 5 asks the provider for volume 5.
    fn sorted_member_segments(segments: &[DataSegment]) -> (Vec<DataSegment>, usize) {
        let mut sorted_segments = segments.to_vec();
        sorted_segments.sort_by_key(|segment| segment.volume_index);
        let first_volume = sorted_segments
            .first()
            .map_or(0, |segment| segment.volume_index);
        (sorted_segments, first_volume)
    }

    fn advance_solid_cursor_to_streaming(
        &mut self,
        index: usize,
        fh: &FileHeader,
        provider: &dyn VolumeProvider,
        password: Option<&str>,
    ) -> RarResult<()> {
        let effective_password = password
            .map(str::to_owned)
            .or_else(|| self.password.clone());

        if index < self.solid_next_index {
            return Err(RarError::SolidOrderViolation {
                required: format!("member index {}", self.solid_next_index),
                requested: fh.name.clone(),
            });
        }

        while self.solid_next_index < index {
            let skip_idx = self.solid_next_index;
            let skip_entry = self.members[skip_idx].clone();
            let skip_fh = skip_entry.file_header;
            self.enforce_archive_member_limits(&skip_fh)?;

            if skip_fh.compression.method != CompressionMethod::Store {
                let skip_unpacked = self.target_unpacked_size(&skip_fh);
                let (segments, _) = Self::sorted_member_segments(&skip_entry.segments);
                let continuations = Rc::new(RefCell::new(ContinuationMetadata::default()));
                let base_reader = ChainedSegmentReader::new(&segments, provider)
                    .with_member_name(&skip_fh.name)
                    .with_max_data_segment(self.limits.max_data_segment)
                    .with_continuation(skip_fh.split_after, self.format, effective_password.clone())
                    .with_kdf_cache(Arc::clone(&self.kdf_cache))
                    .with_metadata_sink(Rc::clone(&continuations));

                if skip_entry.is_encrypted {
                    let password = effective_password
                        .as_deref()
                        .ok_or_else(|| RarError::EncryptedMember {
                            member: skip_fh.name.clone(),
                        })?
                        .to_owned();

                    if self.format.is_rar4_family() {
                        let reader = Self::wrap_rar4_encrypted_reader(
                            &self.kdf_cache,
                            base_reader,
                            &skip_fh,
                            &password,
                            skip_entry.rar4_salt,
                        )?;
                        let written = Self::solid_decode_reader_to_sink(
                            &mut self.solid_decoder_rar4,
                            &mut self.solid_decoder,
                            &self.limits,
                            reader,
                            skip_unpacked,
                            &skip_fh,
                        )?;
                        self.enforce_unknown_lz_output_limit(&skip_fh, written)?;
                    } else {
                        let crypto = self.prepare_rar5_encrypted_member(
                            &skip_fh.name,
                            &password,
                            skip_entry.file_encryption.as_ref(),
                        )?;
                        let base_reader = base_reader.with_packed_hash_key(Some(crypto.hash_key));
                        let reader = crate::crypto::DecryptingReader::new_rar5(
                            base_reader,
                            &crypto.key,
                            &crypto.iv,
                        );
                        let written = Self::solid_decode_reader_to_sink(
                            &mut self.solid_decoder_rar4,
                            &mut self.solid_decoder,
                            &self.limits,
                            reader,
                            skip_unpacked,
                            &skip_fh,
                        )?;
                        self.enforce_unknown_lz_output_limit(&skip_fh, written)?;
                    }
                } else {
                    let written = Self::solid_decode_reader_to_sink(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        base_reader,
                        skip_unpacked,
                        &skip_fh,
                    )?;
                    self.enforce_unknown_lz_output_limit(&skip_fh, written)?;
                }
                self.learn_continuations(skip_idx, continuations.take().parts);
            }

            self.solid_next_index += 1;
        }

        Ok(())
    }

    fn enforce_archive_member_limits(&self, fh: &FileHeader) -> RarResult<()> {
        if fh.data_size > self.limits.max_data_segment {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::DataSegment,
                fh.data_size,
                self.limits.max_data_segment,
                Some(fh.name.to_string()),
            ));
        }

        if let Some(unpacked_size) = fh.unpacked_size
            && unpacked_size > self.limits.max_unpacked_size
        {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::UnpackedSize,
                unpacked_size,
                self.limits.max_unpacked_size,
                Some(fh.name.to_string()),
            ));
        }

        let dict_size = Self::effective_member_dict_size(fh);
        let max_dict_size = self.limits.dict_size_ceiling();
        if dict_size > max_dict_size {
            return Err(RarError::DictionaryTooLarge {
                size: dict_size,
                max: max_dict_size,
            });
        }

        Ok(())
    }

    /// The effective solid flag for one member — a DISPATCH decision (which
    /// decoder instance runs), not an inheritance decision.
    ///
    /// RAR4 headers carry the **per-file** value, and per-member state
    /// inheritance is keyed on exactly that flag inside the shared slot:
    /// `Rar4Decoder::prepare_slot(fh.compression.solid, ..)` gives a
    /// non-solid member the full `UnpInitData*(false)` reset even
    /// mid-solid-archive, so routing extra members through the solid path
    /// cannot make them inherit windows, tables or filters.
    ///
    /// The archive-level flag IS folded in here, for the same reason unrar
    /// needs no equivalent: unrar has a single `Unpack` instance, so the
    /// (non-solid) first member of a solid archive primes the shared state
    /// as a side effect. With per-path decoder instances, dispatching that
    /// first member to the plain path decodes it in a throwaway decoder and
    /// leaves the solid cursor at 0 — the next member then re-decodes it
    /// from scratch (measured: exactly one member-equivalent of extra PPMd
    /// work per solid archive, +33% wall on 3-member fixtures).
    /// Whether the member at `index` is decoded against the shared solid
    /// dictionary.
    pub(super) fn member_is_solid_at(&self, index: usize) -> bool {
        self.members
            .get(index)
            .is_some_and(|entry| self.member_is_solid(&entry.file_header))
    }

    pub(super) fn member_is_solid(&self, fh: &FileHeader) -> bool {
        self.is_solid || fh.compression.solid
    }

    fn effective_member_dict_size(fh: &FileHeader) -> u64 {
        if fh.compression.method == CompressionMethod::Store {
            0
        } else if fh.compression.format.is_rar4_family() {
            crate::decompress::rar4_old::effective_rar4_window_size(fh.compression.dict_size)
        } else {
            crate::decompress::lz::effective_lz_window_size(fh.compression.dict_size)
        }
    }

    fn target_unpacked_size(&self, fh: &FileHeader) -> u64 {
        fh.unpacked_size.unwrap_or(self.limits.max_unpacked_size)
    }

    fn output_capacity_hint(&self, fh: &FileHeader) -> usize {
        fh.unpacked_size
            .unwrap_or(0)
            .min(self.limits.max_unpacked_size)
            .min(usize::MAX as u64) as usize
    }

    fn store_copy_limit(&self, fh: &FileHeader) -> StoreCopyLimit {
        fh.unpacked_size
            .map(StoreCopyLimit::Exact)
            .unwrap_or(StoreCopyLimit::AtMost(self.limits.max_unpacked_size))
    }

    fn resource_limit_error(member_name: &str, written: u64, limit: u64) -> RarError {
        RarError::resource_limit(
            crate::error::LimitKind::UnpackedSize,
            written,
            limit,
            Some(member_name.to_string()),
        )
    }

    fn enforce_store_ceiling_not_exceeded<R: Read>(
        reader: &mut R,
        limit: StoreCopyLimit,
        member_name: &str,
    ) -> RarResult<()> {
        if !limit.is_ceiling() {
            return Ok(());
        }

        let mut probe = [0u8; 1];
        let read = reader.read(&mut probe).map_err(RarError::from)?;
        if read == 0 {
            return Ok(());
        }

        Err(Self::resource_limit_error(
            member_name,
            limit.bytes() + read as u64,
            limit.bytes(),
        ))
    }

    fn enforce_unknown_lz_output_limit(&self, fh: &FileHeader, written: u64) -> RarResult<()> {
        let limit = self.limits.max_unpacked_size;
        if fh.unpacked_size.is_none() && written >= limit {
            // The decoder stops at the limit, so a member that reached it asked
            // for at least one byte more.
            return Err(Self::resource_limit_error(
                &fh.name,
                written.max(limit.saturating_add(1)),
                limit,
            ));
        }

        Ok(())
    }

    fn enforce_unknown_lz_chunk_limit(
        &self,
        fh: &FileHeader,
        chunks: &[(usize, u64)],
    ) -> RarResult<()> {
        let written = chunks
            .iter()
            .fold(0u64, |sum, (_, bytes)| sum.saturating_add(*bytes));
        self.enforce_unknown_lz_output_limit(fh, written)
    }

    fn wrap_rar4_encrypted_reader<R: Read>(
        kdf_cache: &crate::crypto::KdfCache,
        reader: R,
        fh: &FileHeader,
        password: &str,
        rar4_salt: Option<[u8; 8]>,
    ) -> RarResult<crate::crypto::DecryptingReader<R>> {
        let method = if fh.compression.format == ArchiveFormat::Rar14 {
            crate::rar4::types::Rar4EncryptionMethod::Rar13
        } else {
            crate::rar4::types::Rar4EncryptionMethod::for_unpack_version(fh.compression.version)
        };
        let decrypting_reader = match method {
            crate::rar4::types::Rar4EncryptionMethod::Rar30 => {
                let (mut key, mut iv) = kdf_cache.derive_key_rar4(password, rar4_salt.as_ref());
                let decrypting_reader =
                    crate::crypto::DecryptingReader::new_rar4(reader, &key, &iv);
                key.zeroize();
                iv.zeroize();
                decrypting_reader
            }
            legacy
                if fh.compression.format == ArchiveFormat::Rar4
                    && matches!(fh.host_os, crate::types::HostOs::Unknown(0)) =>
            {
                crate::crypto::DecryptingReader::new_rar4_legacy_dos(reader, legacy, password)
            }
            legacy => crate::crypto::DecryptingReader::new_rar4_legacy(reader, legacy, password),
        };
        Ok(decrypting_reader)
    }

    fn prepare_rar5_encrypted_member(
        &self,
        member_name: &str,
        password: &str,
        file_encryption: Option<&FileEncryptionInfo>,
    ) -> RarResult<Rar5ReaderCrypto> {
        let enc_info = file_encryption.ok_or_else(|| RarError::CorruptArchive {
            detail: format!(
                "member {} is marked encrypted but has no encryption parameters",
                member_name,
            ),
        })?;

        if enc_info.version > 0 {
            return Err(RarError::UnsupportedEncryption {
                version: enc_info.version,
            });
        }
        if enc_info.kdf_count > crate::crypto::CRYPT5_KDF_LG2_COUNT_MAX {
            return Err(RarError::UnsupportedEncryptionKdf {
                count: enc_info.kdf_count,
                max: crate::crypto::CRYPT5_KDF_LG2_COUNT_MAX,
            });
        }

        if let Some(check_data) = enc_info.check_data
            && !self.kdf_cache.verify_password_rar5(
                password,
                &enc_info.salt,
                enc_info.kdf_count,
                &check_data,
            )
        {
            return Err(RarError::WrongPassword {
                member: member_name.to_string(),
            });
        }

        let mut material =
            self.kdf_cache
                .derive_material_rar5(password, &enc_info.salt, enc_info.kdf_count)?;

        let crypto = Rar5ReaderCrypto {
            key: material.key,
            hash_key: material.hash_key,
            iv: enc_info.iv,
        };
        material.key.zeroize();
        material.hash_key.zeroize();
        material.psw_check.zeroize();

        Ok(crypto)
    }

    fn verify_member_crc32(
        member_name: &str,
        expected: Option<u32>,
        actual: Option<u32>,
        use_hash_mac: bool,
        hash_key: Option<&[u8; 32]>,
    ) -> RarResult<()> {
        let (Some(expected), Some(actual)) = (expected, actual) else {
            return Ok(());
        };

        let actual = if use_hash_mac {
            crate::crypto::convert_crc32_to_mac(
                actual,
                hash_key.ok_or_else(|| RarError::CorruptArchive {
                    detail: format!("member {member_name} is missing a RAR5 hash key"),
                })?,
            )
        } else {
            actual
        };

        if actual != expected {
            return Err(RarError::DataCrcMismatch {
                member: member_name.to_string(),
                expected,
                actual,
            });
        }

        Ok(())
    }

    fn verify_member_data_hash(
        member_name: &str,
        expected: Option<crate::types::DataHash>,
        actual: Option<crate::types::DataHash>,
        use_hash_mac: bool,
        hash_key: Option<&[u8; 32]>,
    ) -> RarResult<()> {
        let (Some(expected), Some(actual)) = (expected, actual) else {
            return Ok(());
        };

        match (expected, actual) {
            (crate::types::DataHash::Crc32(expected), crate::types::DataHash::Crc32(actual)) => {
                Self::verify_member_crc32(
                    member_name,
                    Some(expected),
                    Some(actual),
                    use_hash_mac,
                    hash_key,
                )
            }
            (crate::types::DataHash::Rar14(expected), crate::types::DataHash::Rar14(actual)) => {
                if actual != expected {
                    return Err(RarError::DataCrcMismatch {
                        member: member_name.to_string(),
                        expected: u32::from(expected),
                        actual: u32::from(actual),
                    });
                }
                Ok(())
            }
            _ => Err(RarError::CorruptArchive {
                detail: format!("member {member_name} used mismatched data hash types"),
            }),
        }
    }

    fn expected_rar14_hash(fh: &FileHeader, verify: bool) -> Option<crate::types::DataHash> {
        if !verify {
            return None;
        }
        match fh.data_hash {
            Some(crate::types::DataHash::Rar14(_)) => fh.data_hash,
            _ => None,
        }
    }

    /// Whether one CRC32 pass can serve a stored member and the segments that
    /// hold it ([`SharedHashStream::for_stored_segments`]): it is plain, spans
    /// volumes, is checked against a CRC32 and nothing else, and states its
    /// size. Reading a member of unknown size ends with a probe past its limit,
    /// whose byte is not the member's.
    fn segments_share_member_crc(
        fh: &FileHeader,
        hash: Option<&FileHash>,
        verify: bool,
        encrypted: bool,
        segments: &[DataSegment],
    ) -> bool {
        segments.len() > 1
            && !encrypted
            && verify
            && fh.data_crc32.is_some()
            && hash.is_none()
            && Self::expected_rar14_hash(fh, verify).is_none()
            && fh.unpacked_size.is_some()
    }

    fn verify_member_blake2(
        member_name: &str,
        expected: Option<[u8; 32]>,
        actual: Option<[u8; 32]>,
        use_hash_mac: bool,
        hash_key: Option<&[u8; 32]>,
    ) -> RarResult<()> {
        let (Some(expected), Some(actual)) = (expected, actual) else {
            return Ok(());
        };

        let actual = if use_hash_mac {
            crate::crypto::convert_blake2_to_mac(
                actual,
                hash_key.ok_or_else(|| RarError::CorruptArchive {
                    detail: format!("member {member_name} is missing a RAR5 hash key"),
                })?,
            )
        } else {
            actual
        };

        if actual != expected {
            return Err(RarError::Blake2Mismatch {
                member: member_name.to_string(),
            });
        }

        Ok(())
    }

    fn copy_reader_to_writer<R: Read, W: Write>(
        mut reader: R,
        writer: &mut W,
        limit: StoreCopyLimit,
        member_name: &str,
    ) -> RarResult<u64> {
        // No read is longer than the first, so a small member needs no more.
        let mut buffer = vec![0u8; limit.next_read_len(0, STREAMING_STORE_CHUNK_BUFFER_BYTES)];
        let mut written = 0u64;

        loop {
            let to_read = limit.next_read_len(written, buffer.len());
            if to_read == 0 {
                Self::enforce_store_ceiling_not_exceeded(&mut reader, limit, member_name)?;
                break;
            }

            let read = reader
                .read(&mut buffer[..to_read])
                .map_err(RarError::from)?;
            if read == 0 {
                if limit.is_exact() {
                    return Err(RarError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while copying member data",
                    )));
                }
                break;
            }
            writer.write_all(&buffer[..read]).map_err(RarError::from)?;
            written += read as u64;
        }

        Ok(written)
    }

    /// [`copy_reader_to_writer`](Self::copy_reader_to_writer) for a hashed
    /// store copy: each span is read straight into a pooled buffer, written
    /// from it and hashed in it, so no byte is copied a second time on the way
    /// to the hasher.
    ///
    /// For a large member on a native target the reads run on a scoped thread
    /// ahead of the writes, so the kernel's copy out of the volume and its copy
    /// into the output overlap instead of taking turns. The two threads share
    /// the checksum (see [`copy_overlapped`]). Spans still reach the writer and
    /// the hash in order, a read error surfaces after every span read before it
    /// is written, as in the serial loop, and the I/O calls are the same ones.
    fn copy_reader_hashed<R: Read + Send, W: Write + ?Sized>(
        reader: R,
        writer: &mut W,
        stream_hash: &SharedHashStream,
        limit: StoreCopyLimit,
        member_name: &str,
    ) -> RarResult<u64> {
        if stream_hash.overlaps_copy() {
            return copy_overlapped(
                |spans: &StoreSpans<HashStoredSpans<'_>>| {
                    Self::read_store_chunks(
                        reader,
                        |len| spans.take_buffer(len),
                        limit,
                        member_name,
                        |chunk| Self::push_store_span(spans, chunk),
                    )
                },
                HashStoredSpans(stream_hash),
                writer,
            );
        }
        Self::read_store_chunks(
            reader,
            |len| stream_hash.take_buffer_len(len),
            limit,
            member_name,
            |chunk| {
                writer.write_all(&chunk).map_err(RarError::from)?;
                stream_hash.submit(chunk).map_err(RarError::from)
            },
        )
    }

    /// Queues a span of an overlapped copy for the calling thread. Fails once
    /// the copy has ended early, for a write or a checksum error, which is the
    /// one returned.
    fn push_store_span(spans: &StoreSpans<HashStoredSpans<'_>>, span: Vec<u8>) -> RarResult<()> {
        if spans.push(span) {
            Ok(())
        } else {
            Err(RarError::internal("store copy writer stopped"))
        }
    }

    /// [`Self::copy_reader_hashed`] for an encrypted member. `decrypt` wraps
    /// the member's ciphertext in its decrypting reader.
    ///
    /// When the copy overlaps, the ciphertext reads get a thread of their own,
    /// ahead of the one that decrypts, so the kernel's copy out of the volume,
    /// the decryption and the kernel's copy into the output run side by side.
    /// The decrypting and the calling thread share the checksum, as the two
    /// threads of a plain copy do. One buffer carries a span through all of
    /// it: it is read into, decrypted in place, hashed, written and then
    /// reused. The copy limit and every error behave as in the serial loop; a
    /// read error surfaces after every whole block read before it is written.
    fn copy_encrypted_reader_hashed<'r, R: Read + Send + 'r, W: Write + ?Sized>(
        ciphertext: R,
        decrypt: impl FnOnce(
            StoreCiphertext<'r>,
        ) -> RarResult<crate::crypto::DecryptingReader<StoreCiphertext<'r>>>,
        writer: &mut W,
        stream_hash: &SharedHashStream,
        limit: StoreCopyLimit,
        member_name: &str,
    ) -> RarResult<u64> {
        if !stream_hash.overlaps_copy() {
            let reader = decrypt(Box::new(ciphertext))?;
            return Self::copy_reader_hashed(reader, writer, stream_hash, limit, member_name);
        }

        // Only the cipher is used: the spans reach it already read.
        let cipher = decrypt(Box::new(std::io::empty()))?;
        // Counted here because the count is the calling thread's.
        #[cfg(test)]
        crate::hash_pipeline::test_policy::count_reader();
        copy_overlapped(
            |spans: &StoreSpans<HashStoredSpans<'_>>| {
                let (raw_tx, raw_rx) = std::sync::mpsc::sync_channel(STORE_READ_AHEAD_CHUNKS);
                std::thread::scope(|scope| {
                    let fetch_thread = std::thread::Builder::new()
                        .name("weaver-rar-fetch".into())
                        .spawn_scoped(scope, move || {
                            // A closed channel means the decryption is done.
                            let end = Self::fetch_store_ciphertext(
                                ciphertext,
                                |len| spans.take_buffer(len),
                                |span| raw_tx.send(Ok(span)).is_ok(),
                            );
                            if let Err(error) = end {
                                let _ = raw_tx.send(Err(error));
                            }
                        })
                        .map_err(RarError::from)?;
                    // This takes the receiver, so when it stops, for any
                    // reason, the channel closes and the fetch thread stops
                    // with it.
                    let result =
                        Self::decrypt_store_chunks(raw_rx, cipher, limit, member_name, |span| {
                            Self::push_store_span(spans, span)
                        });
                    fetch_thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                    result
                })
            },
            HashStoredSpans(stream_hash),
            writer,
        )
    }

    /// The decrypting side of an overlapped encrypted copy: decrypts each
    /// fetched span in place and passes its plaintext to `sink`, up to `limit`.
    /// Returns the plaintext bytes passed on.
    fn decrypt_store_chunks<R: Read>(
        spans: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
        mut cipher: crate::crypto::DecryptingReader<R>,
        limit: StoreCopyLimit,
        member_name: &str,
        mut sink: impl FnMut(Vec<u8>) -> RarResult<()>,
    ) -> RarResult<u64> {
        let mut written = 0u64;
        // Whether the last span ended inside a cipher block.
        let mut partial_block = false;
        for span in spans {
            let mut span = span.map_err(RarError::from)?;
            if partial_block {
                return Err(RarError::internal(
                    "encrypted store copy continued after a partial cipher block",
                ));
            }
            let whole = cipher.decrypt_in_place(&mut span);
            partial_block = whole < span.len();
            // The member's last block is padded past its declared size.
            let take = limit.next_read_len(written, whole);
            span.truncate(take);
            if take > 0 {
                written += take as u64;
                sink(span)?;
            }
            if limit.is_ceiling() && take < whole {
                return Err(Self::resource_limit_error(
                    member_name,
                    limit.bytes().saturating_add(1),
                    limit.bytes(),
                ));
            }
            if limit.is_exact() && written == limit.bytes() {
                return Ok(written);
            }
        }
        if partial_block {
            return Err(RarError::corrupt(
                "encrypted data not aligned to AES block size",
            ));
        }
        if limit.is_exact() {
            return Err(RarError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF while copying member data",
            )));
        }
        Ok(written)
    }

    /// The reading side of an overlapped encrypted copy: reads the member's
    /// ciphertext into buffers from `take_buffer` and passes them to `sink`
    /// until the ciphertext ends, fails or `sink` returns false. Every span
    /// holds whole cipher blocks except one directly before the end or an
    /// error.
    ///
    /// As in [`Self::read_store_chunks`], a span is what one read returned,
    /// never topped up to full, so a read that ends early at a volume boundary
    /// is a short span. When it ends inside a cipher block, the block's first
    /// 1 to 15 bytes move to the front of the next span. The alternative,
    /// reading the rest of the block from the next volume, would cost a read
    /// call of its own; carrying costs none, copies only those bytes, and the
    /// next volume is still read from its first data byte with one large read.
    /// That read ends on a block, so the reads after it start at the front of
    /// their buffers again. `DecryptingReader` carries a split block the same
    /// way on the serial path.
    fn fetch_store_ciphertext<R: Read>(
        mut ciphertext: R,
        mut take_buffer: impl FnMut(usize) -> Vec<u8>,
        mut sink: impl FnMut(Vec<u8>) -> bool,
    ) -> std::io::Result<()> {
        const BLOCK: usize = crate::crypto::AES_BLOCK;
        let mut tail = [0u8; BLOCK];
        let mut tail_len = 0;
        loop {
            let mut span = take_buffer(STORE_HASHED_CHUNK_BYTES);
            span[..tail_len].copy_from_slice(&tail[..tail_len]);
            let mut filled = tail_len;
            // One read, unless it leaves less than a block to pass on.
            let ended = loop {
                match ciphertext.read(&mut span[filled..]) {
                    Ok(0) => break Some(Ok(())),
                    Ok(read) => {
                        filled += read;
                        if filled >= BLOCK {
                            break None;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => break Some(Err(error)),
                }
            };
            if let Some(end) = ended {
                // Nothing completes the block now, but its bytes were read: a
                // stream cipher still decrypts them, and a block cipher
                // reports ciphertext that ends here as corrupt.
                span.truncate(filled);
                if filled > 0 {
                    sink(span);
                }
                return end;
            }
            tail_len = filled % BLOCK;
            let whole = filled - tail_len;
            tail[..tail_len].copy_from_slice(&span[whole..filled]);
            span.truncate(whole);
            if !sink(span) {
                return Ok(());
            }
        }
    }

    /// The hashed store copy's read loop: reads into spans from `take_buffer`
    /// up to `limit` and passes each to `sink` in order. Returns the bytes read.
    ///
    /// A span is whatever one read returned, never topped up to full, so a
    /// read that ends early at a volume boundary is a short span and the next
    /// volume is read from its first data byte. Topping the span up was
    /// measured on x86-64 over a 256 MiB five-volume set and cost about 10%
    /// more processor time, in the kernel's copies and in the checksum alike.
    fn read_store_chunks<R: Read>(
        mut reader: R,
        mut take_buffer: impl FnMut(usize) -> Vec<u8>,
        limit: StoreCopyLimit,
        member_name: &str,
        mut sink: impl FnMut(Vec<u8>) -> RarResult<()>,
    ) -> RarResult<u64> {
        let mut written = 0u64;

        loop {
            let to_read = limit.next_read_len(written, STORE_HASHED_CHUNK_BYTES);
            if to_read == 0 {
                Self::enforce_store_ceiling_not_exceeded(&mut reader, limit, member_name)?;
                break;
            }

            let mut chunk = take_buffer(to_read);
            let read = reader.read(&mut chunk).map_err(RarError::from)?;
            if read == 0 {
                if limit.is_exact() {
                    return Err(RarError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while copying member data",
                    )));
                }
                break;
            }
            chunk.truncate(read);
            written += read as u64;
            sink(chunk)?;
        }

        Ok(written)
    }

    fn copy_reader_to_writer_chunked<R: Read, F, W>(
        mut reader: R,
        volume_tracker: Arc<AtomicUsize>,
        first_volume_index: usize,
        mut writer_factory: F,
        limit: StoreCopyLimit,
        member_name: &str,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        // No read is longer than the first, so a small member needs no more.
        let mut buffer = vec![0u8; limit.next_read_len(0, STREAMING_STORE_CHUNK_BUFFER_BYTES)];
        let mut current_volume = first_volume_index;
        let mut current_writer = Some(writer_factory(current_volume)?);
        let mut current_written = 0u64;
        let mut total_written = 0u64;
        let mut chunks = Vec::new();

        loop {
            let to_read = limit.next_read_len(total_written, buffer.len());
            if to_read == 0 {
                Self::enforce_store_ceiling_not_exceeded(&mut reader, limit, member_name)?;
                break;
            }

            let read = reader
                .read(&mut buffer[..to_read])
                .map_err(RarError::from)?;
            if read == 0 {
                if limit.is_exact() {
                    return Err(RarError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while copying chunked member data",
                    )));
                }
                break;
            }

            // The reader moves to the next volume inside `read`, so the volume
            // is looked up after it: these bytes belong to the volume it names.
            let observed_volume = volume_tracker.load(Ordering::Acquire);
            if observed_volume != current_volume {
                if let Some(mut writer) = current_writer.take() {
                    writer.flush().map_err(RarError::from)?;
                }
                chunks.push((current_volume, current_written));
                current_volume = observed_volume;
                current_writer = Some(writer_factory(current_volume)?);
                current_written = 0;
            }

            if let Some(writer) = current_writer.as_mut() {
                writer.write_all(&buffer[..read]).map_err(RarError::from)?;
            }
            current_written += read as u64;
            total_written += read as u64;
        }

        if let Some(mut writer) = current_writer {
            writer.flush().map_err(RarError::from)?;
            if current_written > 0 || chunks.is_empty() {
                chunks.push((current_volume, current_written));
            }
        }

        Ok(chunks)
    }

    /// `link_output_ceiling` caps what the decoder may write, for callers whose
    /// payload is bounded by something smaller than the archive's limits. Only
    /// the RAR3 link path passes one; `None` is ordinary extraction and takes
    /// exactly the code it always took.
    pub(super) fn extract_member_with_link_policy(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        progress: Option<&dyn ProgressHandler>,
        allow_link_payload: bool,
        link_output_ceiling: Option<u64>,
    ) -> RarResult<crate::extract::ExtractedMember> {
        let entry = self
            .members
            .get(index)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;

        // Check for encryption and resolve password.
        let member_password = if entry.is_encrypted {
            let pwd = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: entry.file_header.name.clone(),
                })?;
            Some(pwd.to_string())
        } else {
            None
        };
        let file_enc = entry.file_encryption.clone();
        let rar4_salt = entry.rar4_salt;
        let fh = entry.file_header.clone();
        let hash = entry.hash.clone();
        let mi = self.member_info(index);
        let is_solid = self.member_is_solid(&fh);
        let archive_format = self.format;
        if !allow_link_payload {
            self.reject_link_member_without_file_target(entry, &fh)?;
        }
        self.enforce_archive_member_limits(&fh)?;
        let unpacked_size = self.target_unpacked_size(&fh);
        let store_limit = self.store_copy_limit(&fh);
        let rar5_crypto = if archive_format == ArchiveFormat::Rar5 {
            member_password
                .as_deref()
                .map(|password| {
                    self.prepare_rar5_encrypted_member(&fh.name, password, file_enc.as_ref())
                })
                .transpose()?
        } else {
            None
        };

        // Report progress start.
        if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
            p.on_member_start(mi);
        }

        if fh.compression.method == CompressionMethod::Store {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_data_hash = Self::expected_rar14_hash(&fh, options.verify);
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };
            let capacity = self.output_capacity_hint(&fh);
            let mut output = crate::extract::ExtractedMemberSink::with_capacity_hint(capacity)?;

            let tracked_data_hash =
                expected_data_hash.or(expected_crc.map(crate::types::DataHash::Crc32));
            let segments = self.members[index].segments.clone();
            let stream_hash = if Self::segments_share_member_crc(
                &fh,
                hash.as_ref(),
                options.verify,
                member_password.is_some(),
                &segments,
            ) {
                SharedHashStream::for_stored_segments(self.target_unpacked_size(&fh), true)
            } else {
                SharedHashStream::for_stored_copy(
                    matches!(tracked_data_hash, Some(crate::types::DataHash::Crc32(_))),
                    matches!(tracked_data_hash, Some(crate::types::DataHash::Rar14(_))),
                    expected_blake.is_some(),
                    self.target_unpacked_size(&fh),
                )
            };
            let (written, actual_crc, actual_data_hash, actual_blake) = {
                let base_reader =
                    ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                        .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
                        .with_segment_crcs(stream_hash.segment_crcs());

                let written = if let Some(ref pwd) = member_password {
                    let kdf_cache = &self.kdf_cache;
                    let fh_ref = &fh;
                    let rar5_crypto = rar5_crypto.as_ref();
                    Self::copy_encrypted_reader_hashed(
                        base_reader,
                        |source| {
                            if archive_format.is_rar4_family() {
                                Self::wrap_rar4_encrypted_reader(
                                    kdf_cache, source, fh_ref, pwd, rar4_salt,
                                )
                            } else {
                                let crypto =
                                    rar5_crypto.ok_or_else(|| RarError::CorruptArchive {
                                        detail: format!(
                                            "member {} is missing RAR5 crypto material",
                                            fh_ref.name
                                        ),
                                    })?;
                                Ok(crate::crypto::DecryptingReader::new_rar5(
                                    source,
                                    &crypto.key,
                                    &crypto.iv,
                                ))
                            }
                        },
                        &mut output,
                        &stream_hash,
                        store_limit,
                        &fh.name,
                    )?
                } else {
                    Self::copy_reader_hashed(
                        base_reader,
                        &mut output,
                        &stream_hash,
                        store_limit,
                        &fh.name,
                    )?
                };

                let outputs = stream_hash.finalize().map_err(RarError::from)?;
                (
                    written,
                    expected_crc.map(|_| outputs.crc32.unwrap_or(0)),
                    expected_data_hash.map(|expected| match expected {
                        crate::types::DataHash::Crc32(_) => {
                            crate::types::DataHash::Crc32(outputs.crc32.unwrap_or(0))
                        }
                        crate::types::DataHash::Rar14(_) => {
                            crate::types::DataHash::Rar14(outputs.rar14.unwrap_or(0))
                        }
                    }),
                    expected_blake.map(|_| outputs.blake2sp.unwrap_or([0; 32])),
                )
            };

            let use_hash_mac = file_enc.as_ref().is_some_and(|enc| enc.use_hash_mac);
            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_data_hash(
                &fh.name,
                expected_data_hash,
                actual_data_hash,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_progress(mi, written);
            }

            let output = output.into_extracted()?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_complete(mi, &Ok(()));
            }

            return Ok(output);
        }

        if archive_format == ArchiveFormat::Rar5
            && fh.compression.method != CompressionMethod::Store
            && !is_solid
        {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };
            let capacity = self.output_capacity_hint(&fh);
            let mut output = crate::extract::ExtractedMemberSink::with_capacity_hint(capacity)?;

            let (actual_crc, actual_blake) = {
                let segments = self.members[index].segments.clone();
                let decoder =
                    Self::prepare_rar5_member_decoder(&mut self.solid_decoder, &fh, &self.limits)?;
                let base_reader =
                    ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                        .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));
                // BLAKE2sp runs off-thread for large members (see hash_pipeline).
                let blake_stream = expected_blake
                    .is_some()
                    .then(|| SharedHashStream::blake_for_decoded(unpacked_size));
                let mut blake_writer = HashTrackingWriter {
                    inner: &mut output,
                    hash: blake_stream.clone(),
                };
                let mut hash_writer =
                    HashingWriter::new(&mut blake_writer, expected_crc.is_some(), false);

                let written = if let Some(crypto) = rar5_crypto.as_ref() {
                    let reader = crate::crypto::DecryptingReader::new_rar5(
                        base_reader,
                        &crypto.key,
                        &crypto.iv,
                    );
                    decoder.decompress_reader_to_writer(reader, unpacked_size, &mut hash_writer)?
                } else {
                    decoder.decompress_reader_to_writer(
                        base_reader,
                        unpacked_size,
                        &mut hash_writer,
                    )?
                };
                self.enforce_unknown_lz_output_limit(&fh, written)?;

                hash_writer.flush().map_err(RarError::from)?;
                let actual_crc = expected_crc.map(|_| hash_writer.finalize_crc());
                let (_, actual_blake) = finalize_shared_hash(blake_stream)?;
                (actual_crc, actual_blake)
            };

            let use_hash_mac = file_enc.as_ref().is_some_and(|enc| enc.use_hash_mac);
            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_progress(mi, output.len() as u64);
            }

            let output = output.into_extracted()?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_complete(mi, &Ok(()));
            }

            return Ok(output);
        }

        if archive_format.is_rar4_family()
            && fh.compression.method != CompressionMethod::Store
            && !is_solid
        {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_data_hash = Self::expected_rar14_hash(&fh, options.verify);
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };
            let capacity = self.output_capacity_hint(&fh);
            let mut output = crate::extract::ExtractedMemberSink::with_capacity_hint(capacity)?;

            let tracked_data_hash =
                expected_data_hash.or(expected_crc.map(crate::types::DataHash::Crc32));
            // The checksum stays on the decoding thread at every size, as the
            // CRC32 of a RAR5 member does. RAR4 has no BLAKE2sp.
            let stream_hash = SharedHashStream::inline(
                matches!(tracked_data_hash, Some(crate::types::DataHash::Crc32(_))),
                matches!(tracked_data_hash, Some(crate::types::DataHash::Rar14(_))),
                expected_blake.is_some(),
            );
            let (actual_crc, actual_data_hash, actual_blake) = {
                let segments = self.members[index].segments.clone();
                let base_reader =
                    ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                        .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));
                let mut hash_writer = HashTrackingWriter {
                    inner: &mut output,
                    hash: Some(stream_hash.clone()),
                };
                // The ceiling wraps the writer only for a link payload. A
                // VM-filtered block is emitted past the declared size by
                // design (see BoundedWriter), which an ordinary member may do
                // and a link target may not; ordinary extraction takes the
                // `None` arm and hands the decoder the same writer as before.
                let written = match link_output_ceiling {
                    Some(ceiling) => {
                        let mut bounded =
                            crate::extract::BoundedWriter::new(&mut hash_writer, ceiling, &fh.name);
                        if let Some(ref pwd) = member_password {
                            let reader = Self::wrap_rar4_encrypted_reader(
                                &self.kdf_cache,
                                base_reader,
                                &fh,
                                pwd,
                                rar4_salt,
                            )?;
                            Self::solid_decode_reader_to_writer(
                                &mut self.solid_decoder_rar4,
                                &mut self.solid_decoder,
                                &self.limits,
                                reader,
                                unpacked_size,
                                &fh,
                                &mut bounded,
                            )?
                        } else {
                            Self::solid_decode_reader_to_writer(
                                &mut self.solid_decoder_rar4,
                                &mut self.solid_decoder,
                                &self.limits,
                                base_reader,
                                unpacked_size,
                                &fh,
                                &mut bounded,
                            )?
                        }
                    }
                    None => {
                        if let Some(ref pwd) = member_password {
                            let reader = Self::wrap_rar4_encrypted_reader(
                                &self.kdf_cache,
                                base_reader,
                                &fh,
                                pwd,
                                rar4_salt,
                            )?;
                            Self::solid_decode_reader_to_writer(
                                &mut self.solid_decoder_rar4,
                                &mut self.solid_decoder,
                                &self.limits,
                                reader,
                                unpacked_size,
                                &fh,
                                &mut hash_writer,
                            )?
                        } else {
                            Self::solid_decode_reader_to_writer(
                                &mut self.solid_decoder_rar4,
                                &mut self.solid_decoder,
                                &self.limits,
                                base_reader,
                                unpacked_size,
                                &fh,
                                &mut hash_writer,
                            )?
                        }
                    }
                };
                self.enforce_unknown_lz_output_limit(&fh, written)?;
                hash_writer.flush().map_err(RarError::from)?;
                let outputs = stream_hash.finalize().map_err(RarError::from)?;
                (
                    expected_crc.map(|_| outputs.crc32.unwrap_or(0)),
                    expected_data_hash.map(|expected| match expected {
                        crate::types::DataHash::Crc32(_) => {
                            crate::types::DataHash::Crc32(outputs.crc32.unwrap_or(0))
                        }
                        crate::types::DataHash::Rar14(_) => {
                            crate::types::DataHash::Rar14(outputs.rar14.unwrap_or(0))
                        }
                    }),
                    expected_blake.map(|_| outputs.blake2sp.unwrap_or([0; 32])),
                )
            };

            Self::verify_member_crc32(&fh.name, expected_crc, actual_crc, false, None)?;
            Self::verify_member_data_hash(
                &fh.name,
                expected_data_hash,
                actual_data_hash,
                false,
                None,
            )?;
            Self::verify_member_blake2(&fh.name, expected_blake, actual_blake, false, None)?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_progress(mi, output.len() as u64);
            }

            let output = output.into_extracted()?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_complete(mi, &Ok(()));
            }

            return Ok(output);
        }

        if is_solid && fh.compression.method != CompressionMethod::Store {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };
            let capacity = self.output_capacity_hint(&fh);
            let mut output = crate::extract::ExtractedMemberSink::with_capacity_hint(capacity)?;

            let (actual_crc, actual_blake) = {
                self.advance_solid_cursor_to(index, &fh, options.password.as_deref())?;
                // BLAKE2sp runs off-thread for large members (see hash_pipeline).
                let blake_stream = expected_blake
                    .is_some()
                    .then(|| SharedHashStream::blake_for_decoded(unpacked_size));
                let mut blake_writer = HashTrackingWriter {
                    inner: &mut output,
                    hash: blake_stream.clone(),
                };
                let mut hash_writer =
                    HashingWriter::new(&mut blake_writer, expected_crc.is_some(), false);
                let segments = self.members[index].segments.clone();
                let base_reader =
                    ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                        .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));
                if let Some(ref pwd) = member_password {
                    if archive_format.is_rar4_family() {
                        let reader = Self::wrap_rar4_encrypted_reader(
                            &self.kdf_cache,
                            base_reader,
                            &fh,
                            pwd,
                            rar4_salt,
                        )?;
                        let written = Self::solid_decode_reader_to_writer_link_limited(
                            &mut self.solid_decoder_rar4,
                            &mut self.solid_decoder,
                            &self.limits,
                            reader,
                            unpacked_size,
                            &fh,
                            (&mut hash_writer, link_output_ceiling),
                        )?;
                        self.enforce_unknown_lz_output_limit(&fh, written)?;
                    } else {
                        let crypto =
                            rar5_crypto
                                .as_ref()
                                .ok_or_else(|| RarError::CorruptArchive {
                                    detail: format!(
                                        "member {} is missing RAR5 crypto material",
                                        fh.name
                                    ),
                                })?;
                        let reader = crate::crypto::DecryptingReader::new_rar5(
                            base_reader,
                            &crypto.key,
                            &crypto.iv,
                        );
                        let written = Self::solid_decode_reader_to_writer_link_limited(
                            &mut self.solid_decoder_rar4,
                            &mut self.solid_decoder,
                            &self.limits,
                            reader,
                            unpacked_size,
                            &fh,
                            (&mut hash_writer, link_output_ceiling),
                        )?;
                        self.enforce_unknown_lz_output_limit(&fh, written)?;
                    }
                } else {
                    let written = Self::solid_decode_reader_to_writer_link_limited(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        base_reader,
                        unpacked_size,
                        &fh,
                        (&mut hash_writer, link_output_ceiling),
                    )?;
                    self.enforce_unknown_lz_output_limit(&fh, written)?;
                }
                hash_writer.flush().map_err(RarError::from)?;
                let actual_crc = expected_crc.map(|_| hash_writer.finalize_crc());
                let (_, actual_blake) = finalize_shared_hash(blake_stream)?;
                (actual_crc, actual_blake)
            };

            let use_hash_mac = file_enc.as_ref().is_some_and(|enc| enc.use_hash_mac);
            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            self.solid_next_index = index + 1;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_progress(mi, output.len() as u64);
            }

            let output = output.into_extracted()?;

            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_complete(mi, &Ok(()));
            }

            return Ok(output);
        }

        Err(RarError::CorruptArchive {
            detail: format!(
                "unsupported extraction path for member {} (method {:?}, solid={is_solid}, format={archive_format:?})",
                fh.name, fh.compression.method,
            ),
        })
    }

    /// Extract a member directly to a file, streaming data to disk.
    ///
    /// This is the memory-efficient alternative to `extract_member()`. Instead of
    /// returning the full decompressed content as a `Vec<u8>`, it writes directly
    /// to disk via a `BufWriter`. Memory usage is bounded to dict_size (max 256 MB)
    /// for LZ-compressed files, or a few MB for Store (uncompressed) files.
    ///
    /// For Store method without encryption: reads segments directly from volumes
    /// and writes to disk without buffering the full file.
    pub(crate) fn extract_member_to_file_core(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        progress: Option<&dyn ProgressHandler>,
        out_path: &std::path::Path,
    ) -> RarResult<u64> {
        let entry = self
            .members
            .get(index)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;

        let member_password = if entry.is_encrypted {
            let pwd = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: entry.file_header.name.clone(),
                })?;
            Some(pwd.to_string())
        } else {
            None
        };

        let fh = entry.file_header.clone();
        let member_name = crate::path::sanitize_member_path(self.format, fh.host_os, &fh.name);
        let file_enc = entry.file_encryption.clone();
        let redirection = entry.redirection.clone();
        let owner = entry.owner.clone();
        let mi = self.member_info(index);
        let archive_format = self.format;
        self.enforce_archive_member_limits(&fh)?;
        // Derived here as well as in the decode helper so that a wrong password
        // is refused before any output file exists, not after one has been
        // created and left empty.
        if archive_format == ArchiveFormat::Rar5
            && let Some(pwd) = member_password.as_deref()
        {
            self.prepare_rar5_encrypted_member(&fh.name, pwd, file_enc.as_ref())?;
        }

        if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
            p.on_member_start(mi);
        }

        if fh.is_directory {
            #[cfg(unix)]
            let open_handle = Self::output_metadata_needs_handle(&fh, options);
            #[cfg(not(unix))]
            let open_handle = false;
            let (resolved_out_path, handle) = Self::ensure_output_directory_with_handle_for_member(
                &member_name,
                out_path,
                open_handle,
            )?;
            match handle {
                #[cfg(unix)]
                Some(dir) => Self::apply_output_metadata_to_handle(
                    &fh,
                    owner.as_ref(),
                    options,
                    &dir,
                    &resolved_out_path,
                )?,
                #[cfg(not(unix))]
                Some(_) => unreachable!("directory handles are opened on Unix only"),
                None => {
                    Self::apply_output_metadata(&fh, owner.as_ref(), options, &resolved_out_path)?
                }
            }
            self.outputs
                .record_replaced(&member_name, &resolved_out_path);
            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_progress(mi, 0);
                p.on_member_complete(mi, &Ok(()));
            }
            return Ok(0);
        }

        if let Some(written) = self.extract_link_member_to_file(
            index,
            options,
            &fh,
            owner.as_ref(),
            redirection,
            out_path,
        )? {
            if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
                p.on_member_progress(mi, written);
                p.on_member_complete(mi, &Ok(()));
            }
            return Ok(written);
        }

        // Create output file with buffered writer.
        let (file, resolved_out_path) =
            Self::create_regular_output_file_for_member(&member_name, out_path, &self.outputs)?;
        self.outputs
            .record_replaced(&member_name, &resolved_out_path);
        self.outputs.record_file(&resolved_out_path);
        if let Some(bytes) = self.stored_preallocation_bound(index, &fh) {
            Self::preallocate_stored_output_file(&file, bytes);
        }
        let out_path = resolved_out_path.as_path();
        let mut writer = BufWriter::with_capacity(OUTPUT_WRITE_BUFFER_BYTES, file);

        let written = self.extract_member_attached_to_writer(index, options, &mut writer)?;

        // Every decode route flushes before it returns, so this writes
        // nothing; it guarantees the times set next follow the last write.
        writer.flush().map_err(RarError::from)?;
        // A member name ending in a separator (a crafted RAR4 Unicode name,
        // say) still makes a file, named by its last component, but the path
        // calls see a directory path and fail with `ENOTDIR`, which failed
        // the member when it carries a Unix mode. Such a path keeps the path
        // form so that verdict is unchanged; every other output is set
        // through the handle just written.
        #[cfg(unix)]
        if out_path.as_os_str().as_encoded_bytes().last() == Some(&b'/') {
            Self::apply_output_metadata(&fh, owner.as_ref(), options, out_path)?;
        } else {
            Self::apply_output_metadata_to_handle(
                &fh,
                owner.as_ref(),
                options,
                writer.get_ref(),
                out_path,
            )?;
        }
        #[cfg(not(unix))]
        Self::apply_output_metadata(&fh, owner.as_ref(), options, out_path)?;
        self.restore_ntfs_acl_for_member(index, options, out_path)?;
        self.restore_ntfs_streams_for_member(index, options, out_path)?;
        if let (Some(p), Some(mi)) = (progress, mi.as_ref()) {
            p.on_member_progress(mi, written);
            p.on_member_complete(mi, &Ok(()));
        }
        Ok(written)
    }

    /// Decode one member of an attached archive straight into `writer`.
    ///
    /// The four decode routes an attached archive has — non-solid Store,
    /// non-solid RAR5 LZ, non-solid RAR4 LZ, and the solid cursor — with the
    /// verification each one owes and nothing else. Callers that also want a
    /// file on disk wrap this with the output-metadata work.
    ///
    /// Returns the bytes handed to `writer`. That can exceed the declared
    /// unpacked size: a filtered block that crosses it is written whole.
    pub(super) fn extract_member_attached_to_writer<W: Write + ?Sized>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        mut writer: &mut W,
    ) -> RarResult<u64> {
        let entry = self
            .members
            .get(index)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;

        let member_password = if entry.is_encrypted {
            let pwd = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: entry.file_header.name.clone(),
                })?;
            Some(pwd.to_string())
        } else {
            None
        };

        let fh = entry.file_header.clone();
        // A link's member data is not the file it names: a RAR5 link stores
        // none against its declared size. Refuse it the way the provider and
        // solid routes do rather than copy bytes that are not there;
        // extracting to a file creates the link.
        self.reject_link_member_without_file_target(entry, &fh)?;
        let hash = entry.hash.clone();
        let file_enc = entry.file_encryption.clone();
        let rar4_salt = entry.rar4_salt;
        let is_solid = self.member_is_solid(&fh);
        let archive_format = self.format;
        self.enforce_archive_member_limits(&fh)?;
        let unpacked_size = self.target_unpacked_size(&fh);
        let store_limit = self.store_copy_limit(&fh);
        let rar5_crypto = if archive_format == ArchiveFormat::Rar5 {
            member_password
                .as_deref()
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_enc.as_ref()))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_enc.as_ref().is_some_and(|enc| enc.use_hash_mac);

        if fh.compression.method == CompressionMethod::Store && !is_solid {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_data_hash = Self::expected_rar14_hash(&fh, options.verify);
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };

            let tracked_data_hash =
                expected_data_hash.or(expected_crc.map(crate::types::DataHash::Crc32));
            let segments = self.members[index].segments.clone();
            let stream_hash = if Self::segments_share_member_crc(
                &fh,
                hash.as_ref(),
                options.verify,
                member_password.is_some(),
                &segments,
            ) {
                SharedHashStream::for_stored_segments(self.target_unpacked_size(&fh), true)
            } else {
                SharedHashStream::for_stored_copy(
                    matches!(tracked_data_hash, Some(crate::types::DataHash::Crc32(_))),
                    matches!(tracked_data_hash, Some(crate::types::DataHash::Rar14(_))),
                    expected_blake.is_some(),
                    self.target_unpacked_size(&fh),
                )
            };
            let (written, actual_crc, actual_data_hash, actual_blake) = {
                let base_reader =
                    ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                        .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
                        .with_segment_crcs(stream_hash.segment_crcs());

                let written = if let Some(ref pwd) = member_password {
                    let kdf_cache = &self.kdf_cache;
                    let fh_ref = &fh;
                    let rar5_crypto = rar5_crypto.as_ref();
                    Self::copy_encrypted_reader_hashed(
                        base_reader,
                        |source| {
                            if archive_format.is_rar4_family() {
                                Self::wrap_rar4_encrypted_reader(
                                    kdf_cache, source, fh_ref, pwd, rar4_salt,
                                )
                            } else {
                                let crypto =
                                    rar5_crypto.ok_or_else(|| RarError::CorruptArchive {
                                        detail: format!(
                                            "member {} is missing RAR5 crypto material",
                                            fh_ref.name
                                        ),
                                    })?;
                                Ok(crate::crypto::DecryptingReader::new_rar5(
                                    source,
                                    &crypto.key,
                                    &crypto.iv,
                                ))
                            }
                        },
                        &mut writer,
                        &stream_hash,
                        store_limit,
                        &fh.name,
                    )?
                } else {
                    Self::copy_reader_hashed(
                        base_reader,
                        &mut writer,
                        &stream_hash,
                        store_limit,
                        &fh.name,
                    )?
                };

                let outputs = stream_hash.finalize().map_err(RarError::from)?;
                (
                    written,
                    expected_crc.map(|_| outputs.crc32.unwrap_or(0)),
                    expected_data_hash.map(|expected| match expected {
                        crate::types::DataHash::Crc32(_) => {
                            crate::types::DataHash::Crc32(outputs.crc32.unwrap_or(0))
                        }
                        crate::types::DataHash::Rar14(_) => {
                            crate::types::DataHash::Rar14(outputs.rar14.unwrap_or(0))
                        }
                    }),
                    expected_blake.map(|_| outputs.blake2sp.unwrap_or([0; 32])),
                )
            };

            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_data_hash(
                &fh.name,
                expected_data_hash,
                actual_data_hash,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            writer.flush().map_err(RarError::from)?;
            return Ok(written);
        }

        if archive_format == ArchiveFormat::Rar5
            && fh.compression.method != CompressionMethod::Store
            && !is_solid
        {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };

            let segments = self.members[index].segments.clone();
            let decoder =
                Self::prepare_rar5_member_decoder(&mut self.solid_decoder, &fh, &self.limits)?;
            let base_reader =
                ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                    .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));

            // BLAKE2sp runs off-thread for large members (see hash_pipeline).
            // CRC32 stays inline on purpose: hardware CRC keeps up with the
            // decoder without paying for the channel hop.
            let blake_stream = expected_blake
                .is_some()
                .then(|| SharedHashStream::for_decoded(false, true, unpacked_size));

            let (actual_crc, written) = {
                let mut blake_writer = HashTrackingWriter {
                    inner: &mut writer,
                    hash: blake_stream.clone(),
                };
                let mut hash_writer =
                    HashingWriter::new(&mut blake_writer, expected_crc.is_some(), false);
                let written = if let Some(crypto) = rar5_crypto.as_ref() {
                    let reader = crate::crypto::DecryptingReader::new_rar5(
                        base_reader,
                        &crypto.key,
                        &crypto.iv,
                    );
                    decoder.decompress_reader_to_writer(reader, unpacked_size, &mut hash_writer)?
                } else {
                    decoder.decompress_reader_to_writer(
                        base_reader,
                        unpacked_size,
                        &mut hash_writer,
                    )?
                };
                hash_writer.flush().map_err(RarError::from)?;
                (expected_crc.map(|_| hash_writer.finalize_crc()), written)
            };
            self.enforce_unknown_lz_output_limit(&fh, written)?;
            let (_, actual_blake) = finalize_shared_hash(blake_stream)?;

            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            return Ok(written);
        }

        if archive_format.is_rar4_family()
            && fh.compression.method != CompressionMethod::Store
            && !is_solid
        {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_data_hash = Self::expected_rar14_hash(&fh, options.verify);
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };

            let segments = self.members[index].segments.clone();
            let base_reader =
                ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                    .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key));

            let tracked_data_hash =
                expected_data_hash.or(expected_crc.map(crate::types::DataHash::Crc32));
            // The checksum stays on the decoding thread at every size, as the
            // CRC32 of a RAR5 member does. RAR4 has no BLAKE2sp.
            let stream_hash = SharedHashStream::inline(
                matches!(tracked_data_hash, Some(crate::types::DataHash::Crc32(_))),
                matches!(tracked_data_hash, Some(crate::types::DataHash::Rar14(_))),
                expected_blake.is_some(),
            );
            let (written, actual_crc, actual_data_hash, actual_blake) = {
                let mut hash_writer = HashTrackingWriter {
                    inner: &mut writer,
                    hash: Some(stream_hash.clone()),
                };
                let written = if let Some(ref pwd) = member_password {
                    let reader = Self::wrap_rar4_encrypted_reader(
                        &self.kdf_cache,
                        base_reader,
                        &fh,
                        pwd,
                        rar4_salt,
                    )?;
                    Self::solid_decode_reader_to_writer(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        reader,
                        unpacked_size,
                        &fh,
                        &mut hash_writer,
                    )?
                } else {
                    Self::solid_decode_reader_to_writer(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        base_reader,
                        unpacked_size,
                        &fh,
                        &mut hash_writer,
                    )?
                };
                self.enforce_unknown_lz_output_limit(&fh, written)?;
                hash_writer.flush().map_err(RarError::from)?;
                let outputs = stream_hash.finalize().map_err(RarError::from)?;
                let actual_crc = expected_crc.map(|_| outputs.crc32.unwrap_or(0));
                let actual_data_hash = expected_data_hash.map(|expected| match expected {
                    crate::types::DataHash::Crc32(_) => {
                        crate::types::DataHash::Crc32(outputs.crc32.unwrap_or(0))
                    }
                    crate::types::DataHash::Rar14(_) => {
                        crate::types::DataHash::Rar14(outputs.rar14.unwrap_or(0))
                    }
                });
                let actual_blake = expected_blake.map(|_| outputs.blake2sp.unwrap_or([0; 32]));
                (written, actual_crc, actual_data_hash, actual_blake)
            };
            writer.flush().map_err(RarError::from)?;

            Self::verify_member_crc32(&fh.name, expected_crc, actual_crc, false, None)?;
            Self::verify_member_data_hash(
                &fh.name,
                expected_data_hash,
                actual_data_hash,
                false,
                None,
            )?;
            Self::verify_member_blake2(&fh.name, expected_blake, actual_blake, false, None)?;

            return Ok(written);
        }

        if is_solid {
            let written = self.extract_member_solid_to_writer_local(index, options, &mut writer)?;

            return Ok(written);
        }

        Err(RarError::CorruptArchive {
            detail: format!(
                "unsupported file extraction path for member {} (method {:?}, solid={is_solid}, format={archive_format:?})",
                fh.name, fh.compression.method,
            ),
        })
    }

    /// Extract a solid member into per-volume chunk writers while preserving
    /// the archive's solid decoder state across sequential members.
    pub(crate) fn extract_member_solid_chunked_core<F, W>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let entry = self
            .members
            .get(index)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;

        let member_password = if entry.is_encrypted {
            let pwd = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: entry.file_header.name.clone(),
                })?;
            Some(pwd.to_string())
        } else {
            None
        };

        let fh = entry.file_header.clone();
        let file_enc = entry.file_encryption.clone();
        let hash = entry.hash.clone();
        let rar4_salt = entry.rar4_salt;
        let archive_format = self.format;
        self.enforce_archive_member_limits(&fh)?;
        let unpacked_size = self.target_unpacked_size(&fh);
        let store_limit = self.store_copy_limit(&fh);
        let rar5_crypto = if archive_format == ArchiveFormat::Rar5 {
            member_password
                .as_deref()
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_enc.as_ref()))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_enc.as_ref().is_some_and(|enc| enc.use_hash_mac);

        if !self.is_solid {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "member {} is not in a solid archive; use non-solid chunked extraction",
                    fh.name
                ),
            });
        }

        let segments = self.members[index].segments.clone();

        if fh.compression.method != CompressionMethod::Store {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };
            let shared_hash = (expected_crc.is_some() || expected_blake.is_some()).then(|| {
                SharedHashStream::for_decoded(
                    expected_crc.is_some(),
                    expected_blake.is_some(),
                    unpacked_size,
                )
            });
            self.advance_solid_cursor_to(index, &fh, options.password.as_deref())?;

            let volume_tracker = Arc::new(AtomicUsize::new(
                segments.first().map_or(0, |segment| segment.volume_index),
            ));
            let shared_transitions = Arc::new(std::sync::Mutex::new(Vec::new()));
            let base_reader =
                ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                    .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
                    .with_volume_tracker(Arc::clone(&volume_tracker));
            let tracking_reader = VolumeTrackingReader::new(base_reader, volume_tracker)
                .with_shared_transitions(Arc::clone(&shared_transitions));

            let chunks = if let Some(ref pwd) = member_password {
                if archive_format.is_rar4_family() {
                    let reader = Self::wrap_rar4_encrypted_reader(
                        &self.kdf_cache,
                        tracking_reader,
                        &fh,
                        pwd,
                        rar4_salt,
                    )?;
                    let chunks = Self::solid_decode_reader_to_writer_chunked(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        reader,
                        &fh,
                        unpacked_size,
                        segments.first().map_or(0, |segment| segment.volume_index),
                        shared_transitions,
                        writer_factory,
                        shared_hash.clone(),
                    )?;
                    self.enforce_unknown_lz_chunk_limit(&fh, &chunks)?;
                    chunks
                } else {
                    let crypto = rar5_crypto
                        .as_ref()
                        .ok_or_else(|| RarError::CorruptArchive {
                            detail: format!("member {} is missing RAR5 crypto material", fh.name),
                        })?;
                    let reader = crate::crypto::DecryptingReader::new_rar5(
                        tracking_reader,
                        &crypto.key,
                        &crypto.iv,
                    );
                    let chunks = Self::solid_decode_reader_to_writer_chunked(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        reader,
                        &fh,
                        unpacked_size,
                        segments.first().map_or(0, |segment| segment.volume_index),
                        shared_transitions,
                        writer_factory,
                        shared_hash.clone(),
                    )?;
                    self.enforce_unknown_lz_chunk_limit(&fh, &chunks)?;
                    chunks
                }
            } else {
                let chunks = Self::solid_decode_reader_to_writer_chunked(
                    &mut self.solid_decoder_rar4,
                    &mut self.solid_decoder,
                    &self.limits,
                    tracking_reader,
                    &fh,
                    unpacked_size,
                    segments.first().map_or(0, |segment| segment.volume_index),
                    shared_transitions,
                    writer_factory,
                    shared_hash.clone(),
                )?;
                self.enforce_unknown_lz_chunk_limit(&fh, &chunks)?;
                chunks
            };

            let (actual_crc, actual_blake) = finalize_shared_hash(shared_hash)?;
            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            self.solid_next_index = index + 1;
            return Ok(chunks);
        }

        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash.as_ref() {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };

        let volume_tracker = Arc::new(AtomicUsize::new(
            segments.first().map_or(0, |segment| segment.volume_index),
        ));
        let shared_hash = if Self::segments_share_member_crc(
            &fh,
            hash.as_ref(),
            options.verify,
            member_password.is_some(),
            &segments,
        ) {
            Some(SharedHashStream::for_stored_segments(unpacked_size, false))
        } else {
            (expected_crc.is_some() || expected_blake.is_some()).then(|| {
                SharedHashStream::for_stored(
                    expected_crc.is_some(),
                    expected_blake.is_some(),
                    unpacked_size,
                )
            })
        };
        let base_reader =
            ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &segments, &fh.name)
                .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
                .with_volume_tracker(Arc::clone(&volume_tracker))
                .with_segment_crcs(shared_hash.as_ref().and_then(|hash| hash.segment_crcs()));

        let mut writer_factory = writer_factory;

        let chunks = if let Some(ref pwd) = member_password {
            if archive_format.is_rar4_family() {
                let reader = Self::wrap_rar4_encrypted_reader(
                    &self.kdf_cache,
                    base_reader,
                    &fh,
                    pwd,
                    rar4_salt,
                )?;
                Self::copy_reader_to_writer_chunked(
                    reader,
                    Arc::clone(&volume_tracker),
                    segments.first().map_or(0, |segment| segment.volume_index),
                    |volume_index| {
                        let writer = writer_factory(volume_index)?;
                        Ok(Box::new(HashTrackingWriter {
                            inner: writer,
                            hash: shared_hash.clone(),
                        }))
                    },
                    store_limit,
                    &fh.name,
                )?
            } else {
                let crypto = rar5_crypto
                    .as_ref()
                    .ok_or_else(|| RarError::CorruptArchive {
                        detail: format!("member {} is missing RAR5 crypto material", fh.name),
                    })?;
                let reader =
                    crate::crypto::DecryptingReader::new_rar5(base_reader, &crypto.key, &crypto.iv);
                Self::copy_reader_to_writer_chunked(
                    reader,
                    Arc::clone(&volume_tracker),
                    segments.first().map_or(0, |segment| segment.volume_index),
                    |volume_index| {
                        let writer = writer_factory(volume_index)?;
                        Ok(Box::new(HashTrackingWriter {
                            inner: writer,
                            hash: shared_hash.clone(),
                        }))
                    },
                    store_limit,
                    &fh.name,
                )?
            }
        } else {
            Self::copy_reader_to_writer_chunked(
                base_reader,
                Arc::clone(&volume_tracker),
                segments.first().map_or(0, |segment| segment.volume_index),
                |volume_index| {
                    let writer = writer_factory(volume_index)?;
                    Ok(Box::new(HashTrackingWriter {
                        inner: writer,
                        hash: shared_hash.clone(),
                    }))
                },
                store_limit,
                &fh.name,
            )?
        };

        let (actual_crc, actual_blake) = finalize_shared_hash(shared_hash)?;
        Self::verify_member_crc32(
            &fh.name,
            expected_crc,
            actual_crc,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            expected_blake,
            actual_blake,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(chunks)
    }

    pub(super) fn extract_member_solid_to_writer_local<W: Write + ?Sized>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        writer: &mut W,
    ) -> RarResult<u64> {
        let entry = self
            .members
            .get(index)
            .cloned()
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;
        let fh = entry.file_header.clone();
        self.reject_link_member_without_file_target(&entry, &fh)?;

        let member_password = if entry.is_encrypted {
            let password = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: fh.name.clone(),
                })?;
            Some(password.to_owned())
        } else {
            None
        };
        let archive_format = self.format;
        let hash = entry.hash.clone();
        let file_encryption = entry.file_encryption.clone();
        let rar4_salt = entry.rar4_salt;

        if !self.is_solid {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "member {} is not in a solid archive; use non-solid chunked extraction",
                    fh.name
                ),
            });
        }

        self.enforce_archive_member_limits(&fh)?;
        let unpacked_size = self.target_unpacked_size(&fh);
        let store_limit = self.store_copy_limit(&fh);
        let rar5_crypto = if archive_format == ArchiveFormat::Rar5 {
            member_password
                .as_deref()
                .map(|password| {
                    self.prepare_rar5_encrypted_member(&fh.name, password, file_encryption.as_ref())
                })
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_encryption.is_some_and(|encryption| encryption.use_hash_mac);

        self.advance_solid_cursor_to(index, &fh, options.password.as_deref())?;
        if fh.is_directory {
            writer.flush().map_err(RarError::from)?;
            self.solid_next_index = index + 1;
            return Ok(0);
        }

        let segments_hash = (fh.compression.method == CompressionMethod::Store
            && Self::segments_share_member_crc(
                &fh,
                hash.as_ref(),
                options.verify,
                member_password.is_some(),
                &entry.segments,
            ))
        .then(|| SharedHashStream::for_stored_segments(unpacked_size, true));
        let base_reader =
            ArchiveSegmentReader::new(&mut self.volumes, &self.limits, &entry.segments, &fh.name)
                .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
                .with_segment_crcs(segments_hash.as_ref().and_then(|hash| hash.segment_crcs()));
        let reader: Box<dyn std::io::Read + Send + '_> =
            if let Some(password) = member_password.as_deref() {
                if archive_format.is_rar4_family() {
                    Box::new(Self::wrap_rar4_encrypted_reader(
                        &self.kdf_cache,
                        base_reader,
                        &fh,
                        password,
                        rar4_salt,
                    )?)
                } else {
                    let crypto = rar5_crypto
                        .as_ref()
                        .ok_or_else(|| RarError::CorruptArchive {
                            detail: format!("member {} is missing RAR5 crypto material", fh.name),
                        })?;
                    Box::new(crate::crypto::DecryptingReader::new_rar5(
                        base_reader,
                        &crypto.key,
                        &crypto.iv,
                    ))
                }
            } else {
                Box::new(base_reader)
            };

        if fh.compression.method == CompressionMethod::Store {
            let expected_crc = if options.verify { fh.data_crc32 } else { None };
            let expected_data_hash = Self::expected_rar14_hash(&fh, options.verify);
            let expected_blake = if options.verify {
                match hash.as_ref() {
                    Some(FileHash::Blake2sp(expected)) => Some(*expected),
                    _ => None,
                }
            } else {
                None
            };
            let tracked_data_hash =
                expected_data_hash.or(expected_crc.map(crate::types::DataHash::Crc32));
            let stream_hash = segments_hash.unwrap_or_else(|| {
                SharedHashStream::for_stored_copy(
                    matches!(tracked_data_hash, Some(crate::types::DataHash::Crc32(_))),
                    matches!(tracked_data_hash, Some(crate::types::DataHash::Rar14(_))),
                    expected_blake.is_some(),
                    unpacked_size,
                )
            });
            let (written, actual_crc, actual_data_hash, actual_blake) = {
                let written =
                    Self::copy_reader_hashed(reader, writer, &stream_hash, store_limit, &fh.name)?;
                writer.flush().map_err(RarError::from)?;
                let outputs = stream_hash.finalize().map_err(RarError::from)?;
                let actual_crc = expected_crc.map(|_| outputs.crc32.unwrap_or(0));
                let actual_data_hash = expected_data_hash.map(|expected| match expected {
                    crate::types::DataHash::Crc32(_) => {
                        crate::types::DataHash::Crc32(outputs.crc32.unwrap_or(0))
                    }
                    crate::types::DataHash::Rar14(_) => {
                        crate::types::DataHash::Rar14(outputs.rar14.unwrap_or(0))
                    }
                });
                let actual_blake = expected_blake.map(|_| outputs.blake2sp.unwrap_or([0; 32]));
                (written, actual_crc, actual_data_hash, actual_blake)
            };

            Self::verify_member_crc32(
                &fh.name,
                expected_crc,
                actual_crc,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_data_hash(
                &fh.name,
                expected_data_hash,
                actual_data_hash,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;
            Self::verify_member_blake2(
                &fh.name,
                expected_blake,
                actual_blake,
                use_hash_mac,
                rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
            )?;

            self.solid_next_index = index + 1;
            return Ok(written);
        }

        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash.as_ref() {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let (written, actual_crc, actual_blake) = {
            // BLAKE2sp runs off-thread for large members (see hash_pipeline).
            let blake_stream = expected_blake
                .is_some()
                .then(|| SharedHashStream::blake_for_decoded(unpacked_size));
            let mut blake_writer = HashTrackingWriter {
                inner: writer,
                hash: blake_stream.clone(),
            };
            let mut hash_writer =
                HashingWriter::new(&mut blake_writer, expected_crc.is_some(), false);
            let written = Self::solid_decode_reader_to_writer(
                &mut self.solid_decoder_rar4,
                &mut self.solid_decoder,
                &self.limits,
                reader,
                unpacked_size,
                &fh,
                &mut hash_writer,
            )?;
            self.enforce_unknown_lz_output_limit(&fh, written)?;
            hash_writer.flush().map_err(RarError::from)?;
            let actual_crc = expected_crc.map(|_| hash_writer.finalize_crc());
            let (_, actual_blake) = finalize_shared_hash(blake_stream)?;
            (written, actual_crc, actual_blake)
        };

        Self::verify_member_crc32(
            &fh.name,
            expected_crc,
            actual_crc,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            expected_blake,
            actual_blake,
            use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        self.solid_next_index = index + 1;
        Ok(written)
    }

    /// Prepare the archive-wide RAR5 decoder for the next **non-solid** member.
    ///
    /// RAR runs one `Unpack` object per command and re-inits it per file, so a
    /// non-solid member reuses the existing window and input staging instead of
    /// allocating a fresh decoder. This is the same slot the solid path uses:
    /// whatever state a member leaves behind stays available to a following
    /// solid member, exactly as it would in the oracle.
    fn prepare_rar5_member_decoder<'a>(
        solid_decoder: &'a mut Option<LzDecoder>,
        fh: &FileHeader,
        limits: &Limits,
    ) -> RarResult<&'a mut LzDecoder> {
        let dict_size = crate::decompress::lz::checked_lz_dict_size(
            &fh.compression,
            limits.dict_size_ceiling(),
        )?;
        let version = fh.compression.version;
        match solid_decoder {
            // A non-solid member starts from an empty history, so a dictionary
            // change in either direction is fine here.
            Some(decoder) => decoder.prepare_reuse(dict_size, version)?,
            None => {
                *solid_decoder = Some(LzDecoder::try_new_in(
                    dict_size,
                    version,
                    &limits.window_source(),
                )?)
            }
        }
        Ok(solid_decoder.as_mut().expect("RAR5 decoder prepared above"))
    }

    fn solid_decode_reader_to_sink<R: Read>(
        solid_decoder_rar4: &mut Option<Rar4Decoder>,
        solid_decoder: &mut Option<LzDecoder>,
        limits: &Limits,
        compressed: R,
        unpacked_size: u64,
        fh: &FileHeader,
    ) -> RarResult<u64> {
        let mut sink = std::io::sink();
        Self::solid_decode_reader_to_writer(
            solid_decoder_rar4,
            solid_decoder,
            limits,
            compressed,
            unpacked_size,
            fh,
            &mut sink,
        )
    }

    fn solid_decode_reader_to_writer_link_limited<R: Read, W: Write>(
        solid_decoder_rar4: &mut Option<Rar4Decoder>,
        solid_decoder: &mut Option<LzDecoder>,
        limits: &Limits,
        compressed: R,
        unpacked_size: u64,
        fh: &FileHeader,
        output: (&mut W, Option<u64>),
    ) -> RarResult<u64> {
        match output.1 {
            Some(ceiling) => {
                let mut bounded = crate::extract::BoundedWriter::new(output.0, ceiling, &fh.name);
                Self::solid_decode_reader_to_writer(
                    solid_decoder_rar4,
                    solid_decoder,
                    limits,
                    compressed,
                    unpacked_size,
                    fh,
                    &mut bounded,
                )
            }
            None => Self::solid_decode_reader_to_writer(
                solid_decoder_rar4,
                solid_decoder,
                limits,
                compressed,
                unpacked_size,
                fh,
                output.0,
            ),
        }
    }

    fn solid_decode_reader_to_writer<R: Read, W: Write>(
        solid_decoder_rar4: &mut Option<Rar4Decoder>,
        solid_decoder: &mut Option<LzDecoder>,
        limits: &Limits,
        compressed: R,
        unpacked_size: u64,
        fh: &FileHeader,
        writer: &mut W,
    ) -> RarResult<u64> {
        let dict_size = Self::effective_member_dict_size(fh);
        let max_dict_size = limits.dict_size_ceiling();
        if dict_size > max_dict_size {
            return Err(RarError::DictionaryTooLarge {
                size: dict_size,
                max: max_dict_size,
            });
        }

        // The ceiling is at most `isize::MAX`, so the size fits a `usize`.
        let dict_size = dict_size as usize;
        if fh.compression.format.is_rar4_family() {
            // Per-file dispatch: `fh.compression.solid` is already the
            // effective RAR4 value, so a non-solid member gets the full
            // `UnpInitData*(false)` reset even mid-solid-archive.
            let decoder = Rar4Decoder::prepare_slot(
                solid_decoder_rar4,
                fh.compression.solid,
                dict_size,
                fh.compression.version,
                fh.compression.method.code(),
                limits.max_ppmd_arena_size,
                &limits.window_source(),
            )?;
            decoder.decompress_reader_to_writer(compressed, unpacked_size, writer)
        } else {
            let decoder = if let Some(decoder) = solid_decoder {
                decoder.ensure_solid_member_compat(dict_size, fh.compression.version)?;
                decoder.prepare_solid_continuation();
                decoder
            } else {
                solid_decoder.insert(LzDecoder::try_new_in(
                    dict_size,
                    fh.compression.version,
                    &limits.window_source(),
                )?)
            };
            decoder.decompress_reader_to_writer(compressed, unpacked_size, writer)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn solid_decode_reader_to_writer_chunked<R: Read, F, W>(
        solid_decoder_rar4: &mut Option<Rar4Decoder>,
        solid_decoder: &mut Option<LzDecoder>,
        limits: &Limits,
        compressed: R,
        fh: &FileHeader,
        unpacked_size: u64,
        first_volume_index: usize,
        shared_transitions: Arc<std::sync::Mutex<Vec<crate::decompress::VolumeTransition>>>,
        writer_factory: F,
        shared_hash: Option<Arc<SharedHashStream>>,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let dict_size = Self::effective_member_dict_size(fh);
        let max_dict_size = limits.dict_size_ceiling();
        if dict_size > max_dict_size {
            return Err(RarError::DictionaryTooLarge {
                size: dict_size,
                max: max_dict_size,
            });
        }

        // The ceiling is at most `isize::MAX`, so the size fits a `usize`.
        let dict_size = dict_size as usize;
        let mut writer_factory = writer_factory;

        let chunks = if fh.compression.format.is_rar4_family() {
            // Per-file dispatch; see `solid_decode_reader_to_writer`.
            let decoder = Rar4Decoder::prepare_slot(
                solid_decoder_rar4,
                fh.compression.solid,
                dict_size,
                fh.compression.version,
                fh.compression.method.code(),
                limits.max_ppmd_arena_size,
                &limits.window_source(),
            )?;
            let hash_clone = shared_hash.clone();
            decoder.decompress_reader_to_writer_chunked(
                compressed,
                unpacked_size,
                first_volume_index,
                Arc::clone(&shared_transitions),
                |volume_index| {
                    let writer = writer_factory(volume_index)?;
                    // `hash` is `None` when nothing is being verified, and the
                    // wrapper is then a straight forward to `writer`.
                    Ok(HashTrackingWriter {
                        inner: writer,
                        hash: hash_clone.clone(),
                    })
                },
            )?
        } else {
            let decoder = if let Some(decoder) = solid_decoder {
                decoder.ensure_solid_member_compat(dict_size, fh.compression.version)?;
                decoder.prepare_solid_continuation();
                decoder
            } else {
                solid_decoder.insert(LzDecoder::try_new_in(
                    dict_size,
                    fh.compression.version,
                    &limits.window_source(),
                )?)
            };
            let hash_clone = shared_hash.clone();
            decoder.decompress_reader_to_writer_chunked(
                compressed,
                unpacked_size,
                first_volume_index,
                Arc::clone(&shared_transitions),
                |volume_index| {
                    let writer = writer_factory(volume_index)?;
                    // `hash` is `None` when nothing is being verified, and the
                    // wrapper is then a straight forward to `writer`.
                    Ok(HashTrackingWriter {
                        inner: writer,
                        hash: hash_clone.clone(),
                    })
                },
            )?
        };

        Ok(chunks)
    }

    /// Extract a member by streaming segments through a [`VolumeProvider`].
    ///
    /// Unlike `extract_member_to_file`, this does not require all volumes to be
    /// present upfront. It reads segments sequentially, requesting each volume
    /// from the provider as needed — which may block until the volume finishes
    /// downloading.
    ///
    /// Volumes are addressed in the **volume set's own numbering**, the same
    /// one [`RarArchive::member_segments`] reports and
    /// [`RarArchive::add_volume`] accepts: a member whose first segment lives
    /// in volume 5 calls `provider.get_volume(5)`. The provider is the set's,
    /// not the member's — do not re-key it to the member's first volume.
    ///
    /// Currently supports:
    /// - **Store** (uncompressed): streams directly, minimal memory.
    /// - **LZ** (compressed, non-solid): reads compressed data through a
    ///   chained segment reader, then streams decompressed output.
    /// - **Encrypted** (Store or LZ): wraps the reader in a decrypting reader
    ///   for on-the-fly AES-CBC decryption.
    ///
    /// Falls back to the buffered path for solid archives.
    pub(crate) fn extract_member_streaming_core<W: Write>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        writer: &mut W,
    ) -> RarResult<u64> {
        let continuations = Rc::new(RefCell::new(ContinuationMetadata::default()));
        let result =
            self.extract_member_streaming_via(index, options, provider, writer, &continuations);
        self.learn_continuations(index, continuations.take().parts);
        result
    }

    fn extract_member_streaming_via<W: Write>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        writer: &mut W,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<u64> {
        let entry = self
            .members
            .get(index)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;

        let fh = entry.file_header.clone();
        let is_encrypted = entry.is_encrypted;
        let is_solid = self.member_is_solid(&fh);
        let hash = entry.hash.clone();
        let file_encryption = entry.file_encryption.clone();
        let rar4_salt = entry.rar4_salt;
        self.reject_link_member_without_file_target(entry, &fh)?;
        self.enforce_archive_member_limits(&fh)?;
        let unpacked_size = self.target_unpacked_size(&fh);

        let member_password = if is_encrypted {
            let pwd = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: fh.name.clone(),
                })?;
            Some(pwd.to_string())
        } else {
            None
        };

        if is_solid {
            return self.extract_member_streaming_solid(
                index,
                &fh,
                hash.as_ref(),
                options,
                provider,
                writer,
                member_password.as_deref(),
                file_encryption.as_ref(),
                rar4_salt,
                entry.file_header.split_after,
                continuations,
            );
        }

        // For LZ, prefer a reader-backed path when the decoder supports it.
        // ChainedSegmentReader with continuation discovers volumes on demand.
        if fh.compression.method != CompressionMethod::Store {
            let entry = &self.members[index];
            let split_after = entry.file_header.split_after;
            let (sorted_segs, _) = Self::sorted_member_segments(&entry.segments);

            debug!(
                member = %fh.name,
                method = ?fh.compression.method,
                segments = sorted_segs.len(),
                split_after,
                unpacked_size,
                "streaming LZ extraction starting"
            );

            return self.extract_member_streaming_lz(
                &fh,
                hash.as_ref(),
                options,
                provider,
                &sorted_segs,
                unpacked_size,
                writer,
                member_password.as_deref(),
                file_encryption.as_ref(),
                rar4_salt,
                split_after,
                continuations,
            );
        }

        // Store mode: stream through ChainedSegmentReader with on-demand volume discovery.
        // One continuous reader → one DecryptingReader → maintains AES-CBC state across volumes.
        let entry = &self.members[index];
        let split_after = entry.file_header.split_after;
        let (sorted_segs, _) = Self::sorted_member_segments(&entry.segments);

        debug!(
            member = %fh.name,
            encrypted = is_encrypted,
            segments = sorted_segs.len(),
            split_after,
            unpacked_size,
            "streaming Store extraction starting"
        );

        self.extract_member_streaming_store(
            &fh,
            hash.as_ref(),
            options,
            provider,
            &sorted_segs,
            unpacked_size,
            writer,
            member_password.as_deref(),
            file_encryption.as_ref(),
            rar4_salt,
            split_after,
            continuations,
        )
    }

    /// Streaming extraction for Store (uncompressed) members.
    ///
    /// Uses `ChainedSegmentReader` with on-demand volume discovery. A single
    /// `DecryptingReader` wraps the entire stream, maintaining continuous
    /// AES-CBC state across volume boundaries.
    #[allow(clippy::too_many_arguments)]
    fn extract_member_streaming_solid<W: Write>(
        &mut self,
        index: usize,
        fh: &FileHeader,
        hash: Option<&FileHash>,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        writer: &mut W,
        password: Option<&str>,
        file_encryption: Option<&FileEncryptionInfo>,
        rar4_salt: Option<[u8; 8]>,
        split_after: bool,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<u64> {
        let rar5_crypto = if self.format == ArchiveFormat::Rar5 {
            password
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_encryption))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_encryption.is_some_and(|enc| enc.use_hash_mac);
        let (segments, _) = Self::sorted_member_segments(&self.members[index].segments);

        if fh.compression.method == CompressionMethod::Store {
            return self.extract_member_streaming_store(
                fh,
                hash,
                options,
                provider,
                &segments,
                self.target_unpacked_size(fh),
                writer,
                password,
                file_encryption,
                rar4_salt,
                split_after,
                continuations,
            );
        }

        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let hash_plan =
            streaming_hash_plan(expected_crc, expected_blake, options.verify, split_after);

        self.advance_solid_cursor_to_streaming(index, fh, provider, options.password.as_deref())?;
        let chained = ChainedSegmentReader::new(&segments, provider)
            .with_member_name(&fh.name)
            .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
            .with_max_data_segment(self.limits.max_data_segment)
            .with_continuation(
                split_after,
                self.format,
                password
                    .map(str::to_owned)
                    .or_else(|| self.password.clone()),
            )
            .with_kdf_cache(Arc::clone(&self.kdf_cache))
            .with_metadata_sink(Rc::clone(continuations));
        let unpacked_size = self.target_unpacked_size(fh);

        // Hashing runs off-thread for large members (see hash_pipeline).
        let stream_hash = hash_plan.any().then(|| {
            SharedHashStream::for_decoded(hash_plan.crc32, hash_plan.blake2sp, unpacked_size)
        });
        let (written, actual_crc, actual_blake) = {
            let mut hash_writer = HashTrackingWriter {
                inner: writer,
                hash: stream_hash.clone(),
            };

            let written = if let Some(pwd) = password {
                if self.format.is_rar4_family() {
                    let reader = Self::wrap_rar4_encrypted_reader(
                        &self.kdf_cache,
                        chained,
                        fh,
                        pwd,
                        rar4_salt,
                    )?;
                    Self::solid_decode_reader_to_writer(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        reader,
                        unpacked_size,
                        fh,
                        &mut hash_writer,
                    )?
                } else {
                    let crypto = rar5_crypto
                        .as_ref()
                        .ok_or_else(|| RarError::CorruptArchive {
                            detail: format!("member {} is missing RAR5 crypto material", fh.name),
                        })?;
                    let reader =
                        crate::crypto::DecryptingReader::new_rar5(chained, &crypto.key, &crypto.iv);
                    Self::solid_decode_reader_to_writer(
                        &mut self.solid_decoder_rar4,
                        &mut self.solid_decoder,
                        &self.limits,
                        reader,
                        unpacked_size,
                        fh,
                        &mut hash_writer,
                    )?
                }
            } else {
                Self::solid_decode_reader_to_writer(
                    &mut self.solid_decoder_rar4,
                    &mut self.solid_decoder,
                    &self.limits,
                    chained,
                    unpacked_size,
                    fh,
                    &mut hash_writer,
                )?
            };
            self.enforce_unknown_lz_output_limit(fh, written)?;

            let (actual_crc, actual_blake) = finalize_shared_hash(stream_hash)?;
            (written, actual_crc, actual_blake)
        };

        let final_meta = continuations.borrow();
        let effective_crc = final_meta.data_crc32().or(fh.data_crc32);
        let effective_blake = continuation_blake2_expectation(
            &fh.name,
            expected_crc,
            expected_blake,
            final_meta.blake2_hash(),
            hash_plan,
            options.verify,
        )?;
        let final_use_hash_mac = use_hash_mac || final_meta.use_hash_mac();
        drop(final_meta);

        Self::verify_member_crc32(
            &fh.name,
            effective_crc,
            actual_crc,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            effective_blake,
            actual_blake,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        self.solid_next_index = index + 1;
        Ok(written)
    }

    /// The hash stream of a stored member read from a [`VolumeProvider`]. The
    /// reader must take its [`SharedHashStream::segment_crcs`].
    fn streaming_store_hash(
        fh: &FileHeader,
        plan: StreamingHashPlan,
        encrypted: bool,
        spans_volumes: bool,
        unpacked_size: u64,
    ) -> Arc<SharedHashStream> {
        // As in `segments_share_member_crc`, of the segments known so far.
        if spans_volumes && !encrypted && plan.crc32 && !plan.blake2sp && fh.unpacked_size.is_some()
        {
            SharedHashStream::for_stored_segments(unpacked_size, false)
        } else {
            SharedHashStream::for_stored(plan.crc32, plan.blake2sp, unpacked_size)
        }
    }

    /// Copy a stored member whose volumes come from a [`VolumeProvider`], on
    /// the calling thread. Returns the bytes written, which the member's end
    /// or `limit` bounds.
    ///
    /// Everything a read returned is written before the next read, which may
    /// wait for a volume or fail. A read that ended early, at the end of a
    /// volume or of what has arrived of one, is made up for by the next: that
    /// one asks only for what completes the span, so that the writes keep
    /// ending on whole spans of the output. A writer that gathers its input
    /// into spans of that size then never holds most of two. The buffer itself
    /// is not topped up, for the reason given at [`Self::read_store_chunks`].
    ///
    /// With `whole_reads` every read asks for a whole span. That is for hashes
    /// a large member has a thread for: the thread holds a number of spans,
    /// whatever their length, and a cut one would be one more buffer.
    fn copy_provided_store<R: Read, W: Write + ?Sized>(
        reader: &mut R,
        writer: &mut W,
        stream_hash: &SharedHashStream,
        limit: StoreCopyLimit,
        whole_reads: bool,
        member_name: &str,
    ) -> RarResult<u64> {
        const SPAN: u64 = STORE_HASHED_CHUNK_BYTES as u64;
        let mut written = 0u64;
        loop {
            let past_span = if whole_reads { 0 } else { written % SPAN };
            let to_read = limit.next_read_len(written, (SPAN - past_span) as usize);
            if to_read == 0 {
                Self::enforce_store_ceiling_not_exceeded(reader, limit, member_name)?;
                break;
            }
            let mut chunk = stream_hash.take_buffer_len(to_read);
            let read = reader.read(&mut chunk).map_err(RarError::from)?;
            if read == 0 {
                break;
            }
            chunk.truncate(read);
            writer.write_all(&chunk).map_err(RarError::from)?;
            written += read as u64;
            stream_hash.submit(chunk).map_err(RarError::from)?;
        }
        Ok(written)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_member_streaming_store<W: Write>(
        &self,
        fh: &FileHeader,
        hash: Option<&FileHash>,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        segments: &[DataSegment],
        unpacked_size: u64,
        writer: &mut W,
        password: Option<&str>,
        file_encryption: Option<&FileEncryptionInfo>,
        rar4_salt: Option<[u8; 8]>,
        split_after: bool,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<u64> {
        let rar5_crypto = if self.format == ArchiveFormat::Rar5 {
            password
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_encryption))
                .transpose()?
        } else {
            None
        };
        let chained = ChainedSegmentReader::new(segments, provider)
            .with_member_name(&fh.name)
            .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
            .with_max_data_segment(self.limits.max_data_segment)
            .with_continuation(
                split_after,
                self.format,
                password
                    .map(str::to_owned)
                    .or_else(|| self.password.clone()),
            )
            .with_kdf_cache(Arc::clone(&self.kdf_cache))
            .with_metadata_sink(Rc::clone(continuations));
        let use_hash_mac = file_encryption.is_some_and(|enc| enc.use_hash_mac);
        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let hash_plan =
            streaming_hash_plan(expected_crc, expected_blake, options.verify, split_after);

        // Wrap in DecryptingReader if encrypted, otherwise read directly.
        // See hash_pipeline for the thread that hashes.
        let stream_hash = Self::streaming_store_hash(
            fh,
            hash_plan,
            password.is_some(),
            split_after || segments.len() > 1,
            unpacked_size,
        );
        let chained = chained.with_segment_crcs(stream_hash.segment_crcs());

        // For declared Store members, use the unpacked size to avoid copying
        // encrypted padding. Unknown-size members are capped by archive limits.
        let store_limit = self.store_copy_limit(fh);

        let mut reader: Box<dyn Read + '_> = if let Some(pwd) = password {
            if self.format.is_rar4_family() {
                Box::new(Self::wrap_rar4_encrypted_reader(
                    &self.kdf_cache,
                    chained,
                    fh,
                    pwd,
                    rar4_salt,
                )?)
            } else {
                let crypto = rar5_crypto
                    .as_ref()
                    .ok_or_else(|| RarError::CorruptArchive {
                        detail: format!("member {} is missing RAR5 crypto material", fh.name),
                    })?;
                Box::new(crate::crypto::DecryptingReader::new_rar5(
                    chained,
                    &crypto.key,
                    &crypto.iv,
                ))
            }
        } else {
            Box::new(chained)
        };

        // From what is hashed alone, so that a copy that fails has written the
        // same bytes whether or not a thread was started.
        let whole_reads = stream_hash.segment_crcs().is_none()
            && crate::hash_pipeline::worth_a_pipeline(hash_plan.crc32, hash_plan.blake2sp);
        let written = Self::copy_provided_store(
            &mut reader,
            writer,
            &stream_hash,
            store_limit,
            whole_reads,
            &fh.name,
        )?;

        writer.flush().map_err(RarError::from)?;

        // Use final volume's CRC and HMAC flag if continuations were discovered.
        let final_meta = continuations.borrow();
        let effective_crc = final_meta.data_crc32().or(fh.data_crc32);
        let effective_blake = continuation_blake2_expectation(
            &fh.name,
            expected_crc,
            expected_blake,
            final_meta.blake2_hash(),
            hash_plan,
            options.verify,
        )?;
        let final_use_hash_mac = use_hash_mac || final_meta.use_hash_mac();
        drop(final_meta);

        let stream_outputs = stream_hash.finalize().map_err(RarError::from)?;
        let actual_crc = stream_outputs.crc32;
        let actual_blake = stream_outputs.blake2sp;
        Self::verify_member_crc32(
            &fh.name,
            effective_crc,
            actual_crc,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            effective_blake,
            actual_blake,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(written)
    }

    /// Streaming extraction for LZ-compressed (non-solid) members.
    ///
    /// Uses a `ChainedSegmentReader` with on-demand volume discovery to provide
    /// the compressed bitstream. Volumes are fetched as the decompressor consumes
    /// data. For encrypted members, wraps in `DecryptingReader`.
    #[allow(clippy::too_many_arguments)]
    fn extract_member_streaming_lz<W: Write>(
        &mut self,
        fh: &FileHeader,
        hash: Option<&FileHash>,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        segments: &[DataSegment],
        unpacked_size: u64,
        writer: &mut W,
        password: Option<&str>,
        file_encryption: Option<&FileEncryptionInfo>,
        rar4_salt: Option<[u8; 8]>,
        split_after: bool,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<u64> {
        let rar5_crypto = if self.format == ArchiveFormat::Rar5 {
            password
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_encryption))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_encryption.is_some_and(|enc| enc.use_hash_mac);
        // Both RAR5 and RAR4 (including PPM) consume this stream through their
        // bounded input buffers; neither needs the whole packed member first.
        let chained = ChainedSegmentReader::new(segments, provider)
            .with_member_name(&fh.name)
            .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
            .with_max_data_segment(self.limits.max_data_segment)
            .with_continuation(
                split_after,
                self.format,
                password
                    .map(str::to_owned)
                    .or_else(|| self.password.clone()),
            )
            .with_kdf_cache(Arc::clone(&self.kdf_cache))
            .with_metadata_sink(Rc::clone(continuations));

        let input_buffer_bytes = decode_input_buffer_bytes(segments, split_after);
        // Wrap in DecryptingReader if encrypted.
        let inner: Box<dyn Read + '_> = if let Some(pwd) = password {
            if self.format.is_rar4_family() {
                Box::new(Self::wrap_rar4_encrypted_reader(
                    &self.kdf_cache,
                    chained,
                    fh,
                    pwd,
                    rar4_salt,
                )?)
            } else {
                let crypto = rar5_crypto
                    .as_ref()
                    .ok_or_else(|| RarError::CorruptArchive {
                        detail: format!("member {} is missing RAR5 crypto material", fh.name),
                    })?;
                Box::new(crate::crypto::DecryptingReader::new_rar5(
                    chained,
                    &crypto.key,
                    &crypto.iv,
                ))
            }
        } else {
            Box::new(chained)
        };

        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let hash_plan =
            streaming_hash_plan(expected_crc, expected_blake, options.verify, split_after);
        // Hashing runs off-thread for large members (see hash_pipeline).
        let stream_hash = hash_plan.any().then(|| {
            SharedHashStream::for_decoded(hash_plan.crc32, hash_plan.blake2sp, unpacked_size)
        });
        let mut hash_writer = HashTrackingWriter {
            inner: writer,
            hash: stream_hash.clone(),
        };

        let written = if self.format == ArchiveFormat::Rar5 {
            let mut buf_reader = BufReader::with_capacity(input_buffer_bytes, inner);
            let decoder =
                Self::prepare_rar5_member_decoder(&mut self.solid_decoder, fh, &self.limits)?;
            decoder.decompress_reader_to_writer(&mut buf_reader, unpacked_size, &mut hash_writer)?
        } else {
            let mut buf_reader = BufReader::with_capacity(input_buffer_bytes, inner);
            Self::solid_decode_reader_to_writer(
                &mut self.solid_decoder_rar4,
                &mut self.solid_decoder,
                &self.limits,
                &mut buf_reader,
                unpacked_size,
                fh,
                &mut hash_writer,
            )?
        };
        self.enforce_unknown_lz_output_limit(fh, written)?;

        hash_writer.flush().map_err(RarError::from)?;

        // Use final volume's CRC and HMAC flag if continuations were discovered.
        let final_meta = continuations.borrow();
        let effective_crc = final_meta.data_crc32().or(fh.data_crc32);
        let effective_blake = continuation_blake2_expectation(
            &fh.name,
            expected_crc,
            expected_blake,
            final_meta.blake2_hash(),
            hash_plan,
            options.verify,
        )?;
        let final_use_hash_mac = use_hash_mac || final_meta.use_hash_mac();
        drop(final_meta);

        let (actual_crc, actual_blake) = finalize_shared_hash(stream_hash)?;
        Self::verify_member_crc32(
            &fh.name,
            effective_crc,
            actual_crc,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            effective_blake,
            actual_blake,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(written)
    }

    /// Extract a member with per-volume output splitting.
    ///
    /// Calls `writer_factory(volume_index)` at each volume transition to get a
    /// new writer. Each writer receives that volume's decompressed contribution.
    /// Returns `Vec<(volume_index, bytes_written)>` for each chunk.
    ///
    /// Every `volume_index` here — the provider's, the factory's, and the
    /// returned chunks' — is the volume set's own, as
    /// [`RarArchive::extract_member_streaming`] describes. A member starting in
    /// volume 5 reads volume 5 and reports its first chunk against 5.
    ///
    /// For Store mode: detects volume transitions via the volume tracker and
    /// switches writers at each boundary.
    ///
    /// For LZ mode: wraps the compressed reader in a `VolumeTrackingReader`
    /// to record compressed byte offsets at volume transitions, then uses
    /// `decompress_to_writer_chunked` to split output at those boundaries.
    pub(crate) fn extract_member_streaming_chunked_core<F, W>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        writer_factory: F,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let continuations = Rc::new(RefCell::new(ContinuationMetadata::default()));
        let result = self.extract_member_streaming_chunked_via(
            index,
            options,
            provider,
            writer_factory,
            &continuations,
        );
        self.learn_continuations(index, continuations.take().parts);
        result
    }

    fn extract_member_streaming_chunked_via<F, W>(
        &mut self,
        index: usize,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        writer_factory: F,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let entry = self
            .members
            .get(index)
            .ok_or_else(|| RarError::CorruptArchive {
                detail: format!("member index {index} out of range"),
            })?;

        let fh = entry.file_header.clone();
        let is_encrypted = entry.is_encrypted;
        let is_solid = self.member_is_solid(&fh);
        let hash = entry.hash.clone();
        let file_encryption = entry.file_encryption.clone();
        let rar4_salt = entry.rar4_salt;
        self.reject_link_member_without_file_target(entry, &fh)?;
        self.enforce_archive_member_limits(&fh)?;
        let unpacked_size = self.target_unpacked_size(&fh);

        let member_password = if is_encrypted {
            let pwd = options
                .password
                .as_deref()
                .or(self.password.as_deref())
                .ok_or_else(|| RarError::EncryptedMember {
                    member: fh.name.clone(),
                })?;
            Some(pwd.to_string())
        } else {
            None
        };

        if is_solid {
            return self.extract_member_streaming_solid_chunked(
                index,
                &fh,
                hash.as_ref(),
                options,
                provider,
                writer_factory,
                member_password.as_deref(),
                file_encryption.as_ref(),
                rar4_salt,
                entry.file_header.split_after,
                continuations,
            );
        }

        let entry = &self.members[index];
        let split_after = entry.file_header.split_after;
        let (sorted_segs, first_vol) = Self::sorted_member_segments(&entry.segments);

        if fh.compression.method != CompressionMethod::Store {
            debug!(
                member = %fh.name,
                method = ?fh.compression.method,
                segments = sorted_segs.len(),
                split_after,
                unpacked_size,
                "streaming chunked LZ extraction starting"
            );
            return self.extract_member_streaming_lz_chunked(
                &fh,
                hash.as_ref(),
                options,
                provider,
                &sorted_segs,
                unpacked_size,
                first_vol,
                writer_factory,
                member_password.as_deref(),
                file_encryption.as_ref(),
                rar4_salt,
                split_after,
                continuations,
            );
        }

        debug!(
            member = %fh.name,
            encrypted = is_encrypted,
            segments = sorted_segs.len(),
            split_after,
            unpacked_size,
            "streaming chunked Store extraction starting"
        );
        self.extract_member_streaming_store_chunked(
            &fh,
            hash.as_ref(),
            options,
            provider,
            &sorted_segs,
            unpacked_size,
            first_vol,
            writer_factory,
            member_password.as_deref(),
            file_encryption.as_ref(),
            rar4_salt,
            split_after,
            continuations,
        )
    }

    /// Chunked Store extraction: switches writers at volume boundaries.
    #[allow(clippy::too_many_arguments)]
    fn extract_member_streaming_store_chunked<F, W>(
        &self,
        fh: &FileHeader,
        hash: Option<&FileHash>,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        segments: &[DataSegment],
        unpacked_size: u64,
        first_vol: usize,
        mut writer_factory: F,
        password: Option<&str>,
        file_encryption: Option<&FileEncryptionInfo>,
        rar4_salt: Option<[u8; 8]>,
        split_after: bool,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let rar5_crypto = if self.format == ArchiveFormat::Rar5 {
            password
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_encryption))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_encryption.is_some_and(|enc| enc.use_hash_mac);
        let volume_tracker = Arc::new(AtomicUsize::new(first_vol));
        let chained = ChainedSegmentReader::new(segments, provider)
            .with_member_name(&fh.name)
            .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
            .with_max_data_segment(self.limits.max_data_segment)
            .with_continuation(
                split_after,
                self.format,
                password
                    .map(str::to_owned)
                    .or_else(|| self.password.clone()),
            )
            .with_kdf_cache(Arc::clone(&self.kdf_cache))
            .with_metadata_sink(Rc::clone(continuations))
            .with_volume_tracker(Arc::clone(&volume_tracker));
        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let hash_plan =
            streaming_hash_plan(expected_crc, expected_blake, options.verify, split_after);
        // See hash_pipeline for the thread that hashes.
        let stream_hash = Self::streaming_store_hash(
            fh,
            hash_plan,
            password.is_some(),
            split_after || segments.len() > 1,
            unpacked_size,
        );
        let chained = chained.with_segment_crcs(stream_hash.segment_crcs());

        let store_limit = self.store_copy_limit(fh);

        let mut reader: Box<dyn Read + '_> = if let Some(pwd) = password {
            if self.format.is_rar4_family() {
                Box::new(Self::wrap_rar4_encrypted_reader(
                    &self.kdf_cache,
                    chained,
                    fh,
                    pwd,
                    rar4_salt,
                )?)
            } else {
                let crypto = rar5_crypto
                    .as_ref()
                    .ok_or_else(|| RarError::CorruptArchive {
                        detail: format!("member {} is missing RAR5 crypto material", fh.name),
                    })?;
                Box::new(crate::crypto::DecryptingReader::new_rar5(
                    chained,
                    &crypto.key,
                    &crypto.iv,
                ))
            }
        } else {
            Box::new(chained)
        };

        let mut chunks: Vec<(usize, u64)> = Vec::new();
        let mut current_vol = first_vol;
        let mut current_writer = writer_factory(current_vol)?;
        let mut chunk_bytes: u64 = 0;
        let mut total_written = 0u64;

        loop {
            let to_read = store_limit.next_read_len(total_written, STORE_HASHED_CHUNK_BYTES);
            if to_read == 0 {
                Self::enforce_store_ceiling_not_exceeded(&mut reader, store_limit, &fh.name)?;
                break;
            }
            let mut chunk = stream_hash.take_buffer_len(to_read);
            let n = reader.read(&mut chunk[..to_read]).map_err(RarError::from)?;
            if n == 0 {
                break;
            }
            chunk.truncate(n);

            // Check for volume transition.
            let new_vol = volume_tracker.load(Ordering::Acquire);
            if new_vol != current_vol {
                current_writer.flush().map_err(RarError::from)?;
                chunks.push((current_vol, chunk_bytes));
                current_vol = new_vol;
                current_writer = writer_factory(current_vol)?;
                chunk_bytes = 0;
            }

            current_writer.write_all(&chunk).map_err(RarError::from)?;
            chunk_bytes += n as u64;
            total_written += n as u64;
            stream_hash.submit(chunk).map_err(RarError::from)?;
        }

        current_writer.flush().map_err(RarError::from)?;
        if chunk_bytes > 0 || chunks.is_empty() {
            chunks.push((current_vol, chunk_bytes));
        }

        // Verify CRC32.
        let final_meta = continuations.borrow();
        let effective_crc = final_meta.data_crc32().or(fh.data_crc32);
        let effective_blake = continuation_blake2_expectation(
            &fh.name,
            expected_crc,
            expected_blake,
            final_meta.blake2_hash(),
            hash_plan,
            options.verify,
        )?;
        let final_use_hash_mac = use_hash_mac || final_meta.use_hash_mac();
        drop(final_meta);

        let stream_outputs = stream_hash.finalize().map_err(RarError::from)?;
        let actual_crc = stream_outputs.crc32;
        let actual_blake = stream_outputs.blake2sp;
        Self::verify_member_crc32(
            &fh.name,
            effective_crc,
            actual_crc,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            effective_blake,
            actual_blake,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(chunks)
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_member_streaming_solid_chunked<F, W>(
        &mut self,
        index: usize,
        fh: &FileHeader,
        hash: Option<&FileHash>,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        writer_factory: F,
        password: Option<&str>,
        file_encryption: Option<&FileEncryptionInfo>,
        rar4_salt: Option<[u8; 8]>,
        split_after: bool,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let rar5_crypto = if self.format == ArchiveFormat::Rar5 {
            password
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_encryption))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_encryption.is_some_and(|enc| enc.use_hash_mac);
        let (segments, first_vol) = Self::sorted_member_segments(&self.members[index].segments);

        if fh.compression.method == CompressionMethod::Store {
            return self.extract_member_streaming_store_chunked(
                fh,
                hash,
                options,
                provider,
                &segments,
                self.target_unpacked_size(fh),
                first_vol,
                writer_factory,
                password,
                file_encryption,
                rar4_salt,
                split_after,
                continuations,
            );
        }

        self.advance_solid_cursor_to_streaming(index, fh, provider, options.password.as_deref())?;

        let volume_tracker = Arc::new(AtomicUsize::new(first_vol));
        let shared_transitions = Arc::new(std::sync::Mutex::new(Vec::new()));
        let chained = ChainedSegmentReader::new(&segments, provider)
            .with_member_name(&fh.name)
            .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
            .with_max_data_segment(self.limits.max_data_segment)
            .with_continuation(
                split_after,
                self.format,
                password
                    .map(str::to_owned)
                    .or_else(|| self.password.clone()),
            )
            .with_kdf_cache(Arc::clone(&self.kdf_cache))
            .with_metadata_sink(Rc::clone(continuations))
            .with_volume_tracker(Arc::clone(&volume_tracker));
        let tracking_reader = VolumeTrackingReader::new(chained, volume_tracker)
            .with_shared_transitions(Arc::clone(&shared_transitions));
        let unpacked_size = self.target_unpacked_size(fh);
        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let hash_plan =
            streaming_hash_plan(expected_crc, expected_blake, options.verify, split_after);
        let shared_hash = hash_plan.any().then(|| {
            SharedHashStream::for_decoded(hash_plan.crc32, hash_plan.blake2sp, unpacked_size)
        });

        let chunks = if let Some(pwd) = password {
            if self.format.is_rar4_family() {
                let reader = Self::wrap_rar4_encrypted_reader(
                    &self.kdf_cache,
                    tracking_reader,
                    fh,
                    pwd,
                    rar4_salt,
                )?;
                Self::solid_decode_reader_to_writer_chunked(
                    &mut self.solid_decoder_rar4,
                    &mut self.solid_decoder,
                    &self.limits,
                    reader,
                    fh,
                    unpacked_size,
                    first_vol,
                    shared_transitions,
                    writer_factory,
                    shared_hash.clone(),
                )?
            } else {
                let crypto = rar5_crypto
                    .as_ref()
                    .ok_or_else(|| RarError::CorruptArchive {
                        detail: format!("member {} is missing RAR5 crypto material", fh.name),
                    })?;
                let reader = crate::crypto::DecryptingReader::new_rar5(
                    tracking_reader,
                    &crypto.key,
                    &crypto.iv,
                );
                Self::solid_decode_reader_to_writer_chunked(
                    &mut self.solid_decoder_rar4,
                    &mut self.solid_decoder,
                    &self.limits,
                    reader,
                    fh,
                    unpacked_size,
                    first_vol,
                    shared_transitions,
                    writer_factory,
                    shared_hash.clone(),
                )?
            }
        } else {
            Self::solid_decode_reader_to_writer_chunked(
                &mut self.solid_decoder_rar4,
                &mut self.solid_decoder,
                &self.limits,
                tracking_reader,
                fh,
                unpacked_size,
                first_vol,
                shared_transitions,
                writer_factory,
                shared_hash.clone(),
            )?
        };
        self.enforce_unknown_lz_chunk_limit(fh, &chunks)?;

        let final_meta = continuations.borrow();
        let effective_crc = final_meta.data_crc32().or(fh.data_crc32);
        let effective_blake = continuation_blake2_expectation(
            &fh.name,
            expected_crc,
            expected_blake,
            final_meta.blake2_hash(),
            hash_plan,
            options.verify,
        )?;
        let final_use_hash_mac = use_hash_mac || final_meta.use_hash_mac();
        drop(final_meta);

        let (actual_crc, actual_blake) = finalize_shared_hash(shared_hash)?;
        Self::verify_member_crc32(
            &fh.name,
            effective_crc,
            actual_crc,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            effective_blake,
            actual_blake,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        self.solid_next_index = index + 1;
        Ok(chunks)
    }

    /// Chunked LZ extraction: records volume transitions during compressed read,
    /// then splits decompressed output at those boundaries.
    #[allow(clippy::too_many_arguments)]
    fn extract_member_streaming_lz_chunked<F, W>(
        &mut self,
        fh: &FileHeader,
        hash: Option<&FileHash>,
        options: &ExtractOptions,
        provider: &dyn VolumeProvider,
        segments: &[DataSegment],
        unpacked_size: u64,
        first_vol: usize,
        mut writer_factory: F,
        password: Option<&str>,
        file_encryption: Option<&FileEncryptionInfo>,
        rar4_salt: Option<[u8; 8]>,
        split_after: bool,
        continuations: &Rc<RefCell<ContinuationMetadata>>,
    ) -> RarResult<Vec<(usize, u64)>>
    where
        W: Write,
        F: FnMut(usize) -> RarResult<W>,
    {
        let rar5_crypto = if self.format == ArchiveFormat::Rar5 {
            password
                .map(|pwd| self.prepare_rar5_encrypted_member(&fh.name, pwd, file_encryption))
                .transpose()?
        } else {
            None
        };
        let use_hash_mac = file_encryption.is_some_and(|enc| enc.use_hash_mac);
        let volume_tracker = Arc::new(AtomicUsize::new(first_vol));
        let chained = ChainedSegmentReader::new(segments, provider)
            .with_member_name(&fh.name)
            .with_packed_hash_key(rar5_crypto.as_ref().map(|crypto| crypto.hash_key))
            .with_max_data_segment(self.limits.max_data_segment)
            .with_continuation(
                split_after,
                self.format,
                password
                    .map(str::to_owned)
                    .or_else(|| self.password.clone()),
            )
            .with_kdf_cache(Arc::clone(&self.kdf_cache))
            .with_metadata_sink(Rc::clone(continuations))
            .with_volume_tracker(Arc::clone(&volume_tracker));

        let input_buffer_bytes = decode_input_buffer_bytes(segments, split_after);
        // Build reader chain, wrapping in DecryptingReader if encrypted.
        let inner: Box<dyn Read + '_> = if let Some(pwd) = password {
            if self.format.is_rar4_family() {
                Box::new(Self::wrap_rar4_encrypted_reader(
                    &self.kdf_cache,
                    chained,
                    fh,
                    pwd,
                    rar4_salt,
                )?)
            } else {
                let crypto = rar5_crypto
                    .as_ref()
                    .ok_or_else(|| RarError::CorruptArchive {
                        detail: format!("member {} is missing RAR5 crypto material", fh.name),
                    })?;
                Box::new(crate::crypto::DecryptingReader::new_rar5(
                    chained,
                    &crypto.key,
                    &crypto.iv,
                ))
            }
        } else {
            Box::new(chained)
        };

        // Decompress with chunked output splitting.
        let expected_crc = if options.verify { fh.data_crc32 } else { None };
        let expected_blake = if options.verify {
            match hash {
                Some(FileHash::Blake2sp(expected)) => Some(*expected),
                _ => None,
            }
        } else {
            None
        };
        let hash_plan =
            streaming_hash_plan(expected_crc, expected_blake, options.verify, split_after);
        let shared_hash = hash_plan.any().then(|| {
            SharedHashStream::for_decoded(hash_plan.crc32, hash_plan.blake2sp, unpacked_size)
        });

        let chunks = if self.format == ArchiveFormat::Rar5 {
            let shared_transitions = Arc::new(std::sync::Mutex::new(Vec::new()));
            let tracking_reader = VolumeTrackingReader::new(
                BufReader::with_capacity(input_buffer_bytes, inner),
                volume_tracker,
            )
            .with_shared_transitions(Arc::clone(&shared_transitions));

            let hash_clone = shared_hash.clone();
            let decoder =
                Self::prepare_rar5_member_decoder(&mut self.solid_decoder, fh, &self.limits)?;
            decoder.decompress_reader_to_writer_chunked(
                tracking_reader,
                unpacked_size,
                first_vol,
                shared_transitions,
                |vol_idx| {
                    let writer = writer_factory(vol_idx)?;
                    // `hash` is `None` when nothing is being verified, and the
                    // wrapper is then a straight forward to `writer`.
                    Ok(HashTrackingWriter {
                        inner: writer,
                        hash: hash_clone.clone(),
                    })
                },
            )?
        } else {
            let shared_transitions = Arc::new(std::sync::Mutex::new(Vec::new()));
            let tracking_reader = VolumeTrackingReader::new(
                BufReader::with_capacity(input_buffer_bytes, inner),
                volume_tracker,
            )
            .with_shared_transitions(Arc::clone(&shared_transitions));

            let hash_clone = shared_hash.clone();
            Self::solid_decode_reader_to_writer_chunked(
                &mut self.solid_decoder_rar4,
                &mut self.solid_decoder,
                &self.limits,
                tracking_reader,
                fh,
                unpacked_size,
                first_vol,
                shared_transitions,
                |vol_idx| {
                    let writer = writer_factory(vol_idx)?;
                    // `hash` is `None` when nothing is being verified, and the
                    // wrapper is then a straight forward to `writer`.
                    Ok(HashTrackingWriter {
                        inner: writer,
                        hash: hash_clone.clone(),
                    })
                },
                // The writer factory above already wraps each volume writer in
                // a HashTrackingWriter, so the helper must not wrap it again.
                None,
            )?
        };
        self.enforce_unknown_lz_chunk_limit(fh, &chunks)?;

        // Verify CRC32.
        let final_meta = continuations.borrow();
        let effective_crc = final_meta.data_crc32().or(fh.data_crc32);
        let effective_blake = continuation_blake2_expectation(
            &fh.name,
            expected_crc,
            expected_blake,
            final_meta.blake2_hash(),
            hash_plan,
            options.verify,
        )?;
        let final_use_hash_mac = use_hash_mac || final_meta.use_hash_mac();
        drop(final_meta);

        let (actual_crc, actual_blake) = finalize_shared_hash(shared_hash)?;
        Self::verify_member_crc32(
            &fh.name,
            effective_crc,
            actual_crc,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;
        Self::verify_member_blake2(
            &fh.name,
            effective_blake,
            actual_blake,
            final_use_hash_mac,
            rar5_crypto.as_ref().map(|crypto| &crypto.hash_key),
        )?;

        Ok(chunks)
    }
}

/// Writer wrapper that updates a shared CRC hasher.
struct HashingWriter<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    crc: Option<crate::crc::Crc32>,
    blake2: Option<Blake2spHasher>,
}

impl<'a, W: Write + ?Sized> HashingWriter<'a, W> {
    fn new(inner: &'a mut W, compute_crc: bool, compute_blake2: bool) -> Self {
        Self {
            inner,
            crc: compute_crc.then(crate::crc::Crc32::new),
            blake2: compute_blake2.then(Blake2spHasher::new),
        }
    }

    fn finalize_crc(&self) -> u32 {
        self.crc
            .as_ref()
            .map(|hasher| hasher.clone().finalize())
            .unwrap_or(0)
    }

    fn finalize_blake2(&self) -> [u8; 32] {
        self.blake2
            .as_ref()
            .map(|hasher| hasher.finalize())
            .unwrap_or([0; 32])
    }
}

impl<W: Write + ?Sized> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        if let Some(ref mut hasher) = self.crc {
            hasher.update(&buf[..written]);
        }
        if let Some(ref mut hasher) = self.blake2 {
            hasher.update(&buf[..written]);
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Writer wrapper that feeds a shared hash stream while forwarding writes.
///
/// A write may be shorter than it was asked for: no more than
/// [`DECODED_WRITE_BYTES`] are passed on at once, and the hash of a small
/// member takes its bytes a span at a time, to work on one while the next is
/// written.
struct HashTrackingWriter<W: Write> {
    inner: W,
    hash: Option<Arc<SharedHashStream>>,
}

impl<W: Write> Write for HashTrackingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let buf = &buf[..buf.len().min(DECODED_WRITE_BYTES)];
        let Some(ref hash) = self.hash else {
            return self.inner.write(buf);
        };
        let n = self.inner.write(&buf[..buf.len().min(hash.write_span())])?;
        hash.update(&buf[..n])?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Which whole-file hashes a streaming extraction has to compute as it copies
/// or decodes a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamingHashPlan {
    crc32: bool,
    blake2sp: bool,
}

impl StreamingHashPlan {
    /// True when at least one hash is wanted, so a caller can skip building a
    /// hash stream at all.
    fn any(self) -> bool {
        self.crc32 || self.blake2sp
    }
}

/// Decide which whole-file hashes to compute for a streaming member.
///
/// `expected_crc` and `expected_blake` are what the member's *first* header
/// carries, already reduced to `None` when verification is off.
///
/// The CRC is computed even when the first header carries none, as long as the
/// member continues into another volume: for a split member the first header's
/// checksum covers only that volume's packed data, and the whole-file CRC
/// arrives with the final volume's header, so it has to be folded as the data
/// goes past.
///
/// BLAKE2sp has no such rule. A RAR archive commits to one hash type for the
/// whole file and repeats that hash in every volume's header of a split member
/// — which is what the per-volume packed verification already relies on — so a
/// final header cannot introduce a BLAKE2sp digest the first header did not
/// carry. Computing it on the chance that it might costs a second full pass
/// over every byte, and BLAKE2sp's eight leaves share one vector state, so that
/// pass runs at a single worker's rate and the copy stalls behind it.
fn streaming_hash_plan(
    expected_crc: Option<u32>,
    expected_blake: Option<[u8; 32]>,
    verify: bool,
    split_after: bool,
) -> StreamingHashPlan {
    StreamingHashPlan {
        crc32: expected_crc.is_some() || (verify && split_after),
        blake2sp: expected_blake.is_some(),
    }
}

/// The BLAKE2sp digest a streaming member is checked against once its final
/// volume has been read.
///
/// The running hash is typed once, from the first volume's header, and the
/// final volume's header is what it is compared with. Three cases follow for a
/// final header that names a BLAKE2sp digest:
///
/// - the first header named one too: the final digest wins, as for the CRC;
/// - the first header named a CRC instead: the two volumes disagree on the
///   hash type, and a compare between different types is a checksum failure;
/// - the first header named no hash at all: nothing was typed, so there is
///   nothing to disagree with and the member is accepted unchecked.
///
/// This is the reference decoder's contract, so every archive it unpacks is
/// unpacked here and every chain it refuses is refused here.
fn continuation_blake2_expectation(
    member_name: &str,
    first_header_crc: Option<u32>,
    first_header_blake: Option<[u8; 32]>,
    final_header_blake: Option<[u8; 32]>,
    plan: StreamingHashPlan,
    verify: bool,
) -> RarResult<Option<[u8; 32]>> {
    if !verify {
        return Ok(None);
    }
    if final_header_blake.is_some() && !plan.blake2sp {
        return if first_header_crc.is_some() {
            Err(RarError::Blake2Mismatch {
                member: member_name.to_string(),
            })
        } else {
            Ok(None)
        };
    }
    Ok(final_header_blake.or(first_header_blake))
}

/// Finalize an optional shared hash stream into (crc32, blake2sp) actuals.
fn finalize_shared_hash(
    shared: Option<Arc<SharedHashStream>>,
) -> RarResult<(Option<u32>, Option<[u8; 32]>)> {
    match shared {
        None => Ok((None, None)),
        Some(hash) => {
            let outputs = hash.finalize().map_err(RarError::from)?;
            Ok((outputs.crc32, outputs.blake2sp))
        }
    }
}

enum SegmentPackedHashState {
    Crc32(Box<crate::crc::Crc32>),
    Blake2sp(Box<Blake2spHasher>),
}

/// Check `actual`, the plain CRC32 of a segment's packed bytes, against the one
/// its header states.
fn verify_packed_crc32(
    member_name: String,
    volume_index: usize,
    expected: u32,
    uses_mac: bool,
    hash_key: Option<&[u8; 32]>,
    mut actual: u32,
) -> std::io::Result<()> {
    if uses_mac {
        let Some(hash_key) = hash_key else {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "packed segment for {member_name} in volume {volume_index} is missing a RAR5 hash key"
                ),
            }
            .into_io());
        };
        actual = crate::crypto::convert_crc32_to_mac(actual, hash_key);
    }
    if actual != expected {
        return Err(RarError::PackedDataCrcMismatch {
            member: member_name,
            volume: volume_index,
            expected,
            actual,
        }
        .into_io());
    }
    Ok(())
}

/// Begin the packed checksum of `segment`, in `segment_crcs` if the member has
/// one. Returns the verifier the segment's reader still has to feed.
fn begin_packed_hash(
    member_name: &str,
    segment: &DataSegment,
    hash_key: Option<[u8; 32]>,
    segment_crcs: Option<&SegmentCrcs>,
) -> Option<SegmentPackedHashVerifier> {
    if let Some(segment_crcs) = segment_crcs
        && segment.data_size > 0
    {
        if let Some(PackedDataHash::Crc32(expected)) = segment.packed_hashes.preferred() {
            let member_name = member_name.to_string();
            let volume_index = segment.volume_index;
            let uses_mac = segment.packed_hash_uses_mac;
            segment_crcs.begin(
                segment.data_size,
                Some(Box::new(move |actual| {
                    verify_packed_crc32(
                        member_name,
                        volume_index,
                        expected,
                        uses_mac,
                        hash_key.as_ref(),
                        actual,
                    )
                })),
            );
            return None;
        }
        segment_crcs.begin(segment.data_size, None);
    }
    SegmentPackedHashVerifier::new(member_name, segment, hash_key)
}

struct SegmentPackedHashVerifier {
    member_name: String,
    volume_index: usize,
    expected: PackedDataHash,
    uses_mac: bool,
    hash_key: Option<[u8; 32]>,
    state: SegmentPackedHashState,
}

impl SegmentPackedHashVerifier {
    fn new(member_name: &str, segment: &DataSegment, hash_key: Option<[u8; 32]>) -> Option<Self> {
        // A header may carry both packed checksums; extraction verifies one.
        let expected = segment.packed_hashes.preferred()?;
        let state = match expected {
            PackedDataHash::Crc32(_) => {
                SegmentPackedHashState::Crc32(Box::new(crate::crc::Crc32::new()))
            }
            PackedDataHash::Blake2sp(_) => SegmentPackedHashState::Blake2sp(Box::default()),
        };
        Some(Self {
            member_name: member_name.to_string(),
            volume_index: segment.volume_index,
            expected,
            uses_mac: segment.packed_hash_uses_mac,
            hash_key,
            state,
        })
    }

    fn update(&mut self, data: &[u8]) {
        match &mut self.state {
            SegmentPackedHashState::Crc32(hasher) => hasher.update(data),
            SegmentPackedHashState::Blake2sp(hasher) => hasher.update(data),
        }
    }

    fn finish(self) -> std::io::Result<()> {
        match (self.expected, self.state) {
            (PackedDataHash::Crc32(expected), SegmentPackedHashState::Crc32(hasher)) => {
                verify_packed_crc32(
                    self.member_name,
                    self.volume_index,
                    expected,
                    self.uses_mac,
                    self.hash_key.as_ref(),
                    hasher.finalize(),
                )?;
            }
            (PackedDataHash::Blake2sp(expected), SegmentPackedHashState::Blake2sp(hasher)) => {
                let mut actual = hasher.finalize();
                if self.uses_mac {
                    actual = crate::crypto::convert_blake2_to_mac(
                        actual,
                        self.hash_key.as_ref().ok_or_else(|| {
                            RarError::CorruptArchive {
                                detail: format!(
                                    "packed segment for {} in volume {} is missing a RAR5 hash key",
                                    self.member_name, self.volume_index
                                ),
                            }
                            .into_io()
                        })?,
                    );
                }
                if actual != expected {
                    return Err(RarError::PackedDataBlake2Mismatch {
                        member: self.member_name,
                        volume: self.volume_index,
                    }
                    .into_io());
                }
            }
            _ => {
                return Err(RarError::CorruptArchive {
                    detail: format!(
                        "packed segment for {} in volume {} used mismatched hash state",
                        self.member_name, self.volume_index
                    ),
                }
                .into_io());
            }
        }
        Ok(())
    }
}

// The provider's error rides inside the reader's I/O error as itself, so a
// caller can downcast it and tell a volume that will never arrive from a
// failed open, and read the OS error code of the latter.
fn volume_provider_io_error(error: crate::volume::VolumeProviderError) -> std::io::Error {
    std::io::Error::other(error)
}

/// Continuation headers discovered during streaming.
///
/// As `ChainedSegmentReader` discovers continuation volumes, it records each
/// continuation as the member record that volume's header describes. After
/// all segments are consumed, the last part is the final volume's, which is
/// authoritative for whole-file CRC verification. The archive merges the
/// parts into the member's own record once extraction returns.
#[derive(Debug, Clone, Default)]
pub(super) struct ContinuationMetadata {
    /// One record per discovered continuation, in volume order.
    parts: Vec<MemberEntry>,
}

impl ContinuationMetadata {
    /// CRC32 from the most recently discovered continuation header.
    fn data_crc32(&self) -> Option<u32> {
        self.parts
            .last()
            .and_then(|part| part.file_header.data_crc32)
    }

    /// BLAKE2sp from the most recently discovered continuation header.
    fn blake2_hash(&self) -> Option<[u8; 32]> {
        self.parts
            .last()
            .and_then(|part| part.hash.as_ref())
            .map(|hash| match hash {
                FileHash::Blake2sp(value) => *value,
            })
    }

    /// Whether the most recently discovered continuation has HASHMAC set.
    fn use_hash_mac(&self) -> bool {
        self.parts
            .last()
            .and_then(|part| part.file_encryption.as_ref())
            .is_some_and(|encryption| encryption.use_hash_mac)
    }
}

/// A `Read` adapter that chains data segments across volumes.
///
/// When the current segment is exhausted, it fetches the next volume from the
/// `VolumeProvider` — which may block if that volume hasn't finished downloading.
///
/// If `split_after` is true, when all known segments are consumed it will
/// fetch the next volume from the provider, parse its headers to discover
/// the continuation segment, and keep reading. This enables incremental
/// extraction — bytes flow to the output as each volume arrives.
pub struct ChainedSegmentReader<'a> {
    segments: Vec<DataSegment>,
    provider: &'a dyn VolumeProvider,
    member_name: String,
    max_data_segment: u64,
    current_seg: usize,
    current_reader: Option<Box<dyn ReadSeek>>,
    remaining_in_segment: u64,
    /// Whether the member continues into more volumes.
    split_after: bool,
    /// Next volume index to discover.
    next_discover_vol: usize,
    /// Archive format (needed to parse continuation headers).
    format: ArchiveFormat,
    /// Password for encrypted header parsing.
    password: Option<String>,
    /// Shared KDF cache for encrypted continuation headers. Made when the
    /// first continuation is discovered, if the caller shared none: an empty
    /// one already holds room for its entries, too much for every member.
    kdf_cache: Option<Arc<crate::crypto::KdfCache>>,
    /// Shared metadata sink updated when continuation headers are discovered.
    /// The caller holds an Rc clone to read final values after streaming.
    metadata_sink: Option<Rc<RefCell<ContinuationMetadata>>>,
    /// Shared volume index tracker. Updated whenever the reader advances to a
    /// new segment, allowing callers (even behind wrapper layers like
    /// DecryptingReader) to observe which volume is currently being read.
    volume_tracker: Option<Arc<AtomicUsize>>,
    packed_hash_key: Option<[u8; 32]>,
    current_packed_hash: Option<SegmentPackedHashVerifier>,
    /// The CRC32 pass that serves the segments and the member at once.
    segment_crcs: Option<Arc<SegmentCrcs>>,
}

struct ArchiveSegmentReader<'a> {
    volumes: &'a mut [Option<VolumeData>],
    limits: &'a Limits,
    segments: Vec<DataSegment>,
    member_name: String,
    current_seg: usize,
    remaining_in_segment: u64,
    volume_tracker: Option<Arc<AtomicUsize>>,
    packed_hash_key: Option<[u8; 32]>,
    current_packed_hash: Option<SegmentPackedHashVerifier>,
    /// The CRC32 pass that serves the segments and the member at once.
    segment_crcs: Option<Arc<SegmentCrcs>>,
}

impl<'a> ArchiveSegmentReader<'a> {
    fn new(
        volumes: &'a mut [Option<VolumeData>],
        limits: &'a Limits,
        segments: &[DataSegment],
        member_name: &str,
    ) -> Self {
        let mut sorted = segments.to_vec();
        sorted.sort_by_key(|segment| segment.volume_index);
        Self {
            volumes,
            limits,
            segments: sorted,
            member_name: member_name.to_string(),
            current_seg: 0,
            remaining_in_segment: 0,
            volume_tracker: None,
            packed_hash_key: None,
            current_packed_hash: None,
            segment_crcs: None,
        }
    }

    fn with_volume_tracker(mut self, tracker: Arc<AtomicUsize>) -> Self {
        self.volume_tracker = Some(tracker);
        self
    }

    fn with_packed_hash_key(mut self, hash_key: Option<[u8; 32]>) -> Self {
        self.packed_hash_key = hash_key;
        self
    }

    /// Checksum the segments, which are the member's own bytes, through
    /// `segment_crcs`.
    fn with_segment_crcs(mut self, segment_crcs: Option<Arc<SegmentCrcs>>) -> Self {
        self.segment_crcs = segment_crcs;
        self
    }

    fn finish_current_packed_hash(&mut self) -> std::io::Result<()> {
        if let Some(verifier) = self.current_packed_hash.take() {
            verifier.finish()?;
        }
        Ok(())
    }

    fn advance_segment(&mut self) -> std::io::Result<bool> {
        if self.current_seg >= self.segments.len() {
            return Ok(false);
        }

        let seg = &self.segments[self.current_seg];
        if seg.data_size > self.limits.max_data_segment {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::DataSegment,
                seg.data_size,
                self.limits.max_data_segment,
                Some(self.member_name.clone()),
            )
            .into_io());
        }

        let vol = self
            .volumes
            .get_mut(seg.volume_index)
            .and_then(|v| v.as_mut())
            .ok_or_else(|| {
                RarError::MissingVolume {
                    volume: seg.volume_index,
                    member: self.member_name.clone(),
                }
                .into_io()
            })?;

        vol.reader.seek(SeekFrom::Start(seg.data_offset))?;
        if let Some(ref tracker) = self.volume_tracker {
            tracker.store(seg.volume_index, Ordering::Release);
        }
        self.remaining_in_segment = seg.data_size;
        self.current_packed_hash = begin_packed_hash(
            &self.member_name,
            seg,
            self.packed_hash_key,
            self.segment_crcs.as_deref(),
        );
        if self.remaining_in_segment == 0 {
            self.finish_current_packed_hash()?;
        }
        self.current_seg += 1;
        Ok(true)
    }
}

impl Read for ArchiveSegmentReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.remaining_in_segment > 0 {
                let seg = &self.segments[self.current_seg - 1];
                let vol = self
                    .volumes
                    .get_mut(seg.volume_index)
                    .and_then(|v| v.as_mut())
                    .ok_or_else(|| {
                        RarError::MissingVolume {
                            volume: seg.volume_index,
                            member: self.member_name.clone(),
                        }
                        .into_io()
                    })?;
                let to_read = (buf.len() as u64).min(self.remaining_in_segment) as usize;
                let n = vol.reader.read(&mut buf[..to_read])?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in archive volume segment",
                    ));
                }
                self.remaining_in_segment -= n as u64;
                if let Some(verifier) = self.current_packed_hash.as_mut() {
                    verifier.update(&buf[..n]);
                }
                if let Some(segment_crcs) = &self.segment_crcs {
                    segment_crcs.read(&buf[..n])?;
                }
                if self.remaining_in_segment == 0 {
                    self.finish_current_packed_hash()?;
                }
                return Ok(n);
            }

            if !self.advance_segment()? {
                return Ok(0);
            }
        }
    }
}

impl<'a> ChainedSegmentReader<'a> {
    pub fn new(segments: &[DataSegment], provider: &'a dyn VolumeProvider) -> Self {
        let next_vol = segments.iter().map(|s| s.volume_index).max().unwrap_or(0) + 1;
        Self {
            segments: segments.to_vec(),
            provider,
            member_name: "RAR member".to_string(),
            max_data_segment: crate::limits::Limits::default().max_data_segment,
            current_seg: 0,
            current_reader: None,
            remaining_in_segment: 0,
            split_after: false,
            next_discover_vol: next_vol,
            format: ArchiveFormat::Rar5,
            password: None,
            kdf_cache: None,
            metadata_sink: None,
            volume_tracker: None,
            packed_hash_key: None,
            current_packed_hash: None,
            segment_crcs: None,
        }
    }

    pub fn with_max_data_segment(mut self, max_data_segment: u64) -> Self {
        self.max_data_segment = max_data_segment;
        self
    }

    fn with_member_name(mut self, member_name: &str) -> Self {
        self.member_name = member_name.to_string();
        self
    }

    /// Enable on-demand volume discovery for multi-volume members.
    pub fn with_continuation(
        mut self,
        split_after: bool,
        format: ArchiveFormat,
        password: Option<String>,
    ) -> Self {
        self.split_after = split_after;
        self.format = format;
        self.password = password;
        self
    }

    fn with_kdf_cache(mut self, kdf_cache: Arc<crate::crypto::KdfCache>) -> Self {
        self.kdf_cache = Some(kdf_cache);
        self
    }

    /// Attach a metadata sink that receives CRC/encryption info from continuation headers.
    pub fn with_metadata_sink(mut self, sink: Rc<RefCell<ContinuationMetadata>>) -> Self {
        self.metadata_sink = Some(sink);
        self
    }

    /// Attach a shared volume tracker that is updated with the current
    /// volume index each time the reader advances to a new segment.
    pub fn with_volume_tracker(mut self, tracker: Arc<AtomicUsize>) -> Self {
        self.volume_tracker = Some(tracker);
        self
    }

    fn with_packed_hash_key(mut self, hash_key: Option<[u8; 32]>) -> Self {
        self.packed_hash_key = hash_key;
        self
    }

    /// Checksum the segments, which are the member's own bytes, through
    /// `segment_crcs`.
    fn with_segment_crcs(mut self, segment_crcs: Option<Arc<SegmentCrcs>>) -> Self {
        self.segment_crcs = segment_crcs;
        self
    }

    fn finish_current_packed_hash(&mut self) -> std::io::Result<()> {
        if let Some(verifier) = self.current_packed_hash.take() {
            verifier.finish()?;
        }
        Ok(())
    }

    fn advance_segment(&mut self) -> std::io::Result<bool> {
        if self.current_seg >= self.segments.len() {
            if !self.split_after {
                return Ok(false);
            }
            // Discover the next volume's continuation segment.
            if !self.discover_next_segment()? {
                return Ok(false);
            }
        }

        let seg = &self.segments[self.current_seg];
        if seg.data_size > self.max_data_segment {
            return Err(RarError::resource_limit(
                crate::error::LimitKind::DataSegment,
                seg.data_size,
                self.max_data_segment,
                Some(self.member_name.clone()),
            )
            .into_io());
        }
        if let Some(ref tracker) = self.volume_tracker {
            tracker.store(seg.volume_index, Ordering::Release);
        }
        let mut reader = self
            .provider
            .get_volume(seg.volume_index)
            .map_err(volume_provider_io_error)?;
        reader.seek(SeekFrom::Start(seg.data_offset))?;
        self.current_reader = Some(reader);
        self.remaining_in_segment = seg.data_size;
        self.current_packed_hash = begin_packed_hash(
            &self.member_name,
            seg,
            self.packed_hash_key,
            self.segment_crcs.as_deref(),
        );
        if self.remaining_in_segment == 0 {
            self.finish_current_packed_hash()?;
        }
        self.current_seg += 1;
        Ok(true)
    }

    /// Read on into the continuation `part` found in volume `vol_idx`, and
    /// hand its record to the metadata sink.
    fn accept_continuation(&mut self, vol_idx: usize, part: MemberEntry) {
        self.segments.push(part.segments[0].clone());
        self.split_after = part.file_header.split_after;
        self.next_discover_vol = vol_idx + 1;
        if let Some(ref sink) = self.metadata_sink {
            sink.borrow_mut().parts.push(part);
        }
    }

    /// Fetch the next volume, parse its headers, and extract the continuation segment.
    fn discover_next_segment(&mut self) -> std::io::Result<bool> {
        let vol_idx = self.next_discover_vol;
        let mut reader = self
            .provider
            .get_volume(vol_idx)
            .map_err(volume_provider_io_error)?;

        reader.seek(SeekFrom::Start(0))?;
        let format = crate::signature::read_signature(&mut reader).map_err(RarError::into_io)?;

        if format != self.format {
            return Err(RarError::corrupt("RAR continuation changed archive format").into_io());
        }
        let scan = crate::short_read::HeaderScan::ThroughFile(std::num::NonZeroUsize::MIN);
        let kdf_cache = Arc::clone(self.kdf_cache.get_or_insert_default());

        if format.is_rar4_family() {
            // RAR4: parse headers to find the continuation file entry.
            let parsed = crate::rar4::parse_rar4_headers_with(
                &mut reader,
                self.password.as_deref(),
                &kdf_cache,
                scan,
                &mut None,
            )
            .map_err(RarError::into_io)?;
            // The first file header continuing a file is the continuation,
            // whatever name it carries: UnRAR takes the next volume's first
            // file header (volume.cpp:158-159, arcread.cpp:48-61), and `rar rn`
            // renames a split file in one volume only.
            for fh in &parsed.files {
                if fh.split_before {
                    if fh.packed_size > self.max_data_segment {
                        return Err(RarError::resource_limit(
                            crate::error::LimitKind::DataSegment,
                            fh.packed_size,
                            self.max_data_segment,
                            Some(self.member_name.clone()),
                        )
                        .into_io());
                    }
                    let part =
                        RarArchive::rar4_member_entry(vol_idx, fh, parsed.archive_header.is_solid);
                    self.accept_continuation(vol_idx, part);
                    return Ok(true);
                }
            }
        } else {
            // RAR5: parse headers.
            let parsed = crate::header::parse_headers_with_scan(
                &mut reader,
                self.password.as_deref(),
                &kdf_cache,
                crate::header::HeaderParseOptions {
                    allow_quick_open: false,
                },
                scan,
                crate::limits::MetadataBudget::default(),
            )
            .map_err(RarError::into_io)?;
            // The first file header continuing a file, whatever its name, as
            // for RAR4 above.
            for pf in parsed.files {
                if pf.header.split_before {
                    if pf.header.data_size > self.max_data_segment {
                        return Err(RarError::resource_limit(
                            crate::error::LimitKind::DataSegment,
                            pf.header.data_size,
                            self.max_data_segment,
                            Some(self.member_name.clone()),
                        )
                        .into_io());
                    }
                    let part = RarArchive::rar5_member_entry(vol_idx, pf);
                    self.accept_continuation(vol_idx, part);
                    return Ok(true);
                }
            }
        }

        Err(RarError::corrupt(format!(
            "volume {vol_idx} is missing the continuation of {}",
            self.member_name
        ))
        .into_io())
    }
}

impl Read for ChainedSegmentReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.remaining_in_segment > 0 {
                let reader = self.current_reader.as_mut().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "RAR segment reader missing current volume",
                    )
                })?;
                let to_read = (buf.len() as u64).min(self.remaining_in_segment) as usize;
                let n = reader.read(&mut buf[..to_read])?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in volume segment",
                    ));
                }
                self.remaining_in_segment -= n as u64;
                if let Some(verifier) = self.current_packed_hash.as_mut() {
                    verifier.update(&buf[..n]);
                }
                if let Some(segment_crcs) = &self.segment_crcs {
                    segment_crcs.read(&buf[..n])?;
                }
                if self.remaining_in_segment == 0 {
                    self.finish_current_packed_hash()?;
                }
                return Ok(n);
            }

            // Advance to next segment (may block on VolumeProvider).
            if !self.advance_segment()? {
                return Ok(0); // All segments consumed — EOF.
            }
        }
    }
}

/// A `Read` wrapper that monitors a shared volume tracker and records
/// compressed byte offsets at each volume transition.
///
/// Used in the LZ extraction path: wraps the reader chain (ChainedSegmentReader
/// + optional DecryptingReader), runs `read_to_end`, then provides the recorded
///   transitions for splitting decompressed output at volume boundaries.
pub struct VolumeTrackingReader<R: Read> {
    inner: R,
    volume_tracker: Arc<AtomicUsize>,
    bytes_read: u64,
    last_volume: usize,
    transitions: Vec<crate::decompress::VolumeTransition>,
    shared_transitions: Option<Arc<std::sync::Mutex<Vec<crate::decompress::VolumeTransition>>>>,
}

impl<R: Read> VolumeTrackingReader<R> {
    pub fn new(inner: R, volume_tracker: Arc<AtomicUsize>) -> Self {
        let initial_vol = volume_tracker.load(Ordering::Acquire);
        Self {
            inner,
            volume_tracker,
            bytes_read: 0,
            last_volume: initial_vol,
            transitions: Vec::new(),
            shared_transitions: None,
        }
    }

    pub fn with_shared_transitions(
        mut self,
        transitions: Arc<std::sync::Mutex<Vec<crate::decompress::VolumeTransition>>>,
    ) -> Self {
        self.shared_transitions = Some(transitions);
        self
    }
}

impl<R: Read> Read for VolumeTrackingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.bytes_read += n as u64;
            let current_vol = self.volume_tracker.load(Ordering::Acquire);
            if current_vol != self.last_volume {
                let transition = crate::decompress::VolumeTransition {
                    volume_index: current_vol,
                    compressed_offset: self.bytes_read - n as u64,
                };
                self.transitions.push(transition.clone());
                if let Some(ref shared) = self.shared_transitions
                    && let Ok(mut guard) = shared.lock()
                {
                    guard.push(transition);
                }
                self.last_volume = current_vol;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ArchiveFormat, CompressionInfo, FileAttributes, HostOs};
    use std::io::{Cursor, Read};
    use std::sync::Arc;

    // A reader error keeps its OS code, its kind and its payload through the
    // conversion; one that carries a `RarError` becomes that error.
    #[test]
    fn read_errors_keep_their_typed_cause() {
        let RarError::Io(error) = RarError::from(std::io::Error::from_raw_os_error(24)) else {
            panic!("an OS error stays an I/O error");
        };
        assert_eq!(error.raw_os_error(), Some(24));

        let short = std::io::Read::read_exact(&mut Cursor::new([0u8; 1]), &mut [0u8; 2])
            .expect_err("a short read fails");
        let RarError::Io(error) = RarError::from(short) else {
            panic!("a short read stays an I/O error");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(error.get_ref().is_none(), "the short read gains no payload");

        let provider = volume_provider_io_error(crate::volume::VolumeProviderError::Io {
            volume: 2,
            error: std::io::Error::from_raw_os_error(24),
        });
        let RarError::Io(error) = RarError::from(provider) else {
            panic!("a provider failure stays an I/O error");
        };
        let Some(crate::volume::VolumeProviderError::Io {
            volume: 2,
            error: inner,
        }) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<crate::volume::VolumeProviderError>())
        else {
            panic!("the provider's own error rides inside the I/O error");
        };
        assert_eq!(inner.raw_os_error(), Some(24));

        let unavailable =
            volume_provider_io_error(crate::volume::VolumeProviderError::Unavailable {
                volume: 3,
                reason: "never posted".into(),
            });
        assert!(matches!(
            unavailable
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<crate::volume::VolumeProviderError>()),
            Some(crate::volume::VolumeProviderError::Unavailable { volume: 3, .. })
        ));

        let wrapped = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            RarError::HeaderCrcMismatch {
                expected: 1,
                actual: 2,
            },
        );
        assert!(matches!(
            RarError::from(wrapped),
            RarError::HeaderCrcMismatch {
                expected: 1,
                actual: 2
            }
        ));
    }

    const SAMPLE_BLAKE2: [u8; 32] = [0x5a; 32];

    /// A split member whose header carries only a CRC keeps folding the CRC —
    /// the first header's value covers that volume's packed data, the
    /// whole-file value arrives with the final header — and computes no
    /// BLAKE2sp, because a header that names no BLAKE2sp digest never gains one
    /// in a later volume.
    #[test]
    fn streaming_hash_plan_crc_only_split_skips_blake2() {
        let plan = streaming_hash_plan(Some(0x1234_5678), None, true, true);
        assert_eq!(
            plan,
            StreamingHashPlan {
                crc32: true,
                blake2sp: false,
            }
        );
        assert!(plan.any());
    }

    /// A split member with no checksum at all in its first header still needs
    /// the CRC folded, so the final volume's whole-file value has something to
    /// compare against.
    #[test]
    fn streaming_hash_plan_split_without_first_header_checksum_still_folds_crc() {
        assert_eq!(
            streaming_hash_plan(None, None, true, true),
            StreamingHashPlan {
                crc32: true,
                blake2sp: false,
            }
        );
    }

    #[test]
    fn streaming_hash_plan_crc_only_unsplit_computes_crc_alone() {
        assert_eq!(
            streaming_hash_plan(Some(0x1234_5678), None, true, false),
            StreamingHashPlan {
                crc32: true,
                blake2sp: false,
            }
        );
    }

    #[test]
    fn streaming_hash_plan_blake2_split_computes_both() {
        assert_eq!(
            streaming_hash_plan(Some(0x1234_5678), Some(SAMPLE_BLAKE2), true, true),
            StreamingHashPlan {
                crc32: true,
                blake2sp: true,
            }
        );
    }

    #[test]
    fn streaming_hash_plan_blake2_unsplit_computes_blake2_alone() {
        assert_eq!(
            streaming_hash_plan(None, Some(SAMPLE_BLAKE2), true, false),
            StreamingHashPlan {
                crc32: false,
                blake2sp: true,
            }
        );
    }

    /// With verification off the caller hands down no expected values, and a
    /// split member is no reason to hash anything.
    #[test]
    fn streaming_hash_plan_without_verify_computes_nothing() {
        let plan = streaming_hash_plan(None, None, false, true);
        assert_eq!(
            plan,
            StreamingHashPlan {
                crc32: false,
                blake2sp: false,
            }
        );
        assert!(!plan.any());
    }

    /// RAR4 has no BLAKE2sp record at all, so its split members read exactly
    /// like a CRC-only RAR5 one.
    #[test]
    fn streaming_hash_plan_rar4_split_computes_crc_alone() {
        assert_eq!(
            streaming_hash_plan(Some(0xdead_beef), None, true, true),
            StreamingHashPlan {
                crc32: true,
                blake2sp: false,
            }
        );
    }

    /// Nothing computed means nothing to compare: a final volume's header that
    /// does name a BLAKE2sp digest must not fail a member whose data was never
    /// run through BLAKE2sp, because the whole-file CRC already verified it.
    #[test]
    fn verify_member_blake2_accepts_an_uncomputed_digest() {
        RarArchive::verify_member_blake2(
            "sample-member.bin",
            Some(SAMPLE_BLAKE2),
            None,
            false,
            None,
        )
        .expect("an expected digest with no computed digest is not a mismatch");
    }

    /// A first header typed as CRC and a final header typed as BLAKE2sp
    /// disagree on the hash type: a checksum failure, as the reference decoder
    /// reports it.
    #[test]
    fn continuation_blake2_fails_the_checksum_when_the_hash_type_changes() {
        let plan = streaming_hash_plan(Some(0x1234_5678), None, true, true);
        assert!(!plan.blake2sp);
        let err = continuation_blake2_expectation(
            "sample-member.bin",
            Some(0x1234_5678),
            None,
            Some(SAMPLE_BLAKE2),
            plan,
            true,
        )
        .unwrap_err();
        assert!(
            matches!(err, RarError::Blake2Mismatch { ref member } if member == "sample-member.bin")
        );
    }

    /// A first header that names no hash at all types nothing, so a final
    /// header's digest has nothing to disagree with and the member is
    /// accepted unchecked, as the reference decoder accepts it.
    #[test]
    fn continuation_blake2_accepts_a_digest_when_the_first_header_names_no_hash() {
        let plan = streaming_hash_plan(None, None, true, true);
        assert!(!plan.blake2sp);
        let expected = continuation_blake2_expectation(
            "sample-member.bin",
            None,
            None,
            Some(SAMPLE_BLAKE2),
            plan,
            true,
        )
        .unwrap();
        assert_eq!(expected, None);
    }

    /// When both headers name a digest the final volume's wins, as for the CRC.
    #[test]
    fn continuation_blake2_prefers_the_final_header() {
        let plan = streaming_hash_plan(None, Some([0x11; 32]), true, true);
        let expected = continuation_blake2_expectation(
            "sample-member.bin",
            None,
            Some([0x11; 32]),
            Some(SAMPLE_BLAKE2),
            plan,
            true,
        )
        .unwrap();
        assert_eq!(expected, Some(SAMPLE_BLAKE2));
    }

    /// A first header that names a digest keeps it when the final volume adds
    /// nothing.
    #[test]
    fn continuation_blake2_keeps_the_first_header_digest() {
        let plan = streaming_hash_plan(None, Some(SAMPLE_BLAKE2), true, true);
        let expected = continuation_blake2_expectation(
            "sample-member.bin",
            None,
            Some(SAMPLE_BLAKE2),
            None,
            plan,
            true,
        )
        .unwrap();
        assert_eq!(expected, Some(SAMPLE_BLAKE2));
    }

    /// With verification off nothing is compared and nothing is rejected.
    #[test]
    fn continuation_blake2_is_inert_without_verify() {
        let plan = streaming_hash_plan(None, None, false, true);
        let expected = continuation_blake2_expectation(
            "sample-member.bin",
            Some(0x1234_5678),
            None,
            Some(SAMPLE_BLAKE2),
            plan,
            false,
        )
        .unwrap();
        assert_eq!(expected, None);
    }

    struct TestVolumeProvider {
        data: Vec<u8>,
    }

    impl crate::volume::VolumeProvider for TestVolumeProvider {
        fn get_volume(
            &self,
            _index: usize,
        ) -> Result<Box<dyn crate::archive::ReadSeek>, crate::volume::VolumeProviderError> {
            Ok(Box::new(Cursor::new(self.data.clone())))
        }
    }

    fn test_rar3_symlink_header(expected_crc: Option<u32>) -> FileHeader {
        FileHeader {
            name: "link".into(),
            name_raw: Some(b"link".to_vec()),
            unpacked_size: Some(0),
            attributes: FileAttributes(0xA000),
            mtime: None,
            ctime: None,
            atime: None,
            data_crc32: expected_crc,
            data_hash: expected_crc.map(crate::types::DataHash::Crc32),
            compression: CompressionInfo {
                format: ArchiveFormat::Rar4,
                version: 29,
                solid: false,
                method: CompressionMethod::Store,
                dict_size: 0,
            },
            host_os: HostOs::Unix,
            is_directory: false,
            file_flags: 0,
            data_size: 0,
            split_before: false,
            split_after: false,
            data_offset: 0,
            is_encrypted: false,
            version: None,
            service_subdata: None,
        }
    }

    #[test]
    fn rar5_comment_text_stops_at_nul_like_rar_behavior() {
        assert_eq!(
            RarArchive::decode_rar5_comment_text(b"comment\0ignored"),
            "comment"
        );
    }

    #[test]
    fn rar5_comment_text_keeps_prefix_before_invalid_utf8_like_rar_behavior() {
        assert_eq!(
            RarArchive::decode_rar5_comment_text(b"hello/\xffignored"),
            "hello/"
        );
    }

    #[test]
    fn rar5_comment_text_decodes_overlong_utf8_like_rar_behavior() {
        assert_eq!(
            RarArchive::decode_rar5_comment_text(b"hello\xc0\xafworld"),
            "hello/world"
        );
    }

    #[test]
    fn rar5_windows_symlink_target_strips_absolute_prefix_like_rar_behavior() {
        assert_eq!(
            RarArchive::normalized_rar5_redirection_target(
                header::RedirectionType::WindowsSymlink,
                "\\??\\C:\\target"
            ),
            "C:/target"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn rar5_windows_absolute_symlink_is_relative_after_unix_normalization_like_rar_behavior() {
        let target = RarArchive::normalized_rar5_redirection_target(
            header::RedirectionType::WindowsSymlink,
            "\\??\\C:\\target",
        );

        assert!(crate::path::is_safe_symlink_target_for_archive_member(
            ArchiveFormat::Rar5,
            "link",
            "link",
            &target,
        ));
        assert!(
            matches!(
                RarArchive::ensure_safe_windows_reparse_target("\\??\\C:\\target", "link"),
                Err(RarError::UnsafeLinkTarget { .. })
            ),
            "raw Windows reparse creation still rejects absolute targets by default"
        );
    }

    #[test]
    fn rar5_windows_junction_reparse_names_match_rar_behavior_prefix_rules() {
        let substitute = RarArchive::windows_junction_substitute_name("/??/UNC/server/share");
        assert_eq!(substitute, "\\??\\UNC\\server\\share");
        assert_eq!(
            RarArchive::windows_junction_print_name(&substitute),
            "\\server\\share"
        );

        let relative = RarArchive::windows_junction_substitute_name("dir/target");
        assert_eq!(relative, "dir\\target");
        assert_eq!(
            RarArchive::windows_junction_print_name(&relative),
            "dir\\target"
        );
    }

    #[test]
    fn rar5_windows_junction_reparse_buffer_matches_rar_behavior_layout() {
        let buffer = RarArchive::windows_junction_reparse_buffer("dir/target").unwrap();

        assert_eq!(
            u32::from_le_bytes(buffer[0..4].try_into().unwrap()),
            WINDOWS_IO_REPARSE_TAG_MOUNT_POINT
        );
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[4..6].try_into().unwrap())),
            buffer.len() - 8
        );
        assert_eq!(u16::from_le_bytes(buffer[6..8].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(buffer[8..10].try_into().unwrap()), 0);

        let substitute = "dir\\target";
        let substitute_bytes = substitute.encode_utf16().count() * 2;
        let print_offset = (substitute.encode_utf16().count() + 1) * 2;
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[10..12].try_into().unwrap())),
            substitute_bytes
        );
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[12..14].try_into().unwrap())),
            print_offset
        );
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[14..16].try_into().unwrap())),
            substitute_bytes
        );
    }

    #[test]
    fn rar5_windows_reparse_absolute_targets_are_blocked_like_rar_behavior_default() {
        for target in [
            "\\??\\C:\\target",
            "\\?\\C:\\target",
            "\\.\\C:\\target",
            "\\rooted",
            "/??/UNC/server/share",
            "/?/C:/target",
            "/rooted",
            "C:\\target",
            "C:/target",
            "\\\\server\\share",
            "//server/share",
        ] {
            assert!(RarArchive::windows_reparse_target_is_absolute(target));
            assert!(
                matches!(
                    RarArchive::ensure_safe_windows_reparse_target(target, "link"),
                    Err(RarError::UnsafeLinkTarget { .. })
                ),
                "expected {target:?} to be rejected"
            );
        }

        for target in [
            "C:relative",
            "dir\\target",
            "dir/target",
            ".\\target",
            "./target",
        ] {
            assert!(!RarArchive::windows_reparse_target_is_absolute(target));
            RarArchive::ensure_safe_windows_reparse_target(target, "link").unwrap();
        }
    }

    #[test]
    fn rar5_windows_symlink_reparse_buffer_matches_rar_behavior_layout() {
        let buffer = RarArchive::windows_symlink_reparse_buffer("dir/target").unwrap();

        assert_eq!(
            u32::from_le_bytes(buffer[0..4].try_into().unwrap()),
            WINDOWS_IO_REPARSE_TAG_SYMLINK
        );
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[4..6].try_into().unwrap())),
            buffer.len() - 8
        );
        assert_eq!(u16::from_le_bytes(buffer[6..8].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(buffer[8..10].try_into().unwrap()), 0);

        let substitute = "dir\\target";
        let substitute_bytes = substitute.encode_utf16().count() * 2;
        let print_offset = (substitute.encode_utf16().count() + 1) * 2;
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[10..12].try_into().unwrap())),
            substitute_bytes
        );
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[12..14].try_into().unwrap())),
            print_offset
        );
        assert_eq!(
            usize::from(u16::from_le_bytes(buffer[14..16].try_into().unwrap())),
            substitute_bytes
        );
        assert_eq!(
            u32::from_le_bytes(buffer[16..20].try_into().unwrap()),
            WINDOWS_SYMLINK_FLAG_RELATIVE
        );
    }

    #[test]
    fn windows_filetime_interval_conversion_matches_rar_behavior_epoch() {
        assert_eq!(
            RarArchive::windows_filetime_intervals(std::time::UNIX_EPOCH).unwrap(),
            116_444_736_000_000_000
        );
        assert_eq!(
            RarArchive::windows_filetime_intervals(
                std::time::UNIX_EPOCH + std::time::Duration::new(1, 987_654_321)
            )
            .unwrap(),
            116_444_736_019_876_543
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_output_mode_preserves_supported_unix_and_darwin_modes() {
        let mut fh = test_rar3_symlink_header(None);
        fh.is_directory = false;

        fh.host_os = HostOs::Unix;
        fh.attributes = FileAttributes(0o100755);
        assert_eq!(RarArchive::unix_output_mode(&fh), Some(0o755));

        fh.host_os = HostOs::Darwin;
        fh.compression.format = ArchiveFormat::Rar5;
        fh.attributes = FileAttributes(0o120700);
        assert_eq!(RarArchive::unix_output_mode(&fh), Some(0o700));

        fh.attributes = FileAttributes(0);
        assert_eq!(RarArchive::unix_output_mode(&fh), Some(0));
    }

    #[cfg(unix)]
    #[test]
    fn unix_output_mode_sets_no_mode_for_windows_origin() {
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Windows;

        fh.is_directory = true;
        fh.attributes = FileAttributes(0x10);
        assert_eq!(RarArchive::unix_output_mode(&fh), None);

        // Read-only is no longer turned into 0o444.
        fh.is_directory = false;
        fh.attributes = FileAttributes(0x01);
        assert_eq!(RarArchive::unix_output_mode(&fh), None);

        fh.attributes = FileAttributes(0x20);
        assert_eq!(RarArchive::unix_output_mode(&fh), None);
    }

    #[cfg(unix)]
    #[test]
    fn unix_output_mode_sets_no_mode_for_unsupported_hosts() {
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Unknown(0);

        fh.is_directory = false;
        assert_eq!(RarArchive::unix_output_mode(&fh), None);

        fh.is_directory = true;
        assert_eq!(RarArchive::unix_output_mode(&fh), None);

        // RAR4 `HSYS_MACOS` is a legacy marker, not POSIX mode storage.
        fh.host_os = HostOs::Darwin;
        fh.compression.format = ArchiveFormat::Rar4;
        fh.attributes = FileAttributes(0o100750);
        fh.is_directory = false;
        assert_eq!(RarArchive::unix_output_mode(&fh), None);
    }

    #[cfg(unix)]
    #[test]
    fn apply_unix_permissions_leaves_other_os_members_at_their_creation_mode() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let mode_of =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;

        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Unix;
        fh.attributes = FileAttributes(0o100750);
        fh.is_directory = false;
        let unix_path = temp.path().join("unix.bin");
        std::fs::write(&unix_path, b"mode").unwrap();
        RarArchive::apply_unix_permissions(&fh, &unix_path).unwrap();
        assert_eq!(mode_of(&unix_path), 0o750);

        // A Windows read-only file keeps what `File::create` produced.
        let path = temp.path().join("windows.bin");
        std::fs::write(&path, b"mode").unwrap();
        let created = mode_of(&path);
        fh.host_os = HostOs::Windows;
        fh.attributes = FileAttributes(0x01);
        RarArchive::apply_unix_permissions(&fh, &path).unwrap();
        assert_eq!(mode_of(&path), created);

        let dir = temp.path().join("dir");
        std::fs::create_dir(&dir).unwrap();
        let created = mode_of(&dir);
        fh.is_directory = true;
        fh.attributes = FileAttributes(0x10);
        RarArchive::apply_unix_permissions(&fh, &dir).unwrap();
        assert_eq!(mode_of(&dir), created);
    }

    #[cfg(unix)]
    #[test]
    fn regular_output_replaces_symlinks_in_its_parents_and_name() {
        use std::io::Write;

        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("file.bin"), b"outside bytes").unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("parent")).unwrap();

        let out_path = root.join("parent/file.bin");
        let (mut file, resolved) = RarArchive::create_regular_output_file_for_member(
            "parent/file.bin",
            &out_path,
            &Default::default(),
        )
        .unwrap();
        file.write_all(b"inside").unwrap();
        drop(file);
        assert_eq!(resolved, out_path);
        let parent = std::fs::symlink_metadata(root.join("parent")).unwrap();
        assert!(parent.is_dir() && !parent.file_type().is_symlink());
        assert_eq!(std::fs::read(&out_path).unwrap(), b"inside");
        assert_eq!(
            std::fs::read(outside.join("file.bin")).unwrap(),
            b"outside bytes"
        );

        // A symlink at the output name itself is replaced, not written through.
        std::fs::remove_file(&out_path).unwrap();
        std::os::unix::fs::symlink(outside.join("file.bin"), &out_path).unwrap();
        let (mut file, _) = RarArchive::create_regular_output_file_for_member(
            "parent/file.bin",
            &out_path,
            &Default::default(),
        )
        .unwrap();
        file.write_all(b"again").unwrap();
        drop(file);
        assert!(
            !std::fs::symlink_metadata(&out_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(outside.join("file.bin")).unwrap(),
            b"outside bytes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn strip_privileged_mode_bits_follows_rar_behavior() {
        // Files lose both bits, directories only set-user-ID, root keeps all.
        let strip = RarArchive::strip_privileged_mode_bits;
        assert_eq!(strip(0o4755, false, false), 0o755);
        assert_eq!(strip(0o2755, false, false), 0o755);
        assert_eq!(strip(0o6755, false, false), 0o755);
        assert_eq!(strip(0o1777, false, false), 0o1777);
        assert_eq!(strip(0o6755, true, false), 0o2755);
        assert_eq!(strip(0o2775, true, false), 0o2775);
        assert_eq!(strip(0o6755, false, true), 0o6755);
        assert_eq!(strip(0o6755, true, true), 0o6755);
    }

    #[cfg(unix)]
    #[test]
    fn unix_output_mode_strips_set_id_bits_unless_root() {
        let is_root = unsafe { libc::geteuid() } == 0;
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Unix;

        fh.is_directory = false;
        for (header, stripped) in [(0o4755_u32, 0o755), (0o2755, 0o755), (0o6755, 0o755)] {
            fh.attributes = FileAttributes(u64::from(0o100000 | header));
            let expected = if is_root { header } else { stripped };
            assert_eq!(RarArchive::unix_output_mode(&fh), Some(expected));
        }

        fh.is_directory = true;
        fh.attributes = FileAttributes(0o040000 | 0o6755);
        let expected = if is_root { 0o6755 } else { 0o2755 };
        assert_eq!(RarArchive::unix_output_mode(&fh), Some(expected));
    }

    #[cfg(unix)]
    #[test]
    fn apply_unix_permissions_strips_set_id_bits_on_disk_unless_root() {
        use std::os::unix::fs::PermissionsExt;

        let is_root = unsafe { libc::geteuid() } == 0;
        let temp = tempfile::tempdir().unwrap();
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Unix;

        fh.is_directory = false;
        for (index, header) in [0o4755_u32, 0o2755, 0o6755].into_iter().enumerate() {
            let path = temp.path().join(format!("setid-{index}.bin"));
            std::fs::write(&path, b"mode").unwrap();
            fh.attributes = FileAttributes(u64::from(0o100000 | header));
            RarArchive::apply_unix_permissions(&fh, &path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, if is_root { header } else { 0o755 });
        }

        // A non-root user may not be able to set set-group-ID on a directory
        // whose group it is not in; the temp dir is created with the user's
        // own group, so the bit sticks when it is kept.
        let dir = temp.path().join("setid-dir");
        std::fs::create_dir(&dir).unwrap();
        fh.is_directory = true;
        fh.attributes = FileAttributes(0o040000 | 0o6755);
        RarArchive::apply_unix_permissions(&fh, &dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode & 0o4000, if is_root { 0o4000 } else { 0 });
        assert_eq!(mode & 0o777, 0o755);
    }

    /// A directory member unpacked to a path with no final name (the current
    /// directory, the root, a path ending in `..`) is accepted as the
    /// existing directory the caller named, and its metadata goes by path.
    #[cfg(unix)]
    #[test]
    fn directory_output_without_a_final_name_is_accepted() {
        let temp = tempfile::tempdir().unwrap();
        let nested = temp.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        let up = nested.join("..");
        for out_path in [
            std::path::Path::new("."),
            std::path::Path::new("./"),
            std::path::Path::new("/"),
            up.as_path(),
        ] {
            let (resolved, handle) =
                RarArchive::ensure_output_directory_with_handle_for_member("dir", out_path, true)
                    .unwrap_or_else(|error| panic!("{}: {error}", out_path.display()));
            assert_eq!(resolved, out_path);
            assert!(handle.is_none(), "{}", out_path.display());
        }
        let file = temp.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let not_dir = file.join("..");
        assert!(
            RarArchive::ensure_output_directory_with_handle_for_member("dir", &not_dir, true)
                .is_err()
        );
    }

    /// Metadata set through the output's handle lands on the file or
    /// directory extracted even after its name is swapped for a symlink to
    /// another file, and gives the same mode and times the path form gives.
    #[cfg(unix)]
    #[test]
    fn output_metadata_by_handle_follows_the_output_not_its_name() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000);
        let atime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_400_000_000);
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Unix;
        fh.mtime = Some(mtime);
        fh.atime = Some(atime);
        let options = ExtractOptions::default();

        for is_directory in [false, true] {
            let tag = if is_directory { "dir" } else { "file" };
            fh.is_directory = is_directory;
            fh.attributes = FileAttributes(if is_directory {
                0o040000 | 0o750
            } else {
                0o100000 | 0o640
            });
            let victim = temp.path().join(format!("victim-{tag}"));
            std::fs::write(&victim, b"victim").unwrap();
            std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
            let victim_before = std::fs::metadata(&victim).unwrap();

            let out = temp.path().join(format!("out-{tag}"));
            let handle = if is_directory {
                std::fs::create_dir(&out).unwrap();
                std::fs::File::open(&out).unwrap()
            } else {
                std::fs::File::create(&out).unwrap()
            };
            let moved = temp.path().join(format!("moved-{tag}"));
            std::fs::rename(&out, &moved).unwrap();
            std::os::unix::fs::symlink(&victim, &out).unwrap();

            RarArchive::apply_output_metadata_to_handle(&fh, None, &options, &handle, &out)
                .unwrap();

            let extracted = std::fs::metadata(&moved).unwrap();
            assert_eq!(
                extracted.permissions().mode() & 0o7777,
                if is_directory { 0o750 } else { 0o640 }
            );
            assert_eq!(extracted.modified().unwrap(), mtime);
            assert_eq!(extracted.accessed().unwrap(), atime);
            let victim_after = std::fs::metadata(&victim).unwrap();
            assert_eq!(victim_after.permissions().mode() & 0o7777, 0o600);
            assert_eq!(
                victim_after.modified().unwrap(),
                victim_before.modified().unwrap()
            );

            // The path form, on a fresh output, gives the same mode and times.
            let by_path = temp.path().join(format!("by-path-{tag}"));
            if is_directory {
                std::fs::create_dir(&by_path).unwrap();
            } else {
                std::fs::write(&by_path, b"").unwrap();
            }
            RarArchive::apply_output_metadata(&fh, None, &options, &by_path).unwrap();
            let by_path = std::fs::metadata(&by_path).unwrap();
            assert_eq!(
                by_path.permissions().mode() & 0o7777,
                extracted.permissions().mode() & 0o7777
            );
            assert_eq!(by_path.modified().unwrap(), extracted.modified().unwrap());
            assert_eq!(by_path.accessed().unwrap(), extracted.accessed().unwrap());
        }
    }

    /// A directory member gets its metadata through a handle the held parent
    /// opened, and only when there is metadata to set. (A file member name
    /// ending in a separator keeping the path form's `ENOTDIR` is pinned by
    /// `encoded_rar4_names_stay_names` in `tests/advisories.rs`.)
    #[cfg(unix)]
    #[test]
    fn extracted_directory_metadata_goes_through_the_held_parent() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let out = temp.path().join("parent/child");
        let (path, handle) =
            RarArchive::ensure_output_directory_with_handle_for_member("parent/child", &out, true)
                .unwrap();
        assert_eq!(path, out);
        let handle = handle.expect("a readable directory output opens");
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Unix;
        fh.is_directory = true;
        fh.attributes = FileAttributes(0o040000 | 0o705);
        RarArchive::apply_output_metadata_to_handle(
            &fh,
            None,
            &ExtractOptions::default(),
            &handle,
            &out,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o7777,
            0o705
        );

        // Nothing asked for, nothing opened.
        let (_, handle) = RarArchive::ensure_output_directory_with_handle_for_member(
            "parent/other",
            &temp.path().join("parent/other"),
            false,
        )
        .unwrap();
        assert!(handle.is_none());
    }

    #[test]
    fn windows_output_attributes_map_only_supported_os_behavior() {
        let mut fh = test_rar3_symlink_header(None);
        fh.attributes = FileAttributes(0o100755);
        fh.host_os = HostOs::Unix;
        fh.is_directory = false;
        assert_eq!(
            RarArchive::windows_output_attributes(&fh),
            WINDOWS_FILE_ATTRIBUTE_ARCHIVE
        );

        fh.host_os = HostOs::Darwin;
        fh.is_directory = true;
        assert_eq!(
            RarArchive::windows_output_attributes(&fh),
            WINDOWS_FILE_ATTRIBUTE_DIRECTORY
        );

        fh.host_os = HostOs::Unknown(0);
        fh.is_directory = false;
        assert_eq!(
            RarArchive::windows_output_attributes(&fh),
            WINDOWS_FILE_ATTRIBUTE_ARCHIVE
        );

        fh.host_os = HostOs::Windows;
        fh.attributes = FileAttributes(u64::from(
            WINDOWS_FILE_ATTRIBUTE_READONLY
                | WINDOWS_FILE_ATTRIBUTE_HIDDEN
                | WINDOWS_FILE_ATTRIBUTE_ARCHIVE,
        ));
        assert_eq!(
            RarArchive::windows_output_attributes(&fh),
            WINDOWS_FILE_ATTRIBUTE_READONLY
                | WINDOWS_FILE_ATTRIBUTE_HIDDEN
                | WINDOWS_FILE_ATTRIBUTE_ARCHIVE
        );
    }

    #[test]
    fn windows_stream_restore_clears_only_readonly_before_ads_write() {
        let attributes = WINDOWS_FILE_ATTRIBUTE_READONLY
            | WINDOWS_FILE_ATTRIBUTE_HIDDEN
            | WINDOWS_FILE_ATTRIBUTE_ARCHIVE;
        assert_eq!(
            RarArchive::windows_attributes_without_readonly(attributes),
            WINDOWS_FILE_ATTRIBUTE_HIDDEN | WINDOWS_FILE_ATTRIBUTE_ARCHIVE
        );
    }

    #[test]
    fn windows_overwrite_prepare_allows_missing_path_like_rar_behavior_replace_flow() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.bin");
        RarArchive::clear_windows_readonly_before_overwrite(&missing).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_output_replaces_final_symlink_before_metadata_restore() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("marker"), b"keep").unwrap();
        let out_path = temp.path().join("dir");
        std::os::unix::fs::symlink(&outside, &out_path).unwrap();

        RarArchive::ensure_output_directory_for_member("dir", &out_path).unwrap();

        let metadata = std::fs::symlink_metadata(&out_path).unwrap();
        assert!(metadata.is_dir());
        assert!(!metadata.file_type().is_symlink());
        assert_eq!(std::fs::read(outside.join("marker")).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn directory_output_replaces_parent_symlink_before_creating_child() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("marker"), b"keep").unwrap();
        let parent = temp.path().join("parent");
        std::os::unix::fs::symlink(&outside, &parent).unwrap();
        let out_path = parent.join("child");

        RarArchive::ensure_output_directory_for_member("parent/child", &out_path).unwrap();

        let parent_metadata = std::fs::symlink_metadata(&parent).unwrap();
        assert!(parent_metadata.is_dir());
        assert!(!parent_metadata.file_type().is_symlink());
        assert!(out_path.is_dir());
        assert_eq!(std::fs::read(outside.join("marker")).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn directory_output_retries_with_rar_behavior_windows_share_name_after_create_failure() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("bad?dir");
        let fallback = temp.path().join("bad_dir");
        std::fs::write(&original, b"existing file").unwrap();

        let resolved =
            RarArchive::ensure_output_directory_for_member("bad?dir", &original).unwrap();

        assert_eq!(resolved, fallback);
        assert_eq!(std::fs::read(&original).unwrap(), b"existing file");
        assert!(fallback.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn regular_output_retries_with_rar_behavior_windows_share_name_after_create_failure() {
        use std::io::Write;

        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("bad?file.bin");
        let fallback = temp.path().join("bad_file.bin");
        std::fs::create_dir(&original).unwrap();

        let (mut file, resolved) = RarArchive::create_regular_output_file_for_member(
            "bad?file.bin",
            &original,
            &Default::default(),
        )
        .unwrap();
        file.write_all(b"fallback bytes").unwrap();
        drop(file);

        assert_eq!(resolved, fallback);
        assert!(original.is_dir());
        assert_eq!(std::fs::read(fallback).unwrap(), b"fallback bytes");
    }

    /// Owner restore follows a link only when the caller asks; a symlink
    /// member uses `lchown` on every Unix. On Apple targets this departs from
    /// RAR, which follows the link there.
    #[test]
    fn unix_owner_chown_follows_links_only_when_asked_on_every_platform() {
        assert!(RarArchive::unix_owner_chown_follows_links(true));
        assert!(!RarArchive::unix_owner_chown_follows_links(false));
    }

    /// Restoring a symlink member's group changes the link itself and leaves
    /// its target alone. Uses a supplementary group of this process, which
    /// any user may hand a file it owns; skipped when there is none.
    #[cfg(unix)]
    #[test]
    fn unix_owner_restore_on_a_symlink_never_reaches_its_target() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("outside.bin");
        std::fs::write(&target, b"target").unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let target_gid = std::fs::metadata(&target).unwrap().gid();
        let link_gid = std::fs::symlink_metadata(&link).unwrap().gid();

        // SAFETY: a zero-length query returns the count and writes nothing.
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        assert!(count >= 0);
        let mut groups = vec![0 as libc::gid_t; count as usize];
        // SAFETY: `groups` holds `count` entries.
        let count = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        assert!(count >= 0);
        groups.truncate(count as usize);
        let Some(other) = groups.into_iter().find(|&gid| {
            u64::from(gid) != u64::from(target_gid) && u64::from(gid) != u64::from(link_gid)
        }) else {
            return;
        };

        let owner = crate::types::UnixOwnerInfo {
            gid: Some(u64::from(other)),
            ..Default::default()
        };
        RarArchive::apply_unix_owner(Some(&owner), &link, false).unwrap();
        assert_eq!(std::fs::metadata(&target).unwrap().gid(), target_gid);
        assert_eq!(
            u64::from(std::fs::symlink_metadata(&link).unwrap().gid()),
            u64::from(other)
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_owner_restore_failure_is_best_effort_like_rar_behavior() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.bin");
        let owner = crate::types::UnixOwnerInfo {
            uid: Some(0),
            gid: Some(0),
            ..Default::default()
        };

        RarArchive::apply_unix_owner(Some(&owner), &missing, true).unwrap();
    }

    #[test]
    fn unix_regular_file_times_use_now_for_missing_counterpart_like_rar_behavior() {
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let atime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(2_000);
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(3_000);

        let (actual_atime, actual_mtime) =
            RarArchive::unix_regular_file_times(Some(mtime), None, now).unwrap();
        assert_eq!(actual_atime, filetime::FileTime::from_system_time(now));
        assert_eq!(actual_mtime, filetime::FileTime::from_system_time(mtime));

        let (actual_atime, actual_mtime) =
            RarArchive::unix_regular_file_times(None, Some(atime), now).unwrap();
        assert_eq!(actual_atime, filetime::FileTime::from_system_time(atime));
        assert_eq!(actual_mtime, filetime::FileTime::from_system_time(now));

        let (actual_atime, actual_mtime) =
            RarArchive::unix_regular_file_times(Some(mtime), Some(atime), now).unwrap();
        assert_eq!(actual_atime, filetime::FileTime::from_system_time(atime));
        assert_eq!(actual_mtime, filetime::FileTime::from_system_time(mtime));

        assert!(RarArchive::unix_regular_file_times(None, None, now).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn regular_output_timestamp_failures_are_best_effort_like_rar_behavior() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing.bin");
        let mut fh = test_rar3_symlink_header(None);
        fh.mtime = Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000));

        RarArchive::apply_output_times(&fh, &missing).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unix_owner_mode_restore_round_trips_followed_mode_like_rar_behavior() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("mode.bin");
        std::fs::write(&path, b"mode").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o640);
        std::fs::set_permissions(&path, permissions).unwrap();

        let original = RarArchive::unix_followed_mode(&path).unwrap();
        let mut changed = std::fs::metadata(&path).unwrap().permissions();
        changed.set_mode(0o600);
        std::fs::set_permissions(&path, changed).unwrap();

        RarArchive::restore_unix_followed_mode(&path, original).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn rar5_hardlink_target_keeps_prefix_after_slash_to_native_like_rar_behavior() {
        assert_eq!(
            RarArchive::normalized_rar5_redirection_target(
                header::RedirectionType::Hardlink,
                "\\??\\C:\\target"
            ),
            // On Windows the target is rewritten as member names are, so that
            // it names the file the member was extracted to.
            if cfg!(windows) {
                "__/C_/target"
            } else {
                "??/C:/target"
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_output_restores_shared_inode_attributes_like_rar_behavior() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source.bin");
        let out_path = temp.path().join("copy.bin");
        std::fs::write(&source, b"linked bytes").unwrap();
        let mut permissions = std::fs::metadata(&source).unwrap().permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(&source, permissions).unwrap();

        let mut fh = test_rar3_symlink_header(None);
        fh.attributes = FileAttributes(0o777);
        fh.host_os = HostOs::Unix;

        RarArchive::create_hardlink_output(
            &fh,
            "copy.bin",
            "copy.bin",
            "source.bin",
            true,
            &out_path,
        )
        .unwrap();

        assert_eq!(std::fs::read(&out_path).unwrap(), b"linked bytes");
        assert_eq!(
            std::fs::metadata(&source).unwrap().permissions().mode() & 0o777,
            0o777
        );
        assert_eq!(
            std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
            0o777
        );
    }

    /// An extraction root holding `dir -> outside` (a pre-existing or
    /// earlier-extracted directory symlink), `chain -> dir`, and an in-root
    /// `alias -> real`, plus an outside file with mode 0600.
    #[cfg(unix)]
    struct SymlinkedTargetTree {
        _temp: tempfile::TempDir,
        root: std::path::PathBuf,
        outside: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl SymlinkedTargetTree {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;

            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let outside = temp.path().join("outside");
            std::fs::create_dir_all(root.join("real")).unwrap();
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(outside.join("file.bin"), b"outside bytes").unwrap();
            std::fs::set_permissions(
                outside.join("file.bin"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            std::fs::write(root.join("real/file.bin"), b"inside bytes").unwrap();
            std::os::unix::fs::symlink(&outside, root.join("dir")).unwrap();
            std::os::unix::fs::symlink(root.join("dir"), root.join("chain")).unwrap();
            std::os::unix::fs::symlink("real", root.join("alias")).unwrap();
            Self {
                _temp: temp,
                root,
                outside,
            }
        }

        fn assert_outside_untouched(&self) {
            use std::os::unix::fs::MetadataExt;

            let metadata = std::fs::metadata(self.outside.join("file.bin")).unwrap();
            assert_eq!(metadata.mode() & 0o7777, 0o600);
            assert_eq!(metadata.nlink(), 1);
            assert_eq!(
                std::fs::read(self.outside.join("file.bin")).unwrap(),
                b"outside bytes"
            );
            let names: Vec<_> = std::fs::read_dir(&self.outside)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(names, vec![std::ffi::OsString::from("file.bin")]);
        }
    }

    #[cfg(unix)]
    fn unix_mode_header(mode: u64) -> FileHeader {
        let mut fh = test_rar3_symlink_header(None);
        fh.attributes = FileAttributes(mode);
        fh.host_os = HostOs::Unix;
        fh.compression.format = ArchiveFormat::Rar5;
        fh
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_target_through_a_symlink_is_refused_like_unrar_7_30() {
        let tree = SymlinkedTargetTree::new();
        let fh = unix_mode_header(0o100777);
        for target in ["dir/file.bin", "chain/file.bin", "alias/file.bin"] {
            let out_path = tree.root.join("link.bin");
            let err = RarArchive::create_hardlink_output(
                &fh, "link.bin", "link.bin", target, true, &out_path,
            )
            .unwrap_err();
            assert!(
                matches!(&err, RarError::UnsafeLinkTarget { member, target: t }
                    if member == "link.bin" && t == target),
                "{target}: {err:?}"
            );
            assert!(std::fs::symlink_metadata(&out_path).is_err(), "{target}");
            tree.assert_outside_untouched();
        }
    }

    #[cfg(unix)]
    #[test]
    fn refused_hardlink_keeps_an_existing_output() {
        let tree = SymlinkedTargetTree::new();
        let out_path = tree.root.join("link.bin");
        std::fs::write(&out_path, b"existing").unwrap();
        let err = RarArchive::create_hardlink_output(
            &unix_mode_header(0o100644),
            "link.bin",
            "link.bin",
            "dir/file.bin",
            true,
            &out_path,
        )
        .unwrap_err();
        assert!(matches!(err, RarError::UnsafeLinkTarget { .. }));
        assert_eq!(std::fs::read(&out_path).unwrap(), b"existing");
    }

    #[cfg(unix)]
    #[test]
    fn nested_hardlink_through_real_directories_still_links() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tree = SymlinkedTargetTree::new();
        std::fs::create_dir(tree.root.join("sub")).unwrap();
        let out_path = tree.root.join("sub/link.bin");
        RarArchive::create_hardlink_output(
            &unix_mode_header(0o100640),
            "sub/link.bin",
            "sub/link.bin",
            "real/file.bin",
            true,
            &out_path,
        )
        .unwrap();
        let link = std::fs::metadata(&out_path).unwrap();
        let source = std::fs::metadata(tree.root.join("real/file.bin")).unwrap();
        assert_eq!(link.ino(), source.ino());
        assert_eq!(source.nlink(), 2);
        assert_eq!(source.permissions().mode() & 0o7777, 0o640);
        tree.assert_outside_untouched();
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_dotdot_target_still_resolves_from_the_root() {
        use std::os::unix::fs::MetadataExt;

        let tree = SymlinkedTargetTree::new();
        std::fs::create_dir(tree.root.join("sub")).unwrap();
        let out_path = tree.root.join("sub/link.bin");
        RarArchive::create_hardlink_output(
            &unix_mode_header(0o100644),
            "sub/link.bin",
            "sub/link.bin",
            "sub/../real/file.bin",
            true,
            &out_path,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&out_path).unwrap().ino(),
            std::fs::metadata(tree.root.join("real/file.bin"))
                .unwrap()
                .ino()
        );
    }

    #[cfg(unix)]
    #[test]
    fn filecopy_source_through_a_symlink_is_refused() {
        let tree = SymlinkedTargetTree::new();
        let mut archive = empty_rar5_archive();
        let mut fh = unix_mode_header(0o100644);
        fh.name = "copy.bin".to_string();
        for target in ["dir/file.bin", "chain/file.bin", "alias/file.bin"] {
            let out_path = tree.root.join("copy.bin");
            let err = archive
                .extract_link_member_to_file(
                    0,
                    &ExtractOptions::default(),
                    &fh,
                    None,
                    Some(header::Redirection {
                        redir_type: header::RedirectionType::FileCopy,
                        target: target.to_string(),
                        target_raw: Some(target.as_bytes().to_vec()),
                        target_is_directory: false,
                    }),
                    &out_path,
                )
                .unwrap_err();
            assert!(
                matches!(err, RarError::UnsafeLinkTarget { .. }),
                "{target}: {err:?}"
            );
            assert!(std::fs::symlink_metadata(&out_path).is_err(), "{target}");
            tree.assert_outside_untouched();
        }
    }

    #[cfg(unix)]
    #[test]
    fn filecopy_source_through_real_directories_still_copies() {
        use std::os::unix::fs::MetadataExt;

        let tree = SymlinkedTargetTree::new();
        let mut archive = empty_rar5_archive();
        let mut fh = unix_mode_header(0o100644);
        fh.name = "copy.bin".to_string();
        let out_path = tree.root.join("copy.bin");
        let written = archive
            .extract_link_member_to_file(
                0,
                &ExtractOptions::default(),
                &fh,
                None,
                Some(header::Redirection {
                    redir_type: header::RedirectionType::FileCopy,
                    target: "real/file.bin".to_string(),
                    target_raw: Some(b"real/file.bin".to_vec()),
                    target_is_directory: false,
                }),
                &out_path,
            )
            .unwrap();
        assert_eq!(written, Some(b"inside bytes".len() as u64));
        assert_eq!(std::fs::read(&out_path).unwrap(), b"inside bytes");
        assert_ne!(
            std::fs::metadata(&out_path).unwrap().ino(),
            std::fs::metadata(tree.root.join("real/file.bin"))
                .unwrap()
                .ino()
        );
        assert_eq!(std::fs::metadata(&out_path).unwrap().mode() & 0o7777, 0o644);
    }

    #[cfg(unix)]
    #[test]
    fn filecopy_fallback_copy_matches_std_copy() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let temp = tempfile::tempdir().unwrap();
        // Past one read buffer and not a multiple of any chunk size.
        let bytes: Vec<u8> = (0..(3 << 20) + 4093)
            .map(|at| (at * 31 % 251) as u8)
            .collect();
        for mode in [0o644, 0o600, 0o755] {
            let source = temp.path().join(format!("source-{mode:o}.tmp"));
            std::fs::write(&source, &bytes).unwrap();
            std::fs::set_permissions(&source, std::fs::Permissions::from_mode(mode)).unwrap();
            let ours = temp.path().join(format!("ours-{mode:o}.bin"));
            let theirs = temp.path().join(format!("std-{mode:o}.bin"));
            let written = RarArchive::copy_existing_filecopy_source(&source, &ours).unwrap();
            let expected = std::fs::copy(&source, &theirs).unwrap();
            assert_eq!(written, expected);
            assert_eq!(written, bytes.len() as u64);
            assert_eq!(std::fs::read(&ours).unwrap(), bytes);
            assert_eq!(
                std::fs::metadata(&ours).unwrap().mode(),
                std::fs::metadata(&theirs).unwrap().mode()
            );
        }

        // An existing destination is truncated and given the source mode.
        let source = temp.path().join("short.tmp");
        std::fs::write(&source, b"short").unwrap();
        let existing = temp.path().join("existing.bin");
        std::fs::write(&existing, &bytes).unwrap();
        assert_eq!(
            RarArchive::copy_existing_filecopy_source(&source, &existing).unwrap(),
            5
        );
        assert_eq!(std::fs::read(&existing).unwrap(), b"short");

        // An empty source copies as an empty file.
        let empty = temp.path().join("empty.tmp");
        std::fs::write(&empty, b"").unwrap();
        let out = temp.path().join("empty.bin");
        assert_eq!(
            RarArchive::copy_existing_filecopy_source(&empty, &out).unwrap(),
            0
        );
        assert_eq!(std::fs::metadata(&out).unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn filecopy_fallback_copy_does_not_follow_a_symlinked_temporary() {
        let temp = tempfile::tempdir().unwrap();
        let secret = temp.path().join("elsewhere.bin");
        std::fs::write(&secret, b"not for the output").unwrap();
        let source = temp.path().join(".weaver-unrar-filecopy-swapped.tmp");
        std::os::unix::fs::symlink(&secret, &source).unwrap();
        let out = temp.path().join("copy.bin");
        let err = RarArchive::copy_existing_filecopy_source(&source, &out).unwrap_err();
        assert!(matches!(err, RarError::Io(_)), "{err:?}");
        assert!(std::fs::symlink_metadata(&out).is_err());

        let directory = temp.path().join("dir.tmp");
        std::fs::create_dir(&directory).unwrap();
        let err = RarArchive::copy_existing_filecopy_source(&directory, &out).unwrap_err();
        assert!(err.to_string().contains("is not a regular file"), "{err:?}");
        assert!(std::fs::symlink_metadata(&out).is_err());
    }

    /// Windows: a directory junction or directory symlink in a hard-link
    /// target path is a reparse point and is refused.
    #[cfg(windows)]
    #[test]
    fn hardlink_target_through_a_junction_or_dir_symlink_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("file.bin"), b"outside bytes").unwrap();

        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Windows;
        fh.attributes = FileAttributes(0x20);
        fh.compression.format = ArchiveFormat::Rar5;

        let mut cases = Vec::new();
        // Junctions need no privilege; build one with the crate's own
        // mount-point writer, aimed at the absolute outside directory.
        let junction_target = format!("/??/{}", outside.display().to_string().replace('\\', "/"));
        let junction =
            RarArchive::windows_junction_reparse_buffer(&junction_target).and_then(|buffer| {
                RarArchive::create_windows_reparse_point(&root.join("junction"), true, buffer)
            });
        junction.expect("create a directory junction");
        cases.push("junction/file.bin");
        // Directory symlinks need Developer Mode or the symlink privilege.
        if std::os::windows::fs::symlink_dir(&outside, root.join("dirlink")).is_ok() {
            cases.push("dirlink/file.bin");
        }
        for target in cases {
            let out_path = root.join("link.bin");
            let err = RarArchive::create_hardlink_output(
                &fh, "link.bin", "link.bin", target, true, &out_path,
            )
            .unwrap_err();
            assert!(
                matches!(err, RarError::UnsafeLinkTarget { .. }),
                "{target}: {err:?}"
            );
            assert!(std::fs::symlink_metadata(&out_path).is_err(), "{target}");
            assert_eq!(
                std::fs::read(outside.join("file.bin")).unwrap(),
                b"outside bytes"
            );
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        }
    }

    #[cfg(windows)]
    #[test]
    fn hardlink_through_real_directories_still_links_on_windows() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("real/file.bin"), b"inside bytes").unwrap();
        let mut fh = test_rar3_symlink_header(None);
        fh.host_os = HostOs::Windows;
        fh.attributes = FileAttributes(0x20);
        fh.compression.format = ArchiveFormat::Rar5;
        let out_path = root.join("link.bin");
        RarArchive::create_hardlink_output(
            &fh,
            "link.bin",
            "link.bin",
            "real/file.bin",
            true,
            &out_path,
        )
        .unwrap();
        assert_eq!(std::fs::read(&out_path).unwrap(), b"inside bytes");
        std::fs::write(&out_path, b"changed").unwrap();
        assert_eq!(
            std::fs::read(root.join("real/file.bin")).unwrap(),
            b"changed"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn rar5_file_reference_drive_prefix_is_relative_like_rar_behavior_on_unix() {
        assert_eq!(
            RarArchive::normalized_rar5_redirection_target(
                header::RedirectionType::FileCopy,
                "C:\\dir\\source.txt"
            ),
            "C:/dir/source.txt"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn rar5_file_reference_target_path_preserves_drive_relative_prefix_on_unix() {
        assert_eq!(
            RarArchive::redirection_target_path(
                "copy.bin",
                "C:/dir/source.txt",
                std::path::Path::new("/tmp/out/copy.bin"),
            ),
            std::path::Path::new("/tmp/out/C:/dir/source.txt")
        );
    }

    #[test]
    fn rar5_filecopy_target_uses_slash_to_native_and_convert_path_like_rar_behavior() {
        assert_eq!(
            RarArchive::normalized_rar5_redirection_target(
                header::RedirectionType::FileCopy,
                "old\\..\\dir\\source.txt"
            ),
            "dir/source.txt"
        );
    }

    #[test]
    fn rar5_filecopy_ignores_dir_target_flag_like_rar_behavior() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source.bin");
        let out_path = temp.path().join("copy.bin");
        std::fs::write(&source, b"copied bytes").unwrap();

        let mut archive = empty_rar5_archive();
        let mut fh = test_rar3_symlink_header(None);
        fh.name = "copy.bin".to_string();
        fh.attributes = FileAttributes(0o100644);
        fh.host_os = HostOs::Unix;
        fh.compression.format = ArchiveFormat::Rar5;

        let written = archive
            .extract_link_member_to_file(
                0,
                &ExtractOptions::default(),
                &fh,
                None,
                Some(header::Redirection {
                    redir_type: header::RedirectionType::FileCopy,
                    target: "source.bin".to_string(),
                    target_raw: Some(b"source.bin".to_vec()),
                    target_is_directory: true,
                }),
                &out_path,
            )
            .unwrap();

        assert_eq!(written, Some(b"copied bytes".len() as u64));
        assert_eq!(std::fs::read(out_path).unwrap(), b"copied bytes");
    }

    #[cfg(unix)]
    #[test]
    fn rar5_unix_symlink_uses_rar_behavior_target_bytes() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().unwrap();
        let out_path = temp.path().join("link.bin");

        let mut archive = empty_rar5_archive();
        let mut fh = test_rar3_symlink_header(None);
        fh.name = "link.bin".to_string();
        fh.attributes = FileAttributes(0);
        fh.host_os = HostOs::Unix;
        fh.compression.format = ArchiveFormat::Rar5;

        let written = archive
            .extract_link_member_to_file(
                0,
                &ExtractOptions::default(),
                &fh,
                None,
                Some(header::Redirection {
                    redir_type: header::RedirectionType::UnixSymlink,
                    target: "safe\u{fffd}target".to_string(),
                    target_raw: Some(b"safe\xed\xa0\x80target".to_vec()),
                    target_is_directory: false,
                }),
                &out_path,
            )
            .unwrap();

        assert_eq!(written, Some(0));
        let link = std::fs::read_link(out_path).unwrap();
        assert_eq!(link.as_os_str().as_bytes(), b"safe\xed\xa0\x80target");
    }

    #[test]
    fn rar5_windows_junction_is_refused_before_anything_is_created() {
        // Relative or absolute, a junction is refused on every host.
        for target in ["safe\\target", "\\??\\C:\\target", "dir/target"] {
            let temp = tempfile::tempdir().unwrap();
            let out_path = temp.path().join("sub").join("junction");

            let mut archive = empty_rar5_archive();
            let mut fh = test_rar3_symlink_header(None);
            fh.name = "sub/junction".to_string();
            fh.attributes = FileAttributes(0);
            fh.host_os = HostOs::Windows;
            fh.compression.format = ArchiveFormat::Rar5;
            fh.is_directory = true;

            let result = archive.extract_link_member_to_file(
                0,
                &ExtractOptions::default(),
                &fh,
                None,
                Some(header::Redirection {
                    redir_type: header::RedirectionType::WindowsJunction,
                    target: target.to_string(),
                    target_raw: Some(target.as_bytes().to_vec()),
                    target_is_directory: true,
                }),
                &out_path,
            );

            match result {
                Err(RarError::UnsafeLinkTarget {
                    member,
                    target: refused,
                }) => {
                    assert_eq!(member, "sub/junction");
                    assert_eq!(refused, target);
                }
                // Nothing from the result is printed: some error variants
                // carry password-derived context that must not reach a log.
                Ok(_) => panic!("expected UnsafeLinkTarget for {target:?}, got Ok"),
                Err(_) => panic!("expected UnsafeLinkTarget for {target:?}, got another error"),
            }
            // Not even the parent directory is made.
            assert!(!temp.path().join("sub").exists());
        }
    }

    fn empty_rar5_archive() -> RarArchive {
        RarArchive {
            format: ArchiveFormat::Rar5,
            is_solid: false,
            is_encrypted: false,
            has_recovery_record: false,
            recovery_records: Vec::new(),
            is_locked: false,
            has_authenticity_verification: false,
            has_locator: false,
            quick_open_offset: None,
            recovery_record_offset: None,
            original_name: None,
            original_name_raw: None,
            original_creation_time: None,
            volume_set: crate::volume::VolumeSet::single(),
            members: Vec::new(),
            services: Vec::new(),
            more_volumes: false,
            volumes: Vec::new(),
            solid_decoder: None,
            solid_decoder_rar4: None,
            solid_next_index: 0,
            solid_poison: None,
            verify: true,
            restore_owners: false,
            execution: crate::decompress::policy::ExecutionPolicy::DEFAULT,
            limits: Limits::default(),
            password: None,
            kdf_cache: Arc::new(crate::crypto::KdfCache::default()),
            prefix_cursor: None,
            held_segments: None,
            header_metadata: Default::default(),
            outputs: Default::default(),
            catalog: super::chains::CatalogIndex::default(),
        }
    }

    fn test_rar5_service(name: &str, unpacked_size: u64, data_size: u64) -> ServiceEntry {
        ServiceEntry {
            header_offset: 0,
            is_child: false,
            is_inherited: false,
            file_header: FileHeader {
                name: name.to_string(),
                name_raw: Some(name.as_bytes().to_vec()),
                unpacked_size: Some(unpacked_size),
                attributes: FileAttributes(0),
                mtime: None,
                ctime: None,
                atime: None,
                data_crc32: None,
                data_hash: None,
                compression: CompressionInfo {
                    format: ArchiveFormat::Rar5,
                    version: 0,
                    solid: false,
                    method: CompressionMethod::Store,
                    dict_size: 0,
                },
                host_os: HostOs::Unix,
                is_directory: false,
                file_flags: 0,
                data_size,
                split_before: false,
                split_after: false,
                data_offset: 0,
                is_encrypted: false,
                version: None,
                service_subdata: None,
            },
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            comment_crc16: None,
            ntfs_stream_name: None,
            segments: vec![DataSegment::new(0, 0, data_size)],
        }
    }

    fn archive_with_single_volume(data: &[u8]) -> RarArchive {
        let mut archive = empty_rar5_archive();
        archive.volumes = vec![Some(VolumeData {
            reader: Box::new(Cursor::new(data.to_vec())),
        })];
        archive
    }

    /// A filtered block that crosses the declared size is written whole, and
    /// every way to extract the member reports all of it.
    #[test]
    fn a_filtered_block_past_the_declared_size_is_counted() {
        const BLOCK: usize = 4096;
        let stream = crate::decompress::lz::filtered_block_stream(BLOCK);
        let size = stream.len() as u64;
        let archive = |solid: bool| {
            let mut archive = archive_with_single_volume(&stream);
            let mut header = test_rar5_service("m", 1, size).file_header;
            header.attributes = FileAttributes(0o644);
            header.compression = CompressionInfo {
                format: ArchiveFormat::Rar5,
                version: 1,
                solid: false,
                method: CompressionMethod::Normal,
                dict_size: 128 * 1024,
            };
            archive.is_solid = solid;
            archive.limits.max_unpacked_size = 1;
            archive.members.push(MemberEntry {
                file_header: header,
                is_encrypted: false,
                file_encryption: None,
                rar4_salt: None,
                hash: None,
                redirection: None,
                owner: None,
                segments: vec![DataSegment::new(0, 0, size)],
            });
            archive
        };

        let temp = tempfile::tempdir().unwrap();
        for solid in [false, true] {
            let mut out = Vec::new();
            let count = archive(solid)
                .by_index(0)
                .unwrap()
                .copy_to(&mut out)
                .unwrap();
            assert_eq!(out.len(), BLOCK, "solid {solid}");
            assert_eq!(count, BLOCK as u64, "solid {solid}");

            let path = temp.path().join("m");
            let count = archive(solid)
                .by_index(0)
                .unwrap()
                .unpack_to(&path)
                .unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), out, "solid {solid}");
            assert_eq!(count, BLOCK as u64, "solid {solid}");
        }

        let chunks = archive(true)
            .extract_member_solid_chunked_core(0, &ExtractOptions::default(), |_| {
                Ok(std::io::sink())
            })
            .unwrap();
        assert_eq!(chunks, [(0, BLOCK as u64)]);
    }

    #[test]
    fn stored_preallocation_uses_present_segment_bytes_for_plain_and_encrypted_members() {
        const MIB: usize = 1024 * 1024;
        for encrypted in [false, true] {
            let mut archive = archive_with_single_volume(&vec![0; 9 * MIB]);
            let mut service = test_rar5_service("stored.bin", (32 * MIB) as u64, (16 * MIB) as u64);
            service.file_header.is_encrypted = encrypted;
            archive.members.push(MemberEntry {
                file_header: service.file_header,
                is_encrypted: encrypted,
                file_encryption: None,
                rar4_salt: None,
                hash: None,
                redirection: None,
                owner: None,
                segments: vec![DataSegment::new(0, MIB as u64, (16 * MIB) as u64)],
            });
            let fh = archive.members[0].file_header.clone();
            assert_eq!(
                archive.stored_preallocation_bound(0, &fh),
                Some((8 * MIB) as u64)
            );
            assert_eq!(
                archive.volumes[0]
                    .as_mut()
                    .unwrap()
                    .reader
                    .stream_position()
                    .unwrap(),
                0,
            );
            let file = tempfile::tempfile().unwrap();
            RarArchive::preallocate_stored_output_file(&file, (8 * MIB) as u64);
            assert_eq!(file.metadata().unwrap().len(), 0);
            archive.members[0].file_header.compression.method = CompressionMethod::Normal;
            let compressed = archive.members[0].file_header.clone();
            assert_eq!(archive.stored_preallocation_bound(0, &compressed), None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn truncated_direct_to_file_does_not_allocate_declared_output_size() {
        use std::os::unix::fs::MetadataExt;

        const DECLARED_UNPACKED_SIZE: u64 = 8 * 1024 * 1024 * 1024;
        let payload = b"tiny";
        let mut archive = archive_with_single_volume(payload);
        let service = test_rar5_service(
            "truncated.bin",
            DECLARED_UNPACKED_SIZE,
            payload.len() as u64,
        );
        archive.members.push(MemberEntry {
            file_header: service.file_header,
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            redirection: None,
            owner: None,
            segments: vec![DataSegment::new(0, 0, payload.len() as u64)],
        });

        let temp = tempfile::tempdir().unwrap();
        let out_path = temp.path().join("truncated.bin");
        assert!(
            archive
                .by_index(0)
                .and_then(|entry| entry.unpack_to(&out_path))
                .is_err()
        );

        let metadata = std::fs::metadata(&out_path).unwrap();
        assert_eq!(metadata.len(), payload.len() as u64);
        assert!(
            metadata.blocks() * 512 < 8 * 1024 * 1024,
            "allocated blocks must track written bytes, not the declared {DECLARED_UNPACKED_SIZE}-byte size"
        );
    }

    #[test]
    fn member_solid_dispatch_folds_the_archive_flag_for_instance_sharing() {
        let mut archive = empty_rar5_archive();
        archive.is_solid = true;

        let mut rar4 = test_rar5_service("m", 0, 0).file_header;
        rar4.compression.format = ArchiveFormat::Rar4;
        rar4.compression.version = 29;
        rar4.compression.method = CompressionMethod::Normal;

        // `member_is_solid` picks the decoder INSTANCE, not the reset
        // semantics: `Rar4Decoder::prepare_slot(fh.compression.solid, ..)`
        // still gives a non-solid member the full `UnpInitData*(false)`
        // reset inside the shared slot (covered by
        // `non_solid_reset_keeps_ppmd_allocation_for_the_next_header`).
        // Folding the archive flag in routes the (non-solid) first member
        // of a solid archive through the shared slot so it primes the
        // chain — without it, the next member re-decodes it from scratch
        // (measured: one member-equivalent of duplicate PPMd work per
        // solid archive).
        rar4.compression.solid = false;
        assert!(archive.member_is_solid(&rar4));
        rar4.compression.solid = true;
        assert!(archive.member_is_solid(&rar4));

        // RAR5: the first compressed member of a solid archive carries no
        // per-file SOLID flag but still seeds the following ones.
        let rar5 = test_rar5_service("m", 0, 0).file_header;
        assert!(!rar5.compression.solid);
        assert!(archive.member_is_solid(&rar5));

        // Non-solid archives keep dispatching on the per-file flag alone.
        archive.is_solid = false;
        assert!(!archive.member_is_solid(&rar5));
        let mut rar4_plain = rar4.clone();
        rar4_plain.compression.solid = false;
        assert!(!archive.member_is_solid(&rar4_plain));
    }

    #[test]
    fn ntfs_stream_name_rules_match_rar_behavior() {
        assert!(RarArchive::is_allowed_ntfs_stream_name(":Zone.Identifier"));
        assert!(RarArchive::is_allowed_ntfs_stream_name(":stream"));

        assert!(!RarArchive::is_allowed_ntfs_stream_name("stream"));
        assert!(RarArchive::is_broken_ntfs_stream_name("stream"));
        assert!(!RarArchive::is_allowed_ntfs_stream_name(":dir/stream"));
        assert!(RarArchive::is_broken_ntfs_stream_name(":dir/stream"));
        assert!(!RarArchive::is_allowed_ntfs_stream_name(":dir\\stream"));
        assert!(RarArchive::is_broken_ntfs_stream_name(":dir\\stream"));

        assert!(!RarArchive::is_allowed_ntfs_stream_name(
            ":Zone.Identifier:$DATA"
        ));
        assert!(RarArchive::is_prohibited_ntfs_stream_name(
            ":Zone.Identifier:$DATA"
        ));
        assert!(RarArchive::is_prohibited_ntfs_stream_name("::$DATA"));

        let mut service = test_rar5_service("STM", 0, 0);
        service.file_header.service_subdata = Some(b":safe\0ignored".to_vec());
        assert_eq!(
            RarArchive::ntfs_stream_name_from_service(&service).as_deref(),
            Some(":safe")
        );

        service.file_header.service_subdata = None;
        service.ntfs_stream_name = Some(":old-stream".to_string());
        assert_eq!(
            RarArchive::ntfs_stream_name_from_service(&service).as_deref(),
            Some(":old-stream")
        );
    }

    #[test]
    fn broken_ntfs_stream_name_policy_matches_rar_behavior_windows_scope() {
        assert_eq!(
            RarArchive::broken_ntfs_stream_name_is_fatal(),
            cfg!(windows)
        );

        let err = RarArchive::broken_ntfs_stream_name_error("file.txt", ":dir/stream");
        assert!(matches!(err, RarError::CorruptArchive { ref detail }
            if detail.contains("broken NTFS alternate stream name")
                && detail.contains("file.txt")
                && detail.contains(":dir/stream")));
    }

    #[test]
    fn ntfs_stream_service_payload_streams_and_verifies_crc() {
        let payload = b"alternate stream bytes";
        let mut archive = archive_with_single_volume(payload);
        let mut service = test_rar5_service("STM", payload.len() as u64, payload.len() as u64);
        service.file_header.service_subdata = Some(b":stream".to_vec());
        service.file_header.data_crc32 = Some(crc32fast::hash(payload));

        let mut out = Vec::new();
        let written = archive
            .write_service_subdata_to_writer(&service, &ExtractOptions::default(), &mut out)
            .unwrap();

        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload);
    }

    #[test]
    fn rar4_encrypted_service_payload_uses_legacy_decryptor() {
        let password = "service-password";
        let payload = b"rar4 service dat";
        let salt = *b"svc-salt";
        let (key, iv) = crate::crypto::KdfCache::default().derive_key_rar4(password, Some(&salt));
        let encrypted = crate::crypto::encrypt_aes128_cbc_for_test(&key, &iv, payload);

        let mut service = test_rar5_service("CMT", payload.len() as u64, encrypted.len() as u64);
        service.file_header.compression.format = ArchiveFormat::Rar4;
        service.file_header.compression.version = 29;
        service.file_header.data_crc32 = Some(crc32fast::hash(payload));
        service.file_header.is_encrypted = true;
        service.is_encrypted = true;
        service.rar4_salt = Some(salt);

        let mut archive = archive_with_single_volume(&encrypted);
        archive.set_password(password);
        assert_eq!(
            archive.read_service_subdata_to_memory(&service).unwrap(),
            payload
        );

        let mut archive = archive_with_single_volume(&encrypted);
        let mut out = Vec::new();
        let written = archive
            .write_service_subdata_to_writer(
                &service,
                &ExtractOptions {
                    password: Some(password.to_string()),
                    ..ExtractOptions::default()
                },
                &mut out,
            )
            .unwrap();

        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload);
    }

    #[test]
    fn ntfs_stream_service_payload_crc_mismatch_fails() {
        let payload = b"alternate stream bytes";
        let mut archive = archive_with_single_volume(payload);
        let mut service = test_rar5_service("STM", payload.len() as u64, payload.len() as u64);
        service.file_header.service_subdata = Some(b":stream".to_vec());
        service.file_header.data_crc32 = Some(0xDEAD_BEEF);

        let mut out = Vec::new();
        let err = archive
            .write_service_subdata_to_writer(&service, &ExtractOptions::default(), &mut out)
            .unwrap_err();

        assert!(matches!(err, RarError::DataCrcMismatch { .. }));
    }

    #[test]
    fn ntfs_acl_service_payload_streams_and_verifies_crc() {
        let payload = b"self-relative security descriptor bytes";
        let mut archive = archive_with_single_volume(payload);
        let mut service = test_rar5_service("ACL", payload.len() as u64, payload.len() as u64);
        service.file_header.data_crc32 = Some(crc32fast::hash(payload));

        let mut out = Vec::new();
        let written = archive
            .write_service_subdata_to_writer(&service, &ExtractOptions::default(), &mut out)
            .unwrap();

        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload);
    }

    #[test]
    fn ntfs_acl_ceiling_admits_every_security_descriptor_size() {
        // Header, owner and group SIDs at SECURITY_MAX_SID_SIZE, and a DACL
        // and SACL at the 16-bit AclSize maximum.
        let largest_descriptor = 20 + 2 * 68 + 2 * u64::from(u16::MAX);
        for size in [0, 1, 20, largest_descriptor, MAX_NTFS_ACL_BYTES] {
            let service = test_rar5_service("ACL", size, size);
            assert!(
                !RarArchive::ntfs_acl_declared_too_large(&service.file_header),
                "{size}"
            );
        }
        for size in [MAX_NTFS_ACL_BYTES + 1, u64::from(u32::MAX), u64::MAX] {
            let service = test_rar5_service("ACL", size, 32);
            assert!(
                RarArchive::ntfs_acl_declared_too_large(&service.file_header),
                "{size}"
            );
        }
        // An unknown size keeps the service reader's own error.
        let mut service = test_rar5_service("ACL", 1, 1);
        service.file_header.unpacked_size = None;
        assert!(!RarArchive::ntfs_acl_declared_too_large(
            &service.file_header
        ));
    }

    #[test]
    fn ntfs_acl_security_information_matches_rar_behavior_privilege_gate() {
        let base = WINDOWS_OWNER_SECURITY_INFORMATION
            | WINDOWS_GROUP_SECURITY_INFORMATION
            | WINDOWS_DACL_SECURITY_INFORMATION;
        assert_eq!(RarArchive::ntfs_acl_security_information(false), base);
        assert_eq!(
            RarArchive::ntfs_acl_security_information(true),
            base | WINDOWS_SACL_SECURITY_INFORMATION
        );
    }

    #[test]
    fn ntfs_acl_long_path_fallback_matches_rar_behavior_get_win_long_path() {
        assert_eq!(
            RarArchive::windows_long_path_string("C:/deep/path/file.txt", "D:\\extract"),
            Some("\\\\?\\C:\\deep\\path\\file.txt".to_string())
        );
        assert_eq!(
            RarArchive::windows_long_path_string("\\\\server/share/file.txt", "D:\\extract"),
            Some("\\\\?\\UNC\\server\\share\\file.txt".to_string())
        );
        assert_eq!(
            RarArchive::windows_long_path_string("\\rooted\\file.txt", "D:\\extract"),
            Some("\\\\?\\D:\\rooted\\file.txt".to_string())
        );
        assert_eq!(
            RarArchive::windows_long_path_string(".\\nested\\file.txt", "D:\\extract"),
            Some("\\\\?\\D:\\extract\\nested\\file.txt".to_string())
        );
        assert_eq!(
            RarArchive::windows_long_path_string("nested\\file.txt", "D:\\extract\\"),
            Some("\\\\?\\D:\\extract\\nested\\file.txt".to_string())
        );
        assert_eq!(
            RarArchive::windows_long_path_string("\\\\?\\C:\\already\\long.txt", "D:\\extract"),
            Some("\\\\?\\C:\\already\\long.txt".to_string())
        );
        assert_eq!(
            RarArchive::windows_long_path_string("", "D:\\extract"),
            None
        );
    }

    #[test]
    fn windows_create_dir_special_names_match_rar_behavior_detection() {
        assert!(RarArchive::windows_path_ends_with_dot_or_space(
            std::path::Path::new("dir.")
        ));
        assert!(RarArchive::windows_path_ends_with_dot_or_space(
            std::path::Path::new("dir ")
        ));
        assert!(!RarArchive::windows_path_ends_with_dot_or_space(
            std::path::Path::new("dir")
        ));
        assert!(!RarArchive::windows_path_ends_with_dot_or_space(
            std::path::Path::new("")
        ));
    }

    #[test]
    fn ntfs_acl_service_payload_crc_mismatch_fails() {
        let payload = b"self-relative security descriptor bytes";
        let mut archive = archive_with_single_volume(payload);
        let mut service = test_rar5_service("ACL", payload.len() as u64, payload.len() as u64);
        service.file_header.data_crc32 = Some(0xDEAD_BEEF);

        let mut out = Vec::new();
        let err = archive
            .write_service_subdata_to_writer(&service, &ExtractOptions::default(), &mut out)
            .unwrap_err();

        assert!(matches!(err, RarError::DataCrcMismatch { .. }));
    }

    #[test]
    fn empty_comment_service_returns_none_like_rar_behavior() {
        let mut archive = empty_rar5_archive();
        archive.services.push(test_rar5_service("CMT", 42, 0));

        assert_eq!(archive.comment().unwrap(), None);
    }

    #[test]
    fn zero_packed_service_payload_returns_empty_like_rar_behavior() {
        let mut archive = empty_rar5_archive();
        let service = test_rar5_service("UOW", 42, 0);

        assert_eq!(
            archive.read_service_subdata_to_memory(&service).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn service_packed_reserve_is_exact_up_to_the_comment_ceiling() {
        const MIB: usize = 1024 * 1024;
        for len in [0, 1, MIB, MAX_COMMENT_BYTES as usize] {
            assert_eq!(service_packed_reserve(len), len);
        }
        assert_eq!(
            service_packed_reserve(MAX_COMMENT_BYTES as usize + 1),
            MAX_COMMENT_BYTES as usize
        );
        assert_eq!(
            service_packed_reserve(usize::MAX),
            MAX_COMMENT_BYTES as usize
        );
    }

    #[test]
    fn forged_compressed_service_packed_size_fails_without_reserving_it() {
        // 400 GiB declared, under the default 500 GiB data-segment limit, with
        // 32 bytes behind it. Reserving the declared size aborted the process;
        // now the segment reader's short read is reported. A target whose
        // address space cannot hold the declared size refuses it before reading.
        let declared = 400u64 << 30;
        assert!(declared <= Limits::default().max_data_segment);
        let mut archive = archive_with_single_volume(&[0x5a; 32]);
        let mut service = test_rar5_service("CMT", 64, declared);
        service.file_header.compression.method = CompressionMethod::Normal;
        let err = archive
            .read_service_subdata_to_memory(&service)
            .unwrap_err();
        if usize::try_from(declared).is_ok() {
            assert!(
                matches!(&err, RarError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
                "{err:?}"
            );
        } else {
            assert!(
                matches!(
                    &err,
                    RarError::ResourceLimit {
                        kind: crate::error::LimitKind::AddressSpace,
                        requested,
                        ..
                    } if *requested == declared
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn compressed_service_packed_bytes_past_the_reserve_hint_are_read_in_full() {
        // Packed bytes past the hint are all present: the read takes every one
        // of them (no short-read error), so the hint never limits a payload.
        // The bytes are not a valid stream, so the decoder rejects them after.
        let present = MAX_COMMENT_BYTES as usize + 4096;
        let mut archive = archive_with_single_volume(&vec![0u8; present]);
        let mut service = test_rar5_service("CMT", 64, present as u64);
        service.file_header.compression.method = CompressionMethod::Normal;
        if let Err(RarError::CorruptArchive { detail }) =
            archive.read_service_subdata_to_memory(&service)
        {
            assert!(!detail.contains("packed bytes, expected"), "{detail}");
        }
    }

    #[test]
    fn segment_readers_keep_64_bit_lengths_at_the_4_gib_boundary() {
        // These are virtual data segments, not generated RAR archives. Only a
        // bounded first read is needed to exercise the 32-bit cast boundary.
        for size in [1u64 << 32, (1u64 << 32) + 1, 100u64 << 30] {
            let segments = [DataSegment::new(0, 0, size)];
            let limits = Limits::default();
            let mut volumes = vec![Some(VolumeData {
                reader: Box::new(Cursor::new(vec![0x5a; 32])),
            })];
            let mut attached =
                ArchiveSegmentReader::new(&mut volumes, &limits, &segments, "large.bin");
            let mut bytes = [0; 16];
            assert_eq!(attached.read(&mut bytes).unwrap(), bytes.len());
            assert_eq!(bytes, [0x5a; 16]);
            assert_eq!(attached.remaining_in_segment, size - 16);

            let provider = TestVolumeProvider {
                data: vec![0x5a; 32],
            };
            let mut chained = ChainedSegmentReader::new(&segments, &provider);
            assert_eq!(chained.read(&mut bytes).unwrap(), bytes.len());
            assert_eq!(bytes, [0x5a; 16]);
            assert_eq!(chained.remaining_in_segment, size - 16);
        }
    }

    /// A short member is read straight into the decoder's buffer. One that may
    /// not fit there, or whose size is not known yet, is buffered in full.
    #[test]
    fn a_short_member_gets_a_small_input_buffer() {
        let full = DECODE_INPUT_BUFFER_BYTES as u64;
        let segments = |sizes: &[u64]| -> Vec<DataSegment> {
            let sized = sizes.iter().enumerate();
            sized
                .map(|(volume, &size)| DataSegment::new(volume, 0, size))
                .collect()
        };
        for (sizes, split_after, expected) in [
            (&[][..], false, SMALL_DECODE_INPUT_BUFFER_BYTES),
            (&[1], false, SMALL_DECODE_INPUT_BUFFER_BYTES),
            (&[full - 1], false, SMALL_DECODE_INPUT_BUFFER_BYTES),
            (&[full], false, DECODE_INPUT_BUFFER_BYTES),
            (&[full / 2, full / 2], false, DECODE_INPUT_BUFFER_BYTES),
            (&[u64::MAX, u64::MAX], false, DECODE_INPUT_BUFFER_BYTES),
            (&[1], true, DECODE_INPUT_BUFFER_BYTES),
        ] {
            assert_eq!(
                decode_input_buffer_bytes(&segments(sizes), split_after),
                expected,
                "{sizes:?} {split_after}"
            );
        }
    }

    #[test]
    fn chained_segment_reader_rejects_oversized_segment_before_reading() {
        let provider = TestVolumeProvider { data: vec![0; 8] };
        let segments = [DataSegment::new(0, 0, 9)];
        let mut reader = ChainedSegmentReader::new(&segments, &provider).with_max_data_segment(8);

        let mut buf = [0u8; 1];
        let err = reader.read(&mut buf).unwrap_err();
        let err = err.downcast::<RarError>().expect("the crate's own error");
        assert!(
            matches!(
                err,
                RarError::ResourceLimit {
                    kind: crate::error::LimitKind::DataSegment,
                    requested: 9,
                    max: 8,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn non_file_extraction_rejects_rar3_unix_symlink_member() {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        let fh = test_rar3_symlink_header(None);
        let entry = MemberEntry {
            file_header: fh.clone(),
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            redirection: None,
            owner: None,
            segments: Vec::new(),
        };

        let err = archive
            .reject_link_member_without_file_target(&entry, &fh)
            .unwrap_err();

        assert!(
            matches!(
                err,
                RarError::UnsupportedLinkType {
                    ref member,
                    ref link_type
                } if member == "link" && link_type.contains("requires extract_member_to_file")
            ),
            "expected UnsupportedLinkType, got {err}"
        );
    }

    fn strict_target_archive(payload: &[u8]) -> RarArchive {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        archive.volumes.push(Some(VolumeData {
            reader: Box::new(Cursor::new(payload.to_vec())),
        }));
        let mut header = test_rar3_symlink_header(Some(crate::crc::hash(payload)));
        header.unpacked_size = Some(payload.len() as u64);
        header.data_size = payload.len() as u64;
        archive.members.push(MemberEntry {
            file_header: header,
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            redirection: None,
            owner: None,
            segments: vec![DataSegment::new(0, 0, payload.len() as u64)],
        });
        archive
    }
    #[test]
    fn strict_link_target_redirection_inspection_preserves_directory_and_unknown_kind() {
        for kind in [
            header::RedirectionType::WindowsJunction,
            header::RedirectionType::WindowsSymlink,
            header::RedirectionType::Unknown(99),
        ] {
            let mut archive = strict_target_archive(b"target");
            archive.format = ArchiveFormat::Rar5;
            archive.members[0].redirection = Some(header::Redirection {
                redir_type: kind,
                target: "target".into(),
                target_raw: Some(b"target".to_vec()),
                target_is_directory: true,
            });
            assert!(!archive.member_info(0).unwrap().is_directory);
            let redirection = archive.member_redirection(0).unwrap().unwrap();
            assert_eq!(redirection.redir_type, kind);
            assert!(redirection.target_is_directory);
            if matches!(kind, header::RedirectionType::Unknown(_)) {
                assert!(archive.read_link_target(0, 16).is_err());
            }
        }
    }
    #[test]
    fn strict_link_target_reads_verified_payload_without_filesystem_output() {
        let mut archive = strict_target_archive(b"safe/target");
        assert_eq!(archive.read_link_target(0, 11).unwrap(), "safe/target");
        assert!(matches!(
            archive.read_link_target(1, 11),
            Err(RarError::MemberIndexOutOfRange { .. })
        ));
    }
    #[test]
    fn strict_link_target_rejects_crc_nul_invalid_utf8_and_unknown_size() {
        let mut bad_crc = strict_target_archive(b"safe/target");
        bad_crc.members[0].file_header.data_crc32 = Some(0);
        bad_crc.members[0].file_header.data_hash = Some(crate::types::DataHash::Crc32(0));
        assert!(matches!(
            bad_crc.read_link_target(0, 32),
            Err(RarError::DataCrcMismatch { .. })
        ));
        for bytes in [b"safe\0hidden".as_slice(), b"\xff", b""] {
            assert!(
                strict_target_archive(bytes)
                    .read_link_target(0, 32)
                    .is_err()
            );
        }
        let mut unknown = strict_target_archive(b"target");
        unknown.members[0].file_header.unpacked_size = None;
        assert!(matches!(
            unknown.read_link_target(0, 32),
            Err(RarError::CorruptArchive { .. })
        ));
    }
    #[test]
    fn strict_link_target_checks_packed_and_expanded_limits_before_io() {
        for packed in [false, true] {
            let mut archive = strict_target_archive(b"target");
            archive.volumes[0] = Some(VolumeData {
                reader: Box::new(Cursor::new(Vec::<u8>::new())),
            });
            if packed {
                archive.members[0].file_header.data_size = 17;
            } else {
                archive.members[0].file_header.unpacked_size = Some(17);
            }
            assert!(matches!(
                archive.read_link_target(0, 16),
                Err(RarError::ResourceLimit {
                    kind: crate::error::LimitKind::LinkTarget,
                    ..
                })
            ));
        }
    }
    fn rar5_block(header_type: u64, header_flags: u64, sizes: &[u64], body: &[u8]) -> Vec<u8> {
        let mut block = crate::vint::encode_vint(header_type);
        block.extend_from_slice(&crate::vint::encode_vint(header_flags));
        for size in sizes {
            block.extend_from_slice(&crate::vint::encode_vint(*size));
        }
        block.extend_from_slice(body);
        let size = crate::vint::encode_vint(block.len() as u64);
        let mut hasher = crate::crc::Crc32::new();
        hasher.update(&size);
        hasher.update(&block);
        let mut raw = hasher.finalize().to_le_bytes().to_vec();
        raw.extend_from_slice(&size);
        raw.extend_from_slice(&block);
        raw
    }

    /// A FHEXTRA_REDIR record whose name size field is `name_size`,
    /// followed by `name` as stored, whatever its length.
    fn redir_record(kind: u64, name_size: u64, name: &[u8]) -> Vec<u8> {
        let record_type = crate::vint::encode_vint(header::extra::record_type::REDIRECTION);
        let mut body = crate::vint::encode_vint(kind);
        body.extend_from_slice(&crate::vint::encode_vint(0)); // flags.
        body.extend_from_slice(&crate::vint::encode_vint(name_size));
        body.extend_from_slice(name);
        let mut record = crate::vint::encode_vint((record_type.len() + body.len()) as u64);
        record.extend_from_slice(&record_type);
        record.extend_from_slice(&body);
        record
    }

    /// An opened RAR5 archive whose one member, "link", carries `extra_area`.
    fn rar5_link_archive(extra_area: &[u8]) -> RarArchive {
        let mut file_body = Vec::new();
        file_body.extend_from_slice(&crate::vint::encode_vint(0)); // file flags.
        file_body.extend_from_slice(&crate::vint::encode_vint(0)); // unpacked size.
        file_body.extend_from_slice(&crate::vint::encode_vint(0)); // attributes.
        file_body.extend_from_slice(&crate::vint::encode_vint(0)); // RAR5 Store.
        file_body.extend_from_slice(&crate::vint::encode_vint(1)); // Unix host OS.
        file_body.extend_from_slice(&crate::vint::encode_vint(4));
        file_body.extend_from_slice(b"link");
        file_body.extend_from_slice(extra_area);
        let mut bytes = crate::signature::RAR5_SIGNATURE.to_vec();
        bytes.extend_from_slice(&rar5_block(1, 0, &[], &crate::vint::encode_vint(0)));
        bytes.extend_from_slice(&rar5_block(
            2,
            crate::header::common::flags::EXTRA_AREA,
            &[extra_area.len() as u64],
            &file_body,
        ));
        bytes.extend_from_slice(&rar5_block(5, 0, &[], &crate::vint::encode_vint(0)));
        RarArchive::open(Cursor::new(bytes)).expect("test archive opens")
    }

    fn assert_not_a_link(mut archive: RarArchive) {
        assert!(archive.member_redirection(0).unwrap().is_none());
        assert!(matches!(
            archive.read_link_target(0, 64),
            Err(RarError::UnsupportedLinkType { ref link_type, .. })
                if link_type == "member is not a link"
        ));
    }

    // arcread.cpp FHEXTRA_REDIR: a well formed record sets the type and name.
    #[test]
    fn rar5_link_target_well_formed_record() {
        let mut archive = rar5_link_archive(&redir_record(1, 6, b"target"));
        assert_eq!(archive.read_link_target(0, 64).unwrap(), "target");
    }

    // arcread.cpp FHEXTRA_REDIR: NameSize 0 leaves RedirType at FSREDIR_NONE.
    #[test]
    fn rar5_link_target_zero_name_size_is_not_a_link() {
        assert_not_a_link(rar5_link_archive(&redir_record(1, 0, b"")));
    }

    // extract.cpp: a link entry is one whose RedirType is not FSREDIR_NONE,
    // so a record that states type 0 with a name leaves a plain file.
    #[test]
    fn rar5_link_target_type_zero_is_not_a_link() {
        assert_not_a_link(rar5_link_archive(&redir_record(0, 6, b"target")));
    }

    // A type past the ones RAR defines stays a redirection of unknown type,
    // which a caller reads through `member_redirection`.
    #[test]
    fn rar5_link_target_unknown_type_stays_a_redirection() {
        let archive = rar5_link_archive(&redir_record(6, 6, b"target"));
        assert_eq!(
            archive.member_redirection(0).unwrap().map(|r| r.redir_type),
            Some(header::RedirectionType::Unknown(6))
        );
    }

    // arcread.cpp FHEXTRA_REDIR: NameSize >= MAXPATHSIZE leaves FSREDIR_NONE.
    #[test]
    fn rar5_link_target_name_size_at_maxpathsize_is_not_a_link() {
        assert_not_a_link(rar5_link_archive(&redir_record(1, 0x10000, b"ab")));
    }

    // rawread.cpp GetB reads to the header's end, not the record's: a name
    // longer than its record takes the next record's bytes.
    #[test]
    fn rar5_link_target_name_past_record_reads_following_extra_bytes() {
        let mut area = redir_record(1, 6, b"ab");
        area.extend_from_slice(&[3, 0x30, b'c', b'd']); // record type 0x30, body "cd".
        let mut archive = rar5_link_archive(&area);
        assert_eq!(archive.read_link_target(0, 64).unwrap(), "ab\u{3}0cd");
    }

    // rawread.cpp GetB zero fills past the header's end; UtfToWide stops at
    // the first NUL.
    #[test]
    fn rar5_link_target_name_past_header_end_is_zero_filled() {
        let mut archive = rar5_link_archive(&redir_record(1, 6, b"ab"));
        assert_eq!(archive.read_link_target(0, 64).unwrap(), "ab");
    }

    // unicode.cpp UtfToWide stops at the first malformed sequence.
    #[test]
    fn rar5_link_target_invalid_utf8_keeps_prefix() {
        let mut archive = rar5_link_archive(&redir_record(1, 11, b"ab/\xffignored"));
        assert_eq!(archive.read_link_target(0, 64).unwrap(), "ab/");
    }

    // headers.hpp FILE_SYSTEM_REDIRECT 1..5 each keep RedirName; an unknown
    // value reaches extract.cpp's UIERROR_UNKNOWNEXTRA branch.
    #[test]
    fn rar5_link_target_each_redirection_type() {
        for (code, kind) in [
            (1, header::RedirectionType::UnixSymlink),
            (2, header::RedirectionType::WindowsSymlink),
            (3, header::RedirectionType::WindowsJunction),
            (4, header::RedirectionType::Hardlink),
            (5, header::RedirectionType::FileCopy),
        ] {
            let mut archive = rar5_link_archive(&redir_record(code, 6, b"target"));
            assert_eq!(
                archive.member_redirection(0).unwrap().unwrap().redir_type,
                kind
            );
            assert_eq!(archive.read_link_target(0, 64).unwrap(), "target");
        }
        let mut unknown = rar5_link_archive(&redir_record(6, 6, b"target"));
        assert!(matches!(
            unknown.read_link_target(0, 64),
            Err(RarError::UnsupportedLinkType { .. })
        ));
    }

    /// The archive restored from a metadata cache written before raw targets
    /// were kept: the decoded target text alone.
    fn without_raw_target(archive: &RarArchive) -> RarArchive {
        let mut cached = archive.export_headers();
        cached.members[0].redirection_target_raw = None;
        RarArchive::from_cached_headers(cached)
    }

    // ulinks.cpp ExtractUnixLink50 links to WideToChar(RedirName): the
    // decoded name is the target when no raw bytes are kept.
    #[test]
    fn rar5_link_target_without_raw_bytes_reads_the_decoded_target() {
        let mut restored = without_raw_target(&rar5_link_archive(&redir_record(1, 6, b"target")));
        assert!(
            restored.members[0]
                .redirection
                .as_ref()
                .unwrap()
                .target_raw
                .is_none()
        );
        assert_eq!(restored.read_link_target(0, 64).unwrap(), "target");
        assert!(matches!(
            restored.read_link_target(0, 5),
            Err(RarError::ResourceLimit {
                kind: crate::error::LimitKind::LinkTarget,
                ..
            })
        ));

        // A surrogate decodes to U+FFFD in the kept text; the raw bytes are
        // not UTF-8, and only they are refused.
        let mut surrogate = rar5_link_archive(&redir_record(1, 5, b"a\xed\xa0\x80b"));
        assert!(matches!(
            surrogate.read_link_target(0, 64),
            Err(RarError::CorruptArchive { .. })
        ));
        let mut restored = without_raw_target(&surrogate);
        assert_eq!(restored.read_link_target(0, 64).unwrap(), "a\u{fffd}b");
    }

    /// A corpus fixture's bytes, or `None` (and a skip line) when the corpus
    /// is not hydrated: a Git LFS pointer stub exists but is not a RAR.
    fn hydrated_fixture(dir: &str, name: &str) -> Option<Vec<u8>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(dir)
            .join(name);
        match std::fs::read(&path) {
            Ok(bytes) if bytes.starts_with(b"Rar!") => Some(bytes),
            _ => {
                eprintln!("skipping test: {dir} fixtures not present ({name})");
                None
            }
        }
    }

    fn open_fixture(bytes: Vec<u8>, password: Option<&str>) -> RarArchive {
        let reader = Cursor::new(bytes);
        match password {
            Some(password) => RarArchive::open_with_password(reader, password).unwrap(),
            None => RarArchive::open(reader).unwrap(),
        }
    }

    /// libarchive's RAR3 fixture stores a real Unix symlink whose 54-byte
    /// UTF-8 target follows its header.
    #[test]
    fn strict_link_target_reads_a_real_rar3_unix_symlink() {
        let Some(bytes) = hydrated_fixture("rar4", "test_read_format_rar_unicode.rar") else {
            return;
        };
        let mut archive = open_fixture(bytes, None);
        let index = (0..archive.len())
            .find(|&index| archive.member_info(index).unwrap().is_symlink)
            .expect("the fixture holds a symlink");
        let target = "漢字長いファイル名long-filename-in-漢字.txt";
        assert_eq!(target.len(), 54);
        assert!(matches!(
            archive.read_link_target(index, 53),
            Err(RarError::ResourceLimit {
                kind: crate::error::LimitKind::LinkTarget,
                ..
            })
        ));
        assert_eq!(archive.read_link_target(index, 54).unwrap(), target);
    }

    /// The link-output ceiling stops every RAR4-family decode route that a
    /// link payload can take, including both encrypted reader routes of the
    /// solid path, on real archives: each member decodes to more than the
    /// ceiling, so only the ceiling can end it with a link-target limit.
    #[test]
    fn link_output_ceiling_stops_every_decode_route_on_real_archives() {
        let cases = [
            ("rar4", "rar4_lz.rar", None, false),
            ("rar4", "rar4_enc_lz.rar", Some("testpass123"), false),
            ("rar4", "rar4_lz_solid_mv.rar", None, true),
            (
                "rar4",
                "test_read_format_rar4_solid_encrypted.rar",
                Some("password"),
                true,
            ),
            (
                "rar5",
                "test_read_format_rar5_solid_encrypted_filenames.rar",
                Some("password"),
                true,
            ),
        ];
        for (dir, name, password, solid) in cases {
            let Some(bytes) = hydrated_fixture(dir, name) else {
                continue;
            };
            let mut archive = open_fixture(bytes, password);
            let fh = archive.members[0].file_header.clone();
            assert_ne!(fh.compression.method, CompressionMethod::Store, "{name}");
            assert!(fh.unpacked_size.unwrap() > 4, "{name}");
            assert_eq!(archive.member_is_solid_at(0), solid, "{name}");
            assert_eq!(
                archive.members[0].is_encrypted,
                password.is_some(),
                "{name}"
            );
            let options = ExtractOptions {
                verify: true,
                password: password.map(str::to_owned),
                restore_owners: false,
            };
            let error = archive
                .extract_member_with_link_policy(0, &options, None, true, Some(4))
                .err()
                .unwrap_or_else(|| panic!("{name}: decoded past the ceiling"));
            assert!(
                matches!(
                    error,
                    RarError::ResourceLimit {
                        kind: crate::error::LimitKind::LinkTarget,
                        max: 4,
                        ..
                    }
                ),
                "{name}: {error:?}"
            );
        }
    }

    /// A RAR3 payload read consumes its solid member in ascending order: a
    /// later member decodes the earlier ones first, and a repeated or earlier
    /// read is refused without poisoning the archive.
    #[test]
    fn strict_link_target_follows_solid_order_on_an_encrypted_solid_archive() {
        let Some(bytes) = hydrated_fixture("rar4", "test_read_format_rar4_solid_encrypted.rar")
        else {
            return;
        };
        let mut archive = open_fixture(bytes, Some("password"));
        for index in [1, 3] {
            let fh = &mut archive.members[index].file_header;
            fh.host_os = HostOs::Unix;
            fh.attributes = FileAttributes(0xA1FF);
        }
        assert_eq!(
            archive.read_link_target(3, 64).unwrap(),
            "This is from d.txt"
        );
        for index in [3, 1] {
            assert!(matches!(
                archive.read_link_target(index, 64),
                Err(RarError::SolidOrderViolation { .. })
            ));
        }
        assert!(archive.solid_poison.is_none());
    }

    /// A strict read that fails after a solid member's decode began leaves
    /// the shared decoder mid-member. Like a failed `Entry` consumption, it
    /// must poison the archive so no later solid member decodes on that state.
    #[test]
    fn strict_link_target_failure_mid_solid_decode_poisons_the_archive() {
        let Some(bytes) = hydrated_fixture("rar4", "test_read_format_rar4_solid_encrypted.rar")
        else {
            return;
        };
        let mut archive = open_fixture(bytes, Some("password"));
        assert!(archive.member_is_solid_at(1) && archive.member_is_solid_at(2));
        // Member 1 posing as a Unix symlink that declares 4 of its 18 bytes:
        // the decode stops early and its checksum cannot match.
        let fh = &mut archive.members[1].file_header;
        fh.host_os = HostOs::Unix;
        fh.attributes = FileAttributes(0xA1FF);
        fh.unpacked_size = Some(4);
        assert!(archive.member_info(1).unwrap().is_symlink);

        let error = archive.read_link_target(1, 64).unwrap_err();
        assert!(
            !matches!(
                error,
                RarError::SolidOrderViolation { .. } | RarError::SolidStatePoisoned { .. }
            ),
            "{error:?}"
        );
        let mut out = Vec::new();
        let later = archive.by_index(2).unwrap().copy_to(&mut out);
        assert!(
            matches!(later, Err(RarError::SolidStatePoisoned { .. })),
            "a later solid member decoded on the abandoned state: {later:?}, {:?}",
            String::from_utf8_lossy(&out)
        );
        let fh = &mut archive.members[2].file_header;
        fh.host_os = HostOs::Unix;
        fh.attributes = FileAttributes(0xA1FF);
        assert!(matches!(
            archive.read_link_target(2, 64),
            Err(RarError::SolidStatePoisoned { .. })
        ));
    }
    #[test]
    fn rar3_symlink_payload_reader_bypasses_non_file_extraction_guard() {
        let target = b"safe/target";
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        archive.volumes.push(Some(VolumeData {
            reader: Box::new(Cursor::new(target.to_vec())),
        }));

        let mut fh = test_rar3_symlink_header(Some(crate::crc::hash(target)));
        fh.unpacked_size = Some(target.len() as u64);
        fh.data_size = target.len() as u64;
        archive.members.push(MemberEntry {
            file_header: fh.clone(),
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            redirection: None,
            owner: None,
            segments: vec![DataSegment::new(0, 0, target.len() as u64)],
        });

        let decoded = archive
            .link_target_from_rar3_payload(0, &ExtractOptions::default(), &fh)
            .unwrap();

        assert_eq!(decoded.raw, b"safe/target");
        assert_eq!(decoded.safety_target, "safe/target");
    }

    /// A link split over volumes whose first part fits and whose parts
    /// together do not: both the extraction path and the strict read refuse
    /// it on the sum, before a byte is read (no volume is attached here).
    #[test]
    fn rar3_symlink_target_split_over_volumes_is_bounded_by_the_sum_of_its_parts() {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        let mut fh = test_rar3_symlink_header(Some(0));
        fh.data_size = 16;
        fh.unpacked_size = Some(16);
        archive.members.push(MemberEntry {
            file_header: fh.clone(),
            is_encrypted: false,
            file_encryption: None,
            rar4_salt: None,
            hash: None,
            redirection: None,
            owner: None,
            segments: vec![
                DataSegment::new(0, 0, 16),
                DataSegment::new(1, 0, MAX_LINK_TARGET_BYTES as u64),
            ],
        });

        let limited = |err: RarError| {
            assert!(
                matches!(
                    err,
                    RarError::ResourceLimit {
                        kind: crate::error::LimitKind::LinkTarget,
                        ..
                    }
                ),
                "expected ResourceLimit, got {err}"
            );
        };
        limited(
            archive
                .link_target_from_rar3_payload(0, &ExtractOptions::default(), &fh)
                .unwrap_err(),
        );
        limited(archive.read_link_target(0, 64).unwrap_err());
    }

    #[test]
    fn rar3_symlink_target_rejects_oversized_packed_target_before_reading_like_rar_behavior() {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        let mut fh = test_rar3_symlink_header(None);
        fh.data_size = MAX_LINK_TARGET_BYTES as u64 + 1;
        fh.unpacked_size = Some(fh.data_size);

        let err = archive
            .link_target_from_rar3_payload(0, &ExtractOptions::default(), &fh)
            .unwrap_err();

        assert!(
            matches!(
                err,
                RarError::ResourceLimit {
                    kind: crate::error::LimitKind::LinkTarget,
                    ..
                }
            ),
            "expected ResourceLimit, got {err}"
        );
    }

    /// A packed size small enough to pass the first gate, with a declared
    /// expanded size that is not. Without the expanded-size gate this member
    /// would decode under the *general* member ceiling — megabytes — and only
    /// meet MAXPATHSIZE once it had been materialized.
    ///
    /// The archive deliberately holds no members: reaching extraction at all
    /// would fail with "member index 0 out of range", so a ResourceLimit here
    /// is proof the header alone decided it, before any data was read.
    #[test]
    fn rar3_symlink_target_rejects_oversized_declared_expanded_size_before_decoding() {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        let mut fh = test_rar3_symlink_header(None);
        fh.data_size = 64;
        fh.unpacked_size = Some(MAX_LINK_TARGET_BYTES as u64 + 1);

        let err = archive
            .link_target_from_rar3_payload(0, &ExtractOptions::default(), &fh)
            .unwrap_err();

        assert!(
            matches!(
                err,
                RarError::ResourceLimit {
                    kind: crate::error::LimitKind::LinkTarget,
                    requested,
                    max,
                    ..
                } if requested > max
            ),
            "expected an expanded-size ResourceLimit, got {err}"
        );
    }

    /// A header that declares no expanded size fails closed: the decode routes
    /// would otherwise be bounded by the general member ceiling, which is the
    /// one bound a link target must never be given. Same empty-archive proof
    /// that nothing was read.
    #[test]
    fn rar3_symlink_target_rejects_missing_expanded_size_before_extraction() {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        let mut fh = test_rar3_symlink_header(None);
        fh.data_size = 64;
        fh.unpacked_size = None;

        let err = archive
            .link_target_from_rar3_payload(0, &ExtractOptions::default(), &fh)
            .unwrap_err();

        assert!(
            matches!(
                err,
                RarError::CorruptArchive { ref detail }
                    if detail.contains("declares no expanded size")
            ),
            "expected a missing-expanded-size CorruptArchive, got {err}"
        );
    }

    /// The boundary itself is admissible. Exactly MAXPATHSIZE passes the
    /// header gates and the call proceeds to extraction — which this archive
    /// cannot satisfy, so the "out of range" error *is* the assertion: the
    /// size checks let it through.
    #[test]
    fn rar3_symlink_target_admits_exactly_maxpathsize_declared_expanded_size() {
        let mut archive = empty_rar5_archive();
        archive.format = ArchiveFormat::Rar4;
        let mut fh = test_rar3_symlink_header(None);
        fh.data_size = 64;
        fh.unpacked_size = Some(MAX_LINK_TARGET_BYTES as u64);

        let err = archive
            .link_target_from_rar3_payload(0, &ExtractOptions::default(), &fh)
            .unwrap_err();

        assert!(
            matches!(
                err,
                RarError::CorruptArchive { ref detail } if detail.contains("out of range")
            ),
            "exactly MAXPATHSIZE must pass admission and reach extraction, got {err}"
        );
    }

    /// An in-memory result over the cap is refused by the length gate.
    #[test]
    fn rar3_symlink_target_rejects_oversized_in_memory_extracted_member() {
        let fh = test_rar3_symlink_header(None);
        let extracted =
            crate::extract::ExtractedMember::InMemory(vec![b'a'; MAX_LINK_TARGET_BYTES + 1]);

        let err = RarArchive::ensure_link_payload_within_limit(&fh, extracted.len()).unwrap_err();

        assert!(
            matches!(
                err,
                RarError::ResourceLimit {
                    kind: crate::error::LimitKind::LinkTarget,
                    ..
                }
            ),
            "expected ResourceLimit, got {err}"
        );
        assert!(
            RarArchive::ensure_link_payload_within_limit(&fh, MAX_LINK_TARGET_BYTES).is_ok(),
            "exactly MAXPATHSIZE bytes must pass the length gate"
        );
    }

    /// The same gate, for a tempfile-backed result — and this is the case the
    /// ordering exists for. `len()` answers from the header of the spooled
    /// result, so the refusal happens while the payload is still on disk,
    /// never having been read into memory by `into_bytes()`.
    #[test]
    fn rar3_symlink_target_rejects_oversized_tempfile_extracted_member_before_materializing() {
        use std::io::Write as _;

        let fh = test_rar3_symlink_header(None);
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let oversized = MAX_LINK_TARGET_BYTES + 1;
        file.write_all(&vec![b'a'; oversized]).unwrap();
        file.flush().unwrap();
        let extracted = crate::extract::ExtractedMember::TempFile {
            file,
            len: oversized,
        };

        let err = RarArchive::ensure_link_payload_within_limit(&fh, extracted.len()).unwrap_err();

        assert!(
            matches!(
                err,
                RarError::ResourceLimit {
                    kind: crate::error::LimitKind::LinkTarget,
                    ..
                }
            ),
            "expected ResourceLimit, got {err}"
        );
        // Still on disk and never materialized: the guard ran on `len()` alone.
        assert_eq!(extracted.len(), oversized);
    }

    #[test]
    fn rar3_symlink_target_truncates_at_nul_and_hashes_visible_target_like_rar_behavior() {
        let target = b"safe/target";
        let fh = test_rar3_symlink_header(Some(crc32fast::hash(target)));

        let decoded =
            RarArchive::decode_rar3_unix_link_target_payload(&fh, b"safe/target\0ignored", true)
                .unwrap()
                .safety_target;

        assert_eq!(decoded, "safe/target");
    }

    #[test]
    fn rar3_symlink_target_preserves_raw_bytes_after_rar_behavior_safety_decode() {
        let fh = test_rar3_symlink_header(None);

        let decoded =
            RarArchive::decode_rar3_unix_link_target_payload(&fh, b"\xc1\x81-target", false)
                .unwrap();

        assert_eq!(decoded.raw, b"\xc1\x81-target");
        assert_eq!(decoded.safety_target, "A-target");
    }

    #[test]
    fn rar3_symlink_target_accepts_utf8_surrogate_values_like_rar_behavior_safety_decode() {
        let fh = test_rar3_symlink_header(None);

        let decoded =
            RarArchive::decode_rar3_unix_link_target_payload(&fh, b"safe-\xed\xa0\x80", false)
                .unwrap();

        assert_eq!(decoded.raw, b"safe-\xed\xa0\x80");
        assert_eq!(decoded.safety_target, "safe-\u{fffd}");
    }

    #[test]
    fn rar3_symlink_target_rejects_decoded_path_metacharacter_mismatch_like_rar_behavior() {
        let fh = test_rar3_symlink_header(None);

        let err =
            RarArchive::decode_rar3_unix_link_target_payload(&fh, b"safe\xc0\xaftarget", false)
                .unwrap_err();

        assert!(
            matches!(err, RarError::CorruptArchive { ref detail } if detail.contains("path metacharacters")),
            "expected path metacharacter CorruptArchive, got {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rar3_symlink_output_creates_raw_byte_target_like_rar_behavior() {
        use std::os::unix::ffi::OsStrExt;

        let temp = tempfile::tempdir().unwrap();
        let out_path = temp.path().join("link");
        let fh = test_rar3_symlink_header(None);
        let target = Rar3UnixLinkTarget {
            raw: b"\xc1\x81-target".to_vec(),
            safety_target: "A-target".to_string(),
        };

        RarArchive::create_rar3_unix_symlink_output(
            &fh,
            None,
            &ExtractOptions::default(),
            "link",
            "link",
            &target,
            &out_path,
        )
        .unwrap();

        let actual = std::fs::read_link(out_path).unwrap();
        assert_eq!(actual.as_os_str().as_bytes(), b"\xc1\x81-target");
    }

    #[cfg(unix)]
    #[test]
    fn rar3_symlink_output_restores_symlink_mtime_like_rar_behavior() {
        let temp = tempfile::tempdir().unwrap();
        let out_path = temp.path().join("link");
        let expected_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(123_456);
        let mut fh = test_rar3_symlink_header(None);
        fh.mtime = Some(expected_mtime);
        let target = Rar3UnixLinkTarget {
            raw: b"target".to_vec(),
            safety_target: "target".to_string(),
        };

        RarArchive::create_rar3_unix_symlink_output(
            &fh,
            None,
            &ExtractOptions::default(),
            "link",
            "link",
            &target,
            &out_path,
        )
        .unwrap();

        let actual_mtime = std::fs::symlink_metadata(&out_path)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(actual_mtime, expected_mtime);
    }

    #[test]
    fn rar3_symlink_target_rejects_empty_target_like_rar_behavior() {
        let fh = test_rar3_symlink_header(None);

        let err =
            RarArchive::decode_rar3_unix_link_target_payload(&fh, b"\0ignored", false).unwrap_err();

        assert!(
            matches!(err, RarError::CorruptArchive { ref detail } if detail.contains("empty")),
            "expected empty target CorruptArchive, got {err}"
        );
    }

    #[test]
    fn rar3_symlink_target_rejects_invalid_utf8_like_rar_behavior_safe_char_to_wide() {
        let fh = test_rar3_symlink_header(None);

        let err = RarArchive::decode_rar3_unix_link_target_payload(&fh, b"safe/\xfftarget", false)
            .unwrap_err();

        assert!(
            matches!(err, RarError::CorruptArchive { ref detail } if detail.contains("valid UTF-8")),
            "expected invalid UTF-8 CorruptArchive, got {err}"
        );
    }

    #[test]
    fn archive_member_limits_use_effective_rar4_dictionary_size() {
        let fh = FileHeader {
            name: "rar4-small-dict.bin".into(),
            name_raw: Some(b"rar4-small-dict.bin".to_vec()),
            unpacked_size: Some(0),
            attributes: FileAttributes(0),
            mtime: None,
            ctime: None,
            atime: None,
            data_crc32: None,
            data_hash: None,
            compression: CompressionInfo {
                format: ArchiveFormat::Rar4,
                version: 29,
                solid: false,
                method: CompressionMethod::Normal,
                dict_size: 128 * 1024,
            },
            host_os: HostOs::Unix,
            is_directory: false,
            file_flags: 0,
            data_size: 0,
            split_before: false,
            split_after: false,
            data_offset: 0,
            is_encrypted: false,
            version: None,
            service_subdata: None,
        };

        assert_eq!(RarArchive::effective_member_dict_size(&fh), 0x40000);
    }

    #[test]
    fn an_unknown_size_member_at_the_limit_reports_a_size_above_it() {
        let mut archive = empty_rar5_archive();
        archive.limits.max_unpacked_size = 4;
        let fh = FileHeader {
            name: "unknown-size.bin".into(),
            name_raw: Some(b"unknown-size.bin".to_vec()),
            unpacked_size: None,
            attributes: FileAttributes(0),
            mtime: None,
            ctime: None,
            atime: None,
            data_crc32: None,
            data_hash: None,
            compression: CompressionInfo {
                format: ArchiveFormat::Rar5,
                version: 0,
                solid: false,
                method: CompressionMethod::Normal,
                dict_size: 128 * 1024,
            },
            host_os: HostOs::Unix,
            is_directory: false,
            file_flags: 0,
            data_size: 0,
            split_before: false,
            split_after: false,
            data_offset: 0,
            is_encrypted: false,
            version: None,
            service_subdata: None,
        };

        assert!(archive.enforce_unknown_lz_output_limit(&fh, 3).is_ok());
        let err = archive.enforce_unknown_lz_output_limit(&fh, 4).unwrap_err();
        assert!(
            matches!(
                err,
                RarError::ResourceLimit {
                    kind: crate::error::LimitKind::UnpackedSize,
                    requested: 5,
                    max: 4,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn archive_member_limits_use_effective_rar5_dictionary_size() {
        let fh = FileHeader {
            name: "rar5-small-dict.bin".into(),
            name_raw: Some(b"rar5-small-dict.bin".to_vec()),
            unpacked_size: Some(0),
            attributes: FileAttributes(0),
            mtime: None,
            ctime: None,
            atime: None,
            data_crc32: None,
            data_hash: None,
            compression: CompressionInfo {
                format: ArchiveFormat::Rar5,
                version: 0,
                solid: false,
                method: CompressionMethod::Normal,
                dict_size: 128 * 1024,
            },
            host_os: HostOs::Unix,
            is_directory: false,
            file_flags: 0,
            data_size: 0,
            split_before: false,
            split_after: false,
            data_offset: 0,
            is_encrypted: false,
            version: None,
            service_subdata: None,
        };

        assert_eq!(RarArchive::effective_member_dict_size(&fh), 0x40000);
    }

    #[test]
    fn rar5_future_encryption_version_is_unsupported_before_kdf() {
        let archive = empty_rar5_archive();
        let result = archive.prepare_rar5_encrypted_member(
            "future.bin",
            "password",
            Some(&FileEncryptionInfo {
                version: 1,
                kdf_count: crate::crypto::CRYPT5_KDF_LG2_COUNT_MAX,
                salt: [0; 16],
                iv: [0; 16],
                check_data: None,
                psw_check_present: false,
                use_hash_mac: false,
            }),
        );

        match result {
            Err(RarError::UnsupportedEncryption { version: 1 }) => {}
            Err(err) => panic!("expected unsupported encryption version, got {err}"),
            Ok(_) => panic!("expected unsupported encryption version, got success"),
        }
    }

    #[test]
    fn rar5_oversized_encryption_kdf_count_is_unsupported_before_derivation() {
        let archive = empty_rar5_archive();
        let result = archive.prepare_rar5_encrypted_member(
            "expensive.bin",
            "password",
            Some(&FileEncryptionInfo {
                version: 0,
                kdf_count: crate::crypto::CRYPT5_KDF_LG2_COUNT_MAX + 1,
                salt: [0; 16],
                iv: [0; 16],
                check_data: None,
                psw_check_present: false,
                use_hash_mac: false,
            }),
        );

        match result {
            Err(RarError::UnsupportedEncryptionKdf { count, max })
                if count == crate::crypto::CRYPT5_KDF_LG2_COUNT_MAX + 1
                    && max == crate::crypto::CRYPT5_KDF_LG2_COUNT_MAX => {}
            Err(err) => panic!("expected unsupported encryption KDF count, got {err}"),
            Ok(_) => panic!("expected unsupported encryption KDF count, got success"),
        }
    }

    /// Hands out at most `step` bytes per read, never reads across an offset
    /// in `ends`, and, with `fail_at`, fails every read once that many bytes
    /// are out.
    struct ScriptedStoreReader {
        data: Vec<u8>,
        pos: usize,
        step: usize,
        ends: Vec<usize>,
        fail_at: usize,
    }

    impl Read for ScriptedStoreReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(std::io::Error::other("scripted read failure"));
            }
            let volume_end = self.ends.iter().copied().find(|&end| end > self.pos);
            let end = self
                .data
                .len()
                .min(self.fail_at)
                .min(volume_end.unwrap_or(usize::MAX))
                .min(self.pos + self.step.min(buf.len()));
            let read = end - self.pos;
            buf[..read].copy_from_slice(&self.data[self.pos..end]);
            self.pos = end;
            Ok(read)
        }
    }

    fn scripted_store_reader(data: &[u8], fail_at: Option<usize>) -> ScriptedStoreReader {
        // An odd step makes reads end inside spans, as volume boundaries do.
        ScriptedStoreReader {
            data: data.to_vec(),
            pos: 0,
            step: 300_001,
            ends: Vec::new(),
            fail_at: fail_at.unwrap_or(usize::MAX),
        }
    }

    /// Reads end short only where a volume does: at the ascending offsets
    /// `ends`.
    fn volume_store_reader(
        data: &[u8],
        ends: &[usize],
        fail_at: Option<usize>,
    ) -> ScriptedStoreReader {
        ScriptedStoreReader {
            step: usize::MAX,
            ends: ends.to_vec(),
            ..scripted_store_reader(data, fail_at)
        }
    }

    /// Accepts `capacity` bytes, then fails every write.
    struct FailingStoreWriter {
        accepted: Vec<u8>,
        capacity: usize,
    }

    impl Write for FailingStoreWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let take = buf.len().min(self.capacity - self.accepted.len());
            if take == 0 {
                return Err(std::io::Error::other("scripted write failure"));
            }
            self.accepted.extend_from_slice(&buf[..take]);
            Ok(take)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn stored_payload(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(31) ^ (i >> 7)) as u8)
            .collect()
    }

    fn overlapped_store_len() -> usize {
        crate::hash_pipeline::PIPELINE_MIN_BYTES as usize + 3 * STORE_HASHED_CHUNK_BYTES + 777
    }

    fn overlapped_store_hash(len: usize) -> Arc<SharedHashStream> {
        let stream = SharedHashStream::for_stored_copy(true, false, true, len as u64);
        assert!(stream.overlaps_copy(), "expected the overlapped copy");
        stream
    }

    fn overlapped_store_copy<R: Read + Send, W: Write + ?Sized>(
        reader: R,
        writer: &mut W,
        stream_hash: &SharedHashStream,
        limit: StoreCopyLimit,
    ) -> RarResult<u64> {
        RarArchive::copy_reader_hashed(reader, writer, stream_hash, limit, "member.bin")
    }

    /// Keeps what it is given, and how long each write was.
    #[derive(Default)]
    struct SpanWriter {
        bytes: Vec<u8>,
        spans: Vec<usize>,
    }

    impl Write for SpanWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            self.spans.push(buf.len());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// After a read that ends early, the copy from a provider ends its writes
    /// on whole spans again, unless it is to read whole spans.
    #[test]
    fn provided_store_copy_returns_to_whole_spans() {
        const MIB: usize = STORE_HASHED_CHUNK_BYTES;
        let data = stored_payload(4 * MIB + 777);
        let ends = [MIB + 300_001, 2 * MIB, 3 * MIB + 5];
        let exact = StoreCopyLimit::Exact(data.len() as u64);
        let at_most = StoreCopyLimit::AtMost(u64::MAX);
        let realigned = [MIB, 300_001, MIB - 300_001, MIB, 5, MIB - 5, 777];
        let whole = [MIB, 300_001, MIB - 300_001, MIB, 5, MIB, 772];
        for (whole_reads, limit, spans) in [
            (false, exact, realigned),
            (false, at_most, realigned),
            (true, exact, whole),
            (true, at_most, whole),
        ] {
            let hash = SharedHashStream::inline(true, false, false);
            let mut writer = SpanWriter::default();
            let written = RarArchive::copy_provided_store(
                &mut volume_store_reader(&data, &ends, None),
                &mut writer,
                &hash,
                limit,
                whole_reads,
                "member.bin",
            )
            .expect("copy");
            assert_eq!(written, data.len() as u64);
            assert!(writer.bytes == data, "the bytes differ");
            assert_eq!(writer.spans, spans);
            let outputs = hash.finalize().expect("finalize");
            assert_eq!(outputs.crc32, Some(crate::crc::hash(&data)));
        }
    }

    /// A read error is returned after everything read before it was written,
    /// also when the last read before it ended early.
    #[test]
    fn provided_store_copy_writes_what_it_read_before_an_error() {
        const MIB: usize = STORE_HASHED_CHUNK_BYTES;
        let data = stored_payload(3 * MIB);
        let ends = [MIB + 9_000];
        for fail_at in [0, 5, MIB, MIB + 9_000, MIB + 9_016, 2 * MIB + 1] {
            let mut writer = SpanWriter::default();
            let err = RarArchive::copy_provided_store(
                &mut volume_store_reader(&data, &ends, Some(fail_at)),
                &mut writer,
                &SharedHashStream::inline(true, false, false),
                StoreCopyLimit::Exact(data.len() as u64),
                false,
                "member.bin",
            )
            .expect_err("the read must fail");
            assert!(err.to_string().contains("scripted read failure"), "{err}");
            assert!(writer.bytes == data[..fail_at], "fails at {fail_at}");
        }
    }

    /// A volume that is still growing returns what it has. That is written
    /// before the copy asks for more, which is when the rest arrives.
    #[test]
    fn provided_store_copy_holds_nothing_back_from_a_growing_volume() {
        struct Growing<'a> {
            data: &'a [u8],
            arrivals: std::slice::Iter<'a, usize>,
            given: usize,
            written: &'a RefCell<Vec<u8>>,
        }
        impl Read for Growing<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert_eq!(self.written.borrow().len(), self.given, "bytes held back");
                let arrived = self.arrivals.next().copied().unwrap_or(usize::MAX);
                let rest = &self.data[self.given..];
                let read = rest.len().min(arrived).min(buf.len());
                buf[..read].copy_from_slice(&rest[..read]);
                self.given += read;
                Ok(read)
            }
        }
        struct Written<'a>(&'a RefCell<Vec<u8>>);
        impl Write for Written<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let data = stored_payload(2 * STORE_HASHED_CHUNK_BYTES + 300);
        let written = RefCell::new(Vec::new());
        let copied = RarArchive::copy_provided_store(
            &mut Growing {
                data: &data,
                arrivals: [1, 70_000, 15, 400_000, 16].iter(),
                given: 0,
                written: &written,
            },
            &mut Written(&written),
            &SharedHashStream::inline(true, false, false),
            StoreCopyLimit::Exact(data.len() as u64),
            false,
            "member.bin",
        )
        .expect("copy");
        assert_eq!(copied, data.len() as u64);
        assert!(written.take() == data, "the bytes differ");
    }

    /// What the decoder passes on at once goes out in bounded spans, with or
    /// without a hash, and the bytes and checksums are those of one write.
    #[test]
    fn hash_tracking_writer_bounds_its_writes() {
        let data = stored_payload(4 * DECODED_WRITE_BYTES + 77);
        let full = [vec![DECODED_WRITE_BYTES; 4], vec![77]].concat();
        for hash in [
            None,
            Some(SharedHashStream::inline(true, false, true)),
            Some(SharedHashStream::new(true, false, true, u64::MAX)),
        ] {
            let mut writer = HashTrackingWriter {
                inner: SpanWriter::default(),
                hash: hash.clone(),
            };
            writer.write_all(&data).expect("write");
            assert!(writer.inner.bytes == data, "the bytes differ");
            assert_eq!(writer.inner.spans, full);
            let (crc, blake) = finalize_shared_hash(hash.clone()).expect("finalize");
            if hash.is_some() {
                let mut expected = Blake2spHasher::new();
                expected.update(&data);
                assert_eq!(crc, Some(crate::crc::hash(&data)));
                assert_eq!(blake, Some(expected.finalize()));
            }
        }
    }

    /// The overlapped store copy writes and hashes exactly what the serial
    /// loop does, with reads that end inside spans.
    #[test]
    fn overlapped_store_copy_matches_serial_copy() {
        let data = stored_payload(overlapped_store_len());
        let limit = StoreCopyLimit::Exact(data.len() as u64);

        let overlapped_hash = overlapped_store_hash(data.len());
        let mut overlapped = Vec::new();
        let written = overlapped_store_copy(
            scripted_store_reader(&data, None),
            &mut overlapped,
            &overlapped_hash,
            limit,
        )
        .expect("overlapped copy");
        let overlapped_outputs = overlapped_hash.finalize().expect("overlapped hashes");

        let serial_hash = SharedHashStream::new(true, false, true, 0);
        assert!(!serial_hash.overlaps_copy());
        let mut serial = Vec::new();
        RarArchive::copy_reader_hashed(
            scripted_store_reader(&data, None),
            &mut serial,
            &serial_hash,
            limit,
            "member.bin",
        )
        .expect("serial copy");
        let serial_outputs = serial_hash.finalize().expect("serial hashes");

        assert_eq!(written, data.len() as u64);
        assert!(
            overlapped == data,
            "overlapped output differs from the source"
        );
        assert!(serial == data, "serial output differs from the source");
        assert_eq!(overlapped_outputs.crc32, Some(crate::crc::hash(&data)));
        assert_eq!(overlapped_outputs.crc32, serial_outputs.crc32);
        assert_eq!(overlapped_outputs.blake2sp, serial_outputs.blake2sp);
        assert!(overlapped_outputs.blake2sp.is_some());
    }

    /// A member that ends early is still an error, after everything read
    /// before the end was written.
    #[test]
    fn overlapped_store_copy_reports_early_eof_after_writing_what_was_read() {
        let data = stored_payload(overlapped_store_len());
        let short = &data[..data.len() - 1000];
        let stream_hash = overlapped_store_hash(data.len());
        let mut output = Vec::new();
        let err = overlapped_store_copy(
            scripted_store_reader(short, None),
            &mut output,
            &stream_hash,
            StoreCopyLimit::Exact(data.len() as u64),
        )
        .expect_err("short member must fail");
        assert!(
            matches!(&err, RarError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
            "unexpected error: {err}"
        );
        assert!(output == short, "output must hold every byte read");
    }

    /// A read error ends the copy at the same byte the serial loop would.
    #[test]
    fn overlapped_store_copy_stops_at_a_read_error() {
        let data = stored_payload(overlapped_store_len());
        let fail_at = 5 * STORE_HASHED_CHUNK_BYTES + 3;
        let stream_hash = overlapped_store_hash(data.len());
        let mut output = Vec::new();
        let err = overlapped_store_copy(
            scripted_store_reader(&data, Some(fail_at)),
            &mut output,
            &stream_hash,
            StoreCopyLimit::Exact(data.len() as u64),
        )
        .expect_err("read error must fail the copy");
        assert!(format!("{err}").contains("scripted read failure"), "{err}");
        assert!(
            output == data[..fail_at],
            "output must stop at the failed read"
        );
    }

    /// The staged encrypted copy decrypts the ciphertext as one ordered
    /// stream: with a byte-granular cipher a read error ends the output at the
    /// same byte.
    #[test]
    fn staged_encrypted_store_copy_preserves_the_stream_and_its_errors() {
        let data = stored_payload(overlapped_store_len());
        let ciphertext = StagedCipher::Rar15.encrypt(&data);
        let stream_hash = overlapped_store_hash(data.len());
        let mut output = Vec::new();
        let written = RarArchive::copy_encrypted_reader_hashed(
            scripted_store_reader(&ciphertext, None),
            |source| StagedCipher::Rar15.decrypt(source),
            &mut output,
            &stream_hash,
            StoreCopyLimit::Exact(data.len() as u64),
            "member.bin",
        )
        .expect("staged copy");
        assert_eq!(written, data.len() as u64);
        assert!(output == data, "staged output differs from the source");
        assert_eq!(
            stream_hash.finalize().expect("hashes").crc32,
            Some(crate::crc::hash(&data))
        );

        let fail_at = 5 * STORE_HASHED_CHUNK_BYTES + 3;
        let stream_hash = overlapped_store_hash(data.len());
        let mut output = Vec::new();
        let err = RarArchive::copy_encrypted_reader_hashed(
            scripted_store_reader(&ciphertext, Some(fail_at)),
            |source| StagedCipher::Rar15.decrypt(source),
            &mut output,
            &stream_hash,
            StoreCopyLimit::Exact(data.len() as u64),
            "member.bin",
        )
        .expect_err("read error must fail the copy");
        assert!(format!("{err}").contains("scripted read failure"), "{err}");
        assert!(
            output == data[..fail_at],
            "output must stop at the failed read"
        );
    }

    /// A write error stops all three threads without leaving one blocked.
    #[test]
    fn staged_encrypted_store_copy_returns_the_write_error() {
        let data = stored_payload(overlapped_store_len());
        let ciphertext = StagedCipher::Rar15.encrypt(&data);
        let stream_hash = overlapped_store_hash(data.len());
        let mut writer = FailingStoreWriter {
            accepted: Vec::new(),
            capacity: 2 * STORE_HASHED_CHUNK_BYTES + 5,
        };
        let err = RarArchive::copy_encrypted_reader_hashed(
            scripted_store_reader(&ciphertext, None),
            |source| StagedCipher::Rar15.decrypt(source),
            &mut writer,
            &stream_hash,
            StoreCopyLimit::Exact(data.len() as u64),
            "member.bin",
        )
        .expect_err("write error must fail the copy");
        assert!(matches!(err, RarError::Io(_)), "{err}");
    }

    const STAGED_AES_KEY: [u8; 32] = [
        0x6b, 0x1f, 0x93, 0x02, 0xd4, 0x5e, 0xa7, 0x38, 0xc1, 0x0d, 0x76, 0xe9, 0x24, 0xb8, 0x4f,
        0x91, 0x3a, 0xec, 0x05, 0x7d, 0xb2, 0x68, 0xf1, 0x16, 0x8c, 0x47, 0xd9, 0x2b, 0x60, 0xae,
        0x13, 0xf5,
    ];
    const STAGED_AES_IV: [u8; 16] = [
        0x9e, 0x31, 0x5c, 0xa8, 0x07, 0xd2, 0x64, 0xbb, 0x1e, 0x83, 0xf9, 0x40, 0x2d, 0xc6, 0x75,
        0x0a,
    ];
    const STAGED_LEGACY_PASSWORD: &str = "staged-store";

    /// The decryptors a staged encrypted store copy runs: AES-256 (RAR5) in
    /// the block-aligned mode, the RAR 2.0 cipher as the block-aligned legacy
    /// one, and the RAR 1.5 cipher in the streaming mode.
    #[derive(Clone, Copy, Debug)]
    enum StagedCipher {
        Rar5Aes,
        Rar20,
        Rar15,
    }

    impl StagedCipher {
        const ALL: [Self; 3] = [Self::Rar5Aes, Self::Rar20, Self::Rar15];

        /// The granularity the decrypting reader hands plaintext back in.
        fn block(self) -> usize {
            match self {
                Self::Rar5Aes | Self::Rar20 => crate::crypto::AES_BLOCK,
                Self::Rar15 => 1,
            }
        }

        /// The member's packed bytes: `plain`, zero-padded to a whole block,
        /// encrypted.
        fn encrypt(self, plain: &[u8]) -> Vec<u8> {
            let mut padded = plain.to_vec();
            padded.resize(plain.len().next_multiple_of(self.block()), 0);
            match self {
                Self::Rar5Aes => crate::crypto::encrypt_aes256_cbc_for_test(
                    &STAGED_AES_KEY,
                    &STAGED_AES_IV,
                    &padded,
                ),
                Self::Rar20 => {
                    crate::crypto::encrypt_rar20_for_test(STAGED_LEGACY_PASSWORD, &mut padded);
                    padded
                }
                Self::Rar15 => {
                    // The RAR 1.5 cipher XORs a keystream, so decrypting the
                    // plaintext encrypts it.
                    let mut ciphertext = Vec::with_capacity(padded.len());
                    self.decrypt(Box::new(Cursor::new(padded)))
                        .expect("RAR 1.5 reader")
                        .read_to_end(&mut ciphertext)
                        .expect("RAR 1.5 keystream");
                    ciphertext
                }
            }
        }

        fn decrypt<'r>(
            self,
            source: StoreCiphertext<'r>,
        ) -> RarResult<crate::crypto::DecryptingReader<StoreCiphertext<'r>>> {
            use crate::rar4::types::Rar4EncryptionMethod;
            Ok(match self {
                Self::Rar5Aes => crate::crypto::DecryptingReader::new_rar5(
                    source,
                    &STAGED_AES_KEY,
                    &STAGED_AES_IV,
                ),
                Self::Rar20 => crate::crypto::DecryptingReader::new_rar4_legacy(
                    source,
                    Rar4EncryptionMethod::Rar20,
                    STAGED_LEGACY_PASSWORD,
                ),
                Self::Rar15 => crate::crypto::DecryptingReader::new_rar4_legacy(
                    source,
                    Rar4EncryptionMethod::Rar15,
                    STAGED_LEGACY_PASSWORD,
                ),
            })
        }
    }

    /// Past the pipeline threshold, with a tail that is not a whole block.
    fn real_cipher_store_len() -> usize {
        crate::hash_pipeline::PIPELINE_MIN_BYTES as usize + 12_345
    }

    /// The staged encrypted copy, with a real decrypting reader on its
    /// decrypt thread, writes and hashes the plaintext.
    #[test]
    fn staged_encrypted_store_copy_decrypts_with_real_ciphers() {
        let plain = stored_payload(real_cipher_store_len());
        let mut blake = Blake2spHasher::new();
        blake.update(&plain);
        let expected_blake = blake.finalize();
        for cipher in StagedCipher::ALL {
            let ciphertext = cipher.encrypt(&plain);
            let stream_hash = overlapped_store_hash(plain.len());
            let mut output = Vec::new();
            let written = RarArchive::copy_encrypted_reader_hashed(
                scripted_store_reader(&ciphertext, None),
                |source| cipher.decrypt(source),
                &mut output,
                &stream_hash,
                StoreCopyLimit::Exact(plain.len() as u64),
                "member.bin",
            )
            .unwrap_or_else(|err| panic!("{cipher:?} staged copy: {err}"));
            assert_eq!(written, plain.len() as u64, "{cipher:?}");
            assert!(output == plain, "{cipher:?} output differs from the source");
            let hashes = stream_hash.finalize().expect("hashes");
            assert_eq!(hashes.crc32, Some(crate::crc::hash(&plain)), "{cipher:?}");
            assert_eq!(hashes.blake2sp, Some(expected_blake), "{cipher:?}");
        }
    }

    /// A volume read that fails mid-stream reaches the caller through the
    /// real decrypting reader, after every whole block read before it was
    /// written.
    #[test]
    fn staged_encrypted_store_copy_with_real_ciphers_stops_at_a_read_error() {
        let plain = stored_payload(real_cipher_store_len());
        let fail_at = 5 * STORE_HASHED_CHUNK_BYTES + 1_234;
        for cipher in StagedCipher::ALL {
            let ciphertext = cipher.encrypt(&plain);
            let stream_hash = overlapped_store_hash(plain.len());
            let mut output = Vec::new();
            let err = RarArchive::copy_encrypted_reader_hashed(
                scripted_store_reader(&ciphertext, Some(fail_at)),
                |source| cipher.decrypt(source),
                &mut output,
                &stream_hash,
                StoreCopyLimit::Exact(plain.len() as u64),
                "member.bin",
            )
            .expect_err("read error must fail the copy");
            assert!(
                format!("{err}").contains("scripted read failure"),
                "{cipher:?}: {err}"
            );
            let decrypted = fail_at - fail_at % cipher.block();
            assert!(
                output == plain[..decrypted],
                "{cipher:?}: output must hold the {decrypted} bytes before the failed read, \
                 got {}",
                output.len()
            );
        }
    }

    /// The staged copy and the serial decrypting reader agree on every ending:
    /// a limit inside, at and past the ciphertext, ciphertext that ends inside
    /// a block, and both kinds of limit.
    #[test]
    fn staged_encrypted_store_copy_ends_like_the_serial_copy() {
        const MIB: usize = STORE_HASHED_CHUNK_BYTES;
        let plain = stored_payload(2 * MIB + 32);
        for cipher in [StagedCipher::Rar5Aes, StagedCipher::Rar15] {
            let ciphertext = cipher.encrypt(&plain);
            for packed in [5, MIB, MIB + 5, 2 * MIB + 32] {
                for limit in [21, MIB - 5, MIB, MIB + 1, 2 * MIB + 27] {
                    for limit in [
                        StoreCopyLimit::Exact(limit as u64),
                        StoreCopyLimit::AtMost(limit as u64),
                    ] {
                        let run = |stream_hash: Arc<SharedHashStream>| {
                            let mut output = Vec::new();
                            let result = RarArchive::copy_encrypted_reader_hashed(
                                scripted_store_reader(&ciphertext[..packed], None),
                                |source| cipher.decrypt(source),
                                &mut output,
                                &stream_hash,
                                limit,
                                "member.bin",
                            )
                            .map_err(|err| err.to_string());
                            let crc = stream_hash.finalize().expect("hashes").crc32;
                            assert_eq!(crc, Some(crate::crc::hash(&output)));
                            (result, output)
                        };
                        let staged = run(SharedHashStream::for_stored_copy(
                            true,
                            false,
                            false,
                            crate::hash_pipeline::PIPELINE_MIN_BYTES,
                        ));
                        let serial = run(SharedHashStream::new(true, false, false, 0));
                        let case = format!(
                            "{cipher:?}, packed {packed}, limit {}, exact {}",
                            limit.bytes(),
                            limit.is_exact()
                        );
                        assert_eq!(staged.0, serial.0, "{case}");
                        assert!(staged.1 == serial.1, "{case}: outputs differ");
                        assert!(staged.1 == plain[..staged.1.len()], "{case}: wrong bytes");
                    }
                }
            }
        }
    }

    /// The fetch stage passes each read on as it arrives, cut to whole cipher
    /// blocks: the cut bytes lead the next span, and only the end or an error
    /// passes a partial block on.
    #[test]
    fn staged_encrypted_store_fetch_passes_whole_blocks_on_as_they_arrive() {
        const MIB: usize = STORE_HASHED_CHUNK_BYTES;
        let data = stored_payload(2 * MIB + 80);
        for (len, ends, fail_at, expected) in [
            // A volume that ends on a block.
            (2 * MIB + 80, vec![MIB + 32], None, vec![MIB, 32, MIB, 48]),
            // A volume that ends inside one: the carried bytes shorten the
            // next read, so the span after them is full.
            (2 * MIB + 80, vec![MIB + 37], None, vec![MIB, 32, MIB, 48]),
            // Reads shorter than a block are gathered into one.
            (100, vec![7, 12, 20], None, vec![16, 80, 4]),
            (5, vec![], None, vec![5]),
            (0, vec![], None, vec![]),
            (
                2 * MIB + 80,
                vec![MIB + 37],
                Some(MIB + 37),
                vec![MIB, 32, 5],
            ),
            (2 * MIB + 80, vec![], Some(MIB), vec![MIB]),
        ] {
            let case = format!("len {len}, ends {ends:?}, fail_at {fail_at:?}");
            let mut spans = Vec::new();
            let mut fetched = Vec::new();
            let result = RarArchive::fetch_store_ciphertext(
                volume_store_reader(&data[..len], &ends, fail_at),
                |len| vec![0xEE; len],
                |span| {
                    spans.push(span.len());
                    fetched.extend_from_slice(&span);
                    true
                },
            );
            assert_eq!(spans, expected, "{case}");
            assert_eq!(result.is_err(), fail_at.is_some(), "{case}");
            assert!(fetched == data[..fail_at.unwrap_or(len)], "{case}");
        }
    }

    /// Volumes that end on and off a cipher block, around a span's end,
    /// decrypt and hash as on the serial path, and so does a read that fails
    /// after them.
    #[test]
    fn staged_encrypted_store_copy_across_volumes_matches_the_serial_copy() {
        const MIB: usize = STORE_HASHED_CHUNK_BYTES;
        let plain = stored_payload(MIB + 4096 + 27);
        for cipher in StagedCipher::ALL {
            let ciphertext = cipher.encrypt(&plain);
            for ends in [
                vec![MIB - 16],
                vec![MIB - 1],
                vec![MIB],
                vec![MIB + 1],
                vec![MIB + 16],
                vec![5, 12, MIB + 3],
                vec![4096 + 9, MIB + 23],
            ] {
                for fail_at in [None, Some(MIB + 37)] {
                    let run = |expected_len: u64| {
                        let stream_hash =
                            SharedHashStream::for_stored_copy(true, false, true, expected_len);
                        assert_eq!(stream_hash.overlaps_copy(), expected_len > 0);
                        let mut output = Vec::new();
                        let result = RarArchive::copy_encrypted_reader_hashed(
                            volume_store_reader(&ciphertext, &ends, fail_at),
                            |source| cipher.decrypt(source),
                            &mut output,
                            &stream_hash,
                            StoreCopyLimit::Exact(plain.len() as u64),
                            "member.bin",
                        )
                        .map_err(|err| err.to_string());
                        let hashes = stream_hash.finalize().expect("hashes");
                        (result, output, hashes.crc32, hashes.blake2sp)
                    };
                    let staged = run(crate::hash_pipeline::PIPELINE_MIN_BYTES);
                    let serial = run(0);
                    let case = format!("{cipher:?}, ends {ends:?}, fail_at {fail_at:?}");
                    let expected = fail_at.map_or(plain.len(), |at| at - at % cipher.block());
                    assert!(staged.1 == plain[..expected], "{case}: wrong output");
                    assert!(staged.1 == serial.1, "{case}: outputs differ");
                    assert_eq!(staged.0, serial.0, "{case}");
                    assert_eq!(staged.0.is_err(), fail_at.is_some(), "{case}");
                    assert_eq!(staged.2, Some(crate::crc::hash(&staged.1)), "{case}");
                    assert_eq!(staged.2, serial.2, "{case}");
                    assert!(staged.3.is_some(), "{case}");
                    assert_eq!(staged.3, serial.3, "{case}");
                }
            }
        }
    }

    /// Each read is passed on as a span of its own, never topped up from
    /// the next read; a read error comes after every span read before it.
    #[test]
    fn store_chunks_pass_each_read_on_as_it_arrives() {
        const STEP: usize = 300_001;
        let data = stored_payload(3 * STEP + 777);
        for (len, fail_at, expected) in [
            (data.len(), None, vec![STEP, STEP, STEP, 777]),
            (STEP, None, vec![STEP]),
            (13, None, vec![13]),
            (0, None, vec![]),
            (data.len(), Some(STEP + 3), vec![STEP, 3]),
        ] {
            let stream_hash = SharedHashStream::new(true, false, false, 0);
            let mut spans = Vec::new();
            let mut output = Vec::new();
            let result = RarArchive::read_store_chunks(
                scripted_store_reader(&data[..len], fail_at),
                |len| stream_hash.take_buffer_len(len),
                StoreCopyLimit::Exact(len as u64),
                "member.bin",
                |chunk| {
                    spans.push(chunk.len());
                    output.extend_from_slice(&chunk);
                    stream_hash.submit(chunk).map_err(RarError::from)
                },
            );
            assert_eq!(spans, expected, "len {len}, fail_at {fail_at:?}");
            assert_eq!(result.is_err(), fail_at.is_some());
            assert!(output == data[..output.len()]);
            assert_eq!(
                stream_hash.finalize().expect("hashes").crc32,
                Some(crate::crc::hash(&output))
            );
        }
    }

    /// A write error returns that error and does not leave the reader thread
    /// blocked on a full queue.
    #[test]
    fn overlapped_store_copy_returns_the_write_error() {
        let data = stored_payload(overlapped_store_len());
        let stream_hash = overlapped_store_hash(data.len());
        let mut writer = FailingStoreWriter {
            accepted: Vec::new(),
            capacity: 2 * STORE_HASHED_CHUNK_BYTES + 5,
        };
        let err = overlapped_store_copy(
            scripted_store_reader(&data, None),
            &mut writer,
            &stream_hash,
            StoreCopyLimit::Exact(data.len() as u64),
        )
        .expect_err("write error must fail the copy");
        assert!(format!("{err}").contains("scripted write failure"), "{err}");
        assert!(writer.accepted == data[..writer.capacity]);
    }

    /// A member longer than its ceiling still fails the ceiling check.
    #[test]
    fn overlapped_store_copy_enforces_the_ceiling() {
        let data = stored_payload(overlapped_store_len());
        let stream_hash = overlapped_store_hash(data.len());
        let mut output = Vec::new();
        let err = overlapped_store_copy(
            scripted_store_reader(&data, None),
            &mut output,
            &stream_hash,
            StoreCopyLimit::AtMost(data.len() as u64 - 10),
        )
        .expect_err("oversized member must fail");
        assert!(
            matches!(err, RarError::ResourceLimit { .. }),
            "unexpected error: {err}"
        );
    }

    /// A reader that moves to the next volume inside `read` has its bytes
    /// credited to the volume it moved to, and every volume gets a chunk.
    #[test]
    fn chunked_store_copy_credits_each_read_to_the_volume_it_came_from() {
        struct VolumeReader {
            parts: Vec<Vec<u8>>,
            part: usize,
            offset: usize,
            tracker: Arc<AtomicUsize>,
        }

        impl Read for VolumeReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                while self.part < self.parts.len() && self.offset == self.parts[self.part].len() {
                    self.part += 1;
                    self.offset = 0;
                    if self.part < self.parts.len() {
                        self.tracker.store(self.part, Ordering::Release);
                    }
                }
                let Some(part) = self.parts.get(self.part) else {
                    return Ok(0);
                };
                let take = buf.len().min(part.len() - self.offset);
                buf[..take].copy_from_slice(&part[self.offset..self.offset + take]);
                self.offset += take;
                Ok(take)
            }
        }

        struct VolumeWriter {
            volume: usize,
            outputs: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>,
        }

        impl Write for VolumeWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.outputs.borrow_mut()[self.volume].extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let parts = vec![vec![1u8; 700], vec![2u8; 900], vec![3u8; 300]];
        let total: usize = parts.iter().map(Vec::len).sum();
        for limit in [
            StoreCopyLimit::Exact(total as u64),
            StoreCopyLimit::AtMost(total as u64),
        ] {
            let tracker = Arc::new(AtomicUsize::new(0));
            let outputs = std::rc::Rc::new(std::cell::RefCell::new(vec![Vec::new(); 3]));
            let reader = VolumeReader {
                parts: parts.clone(),
                part: 0,
                offset: 0,
                tracker: Arc::clone(&tracker),
            };
            let chunks = RarArchive::copy_reader_to_writer_chunked(
                reader,
                tracker,
                0,
                |volume| {
                    Ok(VolumeWriter {
                        volume,
                        outputs: std::rc::Rc::clone(&outputs),
                    })
                },
                limit,
                "stored",
            )
            .unwrap();
            assert_eq!(chunks, vec![(0, 700), (1, 900), (2, 300)]);
            assert!(*outputs.borrow() == parts);
        }
    }

    /// The copy buffer follows the member's size up to one chunk, and the
    /// sizes the source is asked for stay those of a full chunk buffer.
    #[test]
    fn store_copy_reads_are_bounded_by_the_member_and_the_chunk() {
        struct RecordingReader<'a> {
            data: &'a [u8],
            asked: Vec<usize>,
        }

        impl Read for RecordingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.asked.push(buf.len());
                self.data.read(buf)
            }
        }

        let chunk = STREAMING_STORE_CHUNK_BUFFER_BYTES;
        for (len, asked) in [
            (0, vec![]),
            (10, vec![10]),
            (chunk, vec![chunk]),
            (chunk + 3, vec![chunk, 3]),
        ] {
            let data = stored_payload(len);
            for limit in [
                StoreCopyLimit::Exact(len as u64),
                StoreCopyLimit::AtMost(len as u64),
            ] {
                // A ceiling is probed with one more byte once it is reached.
                let mut asked = asked.clone();
                if limit.is_ceiling() {
                    asked.push(1);
                }

                let mut reader = RecordingReader {
                    data: &data,
                    asked: Vec::new(),
                };
                let mut output = Vec::new();
                let written =
                    RarArchive::copy_reader_to_writer(&mut reader, &mut output, limit, "stored")
                        .unwrap();
                assert_eq!(written, len as u64);
                assert!(output == data);
                assert_eq!(reader.asked, asked);

                let mut reader = RecordingReader {
                    data: &data,
                    asked: Vec::new(),
                };
                let chunks = RarArchive::copy_reader_to_writer_chunked(
                    &mut reader,
                    Arc::new(AtomicUsize::new(0)),
                    0,
                    |_| Ok(std::io::sink()),
                    limit,
                    "stored",
                )
                .unwrap();
                assert_eq!(chunks, vec![(0, len as u64)]);
                assert_eq!(reader.asked, asked);
            }
        }
    }

    /// The bits of a hand-made compressed member, first bit highest.
    #[derive(Default)]
    struct TestBits {
        bytes: Vec<u8>,
        /// Bits used of the last byte, or 0 when it is full.
        partial: usize,
    }

    impl TestBits {
        fn push(&mut self, value: u32, count: usize) {
            for shift in (0..count).rev() {
                if self.partial == 0 {
                    self.bytes.push(0);
                }
                let bit = ((value >> shift) & 1) as u8;
                *self.bytes.last_mut().unwrap() |= bit << (7 - self.partial);
                self.partial = (self.partial + 1) % 8;
            }
        }

        /// Code lengths that give each of the 256 literals the eight-bit code
        /// equal to its value and no other of the `symbols` symbols a code.
        /// RAR 2.9 and RAR 5 write them alike.
        fn literal_only_tables(&mut self, symbols: u32) {
            for symbol in 0..20 {
                // Length 8 is coded `0`, repeat `10` and a run of zeros `11`.
                self.push(
                    match symbol {
                        8 => 1,
                        17 | 19 => 2,
                        _ => 0,
                    },
                    4,
                );
            }
            self.push(0, 1);
            for (run, code) in [(255, 0b10), (symbols - 256, 0b11)] {
                let first = (run - 22).min(127);
                self.push(code, 2);
                self.push(first, 7);
                self.push(code, 2);
                self.push(run - 22 - first, 7);
            }
        }

        fn literals(&mut self, data: &[u8]) {
            if self.partial == 0 {
                self.bytes.extend_from_slice(data);
                return;
            }
            for &byte in data {
                *self.bytes.last_mut().unwrap() |= byte >> self.partial;
                self.bytes.push(byte << (8 - self.partial));
            }
        }
    }

    /// `data` as RAR5 blocks of literals.
    fn rar5_literal_stream(data: &[u8]) -> Vec<u8> {
        const BLOCK: usize = 100_000;
        let mut packed = Vec::new();
        let blocks = data.len().div_ceil(BLOCK);
        for (index, part) in data.chunks(BLOCK).enumerate() {
            let mut bits = TestBits::default();
            bits.literal_only_tables(430);
            bits.literals(part);
            let last = if index + 1 == blocks { 0x40 } else { 0 };
            let flags = 0x80 | last | (2 << 3) | ((bits.partial + 7) % 8) as u8;
            let size = (bits.bytes.len() as u32).to_le_bytes();
            packed.push(flags);
            packed.push(0x5a ^ flags ^ size[0] ^ size[1] ^ size[2]);
            packed.extend_from_slice(&size[..3]);
            packed.extend_from_slice(&bits.bytes);
        }
        packed
    }

    /// The bytes of an archive of RAR5 members compressed by [`rar5_literal_stream`], each
    /// `(content, content its BLAKE2sp digest is of)`. Its members carry no
    /// CRC32, so a wrong byte is the digest's to find.
    fn rar5_blake_archive(solid: bool, members: &[(&[u8], &[u8])]) -> Vec<u8> {
        let vint = crate::vint::encode_vint;
        let mut bytes = crate::signature::RAR5_SIGNATURE.to_vec();
        bytes.extend_from_slice(&rar5_block(1, 0, &[], &vint(if solid { 0x4 } else { 0 })));
        for (index, (content, digest_of)) in members.iter().enumerate() {
            let mut hasher = Blake2spHasher::new();
            hasher.update(digest_of);
            let mut extra = vec![34, 2, 0];
            extra.extend_from_slice(&hasher.finalize());

            let packed = rar5_literal_stream(content);
            // Method 3 with a 4 MiB dictionary, so that the decoder passes on
            // up to 4 MiB in one write.
            let info = (u64::from(solid && index > 0) << 6) | (3 << 7) | (5 << 10);
            let mut body = Vec::new();
            for field in [0, content.len() as u64, 0o644, info, 1, 1] {
                body.extend_from_slice(&vint(field));
            }
            body.push(b'a' + index as u8);
            body.extend_from_slice(&extra);
            bytes.extend_from_slice(&rar5_block(
                2,
                crate::header::common::flags::EXTRA_AREA | crate::header::common::flags::DATA_AREA,
                &[extra.len() as u64, packed.len() as u64],
                &body,
            ));
            bytes.extend_from_slice(&packed);
        }
        bytes.extend_from_slice(&rar5_block(5, 0, &[], &vint(0)));
        bytes
    }

    /// The kinds of RAR5 member whose hashing or copy may start threads.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum HashedMember {
        StoredCrc,
        StoredBlake,
        EncryptedStoredCrc,
        CompressedCrc,
        CompressedBlake,
    }

    const HASHED_MEMBER_PASSWORD: &str = "inline-hashing";

    impl HashedMember {
        const ALL: [Self; 5] = [
            Self::StoredCrc,
            Self::StoredBlake,
            Self::EncryptedStoredCrc,
            Self::CompressedCrc,
            Self::CompressedBlake,
        ];

        fn stored(self) -> bool {
            !matches!(self, Self::CompressedCrc | Self::CompressedBlake)
        }

        fn blake(self) -> bool {
            matches!(self, Self::StoredBlake | Self::CompressedBlake)
        }

        /// A one-member archive holding `content` with the checksum of
        /// `digest_of`.
        fn archive(self, content: &[u8], digest_of: &[u8]) -> Vec<u8> {
            self.volumes(content, digest_of, &[]).remove(0)
        }

        /// The volumes of that archive, its packed bytes split at the
        /// ascending offsets `cuts`. Every volume but the last carries the
        /// checksum of its own packed bytes.
        fn volumes(self, content: &[u8], digest_of: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
            self.volumes_of(content, digest_of, cuts, false)
        }

        /// [`Self::volumes`], with the archive marked solid if `solid`.
        fn volumes_of(
            self,
            content: &[u8],
            digest_of: &[u8],
            cuts: &[usize],
            solid: bool,
        ) -> Vec<Vec<u8>> {
            use crate::header::common::flags;
            let vint = crate::vint::encode_vint;

            let mut encryption = Vec::new();
            let mut packed = if self.stored() {
                content.to_vec()
            } else {
                rar5_literal_stream(content)
            };
            if self == Self::EncryptedStoredCrc {
                let salt = [0x5a; 16];
                let (key, _) = crate::crypto::derive_key(HASHED_MEMBER_PASSWORD, &salt, 0)
                    .expect("test key derives");
                packed.resize(packed.len().next_multiple_of(crate::crypto::AES_BLOCK), 0);
                packed = crate::crypto::encrypt_aes256_cbc_for_test(&key, &STAGED_AES_IV, &packed);
                // Encryption record: version 0, no flags, KDF count 0.
                encryption.extend_from_slice(&[36, 1, 0, 0, 0]);
                encryption.extend_from_slice(&salt);
                encryption.extend_from_slice(&STAGED_AES_IV);
            }

            let starts = std::iter::once(0).chain(cuts.iter().copied());
            let ends = cuts.iter().copied().chain([packed.len()]);
            let mut volumes = Vec::new();
            for (number, (start, end)) in starts.zip(ends).enumerate() {
                let part = &packed[start..end];
                let last = number == cuts.len();
                let hashed = if last { digest_of } else { part };
                let mut extra = Vec::new();
                let mut crc = None;
                if self.blake() {
                    let mut hasher = Blake2spHasher::new();
                    hasher.update(hashed);
                    extra.extend_from_slice(&[34, 2, 0]);
                    extra.extend_from_slice(&hasher.finalize());
                } else {
                    crc = Some(crate::crc::hash(hashed));
                }
                extra.extend_from_slice(&encryption);

                let file_flags = if crc.is_some() { 4 } else { 0 };
                let mut body = Vec::new();
                for field in [file_flags, content.len() as u64, 0o644] {
                    body.extend_from_slice(&vint(field));
                }
                if let Some(crc) = crc {
                    body.extend_from_slice(&crc.to_le_bytes());
                }
                // Method 3 with a 4 MiB dictionary, or stored.
                let info = if self.stored() {
                    0
                } else {
                    (3 << 7) | (5 << 10)
                };
                for field in [info, 1, 1] {
                    body.extend_from_slice(&vint(field));
                }
                body.push(b'a');
                body.extend_from_slice(&extra);

                let mut sizes = Vec::new();
                let mut header_flags = flags::DATA_AREA;
                if !extra.is_empty() {
                    header_flags |= flags::EXTRA_AREA;
                    sizes.push(extra.len() as u64);
                }
                sizes.push(part.len() as u64);
                if number > 0 {
                    header_flags |= flags::SPLIT_BEFORE;
                }
                if !last {
                    header_flags |= flags::SPLIT_AFTER;
                }

                // Archive flags: a volume (1), with a number field (2) after
                // the first, and solid (4).
                let mut main = Vec::new();
                let solid = u64::from(solid) << 2;
                if cuts.is_empty() {
                    main.extend_from_slice(&vint(solid));
                } else if number == 0 {
                    main.extend_from_slice(&vint(1 | solid));
                } else {
                    main.extend_from_slice(&vint(3 | solid));
                    main.extend_from_slice(&vint(number as u64));
                }

                let mut bytes = crate::signature::RAR5_SIGNATURE.to_vec();
                bytes.extend_from_slice(&rar5_block(1, 0, &[], &main));
                bytes.extend_from_slice(&rar5_block(2, header_flags, &sizes, &body));
                bytes.extend_from_slice(part);
                // End flag 1: more volumes follow.
                bytes.extend_from_slice(&rar5_block(5, 0, &[], &vint(u64::from(!last))));
                volumes.push(bytes);
            }
            volumes
        }

        /// Hash pipelines and read-ahead threads an extraction starts by
        /// default on a wide host.
        fn default_threads(self, via_provider: bool) -> (usize, usize) {
            let apple_silicon = cfg!(all(target_vendor = "apple", target_arch = "aarch64"));
            match (self, via_provider) {
                // Decoded beside the volumes, a CRC32 stays on the decoder.
                (Self::CompressedCrc, false) => (0, 0),
                // There a CRC32 on its own is taken where the bytes are.
                (Self::StoredCrc | Self::EncryptedStoredCrc | Self::CompressedCrc, true)
                    if apple_silicon =>
                {
                    (0, 0)
                }
                // A stored copy reads ahead on one thread and hashes on that
                // one and the calling one. An encrypted one fetches its
                // ciphertext on another.
                (Self::StoredCrc | Self::StoredBlake, false) => (0, 1),
                (Self::EncryptedStoredCrc, false) => (0, 2),
                _ => (1, 0),
            }
        }
    }

    /// The volumes of a test archive, from memory.
    struct MemoryVolumes<'a>(&'a [Vec<u8>]);

    impl VolumeProvider for MemoryVolumes<'_> {
        fn get_volume(
            &self,
            index: usize,
        ) -> Result<Box<dyn ReadSeek>, crate::VolumeProviderError> {
            Ok(Box::new(Cursor::new(self.0[index].clone())))
        }
    }

    /// Extract the member through the public API, and count the hash pipelines
    /// and read-ahead threads that took.
    fn extract_counting_threads(
        bytes: &[u8],
        inline: bool,
        via_provider: bool,
    ) -> (RarResult<Vec<u8>>, (usize, usize)) {
        use crate::hash_pipeline::test_policy;

        let mut archive = open_test_archive(bytes);
        archive.set_password(HASHED_MEMBER_PASSWORD);
        archive.set_inline_hashing(inline);
        assert_eq!(archive.inline_hashing(), inline);
        let volumes = [bytes.to_vec()];
        let provider = MemoryVolumes(&volumes);
        test_policy::take_lanes();
        test_policy::take_pipelines();
        test_policy::take_readers();
        let mut output = Vec::new();
        let result = test_policy::with_cpus(8, || {
            if via_provider {
                archive.by_index_via(0, &provider)?.copy_to(&mut output)
            } else {
                archive.by_index(0)?.copy_to(&mut output)
            }
        });
        (
            result.map(|_| output),
            (test_policy::take_pipelines(), test_policy::take_readers()),
        )
    }

    /// With inline hashing no member starts a hashing or read-ahead thread,
    /// and it passes and fails exactly as it does with them.
    #[test]
    fn inline_hashing_starts_no_threads_and_verifies_alike() {
        let threshold = crate::hash_pipeline::PIPELINE_MIN_BYTES as usize;
        for len in [threshold, threshold + 1] {
            let content = stored_payload(len);
            let mut wrong = content.clone();
            wrong[len - 2] ^= 0x10;
            for member in HashedMember::ALL {
                let right_bytes = member.archive(&content, &content);
                let wrong_bytes = member.archive(&wrong, &content);
                for via_provider in [false, true] {
                    let case = format!("{member:?}, len {len}, provider {via_provider}");
                    let mut errors = Vec::new();
                    for inline in [false, true] {
                        let wanted = if inline {
                            (0, 0)
                        } else {
                            member.default_threads(via_provider)
                        };
                        let (output, threads) =
                            extract_counting_threads(&right_bytes, inline, via_provider);
                        let output = output.unwrap_or_else(|err| panic!("{case}: {err}"));
                        assert!(output == content, "{case}, inline {inline}: output differs");
                        assert_eq!(threads, wanted, "{case}, inline {inline}");
                        if inline || member.stored() {
                            let lanes = crate::hash_pipeline::test_policy::take_lanes();
                            assert_eq!(lanes, 0, "{case}, inline {inline}");
                        }

                        let (output, threads) =
                            extract_counting_threads(&wrong_bytes, inline, via_provider);
                        let err = output.expect_err("one wrong byte must fail");
                        assert_eq!(threads, wanted, "{case}, inline {inline}");
                        assert!(
                            if member.blake() {
                                matches!(err, RarError::Blake2Mismatch { .. })
                            } else {
                                matches!(err, RarError::DataCrcMismatch { .. })
                            },
                            "{case}, inline {inline}: {err:?}"
                        );
                        errors.push(err.to_string());
                    }
                    assert_eq!(errors[0], errors[1], "{case}");
                }
            }
        }
    }

    /// How a stored member is taken from its volumes.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum StoredRoute {
        ToMemory,
        ToWriter,
        /// Without a provider only a solid archive can be extracted volume by
        /// volume.
        SolidToVolumes,
        ProviderToWriter,
        ProviderToVolumes,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum StoredMode {
        Default,
        Serial,
        Inline,
    }

    /// What copying a stored member did.
    struct StoredCopy {
        /// Bytes per volume, on the routes that report them.
        result: RarResult<Vec<(usize, u64)>>,
        /// What was written, also by a copy that failed.
        output: Vec<u8>,
        /// Read-ahead threads, hash pipelines and hash lanes started.
        threads: [usize; 3],
        /// Bytes the calling thread put through CRC32.
        crc_bytes: u64,
    }

    /// Open `volumes` and copy their first member.
    fn copy_stored_member(volumes: &[Vec<u8>], route: StoredRoute, mode: StoredMode) -> StoredCopy {
        use crate::hash_pipeline::test_policy;

        struct Shared(Rc<RefCell<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut archive = open_test_volumes(volumes);
        archive.set_password(HASHED_MEMBER_PASSWORD);
        archive.set_inline_hashing(mode == StoredMode::Inline);
        if mode == StoredMode::Serial {
            archive.set_decode_mode(crate::DecodeMode::Serial);
        }
        let provider = MemoryVolumes(volumes);
        let output = Rc::new(RefCell::new(Vec::new()));
        test_policy::take_lanes();
        test_policy::take_pipelines();
        test_policy::take_readers();
        crate::crc::test_bytes::take();
        let result = test_policy::with_cpus(8, || match route {
            StoredRoute::ToMemory => {
                let _decode = archive.execution.enter();
                *output.borrow_mut() = extract_decoded(&mut archive, 0, true)?;
                Ok(Vec::new())
            }
            StoredRoute::ToWriter => archive
                .by_index(0)?
                .copy_to(&mut Shared(Rc::clone(&output)))
                .map(|_| Vec::new()),
            StoredRoute::SolidToVolumes => archive
                .by_index(0)?
                .copy_to_volumes(|_| Ok(Shared(Rc::clone(&output)))),
            StoredRoute::ProviderToWriter => archive
                .by_index_via(0, &provider)?
                .copy_to(&mut Shared(Rc::clone(&output)))
                .map(|_| Vec::new()),
            StoredRoute::ProviderToVolumes => archive
                .by_index_via(0, &provider)?
                .copy_to_volumes(|_| Ok(Shared(Rc::clone(&output)))),
        });
        StoredCopy {
            result,
            output: output.take(),
            threads: [
                test_policy::take_readers(),
                test_policy::take_pipelines(),
                test_policy::take_lanes(),
            ],
            crc_bytes: crate::crc::test_bytes::take(),
        }
    }

    /// A stored member that spans volumes, large enough to overlap, copies
    /// alike by default, in serial mode and with inline hashing: the same
    /// bytes, the same bytes per volume and the same errors. A copy to a
    /// writer starts one thread by default, or two for an encrypted member.
    /// The others start one unless the checksum is combined from the volumes',
    /// or is a CRC32 on Apple silicon.
    #[test]
    fn stored_member_across_volumes_copies_alike_in_every_mode() {
        let threshold = crate::hash_pipeline::PIPELINE_MIN_BYTES as usize;
        let content = stored_payload(threshold + 4_321);
        // Inside a cipher block, inside a span, and a volume of a few bytes.
        let cuts = [3_000_005, 3_000_012, 7_340_032];
        for member in [
            HashedMember::StoredCrc,
            HashedMember::StoredBlake,
            HashedMember::EncryptedStoredCrc,
        ] {
            let right = member.volumes(&content, &content, &cuts);
            let mut wrong_member = content.clone();
            wrong_member[7] ^= 1;
            let wrong_member = member.volumes(&content, &wrong_member, &cuts);
            // One wrong byte in the third volume's data.
            let mut wrong_part = right.clone();
            let end = rar5_block(5, 0, &[], &crate::vint::encode_vint(1)).len();
            let at = wrong_part[2].len() - end - 1_000;
            wrong_part[2][at] ^= 1;
            for route in [
                StoredRoute::ToWriter,
                StoredRoute::ProviderToWriter,
                StoredRoute::ProviderToVolumes,
            ] {
                for (volumes, fails) in
                    [(&right, false), (&wrong_member, true), (&wrong_part, true)]
                {
                    let inline = copy_stored_member(volumes, route, StoredMode::Inline);
                    let outcome = inline.result.map_err(|err| err.to_string());
                    let case = format!("{member:?}, {route:?}, fails {fails}");
                    assert_eq!(inline.threads, [0, 0, 0], "{case}");
                    assert_eq!(outcome.is_err(), fails, "{case}: {outcome:?}");
                    if !fails {
                        assert!(inline.output == content, "{case}: output differs");
                    }
                    for mode in [StoredMode::Default, StoredMode::Serial] {
                        let copy = copy_stored_member(volumes, route, mode);
                        let threads =
                            if mode == StoredMode::Default && route == StoredRoute::ToWriter {
                                let encrypted = member == HashedMember::EncryptedStoredCrc;
                                [1 + usize::from(encrypted), 0, 0]
                            } else if member == HashedMember::StoredCrc
                                || (cfg!(all(target_vendor = "apple", target_arch = "aarch64"))
                                    && !member.blake())
                            {
                                [0, 0, 0]
                            } else {
                                [0, 1, 0]
                            };
                        assert_eq!(copy.threads, threads, "{case}, {mode:?}");
                        assert_eq!(
                            copy.result.map_err(|err| err.to_string()),
                            outcome,
                            "{case}, {mode:?}"
                        );
                        assert!(
                            copy.output == inline.output,
                            "{case}, {mode:?}: outputs differ"
                        );
                    }
                }
            }
        }
    }

    const STORED_ROUTES: [(StoredRoute, bool); 8] = [
        (StoredRoute::ToMemory, false),
        (StoredRoute::ToMemory, true),
        (StoredRoute::ToWriter, false),
        (StoredRoute::ToWriter, true),
        (StoredRoute::SolidToVolumes, true),
        (StoredRoute::ProviderToWriter, false),
        (StoredRoute::ProviderToVolumes, false),
        (StoredRoute::ProviderToVolumes, true),
    ];

    /// On every route, small and large, one wrong byte in a volume is that
    /// volume's packed checksum error and one in the last is the member's.
    /// Nothing of the read that completed the damaged volume is written.
    #[test]
    fn stored_member_across_volumes_names_the_damaged_volume() {
        let threshold = crate::hash_pipeline::PIPELINE_MIN_BYTES as usize;
        for (len, cuts) in [
            (300_000, vec![100_000, 100_001, 100_001, 250_000]),
            (
                threshold + 4_321,
                vec![3_000_005, 3_000_012, 3_000_012, 7_340_032],
            ),
        ] {
            let content = stored_payload(len);
            let starts: Vec<usize> = std::iter::once(0).chain(cuts.iter().copied()).collect();
            let ends: Vec<usize> = cuts.iter().copied().chain([len]).collect();
            for (route, solid) in STORED_ROUTES {
                let right = HashedMember::StoredCrc.volumes_of(&content, &content, &cuts, solid);
                for (volume, (&start, &end)) in starts.iter().zip(&ends).enumerate() {
                    if start == end {
                        continue;
                    }
                    let mut wrong_content = content.clone();
                    wrong_content[end - 1] ^= 0x40;
                    let mut wrong = right.clone();
                    let last = volume == cuts.len();
                    let tail = rar5_block(5, 0, &[], &crate::vint::encode_vint(1)).len();
                    let at = wrong[volume].len() - tail - 1;
                    wrong[volume][at] ^= 0x40;
                    for mode in [StoredMode::Default, StoredMode::Serial, StoredMode::Inline] {
                        let case =
                            format!("{len}, {route:?}, solid {solid}, {mode:?}, volume {volume}");
                        let copy = copy_stored_member(&wrong, route, mode);
                        let err = copy.result.expect_err(&case);
                        let written = if last {
                            let crcs =
                                (crate::crc::hash(&content), crate::crc::hash(&wrong_content));
                            assert!(
                                matches!(
                                    err,
                                    RarError::DataCrcMismatch { expected, actual, .. }
                                        if (expected, actual) == crcs
                                ),
                                "{case}: {err:?}"
                            );
                            len
                        } else {
                            let crcs = (
                                crate::crc::hash(&content[start..end]),
                                crate::crc::hash(&wrong_content[start..end]),
                            );
                            assert!(
                                matches!(
                                    &err,
                                    RarError::PackedDataCrcMismatch {
                                        member,
                                        volume: damaged,
                                        expected,
                                        actual,
                                    } if member == "a"
                                        && *damaged == volume
                                        && (*expected, *actual) == crcs
                                ),
                                "{case}: {err:?}"
                            );
                            let read = if route == StoredRoute::SolidToVolumes {
                                STREAMING_STORE_CHUNK_BUFFER_BYTES
                            } else {
                                STORE_HASHED_CHUNK_BYTES
                            };
                            // Reads from a provider end on whole spans of the
                            // member, the others on those of the volume.
                            let from = if route == StoredRoute::ProviderToWriter {
                                0
                            } else {
                                start
                            };
                            start.max(from + (end - from - 1) / read * read)
                        };
                        // A failed extraction to memory hands nothing back.
                        if route != StoredRoute::ToMemory {
                            assert_eq!(copy.output.len(), written, "{case}");
                            assert!(copy.output == wrong_content[..written], "{case}");
                        }
                    }
                }
            }
        }
    }

    /// Copying a plain stored member that spans volumes takes each byte
    /// through CRC32 once on every route.
    #[test]
    fn stored_member_across_volumes_is_checksummed_once() {
        let content = stored_payload(crate::hash_pipeline::PIPELINE_MIN_BYTES as usize + 4_321);
        let len = content.len() as u64;
        // Room for the headers that are parsed on the way.
        let once = len..len + 4_096;
        for (route, solid) in STORED_ROUTES {
            let volumes = HashedMember::StoredCrc.volumes_of(
                &content,
                &content,
                &[3_000_005, 3_000_012, 7_340_032],
                solid,
            );
            for mode in [StoredMode::Inline, StoredMode::Serial] {
                let copy = copy_stored_member(&volumes, route, mode);
                let case = format!("{route:?}, solid {solid}, {mode:?}");
                copy.result.unwrap_or_else(|err| panic!("{case}: {err}"));
                assert!(copy.output == content, "{case}: output differs");
                assert_eq!(copy.threads, [0, 0, 0], "{case}");
                assert!(once.contains(&copy.crc_bytes), "{case}: {}", copy.crc_bytes);
            }
        }
    }

    /// Volumes RAR wrote, of both header families: every route checksums the
    /// stored member once and finds a damaged volume.
    #[test]
    fn stored_member_across_rar_volumes_is_checksummed_once() {
        for dir in ["rar4", "rar5"] {
            let volumes: Option<Vec<Vec<u8>>> = (1..=5)
                .map(|part| hydrated_fixture(dir, &format!("{dir}_mv_store.part{part}.rar")))
                .collect();
            let Some(volumes) = volumes else {
                continue;
            };
            let archive = open_test_volumes(&volumes);
            let entry = &archive.members[0];
            assert_eq!(
                entry.file_header.compression.method,
                CompressionMethod::Store
            );
            assert!(entry.segments.len() > 1);
            let len = entry.file_header.unpacked_size.expect("stated size");
            let mut damaged = volumes.clone();
            let segment = &entry.segments[1];
            damaged[segment.volume_index][segment.data_offset as usize + 10] ^= 1;
            let damaged_volume = segment.volume_index;
            for route in [
                StoredRoute::ToMemory,
                StoredRoute::ToWriter,
                StoredRoute::ProviderToWriter,
                StoredRoute::ProviderToVolumes,
            ] {
                let copy = copy_stored_member(&volumes, route, StoredMode::Default);
                copy.result
                    .unwrap_or_else(|err| panic!("{dir}, {route:?}: {err}"));
                assert_eq!(copy.output.len() as u64, len, "{dir}, {route:?}");
                assert!(
                    (len..len + 4_096).contains(&copy.crc_bytes),
                    "{dir}, {route:?}: {} of {len}",
                    copy.crc_bytes
                );
                let err = copy_stored_member(&damaged, route, StoredMode::Default)
                    .result
                    .expect_err("a damaged volume must fail");
                assert!(
                    matches!(
                        err,
                        RarError::PackedDataCrcMismatch { volume, .. } if volume == damaged_volume
                    ),
                    "{dir}, {route:?}: {err:?}"
                );
            }
        }
    }

    /// A packed checksum in MAC form is converted for its comparison only: the
    /// member's checksum is combined from the plain ones.
    #[test]
    fn stored_segment_crcs_compare_in_mac_form() {
        let key = [0x37; 32];
        let parts = [b"first segment".to_vec(), b"second".to_vec()];
        let whole = parts.concat();
        let segments = |flip: u32| -> Vec<DataSegment> {
            parts
                .iter()
                .enumerate()
                .map(|(volume, part)| {
                    let mac =
                        crate::crypto::convert_crc32_to_mac(crate::crc::hash(part), &key) ^ flip;
                    let hashes = PackedDataHashes {
                        crc32: Some(mac),
                        blake2sp: None,
                    };
                    DataSegment::with_packed_hashes(volume, 0, part.len() as u64, hashes, true)
                })
                .collect()
        };
        let read = |segments: &[DataSegment], key: Option<[u8; 32]>| {
            let provider = MemoryVolumes(&parts);
            let stream = SharedHashStream::for_stored_segments(whole.len() as u64, false);
            let mut reader = ChainedSegmentReader::new(segments, &provider)
                .with_packed_hash_key(key)
                .with_segment_crcs(stream.segment_crcs());
            let mut output = Vec::new();
            reader.read_to_end(&mut output).map_err(RarError::from)?;
            assert_eq!(output, whole);
            Ok::<_, RarError>(stream.finalize().expect("finalize").crc32)
        };
        assert_eq!(
            read(&segments(0), Some(key)).expect("right checksums"),
            Some(crate::crc::hash(&whole))
        );
        assert!(matches!(
            read(&segments(1), Some(key)),
            Err(RarError::PackedDataCrcMismatch { volume: 0, .. })
        ));
        let err = read(&segments(0), None).expect_err("no key");
        assert!(err.to_string().contains("missing a RAR5 hash key"), "{err}");
    }

    /// A reader given no key cache still finds the volumes that follow.
    #[test]
    fn chained_segment_reader_discovers_volumes_without_a_shared_cache() {
        let content = stored_payload(5_000);
        let volumes = HashedMember::StoredCrc.volumes(&content, &content, &[1_000, 3_000]);
        let first = open_test_archive(&volumes[0]).members[0].segments.clone();
        assert_eq!(first.len(), 1);
        let provider = MemoryVolumes(&volumes);
        let mut output = Vec::new();
        ChainedSegmentReader::new(&first, &provider)
            .with_continuation(true, ArchiveFormat::Rar5, None)
            .read_to_end(&mut output)
            .expect("read");
        assert!(output == content, "the bytes differ");
    }

    /// When a write error, a later read error and a wrong checksum coincide,
    /// the write error is returned; without it, the read error.
    #[test]
    fn stored_copy_errors_keep_their_order() {
        let data = stored_payload(overlapped_store_len());
        let ciphertext = StagedCipher::Rar5Aes.encrypt(&data);
        let limit = StoreCopyLimit::Exact(data.len() as u64);
        let fail_at = 3 * STORE_HASHED_CHUNK_BYTES;
        for encrypted in [false, true] {
            for capacity in [STORE_HASHED_CHUNK_BYTES + 5, usize::MAX] {
                let stream_hash = overlapped_store_hash(data.len());
                let mut writer = FailingStoreWriter {
                    accepted: Vec::new(),
                    capacity,
                };
                let result = if encrypted {
                    RarArchive::copy_encrypted_reader_hashed(
                        volume_store_reader(&ciphertext, &[], Some(fail_at)),
                        |source| StagedCipher::Rar5Aes.decrypt(source),
                        &mut writer,
                        &stream_hash,
                        limit,
                        "member.bin",
                    )
                } else {
                    overlapped_store_copy(
                        volume_store_reader(&data, &[], Some(fail_at)),
                        &mut writer,
                        &stream_hash,
                        limit,
                    )
                };
                let err = result.expect_err("the copy must fail").to_string();
                let wanted = if capacity == usize::MAX {
                    "scripted read failure"
                } else {
                    "scripted write failure"
                };
                assert!(err.contains(wanted), "encrypted {encrypted}: {err}");
                assert!(writer.accepted == data[..capacity.min(fail_at)]);
            }
        }
    }

    /// A writer that extracts another archive leaves the settings of the
    /// archive being written in force.
    #[test]
    fn nested_archives_keep_their_own_hashing_and_thread_settings() {
        use crate::decompress::policy;
        use crate::hash_pipeline::test_policy;

        struct NestingWriter<'a> {
            other: &'a [u8],
            other_inline: bool,
            writes: usize,
            nested: (usize, usize),
        }

        impl NestingWriter<'_> {
            fn check(&self) {
                assert_eq!(policy::inline_hashing(), !self.other_inline);
                assert_eq!(policy::max_decode_threads(), 2);
            }
        }

        impl Write for NestingWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.check();
                if self.writes == 0 {
                    let before = (test_policy::take_pipelines(), test_policy::take_readers());
                    let (output, threads) =
                        extract_counting_threads(self.other, self.other_inline, false);
                    output.expect("nested member extracts");
                    self.nested = threads;
                    for _ in 0..before.0 {
                        test_policy::count_pipeline();
                    }
                    for _ in 0..before.1 {
                        test_policy::count_reader();
                    }
                    self.check();
                }
                self.writes += 1;
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let content = stored_payload(crate::hash_pipeline::PIPELINE_MIN_BYTES as usize);
        let member = HashedMember::StoredCrc;
        let bytes = member.archive(&content, &content);
        for inline in [false, true] {
            let threads = |inline: bool| {
                if inline {
                    (0, 0)
                } else {
                    member.default_threads(false)
                }
            };
            let mut writer = NestingWriter {
                other: &bytes,
                other_inline: !inline,
                writes: 0,
                nested: (0, 0),
            };
            let mut archive = open_test_archive(&bytes);
            archive.set_inline_hashing(inline);
            archive.set_max_decode_threads(std::num::NonZeroUsize::new(2));
            test_policy::take_pipelines();
            test_policy::take_readers();
            test_policy::with_cpus(8, || archive.by_index(0).unwrap().copy_to(&mut writer))
                .expect("outer member extracts");
            assert!(writer.writes > 1);
            assert_eq!(writer.nested, threads(!inline), "inline {inline}");
            assert_eq!(
                (test_policy::take_pipelines(), test_policy::take_readers()),
                threads(inline),
                "inline {inline}"
            );
            assert!(!policy::inline_hashing());
            assert_eq!(policy::max_decode_threads(), usize::MAX);
        }
    }

    fn open_test_volumes(volumes: &[Vec<u8>]) -> RarArchive {
        let readers = volumes
            .iter()
            .map(|bytes| Box::new(Cursor::new(bytes.clone())) as Box<dyn ReadSeek>)
            .collect();
        RarArchive::open_volumes(readers).expect("test volumes open")
    }

    fn open_test_archive(bytes: &[u8]) -> RarArchive {
        RarArchive::open(Cursor::new(bytes.to_vec())).expect("test archive opens")
    }

    /// Extract member `index` to memory or to a writer.
    fn extract_decoded(
        archive: &mut RarArchive,
        index: usize,
        to_memory: bool,
    ) -> RarResult<Vec<u8>> {
        let options = ExtractOptions::default().with_verify(true);
        if to_memory {
            archive
                .extract_member_with_link_policy(index, &options, None, false, None)?
                .into_bytes()
        } else {
            let mut output = Vec::new();
            archive.extract_member_attached_to_writer(index, &options, &mut output)?;
            Ok(output)
        }
    }

    /// Every compressed RAR5 route that hashes BLAKE2sp beside the decoder
    /// passes the right bytes, refuses one wrong byte, and takes a thread only
    /// from the threshold up and on a host with more than two CPUs.
    #[test]
    fn decoded_blake2sp_routes_verify_on_both_sides_of_the_threshold() {
        use crate::hash_pipeline::{BLAKE_PIPELINE_MIN_BYTES, test_policy};

        let threshold = BLAKE_PIPELINE_MIN_BYTES as usize;
        for len in [threshold - 1, threshold + 1] {
            let content = stored_payload(len);
            let mut wrong = content.clone();
            wrong[len - 2] ^= 0x10;
            for solid in [false, true] {
                // The member under test is the solid archive's second, so that
                // the solid routes run with a history behind them.
                let index = usize::from(solid);
                let build = |content: &[u8], digest_of: &[u8]| {
                    let first: (&[u8], &[u8]) = (b"first member", b"first member");
                    if solid {
                        rar5_blake_archive(true, &[first, (content, digest_of)])
                    } else {
                        rar5_blake_archive(false, &[(content, digest_of)])
                    }
                };
                let right_bytes = build(&content, &content);
                let wrong_bytes = build(&wrong, &content);
                for to_memory in [false, true] {
                    for cpus in [1, 2, 8] {
                        let case =
                            format!("len {len}, solid {solid}, memory {to_memory}, {cpus} CPUs");
                        let threaded = usize::from(cpus > 2 && len >= threshold);
                        test_policy::with_cpus(cpus, || {
                            let mut archive = open_test_archive(&right_bytes);
                            test_policy::take_pipelines();
                            let output = extract_decoded(&mut archive, index, to_memory)
                                .unwrap_or_else(|err| panic!("{case}: {err}"));
                            assert!(output == content, "{case}: output differs");
                            assert_eq!(test_policy::take_pipelines(), threaded, "{case}");

                            let mut archive = open_test_archive(&wrong_bytes);
                            let err = extract_decoded(&mut archive, index, to_memory)
                                .expect_err("one wrong byte must fail");
                            assert!(
                                matches!(err, RarError::Blake2Mismatch { .. }),
                                "{case}: {err:?}"
                            );
                            assert_eq!(test_policy::take_pipelines(), threaded, "{case}");
                        });
                    }
                }
            }
        }
    }

    /// A writer that fails mid-member is what the caller hears about, also
    /// when the digest would not have matched.
    #[test]
    fn decoded_blake2sp_routes_return_the_write_error() {
        use crate::hash_pipeline::{BLAKE_PIPELINE_MIN_BYTES, test_policy};

        let content = stored_payload(BLAKE_PIPELINE_MIN_BYTES as usize + 1);
        for solid in [false, true] {
            let bytes = rar5_blake_archive(solid, &[(&content, b"something else")]);
            for cpus in [2, 8] {
                let mut archive = open_test_archive(&bytes);
                let mut writer = FailingStoreWriter {
                    accepted: Vec::new(),
                    capacity: 300_001,
                };
                let err = test_policy::with_cpus(cpus, || {
                    archive.extract_member_attached_to_writer(
                        0,
                        &ExtractOptions::default().with_verify(true),
                        &mut writer,
                    )
                })
                .expect_err("write error must fail the member");
                assert!(matches!(err, RarError::Io(_)), "{err:?}");
                assert!(err.to_string().contains("scripted write failure"), "{err}");
                assert!(writer.accepted == content[..writer.capacity]);
            }
        }
    }

    /// A RAR4 member's CRC32 is taken on the decoding thread at every size.
    #[test]
    fn rar4_decoded_crc32_stays_on_the_decoding_thread() {
        use crate::hash_pipeline::{PIPELINE_MIN_BYTES, test_policy};

        fn block(kind: u8, flags: u16, fields: &[u8]) -> Vec<u8> {
            let mut rest = vec![kind];
            rest.extend_from_slice(&flags.to_le_bytes());
            rest.extend_from_slice(&(7 + fields.len() as u16).to_le_bytes());
            rest.extend_from_slice(fields);
            let mut out = (crate::crc::hash(&rest) as u16).to_le_bytes().to_vec();
            out.extend_from_slice(&rest);
            out
        }

        let content = stored_payload(PIPELINE_MIN_BYTES as usize + 1);
        let mut bits = TestBits::default();
        bits.push(0, 2); // An LZ block that keeps no earlier table.
        bits.literal_only_tables(404);
        bits.literals(&content);
        bits.push(0, 32);
        let crc = crate::crc::hash(&content);
        for stated in [crc, crc ^ 1] {
            let mut fields = (bits.bytes.len() as u32).to_le_bytes().to_vec();
            fields.extend_from_slice(&(content.len() as u32).to_le_bytes());
            fields.push(3); // Unix.
            fields.extend_from_slice(&stated.to_le_bytes());
            fields.extend_from_slice(&0x5a21_0000u32.to_le_bytes());
            fields.extend_from_slice(&[29, 0x33]);
            fields.extend_from_slice(&1u16.to_le_bytes());
            fields.extend_from_slice(&0o100644u32.to_le_bytes());
            fields.push(b'a');
            let mut bytes = crate::signature::RAR4_SIGNATURE.to_vec();
            bytes.extend_from_slice(&block(0x73, 0, &[0; 6]));
            bytes.extend_from_slice(&block(0x74, 0x8000, &fields));
            bytes.extend_from_slice(&bits.bytes);
            bytes.extend_from_slice(&block(0x7b, 0x4000, &[]));

            for to_memory in [false, true] {
                let mut archive = open_test_archive(&bytes);
                test_policy::take_pipelines();
                let result = extract_decoded(&mut archive, 0, to_memory);
                assert_eq!(test_policy::take_pipelines(), 0);
                if stated == crc {
                    assert!(result.expect("the right CRC32 passes") == content);
                } else {
                    let err = result.expect_err("a wrong CRC32 must fail");
                    assert!(matches!(err, RarError::DataCrcMismatch { .. }), "{err:?}");
                }
            }
        }
    }
}
