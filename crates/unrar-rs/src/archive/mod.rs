//! RarArchive: open, parse headers, list members, metadata.
//!
//! Supports single-volume and multi-volume archives. For multi-volume
//! archives, volumes can be added incrementally as they become available.

mod cache;
mod chains;
mod entry;
mod facts;
mod legacy;
mod link_anchor;
mod member;
mod outputs;
mod parse;
mod store_copy;
mod volume;

pub use cache::CachedArchiveHeaders;
pub use entry::Entry;
pub use facts::{
    RarVolumeFacts, RarVolumeFactsCursor, RarVolumeFactsDelta, RarVolumeFactsWalk,
    RarVolumeHeaderEncryption, RarVolumeHeaderEncryptionFacts, RarVolumeHostOs,
    RarVolumeMemberEncryptionFacts, RarVolumeMemberFacts, RarVolumeServiceFacts,
    RarVolumeUnixOwnerFacts,
};

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::SystemTime;

use crate::decompress::lz::LzDecoder;
use crate::decompress::rar4_old::Rar4Decoder;
use crate::error::{RarError, RarResult};
use crate::extract::ExtractOptions;
use crate::header;
use crate::header::file::FileHeader;
use crate::limits::{Limits, MetadataBudget};
use crate::progress::ProgressHandler;
use crate::signature;
use crate::types::{
    ArchiveFormat, ArchiveMetadata, CompressionMethod, FileHash, IndexedMemberInfo, MemberInfo,
    RecoveryRecordInfo, RecoveryRecordKind, TopologyMemberInfo, UnixOwnerInfo, VolumeSpan,
};
use crate::volume::VolumeSet;

/// File-level encryption parameters extracted from the file's extra records.
#[derive(Debug, Clone)]
pub(super) struct FileEncryptionInfo {
    pub(super) version: u64,
    pub(super) kdf_count: u8,
    pub(super) salt: [u8; 16],
    pub(super) iv: [u8; 16],
    pub(super) check_data: Option<[u8; 12]>,
    /// Whether the record's flags claimed a password check, whether or not its
    /// checksum validated (enc_flags & 0x0001).
    pub(super) psw_check_present: bool,
    /// When true, CRC32/BLAKE2 hashes are HMAC-transformed (enc_flags & 0x0002).
    pub(super) use_hash_mac: bool,
}

/// Internal entry tracking a member and its data segments across volumes.
#[derive(Debug, Clone)]
pub(super) struct MemberEntry {
    /// The parsed file header (from the first volume containing this member).
    pub(super) file_header: FileHeader,
    /// Whether this member is encrypted (file-level encryption).
    pub(super) is_encrypted: bool,
    /// File-level encryption info, if encrypted (RAR5).
    pub(super) file_encryption: Option<FileEncryptionInfo>,
    /// RAR4 encryption salt (8 bytes), if encrypted.
    pub(super) rar4_salt: Option<[u8; 8]>,
    /// Optional BLAKE2sp hash from extra records.
    pub(super) hash: Option<FileHash>,
    /// Redirection info (symlink/hardlink) from extra records.
    pub(super) redirection: Option<header::Redirection>,
    /// Unix owner info from the RAR5 owner extra field.
    pub(super) owner: Option<UnixOwnerInfo>,
    /// Data segments across volumes, in order.
    pub(super) segments: Vec<DataSegment>,
}

/// Internal entry tracking a RAR5 service header and its subdata.
#[derive(Debug, Clone)]
pub(super) struct ServiceEntry {
    pub(super) header_offset: u64,
    pub(super) file_header: FileHeader,
    pub(super) is_child: bool,
    pub(super) is_inherited: bool,
    pub(super) is_encrypted: bool,
    pub(super) file_encryption: Option<FileEncryptionInfo>,
    pub(super) rar4_salt: Option<[u8; 8]>,
    pub(super) hash: Option<FileHash>,
    pub(super) comment_crc16: Option<u16>,
    pub(super) ntfs_stream_name: Option<String>,
    pub(super) segments: Vec<DataSegment>,
}

/// Integrity hash for a split segment's packed bytes.
///
/// Split-after header hashes describe packed bytes as `Pack-CRC32`/`Pack-BLAKE2`;
/// only the final continuation's hash is the whole unpacked file hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PackedDataHash {
    Crc32(u32),
    Blake2sp([u8; 32]),
}

/// Every packed-data checksum a split-after header carries.
///
/// A RAR5 header can state both the `Pack-CRC32` field and a BLAKE2sp hash
/// record, and on a non-final part both describe the packed bytes stored in
/// that volume. Extraction verifies just one of them (see `preferred`), but
/// callers that compose ranges out of order need the CRC32 kept even when
/// BLAKE2sp is present, because CRC32 composes and BLAKE2sp does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct PackedDataHashes {
    pub(super) crc32: Option<u32>,
    pub(super) blake2sp: Option<[u8; 32]>,
}

impl PackedDataHashes {
    /// Whether the header carried any packed-data checksum at all.
    pub(super) fn is_present(self) -> bool {
        self.crc32.is_some() || self.blake2sp.is_some()
    }

    /// The single hash extraction verifies, preferring BLAKE2sp over CRC32.
    pub(super) fn preferred(self) -> Option<PackedDataHash> {
        self.blake2sp
            .map(PackedDataHash::Blake2sp)
            .or_else(|| self.crc32.map(PackedDataHash::Crc32))
    }
}

/// A contiguous data segment within a single volume.
#[derive(Debug, Clone)]
pub struct DataSegment {
    /// Volume index this segment lives in.
    pub volume_index: usize,
    /// Offset within the volume reader where data begins.
    pub data_offset: u64,
    /// Size of this data segment.
    pub data_size: u64,
    /// Hashes of this segment's packed bytes, present on split-after headers
    /// and verified as we leave the segment.
    pub(super) packed_hashes: PackedDataHashes,
    pub(super) packed_hash_uses_mac: bool,
}

impl DataSegment {
    pub(super) fn new(volume_index: usize, data_offset: u64, data_size: u64) -> Self {
        Self {
            volume_index,
            data_offset,
            data_size,
            packed_hashes: PackedDataHashes::default(),
            packed_hash_uses_mac: false,
        }
    }

    pub(super) fn with_packed_hashes(
        volume_index: usize,
        data_offset: u64,
        data_size: u64,
        packed_hashes: PackedDataHashes,
        packed_hash_uses_mac: bool,
    ) -> Self {
        Self {
            volume_index,
            data_offset,
            data_size,
            packed_hashes,
            packed_hash_uses_mac: packed_hashes.is_present() && packed_hash_uses_mac,
        }
    }
}

impl RarArchive {
    pub(super) fn packed_hashes_for_split_segment(
        file_header: &FileHeader,
        hash: Option<&FileHash>,
    ) -> PackedDataHashes {
        if !file_header.split_after {
            return PackedDataHashes::default();
        }

        if file_header.compression.format == ArchiveFormat::Rar5 {
            return PackedDataHashes {
                crc32: file_header.data_crc32,
                blake2sp: hash.map(|hash| match hash {
                    FileHash::Blake2sp(value) => *value,
                }),
            };
        }

        if file_header.compression.format.is_rar4_family() && file_header.compression.version >= 20
        {
            // UnRAR skips the packed CRC of a split RAR 2.0+ part when it is
            // 0xffffffff (volume.cpp:21-22): rar writes that value when it
            // has no packed CRC for the part.
            return PackedDataHashes {
                crc32: file_header
                    .data_crc32
                    .filter(|crc| *crc != PACKED_CRC32_NOT_STORED),
                blake2sp: None,
            };
        }

        PackedDataHashes::default()
    }
}

/// The packed CRC a RAR 2.0+ split part carries when it stores none; UnRAR
/// does not check it (volume.cpp:21-22).
const PACKED_CRC32_NOT_STORED: u32 = 0xffff_ffff;

#[cfg(test)]
mod packed_hash_tests {
    use super::*;

    fn rar4_split_part(data_crc32: u32) -> FileHeader {
        FileHeader {
            name: "part.bin".to_string(),
            name_raw: None,
            unpacked_size: Some(4096),
            attributes: crate::types::FileAttributes(0o644),
            mtime: None,
            ctime: None,
            atime: None,
            data_crc32: Some(data_crc32),
            data_hash: None,
            compression: crate::types::CompressionInfo {
                format: ArchiveFormat::Rar4,
                version: 29,
                solid: false,
                method: CompressionMethod::Store,
                dict_size: 4 * 1024 * 1024,
            },
            host_os: crate::types::HostOs::Unix,
            is_directory: false,
            file_flags: 0,
            data_size: 1024,
            split_before: false,
            split_after: true,
            data_offset: 0,
            is_encrypted: false,
            version: None,
            service_subdata: None,
        }
    }

    #[test]
    fn rar4_packed_crc_of_all_ones_is_not_checked_like_unrar() {
        let hashes =
            RarArchive::packed_hashes_for_split_segment(&rar4_split_part(0xffff_ffff), None);
        assert_eq!(hashes.crc32, None);
    }

    #[test]
    fn rar4_packed_crc_is_checked_otherwise() {
        let hashes =
            RarArchive::packed_hashes_for_split_segment(&rar4_split_part(0x1234_5678), None);
        assert_eq!(hashes.crc32, Some(0x1234_5678));
    }
}

/// Holder for a volume's reader and parsed metadata.
pub(super) struct VolumeData {
    pub(super) reader: Box<dyn ReadSeek>,
}

/// Trait alias for Read + Seek so we can use trait objects.
pub trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

#[derive(Clone)]
enum PrefixMetadata {
    Rar4(crate::rar4::types::Rar4ArchiveHeader),
    Rar5 {
        main: Option<crate::header::main_archive::MainArchiveHeader>,
        encryption: Option<crate::header::encryption::EncryptionHeader>,
    },
}

/// The header memory each volume of an archive was charged for.
#[derive(Default)]
struct HeaderMetadata {
    by_volume: std::collections::HashMap<usize, u64>,
    total: u64,
}

impl HeaderMetadata {
    /// What is left of `limits` for the headers of one more volume.
    fn remaining(&self, limits: &Limits) -> MetadataBudget {
        MetadataBudget::new(limits.max_header_metadata.saturating_sub(self.total))
    }

    fn add(&mut self, volume: usize, bytes: u64) {
        *self.by_volume.entry(volume).or_default() += bytes;
        self.total += bytes;
    }

    fn remove(&mut self, volume: usize) {
        self.total -= self.by_volume.remove(&volume).unwrap_or(0);
    }
}

#[derive(Clone)]
struct PrefixCursor {
    volume: usize,
    offset: u64,
    file_headers: usize,
    finished: bool,
    metadata: PrefixMetadata,
}

/// A parsed RAR5 archive that can list members and extract files.
///
/// Supports both single-volume and multi-volume archives. For multi-volume
/// archives, use `open()` to parse the first volume, then `add_volume()`
/// to register additional volumes as they become available.
pub struct RarArchive {
    /// Parsed archive metadata.
    pub(super) format: ArchiveFormat,
    /// Whether the archive is solid.
    pub(super) is_solid: bool,
    /// Whether the archive has header-level encryption.
    pub(super) is_encrypted: bool,
    /// Whether the archive has a recovery record.
    pub(super) has_recovery_record: bool,
    /// Parsed embedded recovery records.
    pub(super) recovery_records: Vec<crate::types::RecoveryRecordInfo>,
    /// Whether the archive is locked.
    pub(super) is_locked: bool,
    /// Whether the archive has authenticity verification/auth info.
    pub(super) has_authenticity_verification: bool,
    /// Whether a RAR5 main-header locator extra was present.
    pub(super) has_locator: bool,
    /// Absolute quick-open block offset from the RAR5 main-header locator.
    pub(super) quick_open_offset: Option<u64>,
    /// Absolute embedded recovery-record offset from the RAR5 main-header locator.
    pub(super) recovery_record_offset: Option<u64>,
    /// Original archive name from the RAR5 main-header metadata extra.
    pub(super) original_name: Option<String>,
    /// Raw original archive name bytes from the RAR5 main-header metadata extra.
    pub(super) original_name_raw: Option<Vec<u8>>,
    /// Original archive creation time from the RAR5 main-header metadata extra.
    pub(super) original_creation_time: Option<SystemTime>,
    /// Volume topology.
    pub(super) volume_set: VolumeSet,
    /// All member entries (file headers + data segments).
    pub(super) members: Vec<MemberEntry>,
    /// RAR5 service entries, such as comments and recovery records.
    pub(super) services: Vec<ServiceEntry>,
    /// Whether more volumes follow.
    pub(super) more_volumes: bool,
    /// Volume readers, indexed by volume number.
    pub(super) volumes: Vec<Option<VolumeData>>,
    /// RAR5 LZ decoder state for solid archive extraction (carries across members).
    pub(super) solid_decoder: Option<LzDecoder>,
    /// RAR4 decoder state for solid archive extraction.
    pub(super) solid_decoder_rar4: Option<Rar4Decoder>,
    /// Index of the next member that must be extracted in a solid archive.
    pub(super) solid_next_index: usize,
    /// The member that left the solid decoder mid-stream, and why.
    ///
    /// Set when a solid member's consumption fails after the decoder has begun
    /// producing its bytes. While it is set, the carried-over dictionary no
    /// longer corresponds to any member boundary, so every later solid
    /// consumption is refused until [`RarArchive::reset_solid_state`] clears it.
    pub(super) solid_poison: Option<(usize, String)>,
    /// Resource limits for archive processing.
    pub(super) limits: Limits,
    /// Password for decrypting encrypted archives/members.
    pub(super) password: Option<String>,
    /// Whether extraction checks a member against its stored checksum.
    pub(super) verify: bool,
    /// Whether extraction applies archived Unix owner and group.
    pub(super) restore_owners: bool,
    /// Decode mode, decode thread cap and hashing choice of this archive.
    pub(super) execution: crate::decompress::policy::ExecutionPolicy,
    /// Cache for expensive key derivation (shared across member extractions).
    pub(super) kdf_cache: Arc<crate::crypto::KdfCache>,
    /// Forward-only physical header walk, independent of decoder seeks.
    prefix_cursor: Option<PrefixCursor>,
    /// Every `(volume_index, data_offset)` of every segment of every member:
    /// what `holds_member_segment` looks up. `None` until first asked, and
    /// again after a change that removes or rewrites a member's segments.
    held_segments: Option<std::collections::HashSet<(usize, u64)>>,
    /// Header memory charged against `Limits::max_header_metadata`.
    header_metadata: HeaderMetadata,
    /// The files and symlinks this archive has written, for judging links.
    outputs: outputs::WrittenOutputs,
    /// Name and service-parent lookups, built on first use and dropped by
    /// every change to `members` or `services`.
    catalog: chains::CatalogIndex,
}

#[derive(Debug, Clone)]
pub struct MemberPlannerState {
    pub name: String,
    pub extractable: bool,
    pub missing_volumes: Vec<usize>,
}

impl RarArchive {
    /// Open and parse a RAR archive from a reader.
    pub fn open(reader: impl Read + Seek + Send + 'static) -> RarResult<Self> {
        Self::open_with_shared_kdf_cache(reader, Arc::new(crate::crypto::KdfCache::new()))
    }

    /// Open and parse a RAR archive under `limits`, which then stay set as
    /// [`set_limits`](Self::set_limits) would set them.
    ///
    /// This is the way to hold the first volume's headers to another
    /// [`Limits::max_header_metadata`] than the default.
    pub fn open_with_limits(
        reader: impl Read + Seek + Send + 'static,
        password: Option<&str>,
        limits: Limits,
    ) -> RarResult<Self> {
        let mut archive = Self::open_boxed_at_prefix(
            Box::new(reader),
            password,
            Arc::new(crate::crypto::KdfCache::new()),
            crate::short_read::HeaderScan::ForDecode,
            None,
            MetadataBudget::new(limits.max_header_metadata),
        )?;
        archive.limits = limits;
        Ok(archive)
    }

    /// Read a physical RAR4/RAR5 header prefix without reading past the last
    /// requested file header. Suitable for a seekable volume still arriving.
    ///
    /// The reader must wait for missing bytes: temporary unavailability must
    /// never be returned as EOF. It may return `Unsupported` for end-relative
    /// seeks until the logical volume length is known. In that case declared
    /// payload bounds are enforced when the gated reader consumes them; header
    /// checks and extraction limits still apply.
    /// Quick Open and recovery-record lookahead are disabled. The returned
    /// catalog is incomplete and must not be used to assert archive completion.
    /// Use entry streaming extraction with a similarly gated volume provider.
    /// `file_headers` counts physical file headers, including continuations.
    pub fn open_prefix(
        reader: impl Read + Seek + Send + 'static,
        password: Option<&str>,
        file_headers: std::num::NonZeroUsize,
    ) -> RarResult<Self> {
        let mut archive = Self::open_boxed_with_scan(
            Box::new(reader),
            password,
            Arc::new(crate::crypto::KdfCache::new()),
            crate::short_read::HeaderScan::ThroughFile(file_headers),
        )?;
        let mut volumes = VolumeSet::new();
        for (index, volume) in archive.volumes.iter().enumerate() {
            if volume.is_some() {
                volumes.add_volume(index);
            }
        }
        archive.volume_set = volumes;
        archive.more_volumes = true;
        Ok(archive)
    }

    pub fn open_with_shared_kdf_cache(
        reader: impl Read + Seek + Send + 'static,
        kdf_cache: Arc<crate::crypto::KdfCache>,
    ) -> RarResult<Self> {
        let reader: Box<dyn ReadSeek> = Box::new(reader);
        Self::open_boxed_inner(reader, None, kdf_cache)
    }

    /// Open and parse an encrypted RAR archive with a password.
    ///
    /// The password is used both for decrypting archive-level headers and for
    /// decrypting individual encrypted members during extraction.
    pub fn open_with_password(
        reader: impl Read + Seek + Send + 'static,
        password: &str,
    ) -> RarResult<Self> {
        Self::open_with_password_and_shared_kdf_cache(
            reader,
            password,
            Arc::new(crate::crypto::KdfCache::new()),
        )
    }

    pub fn open_with_password_and_shared_kdf_cache(
        reader: impl Read + Seek + Send + 'static,
        password: &str,
        kdf_cache: Arc<crate::crypto::KdfCache>,
    ) -> RarResult<Self> {
        let reader: Box<dyn ReadSeek> = Box::new(reader);
        Self::open_boxed_inner(reader, Some(password), kdf_cache)
    }

    /// Set or update the password for decrypting encrypted members.
    ///
    /// This does not re-parse headers; it only affects subsequent extraction
    /// calls. For archive-level encryption (encrypted headers), use
    /// `open_with_password()` instead.
    pub fn set_password(&mut self, password: impl Into<String>) {
        self.password = Some(password.into());
    }

    /// Check each extracted member against the checksum its header states.
    ///
    /// On by default. With it off, a member whose CRC32 or BLAKE2sp does not
    /// match is handed back as decoded instead of raising
    /// [`RarError::DataCrcMismatch`] or [`RarError::Blake2Mismatch`].
    pub fn set_verify(&mut self, verify: bool) {
        self.verify = verify;
    }

    /// Whether extraction checks members against their stored checksums.
    pub fn verify(&self) -> bool {
        self.verify
    }

    /// Apply the archived Unix owner and group to files written to disk.
    ///
    /// Off by default: restoring ownership needs privileges the caller may not
    /// hold, and touches files an ordinary extraction leaves alone.
    pub fn set_restore_owners(&mut self, restore_owners: bool) {
        self.restore_owners = restore_owners;
    }

    /// Whether extraction applies the archived Unix owner and group.
    pub fn restore_owners(&self) -> bool {
        self.restore_owners
    }

    /// Select compressed-member execution for this archive. Existing solid
    /// dictionary state is preserved; the next entry consumption uses this mode.
    /// Serial decoding does not disable independent checksum workers; see
    /// [`set_inline_hashing`](Self::set_inline_hashing) for that.
    pub fn set_decode_mode(&mut self, mode: crate::DecodeMode) {
        self.execution.mode = mode;
    }

    /// The archive's compressed-member execution policy (Auto by default).
    pub fn decode_mode(&self) -> crate::DecodeMode {
        self.execution.mode
    }

    /// Decode each of this archive's members on at most `threads` threads.
    ///
    /// `None`, the default, leaves the count to the library: one worker per
    /// logical CPU up to a fixed limit, beside the calling thread. More threads
    /// finish a member sooner but use more processor time, so a caller that
    /// values efficiency over speed can ask for fewer.
    ///
    /// The calling thread counts, since it decodes too: a cap of two is the
    /// calling thread and one worker. The decoded blocks held in memory shrink
    /// with the count. A cap of one is [`DecodeMode::Serial`](crate::DecodeMode::Serial),
    /// whatever [`set_decode_mode`](Self::set_decode_mode) says. A cap above
    /// what the host and the library's own limit allow changes nothing.
    ///
    /// The worker threads belong to a pool shared by the whole process. The cap
    /// limits how many of them this archive uses at a time, not how many the
    /// pool has.
    ///
    /// Checksums ([`set_inline_hashing`](Self::set_inline_hashing)) and
    /// recovery-volume restore
    /// ([`RecoveryOptions`](crate::recovery::RecoveryOptions)) are not covered.
    /// The next entry consumption uses the new value.
    pub fn set_max_decode_threads(&mut self, threads: Option<std::num::NonZeroUsize>) {
        self.execution.max_decode_threads = threads;
    }

    /// The most threads one member is decoded on, or `None` for the library's
    /// own choice (the default).
    pub fn max_decode_threads(&self) -> Option<std::num::NonZeroUsize> {
        self.execution.max_decode_threads
    }

    /// Compute checksums on the thread that produces the bytes.
    ///
    /// By default (`false`) a large compressed member's checksums are computed
    /// on threads of their own. A large stored member is copied by two threads:
    /// one reads ahead of the calling thread, which writes, and the two share
    /// the checksum. An encrypted one takes a third, which reads the ciphertext
    /// ahead of the thread that decrypts it. With `true` none of those threads
    /// is started, for any member size or checksum kind. What is verified and
    /// which error is returned stay the same.
    ///
    /// Together with [`DecodeMode::Serial`](crate::DecodeMode::Serial), or a
    /// [decode thread cap](Self::set_max_decode_threads) of one, extracting a
    /// member starts no thread at all. Outside its reach are recovery-volume
    /// restore, which has its own
    /// [`RecoveryOptions`](crate::recovery::RecoveryOptions), and whatever the
    /// caller's own readers, writers and
    /// [`VolumeProvider`](crate::VolumeProvider) do.
    ///
    /// The next entry consumption uses the new value.
    pub fn set_inline_hashing(&mut self, inline: bool) {
        self.execution.inline_hashing = inline;
    }

    /// Whether checksums are computed on the thread that produces the bytes
    /// (`false` by default).
    pub fn inline_hashing(&self) -> bool {
        self.execution.inline_hashing
    }

    /// Set resource limits for archive processing.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// The settings an [`Entry`] extracts under.
    pub(crate) fn effective_options(&self) -> ExtractOptions {
        ExtractOptions {
            verify: self.verify,
            password: self.password.clone(),
            restore_owners: self.restore_owners,
        }
    }

    /// Check if a member is extractable (all required volumes are present).
    ///
    /// A member is extractable when:
    /// 1. All known data segments have their volume readers present, AND
    /// 2. The member is not still waiting for continuation segments
    ///    (i.e. the last segment does not have `split_after` set, or
    ///    equivalently, a segment from the volume that terminates this
    ///    member has been registered).
    pub fn is_extractable(&self, name: &str) -> bool {
        if let Some(entry) = self.find_member(name).map(|index| &self.members[index]) {
            // If the file header still has split_after, we haven't seen the
            // final continuation segment yet.
            if entry.file_header.split_after {
                return false;
            }
            // Check that we have readers for all segments' volumes.
            entry.segments.iter().all(|seg| {
                self.volumes
                    .get(seg.volume_index)
                    .is_some_and(|v| v.is_some())
            })
        } else {
            false
        }
    }

    /// List which volume indices are still needed for a member.
    ///
    /// This includes both volumes whose readers are missing AND the next
    /// expected volume if the member still has continuation segments pending.
    pub fn missing_volumes(&self, name: &str) -> Vec<usize> {
        if let Some(entry) = self.find_member(name).map(|index| &self.members[index]) {
            let mut missing: Vec<usize> = entry
                .segments
                .iter()
                .filter(|seg| {
                    !self
                        .volumes
                        .get(seg.volume_index)
                        .is_some_and(|v| v.is_some())
                })
                .map(|seg| seg.volume_index)
                .collect();

            // If the member is still split (awaiting more segments),
            // report the next volume after the last known segment.
            if entry.file_header.split_after {
                let next_vol = entry
                    .segments
                    .last()
                    .map(|s| s.volume_index + 1)
                    .unwrap_or(1);
                if !missing.contains(&next_vol) {
                    missing.push(next_vol);
                }
            }

            missing
        } else {
            Vec::new()
        }
    }

    /// Planner-oriented member state, keyed by sanitized member name.
    pub fn planner_member_states(&self) -> Vec<MemberPlannerState> {
        self.members
            .iter()
            .map(|entry| {
                let extractable = !entry.file_header.split_after
                    && entry.segments.iter().all(|seg| {
                        self.volumes
                            .get(seg.volume_index)
                            .is_some_and(|volume| volume.is_some())
                    });

                let mut missing_volumes: Vec<usize> = entry
                    .segments
                    .iter()
                    .filter(|seg| {
                        !self
                            .volumes
                            .get(seg.volume_index)
                            .is_some_and(|volume| volume.is_some())
                    })
                    .map(|seg| seg.volume_index)
                    .collect();

                if entry.file_header.split_after {
                    let next_vol = entry
                        .segments
                        .last()
                        .map(|segment| segment.volume_index + 1)
                        .unwrap_or(1);
                    if !missing_volumes.contains(&next_vol) {
                        missing_volumes.push(next_vol);
                    }
                }

                MemberPlannerState {
                    name: crate::path::sanitize_member_path(
                        self.format,
                        entry.file_header.host_os,
                        &entry.file_header.name,
                    ),
                    extractable,
                    missing_volumes,
                }
            })
            .collect()
    }

    /// Get archive metadata without decompression.
    pub fn metadata(&self) -> ArchiveMetadata {
        let members: Vec<MemberInfo> = self
            .members
            .iter()
            .filter(|entry| Self::is_listed(entry))
            .map(|entry| self.make_member_info(entry))
            .collect();

        ArchiveMetadata {
            format: self.format,
            is_solid: self.is_solid,
            is_encrypted: self.is_encrypted,
            has_recovery_record: self.has_recovery_record,
            recovery_records: self.recovery_records.clone(),
            is_locked: self.is_locked,
            has_authenticity_verification: self.has_authenticity_verification,
            has_locator: self.has_locator,
            quick_open_offset: self.quick_open_offset,
            recovery_record_offset: self.recovery_record_offset,
            original_name: self.original_name.clone(),
            original_name_bytes: self.original_name_raw.clone(),
            original_creation_time: self.original_creation_time,
            volume_count: self.volume_set.expected_count(),
            members,
        }
    }

    /// Return member spans for topology building, including unresolved
    /// continuation entries whose starting header has not arrived yet.
    pub fn topology_members(&self) -> Vec<TopologyMemberInfo> {
        self.members
            .iter()
            .map(|entry| TopologyMemberInfo {
                name: crate::path::sanitize_member_path(
                    self.format,
                    entry.file_header.host_os,
                    &entry.file_header.name,
                ),
                name_raw: entry.file_header.name_raw.clone(),
                unpacked_size: entry.file_header.unpacked_size,
                is_directory: entry.file_header.is_directory,
                volumes: VolumeSpan {
                    first_volume: entry.segments.first().map(|s| s.volume_index).unwrap_or(0),
                    last_volume: entry.segments.last().map(|s| s.volume_index).unwrap_or(0),
                },
                missing_start: entry.file_header.split_before && entry.segments.len() == 1,
            })
            .collect()
    }

    /// Return the set of volumes already integrated into this archive view.
    pub fn present_volumes(&self) -> Vec<usize> {
        self.volume_set
            .presence()
            .into_iter()
            .enumerate()
            .filter_map(|(idx, present)| present.then_some(idx))
            .collect()
    }

    /// Return whether a specific volume index is already integrated.
    pub fn has_volume(&self, volume: usize) -> bool {
        self.volume_set.is_present(volume)
    }

    /// Attach a reader for a volume already known to the archive topology.
    ///
    /// This is used when restoring a cached header snapshot after some early
    /// source volumes were eagerly deleted. Topology still comes from the
    /// cached headers; the attached reader just makes the remaining on-disk
    /// volume available for extraction and readiness checks.
    pub fn attach_volume_reader(&mut self, volume: usize, reader: Box<dyn ReadSeek>) {
        self.volume_set.add_volume(volume);
        self.store_volume_reader(volume, reader);
    }

    /// List all member names.
    pub fn member_names(&self) -> Vec<&str> {
        self.members
            .iter()
            .map(|m| m.file_header.name.as_str())
            .collect()
    }

    /// List member names whose starting header is present.
    ///
    /// With a gappy volume set, a member that spans a missing volume appears
    /// twice: once from its base header and once as an orphan continuation
    /// (`split_before`) discovered past the gap. The orphan is not
    /// independently extractable and merges into the base entry when the gap
    /// fills, so path-collision checks must ignore it.
    pub fn started_member_names(&self) -> Vec<&str> {
        self.members
            .iter()
            .filter(|m| !m.file_header.split_before)
            .map(|m| m.file_header.name.as_str())
            .collect()
    }

    /// Find a member by name, returning its index.
    pub fn find_member(&self, name: &str) -> Option<usize> {
        let found = self.catalog.member_named(&self.members, name);
        #[cfg(test)]
        assert_eq!(
            found,
            self.members.iter().position(|m| m.file_header.name == name),
            "the name map is stale"
        );
        found
    }

    /// Find a member by sanitized name, returning its index into `self.members`.
    ///
    /// Unlike `find_member` (which matches raw header names), this sanitizes
    /// each member's name before comparison. Use this when the caller has a
    /// sanitized name (e.g., from the pipeline topology).
    pub fn find_member_sanitized(&self, sanitized_name: &str) -> Option<usize> {
        let found = self
            .catalog
            .member_sanitized(&self.members, self.format, sanitized_name);
        #[cfg(test)]
        assert_eq!(
            found,
            self.members.iter().position(|m| {
                crate::path::sanitize_member_path(
                    self.format,
                    m.file_header.host_os,
                    &m.file_header.name,
                ) == sanitized_name
            }),
            "the sanitized name map is stale"
        );
        found
    }

    /// Get member info by index.
    pub fn member_info(&self, index: usize) -> Option<MemberInfo> {
        self.members
            .get(index)
            .map(|entry| self.make_member_info(entry))
    }

    /// Whether [`metadata`](Self::metadata) lists `entry`. A continuation entry
    /// whose starting volume has not been added is left out.
    fn is_listed(entry: &MemberEntry) -> bool {
        !entry.file_header.split_before || entry.segments.len() > 1
    }

    /// The members [`metadata`](Self::metadata) lists, in the same order, each
    /// with the index [`by_index`](Self::by_index) takes.
    ///
    /// A member's position in `metadata().members` is not its index: entries
    /// that list leaves out still count towards the index.
    pub fn listed_member_infos(&self) -> Vec<IndexedMemberInfo> {
        let mut members = self.indexed_member_infos();
        members.retain(|member| Self::is_listed(&self.members[member.index]));
        members
    }

    /// List member metadata with stable indices suitable for extraction calls.
    pub fn indexed_member_infos(&self) -> Vec<IndexedMemberInfo> {
        self.members
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let info = self.make_member_info(entry);
                let mut missing_volumes = (info.volumes.first_volume..=info.volumes.last_volume)
                    .filter(|volume| !self.volume_set.is_present(*volume))
                    .collect::<Vec<_>>();
                if entry.file_header.split_after {
                    let next_volume = info.volumes.last_volume + 1;
                    if !self.volume_set.is_present(next_volume) {
                        missing_volumes.push(next_volume);
                    }
                }
                let extractable = !entry.file_header.split_before && missing_volumes.is_empty();

                IndexedMemberInfo {
                    index,
                    info,
                    extractable,
                    missing_volumes,
                }
            })
            .collect()
    }

    pub(super) fn make_member_info(&self, entry: &MemberEntry) -> MemberInfo {
        let fh = &entry.file_header;
        let first_vol = entry.segments.first().map(|s| s.volume_index).unwrap_or(0);
        let last_vol = entry
            .segments
            .last()
            .map(|s| s.volume_index)
            .unwrap_or(first_vol);
        let total_compressed: u64 = entry.segments.iter().map(|s| s.data_size).sum();
        // Only a final part states the whole-member checksums; while the
        // record's header is an earlier part's, its fields describe that
        // volume's packed bytes and name nothing about the member.
        let (crc32, hash) = if fh.split_after {
            (None, None)
        } else {
            (fh.data_crc32, entry.hash.clone())
        };

        let rar4_unix_symlink = self.format == ArchiveFormat::Rar4
            && matches!(fh.host_os, crate::types::HostOs::Unix)
            && (fh.attributes.0 & 0xF000) == 0xA000;
        let member_name = crate::path::sanitize_member_path(self.format, fh.host_os, &fh.name);
        let (is_symlink, is_hardlink, is_file_copy, link_target, link_target_bytes) =
            match &entry.redirection {
                Some(redir) => {
                    let is_sym = matches!(
                        redir.redir_type,
                        header::RedirectionType::UnixSymlink
                            | header::RedirectionType::WindowsSymlink
                            | header::RedirectionType::WindowsJunction
                    );
                    let is_hard = matches!(redir.redir_type, header::RedirectionType::Hardlink);
                    let is_copy = matches!(redir.redir_type, header::RedirectionType::FileCopy);
                    (
                        is_sym,
                        is_hard,
                        is_copy,
                        Some(redir.target.clone()),
                        redir.target_raw.clone(),
                    )
                }
                None => (rar4_unix_symlink, false, false, None, None),
            };
        MemberInfo {
            name: member_name,
            raw_name: fh.name.clone(),
            raw_name_bytes: fh.name_raw.clone(),
            unpacked_size: fh.unpacked_size,
            compressed_size: total_compressed,
            is_directory: fh.is_directory,
            crc32,
            mtime: fh.mtime,
            ctime: fh.ctime,
            atime: fh.atime,
            version: fh.version,
            host_os: fh.host_os,
            compression: fh.compression,
            is_encrypted: entry.is_encrypted,
            data_hash_uses_mac: entry
                .file_encryption
                .as_ref()
                .is_some_and(|encryption| encryption.use_hash_mac),
            hash,
            attributes: fh.attributes,
            owner: entry.owner.clone(),
            volumes: VolumeSpan {
                first_volume: first_vol,
                last_volume: last_vol,
            },
            is_symlink,
            is_hardlink,
            is_file_copy,
            link_target,
            link_target_bytes,
        }
    }

    /// Returns the archive format.
    pub fn format(&self) -> ArchiveFormat {
        self.format
    }

    /// Returns whether the archive is solid.
    pub fn is_solid(&self) -> bool {
        self.is_solid
    }

    /// Returns whether the archive includes a recovery record.
    pub fn has_recovery_record(&self) -> bool {
        self.has_recovery_record
    }

    /// Returns whether the archive is locked.
    pub fn is_locked(&self) -> bool {
        self.is_locked
    }

    /// Returns whether the archive includes authenticity verification/auth info.
    pub fn has_authenticity_verification(&self) -> bool {
        self.has_authenticity_verification
    }

    /// Returns whether more volumes follow.
    pub fn more_volumes(&self) -> bool {
        self.more_volumes
    }

    /// Returns a reference to the volume set.
    pub fn volume_set(&self) -> &VolumeSet {
        &self.volume_set
    }

    /// Reset solid decoder state (e.g. if starting a fresh extraction pass).
    ///
    /// Drops the carried-over dictionary, rewinds the solid cursor to the first
    /// member, and clears a [`RarError::SolidStatePoisoned`] condition. The next
    /// solid member consumed is decoded from the start of the archive again.
    pub fn reset_solid_state(&mut self) {
        self.solid_decoder = None;
        self.solid_decoder_rar4 = None;
        self.solid_next_index = 0;
        self.solid_poison = None;
    }

    /// The number of members the archive lists, directories included.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the archive lists no members at all.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Walk the archive's members in index order.
    ///
    /// The index an item is yielded at is the index [`by_index`](Self::by_index)
    /// takes. Reading headers decompresses nothing, so this costs the same on a
    /// 50 GB set as on a small one.
    pub fn entries(&self) -> impl Iterator<Item = MemberInfo> + '_ {
        self.members
            .iter()
            .map(|entry| self.make_member_info(entry))
    }

    /// The member at `index`, or `None` when the archive has no such member.
    pub fn entry_info(&self, index: usize) -> Option<MemberInfo> {
        self.member_info(index)
    }

    /// The index of the member stored under `name`, matched on the raw header
    /// name.
    ///
    /// Use [`find_member_sanitized`](Self::find_member_sanitized) when the name
    /// in hand has already been through [`sanitize_path`](crate::sanitize_path).
    pub fn index_for_name(&self, name: &str) -> Option<usize> {
        self.find_member(name)
    }

    /// Get the data segments for a member by index.
    ///
    /// Used by streaming extraction to know which volumes/offsets to read.
    pub fn member_segments(&self, index: usize) -> Option<&[DataSegment]> {
        self.members.get(index).map(|e| e.segments.as_slice())
    }

    /// Get the compression method for a member by index.
    pub fn member_compression(&self, index: usize) -> Option<CompressionMethod> {
        self.members
            .get(index)
            .map(|e| e.file_header.compression.method)
    }

    /// Whether a member is encrypted.
    pub fn member_is_encrypted(&self, index: usize) -> bool {
        self.members.get(index).is_some_and(|e| e.is_encrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{FileAttributes, HostOs};
    use std::time::{Duration, UNIX_EPOCH};

    fn test_file_header(name: &str) -> FileHeader {
        FileHeader {
            name: name.to_string(),
            name_raw: Some(name.as_bytes().to_vec()),
            unpacked_size: Some(0),
            attributes: FileAttributes(0o644),
            mtime: None,
            ctime: None,
            atime: None,
            data_crc32: None,
            data_hash: None,
            compression: crate::types::CompressionInfo {
                format: ArchiveFormat::Rar5,
                version: 0,
                solid: false,
                method: CompressionMethod::Store,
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
        }
    }

    fn encode_main_extra_record(record_type: u64, body: &[u8]) -> Vec<u8> {
        let type_bytes = crate::vint::encode_vint(record_type);
        let mut result = Vec::new();
        result.extend_from_slice(&crate::vint::encode_vint(
            (type_bytes.len() + body.len()) as u64,
        ));
        result.extend_from_slice(&type_bytes);
        result.extend_from_slice(body);
        result
    }

    fn build_rar5_single_header_archive(
        header_type: u64,
        header_flags: u64,
        type_body: &[u8],
    ) -> Vec<u8> {
        let mut archive = crate::signature::RAR5_SIGNATURE.to_vec();
        archive.extend_from_slice(&build_rar5_raw_header(header_type, header_flags, type_body));
        archive
    }

    fn build_rar5_raw_header(header_type: u64, header_flags: u64, type_body: &[u8]) -> Vec<u8> {
        build_rar5_raw_header_with_data(header_type, header_flags, type_body, None)
    }

    fn build_rar5_raw_header_with_data(
        header_type: u64,
        header_flags: u64,
        type_body: &[u8],
        data_area_size: Option<u64>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&crate::vint::encode_vint(header_type));
        body.extend_from_slice(&crate::vint::encode_vint(header_flags));
        if let Some(data_area_size) = data_area_size {
            body.extend_from_slice(&crate::vint::encode_vint(data_area_size));
        }
        body.extend_from_slice(type_body);

        let header_size = body.len() as u64;
        let header_size_bytes = crate::vint::encode_vint(header_size);
        let mut hasher = crate::crc::Crc32::new();
        hasher.update(&header_size_bytes);
        hasher.update(&body);

        let mut raw = Vec::new();
        raw.extend_from_slice(&hasher.finalize().to_le_bytes());
        raw.extend_from_slice(&header_size_bytes);
        raw.extend_from_slice(&body);
        raw
    }

    fn build_rar5_qopen_service(payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&crate::vint::encode_vint(0)); // service flags.
        body.extend_from_slice(&crate::vint::encode_vint(payload.len() as u64));
        body.extend_from_slice(&crate::vint::encode_vint(0)); // attributes.
        body.extend_from_slice(&crate::vint::encode_vint(0)); // RAR5 Store.
        body.extend_from_slice(&crate::vint::encode_vint(1)); // Unix host OS.
        body.extend_from_slice(&crate::vint::encode_vint(2));
        body.extend_from_slice(b"QO");

        build_rar5_raw_header_with_data(
            3,
            header::common::flags::DATA_AREA,
            &body,
            Some(payload.len() as u64),
        )
    }

    fn build_rar5_qopen_record(
        qopen_header_offset: u64,
        original_header_offset: u64,
        cached_header: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&crate::vint::encode_vint(0)); // flags, unused here.
        body.extend_from_slice(&crate::vint::encode_vint(
            qopen_header_offset - original_header_offset,
        ));
        body.extend_from_slice(&crate::vint::encode_vint(cached_header.len() as u64));
        body.extend_from_slice(cached_header);

        let size = crate::vint::encode_vint(body.len() as u64);
        let mut hasher = crate::crc::Crc32::new();
        hasher.update(&size);
        hasher.update(&body);

        let mut out = Vec::new();
        out.extend_from_slice(&hasher.finalize().to_le_bytes());
        out.extend_from_slice(&size);
        out.extend_from_slice(&body);
        out
    }

    fn build_rar5_main_header_archive(extra_area: &[u8]) -> Vec<u8> {
        let mut type_body = Vec::new();
        type_body.extend_from_slice(&crate::vint::encode_vint(extra_area.len() as u64));
        type_body.extend_from_slice(&crate::vint::encode_vint(
            header::main_archive::flags::RECOVERY_RECORD,
        ));
        type_body.extend_from_slice(extra_area);
        build_rar5_single_header_archive(1, header::common::flags::EXTRA_AREA, &type_body)
    }

    fn archive_with_redirection(member_name: &str, target: &str) -> RarArchive {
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
            volume_set: VolumeSet::new(),
            members: vec![MemberEntry {
                file_header: test_file_header(member_name),
                is_encrypted: false,
                file_encryption: None,
                rar4_salt: None,
                hash: None,
                redirection: Some(header::Redirection {
                    redir_type: header::RedirectionType::UnixSymlink,
                    target: target.to_string(),
                    target_raw: Some(target.as_bytes().to_vec()),
                    target_is_directory: false,
                }),
                owner: None,
                segments: Vec::new(),
            }],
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
            kdf_cache: Arc::new(crate::crypto::KdfCache::new()),
            prefix_cursor: None,
            held_segments: None,
            header_metadata: Default::default(),
            outputs: Default::default(),
            catalog: chains::CatalogIndex::default(),
        }
    }

    fn archive_with_member(
        format: ArchiveFormat,
        host_os: HostOs,
        member_name: &str,
    ) -> RarArchive {
        let mut archive = archive_with_redirection(member_name, "");
        archive.format = format;
        archive.members[0].redirection = None;
        archive.members[0].file_header.host_os = host_os;
        archive.members[0].file_header.compression.format = format;
        archive
    }

    #[test]
    fn metadata_exposes_rar5_main_header_locator_and_metadata_extras() {
        let creation_nanos = 1_700_000_123_456_789_000u64;

        let mut locator = Vec::new();
        locator.extend_from_slice(&crate::vint::encode_vint(0x03)); // QLIST | RR.
        locator.extend_from_slice(&crate::vint::encode_vint(512));
        locator.extend_from_slice(&crate::vint::encode_vint(1024));

        let mut metadata = Vec::new();
        metadata.extend_from_slice(&crate::vint::encode_vint(0x0f)); // NAME | CTIME | UNIXTIME | UNIX_NS.
        metadata.extend_from_slice(&crate::vint::encode_vint(12));
        metadata.extend_from_slice(b"release.rar\0");
        metadata.extend_from_slice(&creation_nanos.to_le_bytes());

        let mut extra_area = Vec::new();
        extra_area.extend_from_slice(&encode_main_extra_record(0x01, &locator));
        extra_area.extend_from_slice(&encode_main_extra_record(0x02, &metadata));

        let archive_bytes = build_rar5_main_header_archive(&extra_area);
        let archive = RarArchive::open(std::io::Cursor::new(archive_bytes.clone())).unwrap();
        let metadata = archive.metadata();

        assert!(metadata.has_recovery_record);
        assert!(metadata.has_locator);
        assert_eq!(metadata.quick_open_offset, Some(8 + 512));
        assert_eq!(metadata.recovery_record_offset, Some(8 + 1024));
        assert_eq!(metadata.original_name.as_deref(), Some("release.rar"));
        assert_eq!(
            metadata.original_name_bytes.as_deref(),
            Some(&b"release.rar\0"[..])
        );
        assert_eq!(
            metadata.original_creation_time,
            Some(UNIX_EPOCH + Duration::new(1_700_000_123, 456_789_000))
        );

        let facts =
            RarArchive::parse_volume_facts(std::io::Cursor::new(archive_bytes), None).unwrap();
        assert!(!facts.is_volume);
        assert!(facts.has_recovery_record);
        assert!(!facts.is_locked);
        assert!(!facts.has_authenticity_verification);
        assert!(facts.has_locator);
        assert_eq!(facts.quick_open_offset, Some(8 + 512));
        assert_eq!(facts.recovery_record_offset, Some(8 + 1024));
        assert_eq!(facts.original_name.as_deref(), Some("release.rar"));
        assert_eq!(
            facts.original_name_raw.as_deref(),
            Some(&b"release.rar\0"[..])
        );
        assert_eq!(facts.original_creation_time_ns, Some(creation_nanos));
    }

    #[test]
    fn metadata_hydrates_rar5_rr_service_from_locator_like_rar_behavior() {
        let rr_offset = 256usize;
        let mut locator = Vec::new();
        locator.extend_from_slice(&crate::vint::encode_vint(0x02)); // RR only.
        locator.extend_from_slice(&crate::vint::encode_vint((rr_offset - 8) as u64));
        let extra_area = encode_main_extra_record(0x01, &locator);

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&crate::vint::encode_vint(extra_area.len() as u64));
        main_body.extend_from_slice(&crate::vint::encode_vint(
            header::main_archive::flags::RECOVERY_RECORD,
        ));
        main_body.extend_from_slice(&extra_area);

        let mut end_body = Vec::new();
        end_body.extend_from_slice(&crate::vint::encode_vint(0));

        let mut archive_bytes = crate::signature::RAR5_SIGNATURE.to_vec();
        archive_bytes.extend_from_slice(&build_rar5_raw_header(
            1,
            header::common::flags::EXTRA_AREA,
            &main_body,
        ));
        archive_bytes.extend_from_slice(&build_rar5_raw_header(5, 0, &end_body));
        assert!(archive_bytes.len() < rr_offset);
        archive_bytes.resize(rr_offset, 0);

        let percent = crate::vint::encode_vint(42);
        let rr_extra = encode_main_extra_record(0x07, &percent);
        let mut rr_body = Vec::new();
        rr_body.extend_from_slice(&crate::vint::encode_vint(rr_extra.len() as u64));
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // file flags
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // unpacked size
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // attributes
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // compression info
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // host OS
        rr_body.extend_from_slice(&crate::vint::encode_vint(2)); // name length
        rr_body.extend_from_slice(b"RR");
        rr_body.extend_from_slice(&rr_extra);
        archive_bytes.extend_from_slice(&build_rar5_raw_header(
            3,
            header::common::flags::EXTRA_AREA,
            &rr_body,
        ));

        let archive = RarArchive::open(std::io::Cursor::new(archive_bytes)).unwrap();
        let metadata = archive.metadata();

        assert_eq!(metadata.recovery_record_offset, Some(rr_offset as u64));
        assert_eq!(metadata.recovery_records.len(), 1);
        let record = &metadata.recovery_records[0];
        assert_eq!(record.kind, crate::types::RecoveryRecordKind::Rar5Service);
        assert_eq!(record.offset, rr_offset as u64);
        assert_eq!(record.recovery_percent, Some(42));
    }

    #[test]
    fn metadata_scans_rar5_rr_service_when_quick_open_hides_bad_locator_like_rar_behavior() {
        let qopen_offset = 512usize;
        let cached_end_offset = 160u64;

        let mut locator = Vec::new();
        locator.extend_from_slice(&crate::vint::encode_vint(0x03)); // QLIST | RR.
        locator.extend_from_slice(&crate::vint::encode_vint((qopen_offset - 8) as u64));
        locator.extend_from_slice(&crate::vint::encode_vint((qopen_offset - 8) as u64));
        let extra_area = encode_main_extra_record(0x01, &locator);

        let mut main_body = Vec::new();
        main_body.extend_from_slice(&crate::vint::encode_vint(extra_area.len() as u64));
        main_body.extend_from_slice(&crate::vint::encode_vint(
            header::main_archive::flags::RECOVERY_RECORD,
        ));
        main_body.extend_from_slice(&extra_area);

        let mut archive_bytes = crate::signature::RAR5_SIGNATURE.to_vec();
        archive_bytes.extend_from_slice(&build_rar5_raw_header(
            1,
            header::common::flags::EXTRA_AREA,
            &main_body,
        ));

        let rr_offset = archive_bytes.len() as u64;
        let percent = crate::vint::encode_vint(17);
        let rr_extra = encode_main_extra_record(0x07, &percent);
        let mut rr_body = Vec::new();
        rr_body.extend_from_slice(&crate::vint::encode_vint(rr_extra.len() as u64));
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // file flags.
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // unpacked size.
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // attributes.
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // compression info.
        rr_body.extend_from_slice(&crate::vint::encode_vint(0)); // host OS.
        rr_body.extend_from_slice(&crate::vint::encode_vint(2)); // name length.
        rr_body.extend_from_slice(b"RR");
        rr_body.extend_from_slice(&rr_extra);
        archive_bytes.extend_from_slice(&build_rar5_raw_header(
            3,
            header::common::flags::EXTRA_AREA,
            &rr_body,
        ));

        let mut end_body = Vec::new();
        end_body.extend_from_slice(&crate::vint::encode_vint(0));
        archive_bytes.extend_from_slice(&build_rar5_raw_header(5, 0, &end_body));

        let cached_end = build_rar5_raw_header(5, 0, &end_body);
        let qopen_payload =
            build_rar5_qopen_record(qopen_offset as u64, cached_end_offset, &cached_end);
        assert!(archive_bytes.len() < qopen_offset);
        archive_bytes.resize(qopen_offset, 0);
        archive_bytes.extend_from_slice(&build_rar5_qopen_service(&qopen_payload));
        archive_bytes.extend_from_slice(&qopen_payload);

        let archive = RarArchive::open(std::io::Cursor::new(archive_bytes)).unwrap();
        let metadata = archive.metadata();

        assert_eq!(metadata.recovery_record_offset, Some(qopen_offset as u64));
        assert_eq!(metadata.recovery_records.len(), 1);
        let record = &metadata.recovery_records[0];
        assert_eq!(record.kind, crate::types::RecoveryRecordKind::Rar5Service);
        assert_eq!(record.offset, rr_offset);
        assert_eq!(record.recovery_percent, Some(17));
    }

    #[test]
    fn open_rejects_future_rar5_archive_encryption_version() {
        let archive_bytes = build_rar5_single_header_archive(4, 0, &crate::vint::encode_vint(1));

        match RarArchive::open(std::io::Cursor::new(archive_bytes)) {
            Err(RarError::UnsupportedEncryption { version: 1 }) => {}
            Err(err) => panic!("expected unsupported encryption version, got {err}"),
            Ok(_) => panic!("expected unsupported encryption version, got success"),
        }
    }

    #[test]
    fn member_info_distinguishes_encrypted_plain_hashes_from_macs() {
        for use_hash_mac in [false, true] {
            let mut archive = archive_with_member(ArchiveFormat::Rar5, HostOs::Unix, "payload.bin");
            let member = &mut archive.members[0];
            member.is_encrypted = true;
            member.file_header.data_crc32 = Some(0x1234_5678);
            member.hash = Some(FileHash::Blake2sp([0x5a; 32]));
            member.file_encryption = Some(FileEncryptionInfo {
                version: 0,
                kdf_count: 0,
                salt: [0; 16],
                iv: [0; 16],
                check_data: None,
                psw_check_present: false,
                use_hash_mac,
            });

            let entry_info = archive.by_index(0).unwrap().info().clone();
            let infos = [
                archive.member_info(0).unwrap(),
                archive.entry_info(0).unwrap(),
                archive.metadata().members.remove(0),
                archive.indexed_member_infos().remove(0).info,
                archive.entries().next().unwrap(),
                entry_info,
            ];
            for info in infos {
                assert!(info.is_encrypted);
                assert_eq!(info.data_hash_uses_mac, use_hash_mac);
                assert_eq!(info.crc32, Some(0x1234_5678));
                assert_eq!(info.hash, Some(FileHash::Blake2sp([0x5a; 32])));
            }

            // An incomplete split still states the flag, but never exposes
            // a part's packed checksum as the whole member's checksum.
            archive.members[0].file_header.split_after = true;
            let info = archive.member_info(0).unwrap();
            assert_eq!(info.data_hash_uses_mac, use_hash_mac);
            assert_eq!(info.crc32, None);
            assert_eq!(info.hash, None);
        }
    }

    #[test]
    fn member_info_without_rar5_encryption_has_plain_hashes() {
        for (format, encrypted) in [
            (ArchiveFormat::Rar5, false),
            (ArchiveFormat::Rar4, false),
            (ArchiveFormat::Rar4, true),
        ] {
            let mut archive = archive_with_member(format, HostOs::Unix, "payload.bin");
            archive.members[0].is_encrypted = encrypted;
            archive.members[0].file_header.data_crc32 = Some(0x1234_5678);
            let info = archive.member_info(0).unwrap();
            assert_eq!(info.is_encrypted, encrypted);
            assert!(!info.data_hash_uses_mac);
            assert_eq!(info.crc32, Some(0x1234_5678));
        }
    }

    #[test]
    fn listed_members_keep_their_archive_index_past_an_unlisted_entry() {
        let mut archive = archive_with_member(ArchiveFormat::Rar5, HostOs::Unix, "tail.bin");
        let mut later = archive_with_member(ArchiveFormat::Rar5, HostOs::Unix, "later.bin");
        archive.members.push(later.members.remove(0));
        // The first entry continues a member whose starting volume is absent.
        archive.members[0].file_header.split_before = true;
        assert!(archive.members[0].segments.len() <= 1);

        let names: Vec<String> = archive
            .metadata()
            .members
            .into_iter()
            .map(|member| member.name)
            .collect();
        assert_eq!(names, ["later.bin"]);

        let listed = archive.listed_member_infos();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].index, 1);
        assert_eq!(listed[0].info.name, "later.bin");
        assert_eq!(
            archive.member_info(listed[0].index).unwrap().name,
            "later.bin"
        );
        assert_eq!(archive.indexed_member_infos().len(), 2);
    }

    #[test]
    fn member_info_exposes_safe_link_target() {
        let archive = archive_with_redirection("dir/link", "../target.txt");
        let info = archive.member_info(0).unwrap();

        assert!(info.is_symlink);
        assert_eq!(info.link_target.as_deref(), Some("../target.txt"));
        assert_eq!(
            info.link_target_bytes.as_deref(),
            Some(&b"../target.txt"[..])
        );
    }

    #[test]
    fn member_info_preserves_unsafe_link_target_for_extraction_error() {
        let archive = archive_with_redirection("dir/link", "/etc/passwd");
        let info = archive.member_info(0).unwrap();

        assert!(info.is_symlink);
        assert!(!info.is_hardlink);
        assert_eq!(info.link_target.as_deref(), Some("/etc/passwd"));
    }

    #[test]
    fn member_info_uses_rar_behavior_rar5_windows_backslash_conversion() {
        let archive = archive_with_member(ArchiveFormat::Rar5, HostOs::Windows, "dir\\file.txt");
        let info = archive.member_info(0).unwrap();

        assert_eq!(info.name, "dir_file.txt");
        assert_eq!(info.raw_name_bytes.as_deref(), Some(&b"dir\\file.txt"[..]));
        assert_eq!(archive.find_member_sanitized("dir_file.txt"), Some(0));
        assert_eq!(archive.topology_members()[0].name, "dir_file.txt");
        assert_eq!(
            archive.topology_members()[0].name_raw.as_deref(),
            Some(&b"dir\\file.txt"[..])
        );
    }

    #[cfg(unix)]
    #[test]
    fn member_info_uses_rar_behavior_rar5_unix_backslash_conversion() {
        let archive = archive_with_member(ArchiveFormat::Rar5, HostOs::Unix, "dir\\file.txt");
        let info = archive.member_info(0).unwrap();

        assert_eq!(info.name, "dir\\file.txt");
        assert_eq!(info.raw_name_bytes.as_deref(), Some(&b"dir\\file.txt"[..]));
        assert_eq!(archive.find_member_sanitized("dir\\file.txt"), Some(0));
        assert_eq!(archive.find_member_sanitized("dir/file.txt"), None);
    }

    #[test]
    fn member_info_uses_rar_behavior_rar4_backslash_separator_conversion() {
        let archive = archive_with_member(ArchiveFormat::Rar4, HostOs::Windows, "dir\\file.txt");
        let info = archive.member_info(0).unwrap();

        assert_eq!(info.name, "dir/file.txt");
        assert_eq!(info.raw_name_bytes.as_deref(), Some(&b"dir\\file.txt"[..]));
        assert_eq!(archive.find_member_sanitized("dir/file.txt"), Some(0));
    }
}
