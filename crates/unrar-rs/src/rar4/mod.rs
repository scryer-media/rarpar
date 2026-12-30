//! RAR4 archive support.
//!
//! RAR4 uses a completely different format from RAR5:
//! - 7-byte signature: `52 61 72 21 1A 07 00`
//! - Fixed-size header fields (u16/u32 LE) instead of variable-length integers
//! - Different compression algorithm (LZ77 with different Huffman tables)
//! - AES-128-CBC encryption (not AES-256)
//! - VM-based filters (we pattern-match standard filters instead of implementing a full VM)
//!
//! This module lives separately from the RAR5 code so it can be removed when
//! RAR4 becomes obsolete.
//!
//! Crate-private since 0.9.0: a RAR4 archive is opened through
//! [`RarArchive::open`](crate::RarArchive::open) like any other.

// Same reason as `decompress`: losing `pub` left header/decode entry points
// with no in-crate caller. Silenced, not deleted; see `decompress/mod.rs` and
// CHANGELOG.md under 0.9.0.
#![allow(dead_code)]

pub mod header;
pub mod types;

use std::io::{Read, Seek};

use tracing::{debug, warn};

use crate::error::{LimitKind, RarError, RarResult};
use crate::header::window::{self, HeaderWindow};
use crate::limits::MetadataBudget;
use crate::short_read::{HeaderScan, ShortRead, absorb_short_header, next_needed_in_header};
use crate::types::{
    CompressionInfo, CompressionMethod, HostOs, MemberInfo, UnixOwnerInfo, VolumeSpan,
};
use types::*;

/// The fixed RAR4 common header block: CRC16, type, flags and size. Used as
/// the *lower* bound on what a scan that ran off the end of a partially staged
/// volume still needs, so a caller that waits for it never waits past the byte
/// that would have unblocked it.
const MIN_RAR4_HEADER_BYTES: u64 = 7;

/// The smallest a `-hp` RAR4 header can be on the wire: its own 8-byte salt
/// plus the one AES block that carries the common block.
const MIN_RAR4_ENCRYPTED_HEADER_BYTES: u64 = 24;

/// Parsed RAR4 volume contents.
#[derive(Debug, Clone)]
pub struct Rar4ParsedVolume {
    pub archive_header: Rar4ArchiveHeader,
    pub files: Vec<Rar4FileHeader>,
    pub services: Vec<Rar4FileHeader>,
    pub old_services: Vec<Rar4OldServiceHeader>,
    pub comments: Vec<Rar4CommentHeader>,
    pub recovery_records: Vec<Rar4RecoveryRecord>,
    pub end: Option<Rar4EndHeader>,
    /// What the headers above were charged against.
    pub(crate) metadata: MetadataBudget,
}

/// Termination guard for this module's header-scan loops.
///
/// A RAR4 volume scan is driven entirely by untrusted sizes, and every header
/// it accepts appends to a `Vec`, so an unterminated scan burns memory as well
/// as time. Two properties have to hold: the stream position must strictly
/// increase from one accepted header to the next, and the header count must
/// stay finite.
///
/// Fuzz reproducer `timeout-a8693f23` broke the first one — a header declaring
/// `packed_size = 2^64 - 80` skipped `-80` bytes as `i64`, so the scan landed
/// back on the same header and re-parsed it ~28k times a second until memory
/// ran out. [`header::skip_forward`] closes that at the source; this guard is
/// the backstop for any other route to a stalled scan. It costs one
/// `stream_position` per *header* and never runs on a decode path.
///
/// The guard also knows what the scan is *for* ([`HeaderScan`]). A reader that
/// cannot state its length — one that answers `SeekFrom::End(0)` with
/// `ErrorKind::Unsupported`, the way a sparse image of a volume still arriving
/// does — is refused by an ordinary decode-bound scan, which needs the length
/// for [`Self::check_member_data_fits`]. Facts and explicit physical-prefix
/// walks accept it. Prefix extraction instead requires a gated reader that
/// enforces payload availability and reports a true truncated end as an error.
struct ScanGuard {
    scan: HeaderScan,
    position: u64,
    headers: usize,
    /// The stream's length, when the reader can state one.
    ///
    /// `None` only for facts or physical-prefix walks, for a reader that refuses
    /// end-relative seeks with `ErrorKind::Unsupported`. Such a reader is not a
    /// corrupt archive: the scan forgoes [`Self::check_member_data_fits`], the
    /// one check that needs a length, and keeps the other two properties.
    stream_len: Option<u64>,
}

impl ScanGuard {
    fn new<R: Seek>(reader: &mut R, scan: HeaderScan) -> RarResult<Self> {
        let position = reader.stream_position().map_err(RarError::from)?;
        let stream_len = match reader.seek(std::io::SeekFrom::End(0)) {
            Ok(len) => Some(len),
            Err(error)
                if error.kind() == std::io::ErrorKind::Unsupported
                    && scan != HeaderScan::ForDecode =>
            {
                None
            }
            Err(error) => return Err(RarError::from(error)),
        };
        reader
            .seek(std::io::SeekFrom::Start(position))
            .map_err(RarError::from)?;
        Ok(Self {
            scan,
            position,
            headers: 0,
            stream_len,
        })
    }

    /// Reject a member whose packed data cannot fit in the volume that declares
    /// it.
    ///
    /// RAR4 stores a *per-volume* packed size: a member split across volumes
    /// declares only the bytes present in this one, and sets `SPLIT_AFTER` to
    /// say the rest lives in the next volume. So for any member that does not
    /// continue (`continues == false`), `data_offset + packed_size` must land
    /// inside this file. Nothing else is checked here — a split member is left
    /// alone, so legitimate multi-volume sets never reach this branch.
    ///
    /// This is the parse-time half of the fix for the `rar_extract` timeout
    /// cluster (`timeout-2c9348e8`, `timeout-3b5f5167`, `timeout-7cbe702a`,
    /// `timeout-8cd4372e`, `timeout-93aa06f4`, `timeout-f869e3ff`, …): those
    /// inputs are 73 B to 1.6 KB of file declaring 541 MB to 1.35 GB packed and
    /// up to 4.24 GB unpacked. `decode_limit()` hands the decoder the declared
    /// unpacked size, so the decode loop is asked to produce gigabytes from a
    /// stream that ran dry in the first kilobyte. Rejecting the declaration
    /// here keeps that shape out of the decoder entirely, which is the only
    /// place a fix costs a legitimate archive nothing: the decode loops stay
    /// exactly as they were.
    ///
    /// A reader with no known length (see [`Self::stream_len`]) is not checked:
    /// there is no volume end to fit inside yet. Only a facts walk ever holds
    /// one — [`HeaderScan::ForDecode`] keeps every decoder-bound parse from
    /// reaching this arm — so nothing skipped here is ever extracted from.
    fn check_member_data_fits(
        &self,
        name: &str,
        data_offset: u64,
        packed_size: u64,
        continues: bool,
    ) -> RarResult<()> {
        if continues {
            return Ok(());
        }
        let Some(stream_len) = self.stream_len else {
            return Ok(());
        };
        let end = data_offset
            .checked_add(packed_size)
            .filter(|end| *end <= stream_len);
        if end.is_none() {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR4 member {name:?} at offset {data_offset} declares {packed_size} packed bytes, \
                     past the {stream_len} bytes in this volume"
                ),
            });
        }
        Ok(())
    }

    /// [`Self::check_member_data_fits`] as a facts walk sees it.
    ///
    /// On a reader that *can* state its length — a file or an in-memory image
    /// of a volume still arriving — a member declaring more packed bytes than
    /// the image holds is, to a facts walk, the image ending inside that
    /// member's data: a short read at the data end, not corruption. This
    /// returns that [`ShortRead`], carrying the corruption error a decode-bound
    /// scan raises for the same bytes, so the walk can stop and report where.
    /// Under [`HeaderScan::ForDecode`] the error is returned as before.
    fn member_data_short_read(
        &self,
        name: &str,
        data_offset: u64,
        packed_size: u64,
        continues: bool,
    ) -> RarResult<Option<ShortRead>> {
        match self.check_member_data_fits(name, data_offset, packed_size, continues) {
            Ok(()) => Ok(None),
            Err(error) if self.scan == HeaderScan::ForFacts => {
                // The next header can only start past this member's data.
                let at = data_offset
                    .saturating_add(packed_size)
                    .saturating_add(MIN_RAR4_HEADER_BYTES);
                Ok(Some(ShortRead::truncated(at, error)))
            }
            Err(error) => Err(error),
        }
    }

    /// Account for one accepted header, rejecting a stalled or rewound scan.
    fn advanced<R: Seek>(&mut self, reader: &mut R) -> RarResult<()> {
        self.headers += 1;
        if self.headers > crate::limits::MAX_HEADERS_PER_VOLUME {
            return Err(RarError::resource_limit(
                LimitKind::HeadersPerVolume,
                self.headers as u64,
                crate::limits::MAX_HEADERS_PER_VOLUME as u64,
                None,
            ));
        }
        let position = reader.stream_position().map_err(RarError::from)?;
        if position <= self.position {
            return Err(RarError::CorruptArchive {
                detail: format!(
                    "RAR4 header scan stalled at offset {position} (previous header ended at {})",
                    self.position
                ),
            });
        }
        self.position = position;
        Ok(())
    }
}

/// Parse all headers from a RAR 1.4 archive volume.
///
/// Reader must be positioned at the `RE~^` main-header marker. Refuses a reader
/// that cannot state its length, because packed-data ranges must be checked
/// against the volume boundary before extraction.
pub fn parse_rar14_headers<R: Read + Seek>(reader: &mut R) -> RarResult<Rar4ParsedVolume> {
    parse_rar14_headers_within(reader, MetadataBudget::default())
}

/// [`parse_rar14_headers`] keeping no more header metadata than `metadata`
/// allows.
pub(crate) fn parse_rar14_headers_within<R: Read + Seek>(
    reader: &mut R,
    metadata: MetadataBudget,
) -> RarResult<Rar4ParsedVolume> {
    parse_rar14_headers_with(reader, HeaderScan::ForDecode, &mut None, metadata)
}

/// [`parse_rar14_headers`] for a volume-facts walk: the result is reported,
/// never decoded from, so a reader with no known length is accepted, and an
/// image that ends under the walk stops it with a [`ShortRead`] rather than
/// an error.
pub(crate) fn parse_rar14_headers_for_facts<R: Read + Seek>(
    reader: &mut R,
    short: &mut Option<ShortRead>,
) -> RarResult<Rar4ParsedVolume> {
    parse_rar14_headers_with(
        reader,
        HeaderScan::ForFacts,
        short,
        MetadataBudget::default(),
    )
}

fn parse_rar14_headers_with<R: Read + Seek>(
    reader: &mut R,
    scan: HeaderScan,
    short: &mut Option<ShortRead>,
    mut metadata: MetadataBudget,
) -> RarResult<Rar4ParsedVolume> {
    let main_offset = reader.stream_position().map_err(RarError::from)?;
    let mut main = [0u8; 7];
    reader.read_exact(&mut main).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            RarError::InvalidSignature
        } else {
            RarError::from(e)
        }
    })?;

    let (mut archive_header, main_size) = header::parse_rar14_archive_header(&main)?;
    let mut comments = Vec::new();
    if main_size > 7 {
        let mut main_body = vec![0u8; usize::from(main_size - 7)];
        reader.read_exact(&mut main_body).map_err(RarError::from)?;
        if let Some(comment) =
            header::parse_rar14_main_comment(&main_body, main_offset, archive_header.flags)?
        {
            comments.push(comment);
        }
    }

    let mut files = Vec::new();
    let mut guard = ScanGuard::new(reader, scan)?;
    loop {
        let offset = reader.stream_position().map_err(RarError::from)?;
        // The least the next header can occupy: its fixed 21-byte block.
        let floor = offset + 21;
        let mut fixed = [0u8; 21];
        match reader.read_exact(&mut fixed) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                *short = Some(ShortRead::at_boundary(floor));
                break;
            }
            Err(e) => return Err(RarError::from(e)),
        }

        let head_size = u16::from_le_bytes([fixed[10], fixed[11]]);
        if head_size < 21 {
            return Err(RarError::CorruptArchive {
                detail: format!("RAR14 file header size {head_size} is less than 21"),
            });
        }
        let mut data = fixed.to_vec();
        let extra = usize::from(head_size - 21);
        if extra > 0 {
            let start = data.len();
            data.resize(start + extra, 0);
            let read = reader.read_exact(&mut data[start..]).map_err(|e| {
                if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    RarError::TruncatedHeader { offset }
                } else {
                    RarError::from(e)
                }
            });
            let header_end = Some(offset + u64::from(head_size));
            if absorb_short_header(read, scan, reader, floor, header_end, short)?.is_none() {
                break;
            }
        }

        let Some(fh) = header::parse_rar14_file_header(&data, offset)? else {
            break;
        };
        metadata.charge(fh.retained_bytes())?;
        if let Some(short_read) = guard.member_data_short_read(
            &fh.name,
            fh.data_offset,
            fh.packed_size,
            fh.split_after,
        )? {
            // The header is whole; only its data is not here yet.
            files.push(fh);
            *short = Some(short_read);
            break;
        }
        let skip_size = fh.packed_size;
        files.push(fh);
        header::skip_forward(reader, skip_size)?;
        guard.advanced(reader)?;
    }

    if archive_header.is_volume {
        archive_header.is_first_volume = files.first().is_none_or(|file| !file.split_before);
    }

    Ok(Rar4ParsedVolume {
        archive_header,
        files,
        services: Vec::new(),
        old_services: Vec::new(),
        comments,
        recovery_records: Vec::new(),
        end: None,
        metadata,
    })
}

/// Parse all headers from a RAR4 archive volume.
///
/// Reader should be positioned right after the 7-byte RAR4 signature.
/// If the archive uses header-level encryption (`-hp`), the password is
/// required to decrypt headers.
///
/// Refuses a reader that cannot state its length, because packed-data ranges
/// must be checked against the volume boundary before extraction.
pub fn parse_rar4_headers<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
) -> RarResult<Rar4ParsedVolume> {
    let kdf_cache = crate::crypto::KdfCache::new();
    parse_rar4_headers_with_kdf_cache(reader, password, &kdf_cache)
}

/// [`parse_rar4_headers`] for a volume-facts walk: the result is reported,
/// never decoded from, so a reader with no known length is accepted and only
/// the packed-data fit check is skipped for it.
pub(crate) fn parse_rar4_headers_for_facts<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
) -> RarResult<Rar4ParsedVolume> {
    let kdf_cache = crate::crypto::KdfCache::new();
    parse_rar4_headers_for_facts_with_kdf_cache(reader, password, &kdf_cache, &mut None)
}

/// [`parse_rar4_headers_for_facts`] reusing a caller-owned KDF cache, and
/// reporting where the walk ran out of staged bytes.
///
/// A header-encrypted (`-hp`) RAR4 volume keys each header from that header's
/// own salt, so one volume derives more than once; a cache that outlives the
/// parse also carries those derivations across repeated parses of the same
/// volume, which is what a caller walking a still-arriving image does.
pub(crate) fn parse_rar4_headers_for_facts_with_kdf_cache<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
    kdf_cache: &crate::crypto::KdfCache,
    short: &mut Option<ShortRead>,
) -> RarResult<Rar4ParsedVolume> {
    parse_rar4_headers_with(reader, password, kdf_cache, HeaderScan::ForFacts, short)
}

/// Parse all headers from a RAR4 volume reusing a caller-owned KDF cache.
///
/// Same contract as [`parse_rar4_headers`]; the cache is what makes a repeated
/// parse of the same `-hp` volume cost one derivation per distinct header salt
/// in total rather than per parse.
pub(crate) fn parse_rar4_headers_with_kdf_cache<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
    kdf_cache: &crate::crypto::KdfCache,
) -> RarResult<Rar4ParsedVolume> {
    parse_rar4_headers_with(
        reader,
        password,
        kdf_cache,
        HeaderScan::ForDecode,
        &mut None,
    )
}

pub(crate) fn parse_rar4_headers_with<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
    kdf_cache: &crate::crypto::KdfCache,
    scan: HeaderScan,
    short: &mut Option<ShortRead>,
) -> RarResult<Rar4ParsedVolume> {
    resume_rar4_headers(
        reader,
        password,
        kdf_cache,
        scan,
        short,
        None,
        MetadataBudget::default(),
    )
}

pub(crate) fn resume_rar4_headers<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
    kdf_cache: &crate::crypto::KdfCache,
    scan: HeaderScan,
    short: &mut Option<ShortRead>,
    archive_header: Option<Rar4ArchiveHeader>,
    metadata: MetadataBudget,
) -> RarResult<Rar4ParsedVolume> {
    let resumed = archive_header.is_some();
    let mut walk = Rar4Walk {
        archive_header,
        metadata,
        ..Rar4Walk::default()
    };
    window::walk(reader, scan, |reader| {
        walk_rar4_headers(reader, password, kdf_cache, scan, short, &mut walk)
    })?;
    walk.take_volume(!resumed)
}

/// A RAR4 header walk in progress: what the headers it has read gave, and
/// where it stopped.
///
/// A facts walk over a volume still arriving keeps one from one walk to the
/// next, so the next walk begins at the header this one stopped at rather
/// than at the signature: see [`walk_rar4_headers_for_facts`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Rar4Walk {
    /// The archive header as read, before [`Self::take_volume`] settles its
    /// first-volume flag from the members.
    archive_header: Option<Rar4ArchiveHeader>,
    files: Vec<Rar4FileHeader>,
    services: Vec<Rar4FileHeader>,
    old_services: Vec<Rar4OldServiceHeader>,
    comments: Vec<Rar4CommentHeader>,
    recovery_records: Vec<Rar4RecoveryRecord>,
    end: Option<Rar4EndHeader>,
    /// What the headers above were charged against.
    metadata: MetadataBudget,
    /// The start of the header the walk last began to read.
    at: u64,
    /// What the headers wholly before `at` had left.
    mark: Rar4Mark,
}

/// [`Rar4Walk`] as it stood before the header at its `at`.
#[derive(Debug, Clone, Default)]
struct Rar4Mark {
    /// The headers the running scan's guard had counted, so the next walk's
    /// guard holds the same [`crate::limits::MAX_HEADERS_PER_VOLUME`] count.
    headers: usize,
    files: usize,
    services: usize,
    old_services: usize,
    comments: usize,
    recovery_records: usize,
    /// Whether the archive header had been read: a walk that fails between
    /// reading it and the first header after it leaves it at its own start.
    archive_header: bool,
    /// The owner the last file then had: a `UOW` service header sets the
    /// owner of the file before it.
    last_owner: Option<Option<UnixOwnerInfo>>,
    metadata: MetadataBudget,
}

impl Rar4Walk {
    /// A walk whose first header starts at `at`, right after the signature.
    pub(crate) fn starting_at(at: u64) -> Self {
        Self {
            at,
            ..Self::default()
        }
    }

    /// Where the next walk begins: the start of the header this one stopped
    /// at, once [`Self::give_back`] has undone what that header did.
    pub(crate) fn at(&self) -> u64 {
        self.at
    }

    fn push_file(&mut self, file: Rar4FileHeader) -> RarResult<()> {
        self.metadata.charge(file.retained_bytes())?;
        self.files.push(file);
        Ok(())
    }

    /// Keep a service header, giving the last file the owner a `UOW` one
    /// names.
    fn push_service(&mut self, service: Rar4FileHeader) -> RarResult<()> {
        let owner = attach_rar4_uowner_to_previous_file(&service, &mut self.files);
        self.metadata.charge(service.retained_bytes() + owner)?;
        self.services.push(service);
        Ok(())
    }

    fn push_old_service(&mut self, service: Rar4OldServiceHeader) -> RarResult<()> {
        self.metadata.charge(service.retained_bytes())?;
        self.old_services.push(service);
        Ok(())
    }

    /// Note that the header at `at` is next, with `headers` counted so far.
    fn begin(&mut self, at: u64, headers: usize) {
        #[cfg(test)]
        crate::short_read::header_reads::note(at);
        self.at = at;
        self.mark = Rar4Mark {
            headers,
            files: self.files.len(),
            services: self.services.len(),
            old_services: self.old_services.len(),
            comments: self.comments.len(),
            recovery_records: self.recovery_records.len(),
            archive_header: self.archive_header.is_some(),
            last_owner: self.files.last().map(|file| file.owner.clone()),
            metadata: self.metadata,
        };
    }

    /// The volume the walk has read, with the first-volume flag settled from
    /// the members when `settle_first_volume` holds, exactly as a walk from
    /// the signature returns it. The headers move out; [`Self::give_back`]
    /// returns them.
    pub(crate) fn take_volume(&mut self, settle_first_volume: bool) -> RarResult<Rar4ParsedVolume> {
        let mut archive_header =
            self.archive_header
                .clone()
                .ok_or_else(|| RarError::CorruptArchive {
                    detail: "RAR4 archive missing archive header".into(),
                })?;
        if archive_header.is_volume && settle_first_volume {
            if let Some(first_file) = self.files.first() {
                archive_header.is_first_volume = !first_file.split_before;
            } else if let Some(last_service) = self.services.last() {
                archive_header.is_first_volume = !last_service.split_before;
            }
        }
        Ok(Rar4ParsedVolume {
            archive_header,
            files: std::mem::take(&mut self.files),
            services: std::mem::take(&mut self.services),
            old_services: std::mem::take(&mut self.old_services),
            comments: std::mem::take(&mut self.comments),
            recovery_records: std::mem::take(&mut self.recovery_records),
            end: self.end.take(),
            metadata: self.metadata,
        })
    }

    /// Take back the headers [`Self::take_volume`] moved out, less whatever
    /// the header at [`Self::at`] added: the next walk reads that header
    /// again.
    pub(crate) fn give_back(&mut self, volume: Rar4ParsedVolume) {
        self.files = volume.files;
        self.services = volume.services;
        self.old_services = volume.old_services;
        self.comments = volume.comments;
        self.recovery_records = volume.recovery_records;
        self.rewind();
    }

    /// Undo whatever the header at [`Self::at`] added, so the next walk reads
    /// it again from a state no header at or past it touched. A walk that
    /// stopped or failed at that header may have recorded it, or a `UOW`
    /// owner it set on the file before it.
    pub(crate) fn rewind(&mut self) {
        let mark = &self.mark;
        self.files.truncate(mark.files);
        if let (Some(owner), Some(file)) = (&mark.last_owner, self.files.last_mut()) {
            file.owner = owner.clone();
        }
        self.services.truncate(mark.services);
        self.old_services.truncate(mark.old_services);
        self.comments.truncate(mark.comments);
        self.recovery_records.truncate(mark.recovery_records);
        self.metadata = mark.metadata;
        if !mark.archive_header {
            self.archive_header = None;
        }
        self.end = None;
    }
}

/// [`parse_rar4_headers_for_facts_with_kdf_cache`] continued from `walk`:
/// the reader must stand at [`Rar4Walk::at`], and the walk adds what the
/// headers from there on give.
///
/// Over a stream whose bytes before `walk.at()` are the ones the earlier
/// walk read, this adds exactly what a walk from the signature adds from
/// that offset on. Every header before it was read whole and its effect is
/// in `walk`; what the header at it did was undone by
/// [`Rar4Walk::give_back`]; and nothing a header at or past it reads depends
/// on an earlier one but the archive header, the `-hp` phase it opened and
/// the scan guard's count, which `walk` carries.
pub(crate) fn walk_rar4_headers_for_facts<R: Read + Seek>(
    reader: &mut R,
    password: Option<&str>,
    kdf_cache: &crate::crypto::KdfCache,
    short: &mut Option<ShortRead>,
    walk: &mut Rar4Walk,
) -> RarResult<()> {
    window::walk(reader, HeaderScan::ForFacts, |reader| {
        walk_rar4_headers(
            reader,
            password,
            kdf_cache,
            HeaderScan::ForFacts,
            short,
            walk,
        )
    })
}

fn walk_rar4_headers<R: Read + Seek>(
    reader: &mut HeaderWindow<'_, R>,
    password: Option<&str>,
    kdf_cache: &crate::crypto::KdfCache,
    scan: HeaderScan,
    short: &mut Option<ShortRead>,
    walk: &mut Rar4Walk,
) -> RarResult<()> {
    let mut guard = ScanGuard::new(reader, scan)?;
    let resume_encrypted = walk
        .archive_header
        .as_ref()
        .is_some_and(|header| header.is_encrypted);
    if resume_encrypted {
        let headers = walk.mark.headers;
        parse_rar4_encrypted_headers(
            reader,
            password.ok_or(RarError::EncryptedArchive)?,
            walk,
            headers,
            kdf_cache,
            scan,
            short,
        )?;
    }
    if !resume_encrypted {
        guard.headers = walk.mark.headers;
        loop {
            let header_start = reader.stream_position().map_err(RarError::from)?;
            walk.begin(header_start, guard.headers);
            // The least the next header can occupy: the fixed seven-byte common
            // block.
            let floor = header_start + MIN_RAR4_HEADER_BYTES;
            // Once the header names its size, its end is what a walk needs.
            let mut size = None;
            let read = header::read_raw_header_sized(reader, &mut size);
            let header_end = size.map(|size| header_start.saturating_add(size));
            let raw = match absorb_short_header(read, scan, reader, floor, header_end, short)? {
                Some(Some(raw)) => raw,
                Some(None) => {
                    // The stream ended at a header boundary with no end record, so
                    // it is short rather than finished.
                    *short = Some(ShortRead::at_boundary(floor));
                    break;
                }
                // A facts walk over an image that ends inside this header: `short`
                // now says where, and what a strict parse raises.
                None => break,
            };
            // Checked here rather than at the bottom of the body because several
            // arms `continue`. At this point the header itself has been consumed,
            // so the position is strictly ahead of the previous iteration's unless
            // a data-area skip rewound the stream.
            guard.advanced(reader)?;
            match raw.header_type {
                Rar4HeaderType::Mark => {
                    // Marker header — skip, it's just the signature confirmation.
                }
                Rar4HeaderType::Archive => {
                    let arch = header::parse_archive_header(&raw)?;
                    debug!(
                        "RAR4 archive: solid={} volume={} encrypted={}",
                        arch.is_solid, arch.is_volume, arch.is_encrypted
                    );
                    if arch.is_encrypted {
                        let pwd = password.ok_or(RarError::EncryptedArchive)?;
                        walk.archive_header = Some(arch);

                        // Parse remaining headers — each has its own salt.
                        parse_rar4_encrypted_headers(reader, pwd, walk, 0, kdf_cache, scan, short)?;
                        break;
                    }
                    walk.archive_header = Some(arch);
                }
                Rar4HeaderType::File => {
                    let fh = header::parse_file_header(&raw)?;
                    debug!(
                        "RAR4 file: name={:?} packed={} unpacked={:?} method={:?}",
                        fh.name, fh.packed_size, fh.unpacked_size, fh.method
                    );
                    if let Some(short_read) = guard.member_data_short_read(
                        &fh.name,
                        fh.data_offset,
                        fh.packed_size,
                        fh.split_after,
                    )? {
                        // The header is whole; only its data is not here yet.
                        walk.push_file(fh)?;
                        *short = Some(short_read);
                        break;
                    }
                    // For files with LARGE flag, the raw header's data_area_size only
                    // has the low 32 bits. Use the fully-resolved packed_size instead.
                    let skip_size = fh.packed_size;
                    walk.push_file(fh)?;
                    if scan.reached_file_limit(walk.files.len()) {
                        break;
                    }
                    header::skip_forward(reader, skip_size)?;
                    continue;
                }
                Rar4HeaderType::EndArchive => {
                    let e = header::parse_end_header(&raw);
                    debug!("RAR4 end: more_volumes={}", e.more_volumes);
                    walk.end = Some(e);
                    break;
                }
                Rar4HeaderType::Recovery => {
                    let recovery = header::parse_recovery_header(&raw)?;
                    debug!(
                        "RAR4 recovery: sectors={} blocks={} data_size={}",
                        recovery.recovery_sectors, recovery.total_blocks, recovery.data_size
                    );
                    walk.metadata
                        .charge(std::mem::size_of::<Rar4RecoveryRecord>())?;
                    walk.recovery_records.push(recovery);
                }
                Rar4HeaderType::NewSub => {
                    let service = header::parse_file_header(&raw)?;
                    debug!(
                        "RAR4 service: name={:?} packed={} unpacked={:?} method={:?}",
                        service.name, service.packed_size, service.unpacked_size, service.method
                    );
                    if let Some(short_read) = guard.member_data_short_read(
                        &service.name,
                        service.data_offset,
                        service.packed_size,
                        service.split_after,
                    )? {
                        // The header is whole; only its data is not here yet.
                        walk.push_service(service)?;
                        *short = Some(short_read);
                        break;
                    }
                    let skip_size = service.packed_size;
                    walk.push_service(service)?;
                    header::skip_forward(reader, skip_size)?;
                    continue;
                }
                Rar4HeaderType::Comment => {
                    let comment = header::parse_comment_header(&raw)?;
                    debug!(
                        "RAR4 old comment: packed={} unpacked={} method={:?}",
                        comment.packed_size, comment.unpacked_size, comment.method
                    );
                    walk.metadata
                        .charge(std::mem::size_of::<Rar4CommentHeader>())?;
                    walk.comments.push(comment);
                }
                Rar4HeaderType::Extra | Rar4HeaderType::Sub | Rar4HeaderType::Sign => {
                    if matches!(
                        raw.header_type,
                        Rar4HeaderType::Extra | Rar4HeaderType::Sign
                    ) && let Some(header) = walk.archive_header.as_mut()
                    {
                        header.has_authenticity_verification = true;
                    }

                    if raw.header_type == Rar4HeaderType::Sub {
                        let old_service = header::parse_old_service_header(&raw)?;
                        debug!(
                            "RAR4 old service: subtype={:#x} level={} data_size={}",
                            old_service.subtype, old_service.level, old_service.data_size
                        );
                        walk.push_old_service(old_service)?;
                    } else {
                        debug!("RAR4 skipping header type {:?}", raw.header_type);
                    }
                }
                Rar4HeaderType::Unknown(t) => {
                    warn!("RAR4 unknown header type {:#04x}", t);
                    if raw.flags & types::common_flags::SKIP_IF_UNKNOWN == 0 {
                        return Err(RarError::CorruptArchive {
                            detail: format!("RAR4 unknown required header type {:#04x}", t),
                        });
                    }
                }
            }

            // Skip data area if present.
            header::skip_data_area(reader, &raw)?;
        }
    }
    Ok(())
}

/// Set the last file's owner from a `UOW` service header. Returns the bytes
/// the owner record keeps, 0 when none was set.
fn attach_rar4_uowner_to_previous_file(
    service: &Rar4FileHeader,
    files: &mut [Rar4FileHeader],
) -> usize {
    if service.name != "UOW" {
        return 0;
    }
    let Some(owner) = service
        .service_subdata
        .as_deref()
        .and_then(parse_rar4_uowner_subdata)
    else {
        return 0;
    };
    let Some(file) = files.last_mut() else {
        return 0;
    };
    let kept = owner.heap_bytes();
    file.owner = Some(owner);
    kept
}

pub(crate) fn parse_rar4_uowner_subdata(data: &[u8]) -> Option<UnixOwnerInfo> {
    let separator = data.iter().position(|byte| *byte == 0)?;
    let owner = &data[..separator];
    let group = &data[separator + 1..];
    let group_end = group
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(group.len());
    if owner.is_empty() || group_end == 0 {
        return None;
    }
    let group = &group[..group_end];
    let user_name = Some(String::from_utf8_lossy(owner).into_owned());
    let group_name = Some(String::from_utf8_lossy(group).into_owned());

    Some(UnixOwnerInfo {
        user_name,
        group_name,
        user_name_raw: Some(owner.to_vec()),
        group_name_raw: Some(group.to_vec()),
        uid: None,
        gid: None,
    })
}

/// Parse remaining RAR4 headers from an encrypted stream.
///
/// In RAR4 header encryption (`-hp`), each header is individually encrypted:
/// a fresh 8-byte salt precedes each header in the stream, and the decryptor
/// is re-initialized per header.
///
/// `headers` is how many encrypted headers an earlier walk this one continues
/// had counted, so the header limit counts the volume's, not this walk's.
#[allow(clippy::too_many_arguments)]
fn parse_rar4_encrypted_headers<R: Read + Seek>(
    reader: &mut HeaderWindow<'_, R>,
    password: &str,
    walk: &mut Rar4Walk,
    headers: usize,
    kdf_cache: &crate::crypto::KdfCache,
    scan: HeaderScan,
    short: &mut Option<ShortRead>,
) -> RarResult<()> {
    let mut guard = ScanGuard::new(reader, scan)?;
    guard.headers = headers;
    loop {
        let header_start = reader.stream_position().map_err(RarError::from)?;
        walk.begin(header_start, guard.headers);
        // The least the next header can occupy: its salt and one cipher block.
        let floor = header_start + MIN_RAR4_ENCRYPTED_HEADER_BYTES;
        // Each encrypted header is preceded by its own 8-byte salt.
        let mut salt = [0u8; 8];
        match reader.read_exact(&mut salt) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                // Short, not finished.
                *short = Some(ShortRead::at_boundary(floor));
                break;
            }
            Err(e) => return Err(RarError::from(e)),
        }

        let (key, iv) = kdf_cache.derive_key_rar4(password, Some(&salt));
        let mut decryptor = crate::crypto::Rar4CbcDecryptor::new(&key, &iv);

        // Once the first block names the header's size: its salt and every
        // cipher block it takes.
        let mut size = None;
        let read = header::read_raw_header_encrypted_sized(reader, &mut decryptor, &mut size);
        let header_end = size.map(|size| header_start.saturating_add(8 + size));
        let raw = match read {
            Ok(Some(raw)) => raw,
            Ok(None) => {
                *short = Some(ShortRead::at_boundary(floor));
                break;
            }
            // A wrong password decrypts the header length field to garbage,
            // which typically walks the reader off the end of the archive.
            // Surface that as archive-level corruption, not a bare IO error.
            // A facts walk cannot tell that from an image that simply ends
            // inside the header, so it records the short read and lets the
            // caller find out once the whole volume is in.
            Err(RarError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                let error = RarError::CorruptArchive {
                    detail: "RAR4 encrypted header truncated: damaged archive or wrong password"
                        .into(),
                };
                if scan == HeaderScan::ForFacts {
                    let at = next_needed_in_header(reader, floor, header_end);
                    *short = Some(ShortRead::truncated(at, error));
                    break;
                }
                return Err(error);
            }
            Err(e) => return Err(e),
        };

        guard.advanced(reader)?;
        match raw.header_type {
            Rar4HeaderType::File => {
                let mut fh = header::parse_file_header(&raw)?;
                // For encrypted headers, raw.offset is meaningless. The stream
                // is positioned right after the aligned encrypted header block,
                // which is where the file data starts.
                fh.data_offset = reader.stream_position().map_err(RarError::from)?;
                debug!(
                    "RAR4 encrypted file: name={:?} packed={} unpacked={:?} method={:?}",
                    fh.name, fh.packed_size, fh.unpacked_size, fh.method
                );
                if let Some(short_read) = guard.member_data_short_read(
                    &fh.name,
                    fh.data_offset,
                    fh.packed_size,
                    fh.split_after,
                )? {
                    // The header is whole; only its data is not here yet.
                    walk.push_file(fh)?;
                    *short = Some(short_read);
                    break;
                }
                let skip_size = fh.packed_size;
                walk.push_file(fh)?;
                if scan.reached_file_limit(walk.files.len()) {
                    break;
                }
                header::skip_forward(reader, skip_size)?;
            }
            Rar4HeaderType::NewSub => {
                let mut service = header::parse_file_header(&raw)?;
                service.data_offset = reader.stream_position().map_err(RarError::from)?;
                debug!(
                    "RAR4 encrypted service: name={:?} packed={} unpacked={:?} method={:?}",
                    service.name, service.packed_size, service.unpacked_size, service.method
                );
                if let Some(short_read) = guard.member_data_short_read(
                    &service.name,
                    service.data_offset,
                    service.packed_size,
                    service.split_after,
                )? {
                    // The header is whole; only its data is not here yet.
                    walk.push_service(service)?;
                    *short = Some(short_read);
                    break;
                }
                let skip_size = service.packed_size;
                walk.push_service(service)?;
                header::skip_forward(reader, skip_size)?;
            }
            Rar4HeaderType::EndArchive => {
                let e = header::parse_end_header(&raw);
                debug!("RAR4 encrypted end: more_volumes={}", e.more_volumes);
                walk.end = Some(e);
                break;
            }
            Rar4HeaderType::Sub => {
                let old_service = header::parse_old_service_header(&raw)?;
                debug!(
                    "RAR4 encrypted old service: subtype={:#x} level={} data_size={}",
                    old_service.subtype, old_service.level, old_service.data_size
                );
                let skip_size = old_service.data_size;
                walk.push_old_service(old_service)?;
                header::skip_forward(reader, skip_size)?;
            }
            _ => {
                debug!("RAR4 encrypted: skipping header type {:?}", raw.header_type);
                header::skip_forward(reader, raw.data_area_size)?;
            }
        }
    }
    Ok(())
}

/// Convert a RAR4 file header to the unified MemberInfo type.
pub fn to_member_info(fh: &Rar4FileHeader, volume_index: usize) -> MemberInfo {
    to_member_info_with_archive_solid(fh, volume_index, false)
}

/// Convert a RAR4 file header using the archive-level solid flag.
///
/// RAR 1.3 through RAR 1.5 treat solidness as archive-global because those
/// formats do not reliably store a per-file solid bit.
pub fn to_member_info_with_archive_solid(
    fh: &Rar4FileHeader,
    volume_index: usize,
    archive_solid: bool,
) -> MemberInfo {
    let host_os = match fh.host_os {
        Rar4HostOs::Windows => HostOs::Windows,
        Rar4HostOs::Unix => HostOs::Unix,
        Rar4HostOs::MacOs => HostOs::Darwin,
        // Only Darwin/macOS, Linux/Unix, and Windows have mapped
        // extraction behavior; the remaining RAR4 host ids are intentionally
        // unmapped.
        Rar4HostOs::MsDos => HostOs::Unknown(0),
        Rar4HostOs::Os2 => HostOs::Unknown(1),
        Rar4HostOs::BeOs => HostOs::Unknown(5),
        Rar4HostOs::Unknown(v) => HostOs::Unknown(v as u64),
    };

    let method = match fh.method {
        Rar4Method::Store => CompressionMethod::Store,
        Rar4Method::Fastest => CompressionMethod::Fastest,
        Rar4Method::Fast => CompressionMethod::Fast,
        Rar4Method::Normal => CompressionMethod::Normal,
        Rar4Method::Good => CompressionMethod::Good,
        Rar4Method::Best => CompressionMethod::Best,
        Rar4Method::Unknown(c) => CompressionMethod::Unknown(c),
    };

    let mtime = fh
        .mtime_precise
        .or_else(|| dos_datetime_to_system_time(fh.mtime));

    MemberInfo {
        name: fh.name.clone(),
        raw_name: fh.name.clone(),
        raw_name_bytes: fh.name_raw.clone(),
        unpacked_size: fh.unpacked_size,
        compressed_size: fh.packed_size,
        is_directory: fh.is_directory,
        crc32: (!fh.is_rar14).then_some(fh.crc32),
        mtime,
        ctime: fh.ctime,
        atime: fh.atime,
        version: fh.version,
        host_os,
        compression: CompressionInfo {
            format: if fh.is_rar14 {
                crate::types::ArchiveFormat::Rar14
            } else {
                crate::types::ArchiveFormat::Rar4
            },
            version: fh.unpack_version,
            solid: fh.is_solid || (archive_solid && fh.unpack_version <= 15),
            method,
            dict_size: fh.dict_size,
        },
        is_encrypted: fh.is_encrypted,
        data_hash_uses_mac: false,
        hash: None,
        attributes: crate::types::FileAttributes(fh.attributes as u64),
        owner: fh.owner.clone(),
        volumes: VolumeSpan::single(volume_index),
        is_symlink: fh.is_unix_symlink,
        is_hardlink: false,
        is_file_copy: false,
        link_target: None,
        link_target_bytes: None,
    }
}

/// Convert a DOS date/time u32 to SystemTime.
pub(crate) fn dos_datetime_to_system_time(dos_dt: u32) -> Option<std::time::SystemTime> {
    let time_part = (dos_dt & 0xFFFF) as u16;
    let date_part = (dos_dt >> 16) as u16;

    let second = ((time_part & 0x1F) * 2) as u32;
    let minute = ((time_part >> 5) & 0x3F) as u32;
    let hour = ((time_part >> 11) & 0x1F) as u32;

    let day = (date_part & 0x1F) as u32;
    let month = ((date_part >> 5) & 0x0F) as u32;
    let year = ((date_part >> 9) & 0x7F) as u32 + 1980;

    if day == 0 || month == 0 || month > 12 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    local_datetime_to_system_time(year, month, day, hour, minute, second)
}

/// A date and time read as UTC: days from the civil date (proleptic
/// Gregorian), then seconds. `None` before 1970.
///
/// Built for tests on every target so the arithmetic is checked natively.
#[cfg(any(test, not(any(unix, windows, target_os = "wasi"))))]
fn utc_datetime_to_system_time(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<std::time::SystemTime> {
    let (y, m) = if month <= 2 {
        (i64::from(year) - 1, i64::from(month) + 9)
    } else {
        (i64::from(year), i64::from(month) - 3)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let secs = u64::try_from(secs).ok()?;
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
}

/// A target with no libc `mktime` has no time zone to ask either, so the
/// local time is read as UTC. wasm32-unknown-unknown (a browser) is one.
#[cfg(not(any(unix, windows, target_os = "wasi")))]
fn local_datetime_to_system_time(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<std::time::SystemTime> {
    utc_datetime_to_system_time(year, month, day, hour, minute, second)
}

/// Unix and WASI have libc `mktime`, which applies the host's time zone
/// (Emscripten's is the JavaScript host's; WASI has none and yields UTC).
#[cfg(any(unix, target_os = "wasi"))]
fn local_datetime_to_system_time(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<std::time::SystemTime> {
    let mut local: libc::tm = unsafe { std::mem::zeroed() };
    local.tm_sec = second as i32;
    local.tm_min = minute as i32;
    local.tm_hour = hour as i32;
    local.tm_mday = day as i32;
    local.tm_mon = month as i32 - 1;
    local.tm_year = year as i32 - 1900;
    local.tm_isdst = -1;

    let timestamp = unsafe { libc::mktime(&mut local) };
    if timestamp < 0 {
        return None;
    }

    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(timestamp as u64))
}

#[cfg(windows)]
fn local_datetime_to_system_time(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<std::time::SystemTime> {
    let local = windows_sys::Win32::Foundation::SYSTEMTIME {
        wYear: u16::try_from(year).ok()?,
        wMonth: u16::try_from(month).ok()?,
        wDayOfWeek: 0,
        wDay: u16::try_from(day).ok()?,
        wHour: u16::try_from(hour).ok()?,
        wMinute: u16::try_from(minute).ok()?,
        wSecond: u16::try_from(second).ok()?,
        wMilliseconds: 0,
    };
    let mut utc = windows_sys::Win32::Foundation::SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    let converted = unsafe {
        windows_sys::Win32::System::Time::TzSpecificLocalTimeToSystemTime(
            std::ptr::null(),
            &local,
            &mut utc,
        )
    };
    if converted == 0 {
        return None;
    }

    let mut file_time = windows_sys::Win32::Foundation::FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let converted =
        unsafe { windows_sys::Win32::System::Time::SystemTimeToFileTime(&utc, &mut file_time) };
    if converted == 0 {
        return None;
    }

    const WINDOWS_TICKS_PER_SECOND: u64 = 10_000_000;
    const UNIX_EPOCH_AS_WINDOWS_TICKS: u64 = 116_444_736_000_000_000;
    let windows_ticks =
        (u64::from(file_time.dwHighDateTime) << 32) | u64::from(file_time.dwLowDateTime);
    let unix_ticks = windows_ticks.checked_sub(UNIX_EPOCH_AS_WINDOWS_TICKS)?;
    let seconds = unix_ticks / WINDOWS_TICKS_PER_SECOND;
    let nanos = (unix_ticks % WINDOWS_TICKS_PER_SECOND) * 100;

    Some(
        std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(seconds)
            + std::time::Duration::from_nanos(nanos),
    )
}

/// Extract a stored (method 0x30) RAR4 file from its data segment.
///
/// `data` is the packed data, `unpacked_size` is the expected size.
pub fn extract_store(data: &[u8], unpacked_size: u64) -> RarResult<Vec<u8>> {
    let Some(size) = usize::try_from(unpacked_size)
        .ok()
        .filter(|size| *size <= data.len())
    else {
        return Err(RarError::CorruptArchive {
            detail: format!(
                "RAR4 stored data too short: have {} bytes, need {unpacked_size}",
                data.len()
            ),
        });
    };
    Ok(data[..size].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn finalize_header_crc(header: &mut [u8]) {
        let crc16 = (crc32fast::hash(&header[2..]) & 0xFFFF) as u16;
        header[0..2].copy_from_slice(&crc16.to_le_bytes());
    }

    fn build_minimal_rar4_archive_with_flags(
        filename: &str,
        content: &[u8],
        arch_flags: u16,
        file_header_extra_flags: u16,
    ) -> Vec<u8> {
        let mut buf = Vec::new();

        // -- Archive header (0x73) --
        let arch_header_size: u16 = 7 + 6; // common 7 + reserved 6
        let arch_start = buf.len();
        buf.extend_from_slice(&[0x00, 0x00]); // CRC16 placeholder
        buf.push(0x73); // type
        buf.extend_from_slice(&arch_flags.to_le_bytes());
        buf.extend_from_slice(&arch_header_size.to_le_bytes());
        buf.extend_from_slice(&[0u8; 6]); // reserved
        finalize_header_crc(&mut buf[arch_start..]);

        // -- File header (0x74) --
        let name_bytes = filename.as_bytes();
        let file_header_size: u16 = 7 + 25 + name_bytes.len() as u16;
        let file_flags: u16 = common_flags::HAS_DATA | file_header_extra_flags;
        let packed_size = content.len() as u32;
        let unpacked_size = content.len() as u32;
        let crc32 = {
            let mut h = crc32fast::Hasher::new();
            h.update(content);
            h.finalize()
        };

        let file_start = buf.len();
        buf.extend_from_slice(&[0x00, 0x00]); // CRC16
        buf.push(0x74); // type
        buf.extend_from_slice(&file_flags.to_le_bytes());
        buf.extend_from_slice(&file_header_size.to_le_bytes());
        buf.extend_from_slice(&packed_size.to_le_bytes()); // packed size
        buf.extend_from_slice(&unpacked_size.to_le_bytes()); // unpacked size
        buf.push(3); // Unix
        buf.extend_from_slice(&crc32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // datetime
        buf.push(29); // version
        buf.push(0x30); // method: Store
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // attrs
        buf.extend_from_slice(name_bytes);
        finalize_header_crc(&mut buf[file_start..]);

        // Data area
        buf.extend_from_slice(content);

        // -- End header (0x7B) --
        let end_header_size: u16 = 7;
        let end_start = buf.len();
        buf.extend_from_slice(&[0x00, 0x00]); // CRC16
        buf.push(0x7B); // type
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.extend_from_slice(&end_header_size.to_le_bytes());
        finalize_header_crc(&mut buf[end_start..]);

        buf
    }

    /// Build a minimal RAR4 archive with one stored file.
    fn build_minimal_rar4_archive(filename: &str, content: &[u8]) -> Vec<u8> {
        build_minimal_rar4_archive_with_flags(filename, content, 0, 0)
    }

    #[test]
    fn rar4_header_walk_stops_at_the_metadata_budget() {
        let data = build_minimal_rar4_archive("hello.txt", b"Hello world");
        let parse = |max| {
            resume_rar4_headers(
                &mut Cursor::new(&data),
                None,
                &crate::crypto::KdfCache::new(),
                HeaderScan::ForDecode,
                &mut None,
                None,
                MetadataBudget::new(max),
            )
        };
        let used = parse(u64::MAX).unwrap().metadata.used();
        assert_eq!(parse(used).unwrap().files.len(), 1);
        assert!(matches!(
            parse(used - 1),
            Err(RarError::ResourceLimit {
                kind: LimitKind::HeaderMetadata,
                ..
            })
        ));
    }

    #[test]
    fn test_parse_rar4_headers() {
        let data = build_minimal_rar4_archive("hello.txt", b"Hello world");
        let mut cursor = Cursor::new(data);
        let vol = parse_rar4_headers(&mut cursor, None).unwrap();
        assert!(!vol.archive_header.is_solid);
        assert_eq!(vol.files.len(), 1);
        assert_eq!(vol.files[0].name, "hello.txt");
        assert_eq!(vol.files[0].unpacked_size, Some(11));
        assert!(vol.end.is_some());
    }

    /// A reader that has bytes but no end: it refuses end-relative seeks the
    /// way a sparse image of a volume still arriving does.
    struct Endless(Cursor<Vec<u8>>);

    impl Read for Endless {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(out)
        }
    }

    impl Seek for Endless {
        fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
            match from {
                std::io::SeekFrom::End(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "this image has no end to seek from",
                )),
                other => self.0.seek(other),
            }
        }
    }

    #[test]
    fn a_facts_walk_over_a_reader_with_no_known_length_still_reports_the_headers() {
        let data = build_minimal_rar4_archive("hello.txt", b"Hello world");
        let sized = parse_rar4_headers(&mut Cursor::new(data.clone()), None).unwrap();
        let endless = parse_rar4_headers_for_facts(&mut Endless(Cursor::new(data)), None)
            .expect("a reader that cannot state its length is not a corrupt archive");
        assert_eq!(endless.files.len(), sized.files.len());
        assert_eq!(endless.files[0].name, sized.files[0].name);
        assert_eq!(endless.files[0].data_offset, sized.files[0].data_offset);
        assert_eq!(endless.files[0].packed_size, sized.files[0].packed_size);
        assert!(endless.end.is_some());
    }

    #[test]
    fn an_extraction_bound_parse_refuses_a_reader_with_no_known_length() {
        // The decoder-facing parse keeps the packed-data fit check, and a
        // length it cannot learn is a check it cannot make — so the reader's
        // own refusal is the answer, exactly as it was before the facts walk
        // learned to tolerate one.
        let data = build_minimal_rar4_archive("hello.txt", b"Hello world");
        let refused = parse_rar4_headers(&mut Endless(Cursor::new(data)), None);
        let unsupported = matches!(
            &refused,
            Err(RarError::Io(error)) if error.kind() == std::io::ErrorKind::Unsupported
        );
        assert!(
            unsupported,
            "a parse whose result can reach the decoder must refuse a reader with no length"
        );
    }

    #[test]
    fn the_packed_size_fit_check_needs_a_length_and_only_that_check_is_skipped() {
        // Twelve bytes of a member that declares eleven more than the file
        // holds: a sized reader refuses the declaration at the header, a facts
        // walk over a reader with no end cannot and walks on, the way every
        // scan did before the check existed.
        let mut data = build_minimal_rar4_archive("hello.txt", b"Hello world");
        let end_header_len = 7;
        let content_len = b"Hello world".len();
        data.truncate(data.len() - end_header_len - content_len);
        let sized = parse_rar4_headers(&mut Cursor::new(data.clone()), None);
        let sized_refused = matches!(
            &sized,
            Err(RarError::CorruptArchive { detail }) if detail.contains("past the")
        );
        assert!(
            sized_refused,
            "a sized reader must refuse a member whose data cannot fit"
        );
        let endless = parse_rar4_headers_for_facts(&mut Endless(Cursor::new(data)), None);
        let endless_refused = matches!(
            &endless,
            Err(RarError::CorruptArchive { detail }) if detail.contains("past the")
        );
        assert!(
            !endless_refused,
            "a facts walk over a reader with no known length has no volume end to fit inside"
        );
    }

    #[test]
    fn volume_facts_and_header_encryption_come_from_a_reader_with_no_known_length() {
        // The two public entry points a consumer walks a still-arriving volume
        // with. Both report; neither decodes. Unlike the module-level parsers
        // they start at the signature, which the minimal builder omits.
        let mut data = crate::signature::RAR4_SIGNATURE.to_vec();
        data.extend_from_slice(&build_minimal_rar4_archive("hello.txt", b"Hello world"));
        let facts = crate::RarArchive::parse_volume_facts(Endless(Cursor::new(data.clone())), None)
            .expect("volume facts must come from a reader with no known length");
        assert_eq!(facts.members.len(), 1);
        assert_eq!(facts.members[0].name, "hello.txt");
        let encryption =
            crate::RarArchive::parse_volume_header_encryption(Endless(Cursor::new(data)))
                .expect("header encryption must be answerable from a reader with no known length");
        assert_eq!(encryption, crate::RarVolumeHeaderEncryption::None);
    }

    #[test]
    fn test_parse_rar4_headers_derives_first_volume_from_first_file_like_rar_behavior() {
        let data = build_minimal_rar4_archive_with_flags(
            "hello.txt",
            b"Hello world",
            archive_flags::VOLUME,
            0,
        );
        let mut cursor = Cursor::new(data);
        let vol = parse_rar4_headers(&mut cursor, None).unwrap();

        assert!(vol.archive_header.is_volume);
        assert!(vol.archive_header.is_first_volume);
    }

    #[test]
    fn test_parse_rar4_headers_split_first_file_is_not_first_volume_like_rar_behavior() {
        let data = build_minimal_rar4_archive_with_flags(
            "hello.txt",
            b"Hello world",
            archive_flags::VOLUME | archive_flags::FIRST_VOLUME,
            file_flags::SPLIT_BEFORE,
        );
        let mut cursor = Cursor::new(data);
        let vol = parse_rar4_headers(&mut cursor, None).unwrap();

        assert!(vol.archive_header.is_volume);
        assert!(!vol.archive_header.is_first_volume);
    }

    #[test]
    fn test_parse_rar4_headers_collects_old_service_records() {
        let mut data = build_minimal_rar4_archive("hello.txt", b"Hello world");
        data.truncate(data.len() - 7); // Drop the end header and append it again later.

        let service_start = data.len();
        let service_name = b":stream";
        let mut service_body = Vec::new();
        service_body.extend_from_slice(&3u32.to_le_bytes()); // data size
        service_body.extend_from_slice(&0x105u16.to_le_bytes()); // STREAM_HEAD
        service_body.push(1); // level
        service_body.extend_from_slice(&7u32.to_le_bytes()); // unpacked size
        service_body.push(20); // unpack version
        service_body.push(0x30); // method
        service_body.extend_from_slice(&0x5566_7788u32.to_le_bytes());
        service_body.extend_from_slice(&(service_name.len() as u16).to_le_bytes());
        service_body.extend_from_slice(service_name);
        data.extend_from_slice(&[0, 0]);
        data.push(0x77);
        data.extend_from_slice(&common_flags::HAS_DATA.to_le_bytes());
        data.extend_from_slice(&((7 + service_body.len()) as u16).to_le_bytes());
        data.extend_from_slice(&service_body);
        finalize_header_crc(&mut data[service_start..]);
        data.extend_from_slice(b"abc");

        let end_start = data.len();
        data.extend_from_slice(&[0, 0]);
        data.push(0x7b);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&7u16.to_le_bytes());
        finalize_header_crc(&mut data[end_start..]);

        let mut cursor = Cursor::new(data);
        let vol = parse_rar4_headers(&mut cursor, None).unwrap();
        assert_eq!(vol.old_services.len(), 1);
        assert!(vol.end.is_some());
        match &vol.old_services[0].data {
            Rar4OldServiceData::Stream {
                unpacked_size,
                stream_name,
                ..
            } => {
                assert_eq!(*unpacked_size, 7);
                assert_eq!(stream_name, ":stream");
            }
            other => panic!("expected old stream service, got {other:?}"),
        }
    }

    #[test]
    fn test_to_member_info() {
        let data = build_minimal_rar4_archive("file.dat", b"data");
        let mut cursor = Cursor::new(data);
        let vol = parse_rar4_headers(&mut cursor, None).unwrap();
        let mi = to_member_info(&vol.files[0], 0);
        assert_eq!(mi.name, "file.dat");
        assert_eq!(mi.unpacked_size, Some(4));
        assert!(!mi.data_hash_uses_mac);
        let mut encrypted = vol.files[0].clone();
        encrypted.is_encrypted = true;
        let info = to_member_info(&encrypted, 0);
        assert!(info.is_encrypted);
        assert!(!info.data_hash_uses_mac);
        assert_eq!(info.crc32, mi.crc32);
    }

    #[test]
    fn test_to_member_info_with_archive_solid_matches_rar_behavior_for_rar15() {
        let mut fh = Rar4FileHeader {
            is_rar14: false,
            flags: 0,
            packed_size: 0,
            unpacked_size: Some(0),
            host_os: Rar4HostOs::Unix,
            crc32: 0,
            mtime: 0,
            mtime_precise: None,
            ctime: None,
            atime: None,
            version: None,
            unpack_version: 15,
            method: Rar4Method::Normal,
            dict_size: 0x10000,
            name: "old-solid.txt".to_string(),
            name_raw: Some(b"old-solid.txt".to_vec()),
            is_directory: false,
            is_unix_symlink: false,
            is_encrypted: false,
            encryption_method: None,
            is_solid: false,
            is_subblock: false,
            split_before: false,
            split_after: false,
            comment_in_header: false,
            data_offset: 0,
            salt: None,
            attributes: 0,
            service_subdata: None,
            owner: None,
        };

        assert!(
            to_member_info_with_archive_solid(&fh, 0, true)
                .compression
                .solid
        );
        assert!(!to_member_info(&fh, 0).compression.solid);

        fh.unpack_version = 20;
        assert!(
            !to_member_info_with_archive_solid(&fh, 0, true)
                .compression
                .solid
        );
    }

    #[test]
    fn test_to_member_info_preserves_rar4_extended_times() {
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(10);
        let ctime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(20);
        let atime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(30);
        let fh = Rar4FileHeader {
            is_rar14: false,
            flags: file_flags::EXT_TIME,
            packed_size: 0,
            unpacked_size: Some(0),
            host_os: Rar4HostOs::Unix,
            crc32: 0,
            mtime: 0,
            mtime_precise: Some(mtime),
            ctime: Some(ctime),
            atime: Some(atime),
            version: Some(12),
            unpack_version: 29,
            method: Rar4Method::Store,
            dict_size: 0,
            name: "times.txt".to_string(),
            name_raw: Some(b"times.txt".to_vec()),
            is_directory: false,
            is_unix_symlink: false,
            is_encrypted: false,
            encryption_method: None,
            is_solid: false,
            is_subblock: false,
            split_before: false,
            split_after: false,
            comment_in_header: false,
            data_offset: 0,
            salt: None,
            attributes: 0,
            service_subdata: None,
            owner: None,
        };

        let mi = to_member_info(&fh, 0);
        assert_eq!(mi.raw_name_bytes.as_deref(), Some(&b"times.txt"[..]));
        assert_eq!(mi.mtime, Some(mtime));
        assert_eq!(mi.ctime, Some(ctime));
        assert_eq!(mi.atime, Some(atime));
        assert_eq!(mi.version, Some(12));
    }

    #[test]
    fn test_to_member_info_host_system_matches_rar_behavior_rar4_classification() {
        let mut fh = Rar4FileHeader {
            is_rar14: false,
            flags: 0,
            packed_size: 0,
            unpacked_size: Some(0),
            host_os: Rar4HostOs::Unix,
            crc32: 0,
            mtime: 0,
            mtime_precise: None,
            ctime: None,
            atime: None,
            version: None,
            unpack_version: 29,
            method: Rar4Method::Store,
            dict_size: 0,
            name: "host.txt".to_string(),
            name_raw: Some(b"host.txt".to_vec()),
            is_directory: false,
            is_unix_symlink: false,
            is_encrypted: false,
            encryption_method: None,
            is_solid: false,
            is_subblock: false,
            split_before: false,
            split_after: false,
            comment_in_header: false,
            data_offset: 0,
            salt: None,
            attributes: 0,
            service_subdata: None,
            owner: None,
        };

        fh.host_os = Rar4HostOs::Windows;
        assert_eq!(to_member_info(&fh, 0).host_os, HostOs::Windows);

        fh.host_os = Rar4HostOs::Unix;
        assert_eq!(to_member_info(&fh, 0).host_os, HostOs::Unix);

        fh.host_os = Rar4HostOs::MacOs;
        assert_eq!(to_member_info(&fh, 0).host_os, HostOs::Darwin);

        for (host, expected) in [
            (Rar4HostOs::MsDos, 0),
            (Rar4HostOs::Os2, 1),
            (Rar4HostOs::BeOs, 5),
        ] {
            fh.host_os = host;
            assert_eq!(to_member_info(&fh, 0).host_os, HostOs::Unknown(expected));
        }

        fh.host_os = Rar4HostOs::Unknown(42);
        assert_eq!(to_member_info(&fh, 0).host_os, HostOs::Unknown(42));
    }

    #[test]
    fn test_parse_rar4_uowner_preserves_raw_bytes_for_lookup_like_rar_behavior() {
        let owner = parse_rar4_uowner_subdata(b"al\xffice\0gr\xf0up").unwrap();

        assert_eq!(owner.user_name_raw.as_deref(), Some(&b"al\xffice"[..]));
        assert_eq!(owner.group_name_raw.as_deref(), Some(&b"gr\xf0up"[..]));
        assert_eq!(owner.user_name.as_deref(), Some("al\u{fffd}ice"));
        assert_eq!(owner.group_name.as_deref(), Some("gr\u{fffd}up"));
    }

    #[test]
    fn test_extract_store() {
        let data = b"stored content here";
        let result = extract_store(data, data.len() as u64).unwrap();
        assert_eq!(&result, data);
    }

    #[test]
    fn extract_store_refuses_a_size_past_four_gib_as_short_data() {
        let data = b"stored content here";
        let unpacked_size = u64::from(u32::MAX) + 1 + data.len() as u64;
        let error = extract_store(data, unpacked_size).unwrap_err();
        assert!(
            matches!(&error, RarError::CorruptArchive { detail } if detail.contains("too short")),
            "{error:?}"
        );
    }

    #[test]
    fn test_dos_datetime() {
        // 2023-06-15 14:30:22
        // Date: year=43 month=6 day=15 -> (43 << 9) | (6 << 5) | 15 = 22095 = 0x564F
        // Time: hour=14 minute=30 second=11 -> (14 << 11) | (30 << 5) | 11 = 29451 = 0x730B
        let date_word: u16 = (43 << 9) | (6 << 5) | 15;
        let time_word: u16 = (14 << 11) | (30 << 5) | 11;
        let dos_dt = (date_word as u32) << 16 | time_word as u32;
        let st = dos_datetime_to_system_time(dos_dt);
        assert!(st.is_some());
    }

    #[test]
    fn test_dos_datetime_invalid() {
        // Month=0 is invalid
        assert!(dos_datetime_to_system_time(0).is_none());
    }

    #[test]
    fn test_parse_rar4_hp_encrypted_headers() {
        // Test against a real RAR4 -hp archive from local Weaver fixtures.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar4/rar4_hp_large.rar");
        if !path.exists() {
            eprintln!("skipping test: e2e fixture not found at {}", path.display());
            return;
        }
        let data = std::fs::read(&path).unwrap();
        // Skip 7-byte signature.
        let mut cursor = Cursor::new(&data[7..]);
        let vol = parse_rar4_headers(&mut cursor, Some("e2e-test-password")).unwrap();
        assert!(vol.archive_header.is_encrypted);
        assert!(
            !vol.files.is_empty(),
            "should have parsed at least one file header"
        );
        eprintln!("parsed {} files from -hp archive", vol.files.len());
        for f in &vol.files {
            eprintln!(
                "  file: {:?} packed={} unpacked={:?} method={:?} encrypted={} salt={:?} flags={:#06x}",
                f.name, f.packed_size, f.unpacked_size, f.method, f.is_encrypted, f.salt, f.flags
            );
        }
    }

    #[test]
    fn test_parse_rar4_hp_encrypted_headers_uses_shared_kdf_cache() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar4/rar4_hp_large.rar");
        if !path.exists() {
            eprintln!("skipping test: e2e fixture not found at {}", path.display());
            return;
        }
        let data = std::fs::read(&path).unwrap();
        let cache = crate::crypto::KdfCache::new();
        assert_eq!(cache.rar4_cached_entry_count(), 0);

        let mut cursor = Cursor::new(&data[7..]);
        let vol = parse_rar4_headers_with_kdf_cache(&mut cursor, Some("e2e-test-password"), &cache)
            .unwrap();

        assert!(vol.archive_header.is_encrypted);
        assert!(!vol.files.is_empty());
        assert!(
            cache.rar4_cached_entry_count() > 0,
            "encrypted header parsing should populate the caller-provided RAR4 KDF cache"
        );
    }

    #[test]
    fn test_parse_rar4_hp_no_password_returns_error() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rar4/rar4_hp_large.rar");
        if !path.exists() {
            return;
        }
        let data = std::fs::read(&path).unwrap();
        let mut cursor = Cursor::new(&data[7..]);
        let err = parse_rar4_headers(&mut cursor, None).unwrap_err();
        assert!(
            matches!(err, RarError::EncryptedArchive),
            "expected EncryptedArchive, got: {err}"
        );
    }

    #[test]
    fn utc_datetime_matches_unix_time() {
        let at = |y, mo, d, h, mi, s| {
            utc_datetime_to_system_time(y, mo, d, h, mi, s)
                .map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())
        };
        assert_eq!(at(1970, 1, 1, 0, 0, 0), Some(0));
        // the DOS epoch, a leap day, a century not a leap year, 2000
        assert_eq!(at(1980, 1, 1, 0, 0, 0), Some(315_532_800));
        assert_eq!(at(2024, 2, 29, 12, 34, 56), Some(1_709_210_096));
        assert_eq!(at(2100, 3, 1, 0, 0, 0), Some(4_107_542_400));
        assert_eq!(at(2000, 12, 31, 23, 59, 58), Some(978_307_198));
        assert_eq!(at(1969, 12, 31, 23, 59, 59), None);
    }

    /// `files` stored members between an archive header and an end header,
    /// as a stream that begins after the signature. Header-encrypted under
    /// `password` when there is one.
    fn build_test_many_member_archive(
        files: usize,
        content: &[u8],
        password: Option<&str>,
    ) -> Vec<u8> {
        const ARCHIVE_HEADER: usize = 13;
        const END_HEADER: usize = 7;
        let flags = if password.is_some() {
            archive_flags::ENCRYPTED_HEADERS
        } else {
            0
        };
        let mut salts = 0u8;
        let mut put = |out: &mut Vec<u8>, header: &[u8]| {
            let Some(password) = password else {
                out.extend_from_slice(header);
                return;
            };
            salts += 1;
            let salt = [salts; 8];
            let (key, iv) = crate::crypto::KdfCache::new().derive_key_rar4(password, Some(&salt));
            let mut padded = header.to_vec();
            padded.resize(header.len().div_ceil(16) * 16, 0);
            out.extend_from_slice(&salt);
            out.extend_from_slice(&crate::crypto::encrypt_aes128_cbc_for_test(
                &key, &iv, &padded,
            ));
        };
        let mut out = Vec::new();
        for index in 0..files {
            let name = format!("member-{index:05}");
            let one = build_minimal_rar4_archive_with_flags(&name, content, flags, 0);
            if index == 0 {
                out.extend_from_slice(&one[..ARCHIVE_HEADER]);
            }
            let data_start = one.len() - END_HEADER - content.len();
            put(&mut out, &one[ARCHIVE_HEADER..data_start]);
            out.extend_from_slice(content);
            if index + 1 == files {
                put(&mut out, &one[one.len() - END_HEADER..]);
            }
        }
        out
    }

    /// A strict parse and a facts walk of `archive`, cut at every length, must
    /// report the same with a read window as without one.
    fn assert_walks_match_unbuffered(what: &str, archive: &[u8], password: Option<&str>) {
        let cache = crate::crypto::KdfCache::new();
        for len in 0..=archive.len() {
            window::testing::assert_window_changes_nothing(
                &format!("{what} cut at {len}"),
                &archive[..len],
                0,
                &|mut reader| {
                    let strict = parse_rar4_headers_with_kdf_cache(&mut reader, password, &cache);
                    let end = reader.stream_position().unwrap();
                    reader.seek(std::io::SeekFrom::Start(0)).unwrap();
                    let mut short = None;
                    let mut walk = Rar4Walk::starting_at(0);
                    let facts = walk_rar4_headers_for_facts(
                        &mut reader,
                        password,
                        &cache,
                        &mut short,
                        &mut walk,
                    );
                    format!("{strict:?} to {end}; {facts:?} {short:?} {walk:?}")
                },
            );
        }
    }

    #[test]
    fn header_window_matches_the_unbuffered_rar4_walk_at_every_cut() {
        let mut archive = build_test_many_member_archive(3, b"some stored content", None);
        archive.extend_from_slice(b"trailing bytes");
        assert_walks_match_unbuffered("plaintext", &archive, None);
    }

    #[test]
    fn header_window_matches_the_unbuffered_rar4_encrypted_walk_at_every_cut() {
        let archive = build_test_many_member_archive(2, b"some stored content", Some("pw"));
        let parsed = parse_rar4_headers(&mut Cursor::new(archive.clone()), Some("pw")).unwrap();
        assert_eq!(parsed.files.len(), 2);
        assert!(parsed.end.is_some());
        assert_walks_match_unbuffered("-hp", &archive, Some("pw"));
        assert_walks_match_unbuffered("-hp, no password", &archive, None);
    }

    #[test]
    fn a_rar4_facts_walk_never_reads_a_data_area() {
        let content = [0xC3; 20_000];
        for password in [None, Some("pw")] {
            let mut volume = crate::signature::RAR4_SIGNATURE.to_vec();
            volume.extend_from_slice(&build_test_many_member_archive(3, &content, password));
            let mut holes = Vec::new();
            let mut from = 0;
            while let Some(at) = volume[from..]
                .windows(content.len())
                .position(|bytes| bytes == content)
            {
                let start = from + at;
                from = start + content.len();
                holes.push(start as u64..from as u64);
            }
            assert_eq!(holes.len(), 3);
            window::testing::assert_facts_leave_data_areas_alone(
                &format!("RAR4, password {password:?}"),
                &volume,
                &holes,
                password,
            );
        }
    }

    #[test]
    fn header_window_reads_many_small_rar4_headers_together() {
        let files = 1000;
        let archive = build_test_many_member_archive(files, b"0123456789", None);
        let count = || {
            let mut probe = window::testing::Probe::new(&archive);
            let parsed = parse_rar4_headers(&mut probe, None).unwrap();
            assert_eq!(parsed.files.len(), files);
            (format!("{parsed:?}"), probe.reads, probe.seeks)
        };
        let (plain, plain_reads, plain_seeks) = window::testing::with_capacity(0, count);
        assert!(plain_reads >= 2 * files, "{plain_reads} reads");
        assert!(plain_seeks >= 4 * files, "{plain_seeks} seeks");

        let (parsed, reads, seeks) = count();
        assert_eq!(parsed, plain);
        assert!(reads <= archive.len() / 4096 + 2, "{reads} reads");
        // At most one a window, for a data area that runs past its end.
        assert!(seeks <= reads + 4, "{seeks} seeks");
    }
}
