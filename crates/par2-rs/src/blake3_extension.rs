//! Experimental embedded PAR2 digest extension using the zero-padded `b3sumIDXv01` packet type.
//!
//! When the slice size is a power of two of at least 1024 bytes, each slice
//! digest is that slice's node in its file's BLAKE3 tree (the root hash when
//! the slice is the whole file), and the full-file digest is the canonical
//! BLAKE3 of the file, merged from the slice nodes. For other slice sizes each
//! slice digest is the BLAKE3 of the slice alone and the full-file digest is a
//! keyed BLAKE3 of the file's slice digests in order. Either way creation hashes
//! every source byte once.
//!
//! [`Blake3Verifier`] opens the index from parity file paths and holds them
//! for recovery reads. [`Blake3IndexBuilder`] builds the same authenticated
//! index, as a [`Blake3Index`], from packets the caller offers as bytes.

#[cfg(test)]
mod any_set_tests;
mod capture;
mod hashing;
mod index;
#[cfg(test)]
mod index_tests;
mod loaded;
#[cfg(test)]
mod loaded_tests;
mod placement;
mod positional;
#[cfg(test)]
mod positional_tests;
mod scan;
mod stream;
#[cfg(test)]
mod tests;
mod verify;
pub(crate) use capture::Capture;
pub use index::{
    Blake3FileCheck, Blake3FileVerdict, Blake3Index, Blake3IndexBuilder, Blake3RecoveryCheck,
    PacketOffer,
};
pub(crate) use loaded::{
    IndexedFileStream, MAX_EXTENSION_BODY, MAX_LOADED_COPIES, authenticate_loaded,
    is_extension_type,
};
pub use positional::{Blake3Fed, Blake3FileLayout, Blake3PositionalCheck, Blake3PositionalVerdict};
pub use stream::Blake3IndexStream;
pub use verify::RepairedFileCheck;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs::File;
use std::path::PathBuf;
use std::str::FromStr;

use crate::checksum::md5;
#[cfg(test)]
use crate::packet::PacketHeader;
use crate::packet::header::TYPE_RECOVERY;
use crate::packet::{PacketType, RecoverySliceData};
use crate::{
    FileAccess, MAX_RECOVERY_EXPONENT, Par2Error, Par2FileSet, RecoverySetId, RecoverySlice,
    Result, VerificationResult,
};
use scan::{HeaderScan, Step};

const PACKET_TYPE: [u8; 16] = *b"b3sumIDXv01\0\0\0\0\0";
const HEADER: usize = 64;
const INDEX_HEADER: usize = 44;
const ROW: usize = 52;
const MAX_PACKET: usize = 8 * 1024 * 1024;
const MAX_CRITICAL_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_PACKETS: usize = 1_000_000;
const MAX_VOLUMES: usize = 1024;
const MAX_REPAIR_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// A bound on rows held whole that a test sets in place of
    /// [`MAX_REPAIR_BYTES`].
    static TEST_REPAIR_BYTES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The largest recovery row, or rows for a repair, held in memory.
fn repair_bytes_limit() -> u64 {
    #[cfg(test)]
    if let Some(limit) = TEST_REPAIR_BYTES.with(std::cell::Cell::get) {
        return limit;
    }
    MAX_REPAIR_BYTES
}
/// The largest recovery row [`Blake3Verifier`] reads whole when it only
/// checks rows; larger rows are hashed in pieces.
const WHOLE_ROW_BYTES: usize = 16 * 1024 * 1024;

type Digest = [u8; 32];
type RowDigest = ([u8; 16], Digest);

/// Digest of the complete extension packet.
///
/// Obtain this pin through a trusted channel. Matching a pin supplied by the
/// same untrusted party as the PAR2 set gives no additional authenticity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake3Pin(blake3::Hash);

impl Blake3Pin {
    /// The pin as 64 lower-case hexadecimal digits, the form
    /// [`Display`](fmt::Display) writes and [`FromStr`] reads.
    pub fn to_hex(&self) -> String {
        self.0.to_hex().to_string()
    }

    /// The pin's 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// Writes the pin as 64 lower-case hexadecimal digits.
impl fmt::Display for Blake3Pin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for Blake3Pin {
    type Err = blake3::HexError;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        blake3::Hash::from_hex(input).map(Self)
    }
}

fn unavailable(reason: impl Into<String>) -> Par2Error {
    Par2Error::InsufficientCriticalData {
        reason: format!("BLAKE3 index: {}", reason.into()),
    }
}

/// A slice size the index can describe: any a PAR2 set on this target can
/// have. Nothing on an index path holds a whole slice, so the size sets no
/// memory bound.
fn supported_slice_size(size: u64) -> Result<()> {
    if size == 0 {
        return Err(unavailable("slice size must be at least 1 byte"));
    }
    crate::par2_set::checked_slice_len(size)?;
    Ok(())
}

fn metadata_digest(packets: &BTreeSet<Digest>) -> Digest {
    // Hash complete legacy packets, including their type and set ID, in a
    // stable order independent of the volume and duplicate packet ordering.
    let mut digest = blake3::Hasher::new();
    digest.update(b"PAR2 BLAKE3 v1 critical metadata\0");
    for packet in packets {
        digest.update(packet);
    }
    *digest.finalize().as_bytes()
}

#[derive(Clone, Copy)]
struct FileDigests {
    full: Digest,
    prefix: Digest,
}

#[cfg_attr(test, derive(Clone))]
struct Index {
    files: Vec<FileDigests>,
    metadata: Digest,
    slices: Vec<Digest>,
    rows: BTreeMap<u32, RowDigest>,
}

/// Whether every slice of every file is a node of that file's BLAKE3 tree:
/// a power-of-two number of 1024-byte chunks, so a slice starting at a
/// multiple of the slice size is a complete left-heavy subtree, and a file's
/// last, shorter slice is the partial subtree on the tree's right edge.
pub(crate) fn tree_layout(slice_size: u64) -> bool {
    slice_size.is_power_of_two() && slice_size >= 1024
}

/// The digest of one slice at `start` in a file described as `file_length`
/// bytes. In the tree layout this is the slice's chaining value in the file's
/// BLAKE3 tree, or the file's root hash when the slice is the whole file;
/// otherwise it is the BLAKE3 of the slice alone.
fn slice_value(file_length: u64, slice_size: u64, start: u64, bytes: &[u8]) -> Digest {
    if !tree_layout(slice_size) || file_length <= slice_size {
        return *blake3_scryer_media::hash(bytes).as_bytes();
    }
    blake3_scryer_media::subtree(start, bytes)
}

/// Pool hashing floor for
/// [`Blake3FileCheck::set_pool_hashing`](crate::Blake3FileCheck::set_pool_hashing):
/// a fed piece is split across the pool only when it holds at least this
/// many bytes per pool thread. Every fork wakes the pool's idle workers,
/// whose CPU cost grows with the pool's width; this floor keeps that cost
/// small next to the hashing.
pub const POOL_HASH_BYTES: usize = 1 << 20;

/// [`slice_value`] fed a piece at a time, for a slice that arrives in pieces.
#[derive(Clone)]
pub(crate) struct SliceHasher {
    hasher: blake3_scryer_media::Hasher,
    root: bool,
}

impl SliceHasher {
    pub(crate) fn new(file_length: u64, slice_size: u64, start: u64) -> Self {
        let root = !tree_layout(slice_size) || file_length <= slice_size;
        let hasher = if root {
            blake3_scryer_media::Hasher::new()
        } else {
            blake3_scryer_media::Hasher::with_input_offset(start)
        };
        Self { hasher, root }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    pub(crate) fn finalize(&self) -> Digest {
        if self.root {
            *self.hasher.finalize().as_bytes()
        } else {
            self.hasher.finalize_non_root()
        }
    }
}

/// The BLAKE3 digest each rebuilt slice of `targets` must match, from the
/// index. Slices the index does not cover are left out.
pub(crate) fn rebuilt_slice_expectations(
    index: &Blake3Index,
    set: &Par2FileSet,
    targets: &[crate::repair::RepairWriteTarget],
) -> crate::rebuilt_check::Blake3Expected {
    let slice_size = set.slice_size;
    let mut expected = crate::rebuilt_check::Blake3Expected::default();
    for target in targets {
        let Some(file_length) = set.files.get(&target.file_id).map(|desc| desc.length) else {
            continue;
        };
        let slice = target.offset / slice_size;
        let Some(digest) = index
            .file_digests(&target.file_id)
            .and_then(|digests| digests.get(slice as usize))
        else {
            continue;
        };
        expected.slices.insert(
            (target.file_id, slice as u32),
            crate::rebuilt_check::Blake3SliceExpected {
                digest: *digest,
                file_length,
            },
        );
    }
    expected
}

/// Full-file digest of a slice size outside the tree layout: a keyed digest
/// of the file's slice digests in order.
fn list_digest(slices: &[Digest]) -> Digest {
    let mut hasher = blake3::Hasher::new_derive_key("PAR2 BLAKE3 v1 slice list");
    for slice in slices {
        hasher.update(slice);
    }
    *hasher.finalize().as_bytes()
}

/// A file's full-file digest from its slice digests: the root of its BLAKE3
/// tree in the tree layout, otherwise the digest of the slice list.
fn full_digest(file_length: u64, slice_size: u64, slices: &[Digest]) -> Digest {
    use blake3::hazmat::{Mode, merge_subtrees_root};

    match slices {
        _ if file_length == 0 => *blake3::hash(&[]).as_bytes(),
        _ if !tree_layout(slice_size) => list_digest(slices),
        [only] => *only,
        _ => {
            let (left, right) = hashing::children(slices);
            *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
        }
    }
}

fn packet_size(slices: usize, rows: usize, files: usize) -> Result<usize> {
    let length = (files as u64)
        .checked_mul(64)
        .zip((slices as u64).checked_mul(32))
        .zip((rows as u64).checked_mul(ROW as u64))
        .and_then(|((files, slices), rows)| {
            (HEADER as u64 + INDEX_HEADER as u64)
                .checked_add(files)?
                .checked_add(slices)?
                .checked_add(rows)
        });
    length
        .and_then(|length| usize::try_from(length).ok())
        .filter(|&length| length <= MAX_PACKET)
        .ok_or_else(|| unavailable("extension packet exceeds the 8 MiB limit"))
}

/// Bytes of the BLAKE3 index packet, header included, for a set of `files`
/// source files, `source_slices` input slices and `recovery_rows` recovery
/// blocks. `None` when the set is outside what the index covers by size
/// (the 8 MiB packet bound), so creation writes no index.
///
/// Creation with the index appends exactly one copy of this packet to every
/// output: the index file and each recovery volume. A set's outputs grow by
/// this value each, compared with the same set created without the index.
pub fn blake3_index_packet_len(
    files: usize,
    source_slices: usize,
    recovery_rows: usize,
) -> Option<u64> {
    packet_size(source_slices, recovery_rows, files)
        .ok()
        .map(|len| len as u64)
}

impl Index {
    fn encode(&self, set_id: RecoverySetId) -> Result<Vec<u8>> {
        let size = packet_size(self.slices.len(), self.rows.len(), self.files.len())?;
        let mut packet = Vec::with_capacity(size);
        packet.extend_from_slice(b"PAR2\0PKT");
        packet.extend_from_slice(&(size as u64).to_le_bytes());
        packet.extend_from_slice(&[0; 16]);
        packet.extend_from_slice(set_id.as_bytes());
        packet.extend_from_slice(&PACKET_TYPE);
        packet.extend_from_slice(&self.metadata);
        packet.extend_from_slice(&(self.slices.len() as u32).to_le_bytes());
        packet.extend_from_slice(&(self.rows.len() as u32).to_le_bytes());
        packet.extend_from_slice(&(self.files.len() as u32).to_le_bytes());
        for file in &self.files {
            packet.extend_from_slice(&file.full);
            packet.extend_from_slice(&file.prefix);
        }
        for digest in &self.slices {
            packet.extend_from_slice(digest);
        }
        for (exponent, (md5, digest)) in &self.rows {
            packet.extend_from_slice(&exponent.to_le_bytes());
            packet.extend_from_slice(md5);
            packet.extend_from_slice(digest);
        }
        let hash = md5(&packet[32..]);
        packet[16..32].copy_from_slice(&hash);
        Ok(packet)
    }

    fn decode(packet: &[u8]) -> Result<Self> {
        let body = packet
            .get(HEADER..)
            .filter(|body| body.len() >= INDEX_HEADER)
            .ok_or_else(|| unavailable("incomplete extension packet"))?;
        let source_count = u32::from_le_bytes(body[32..36].try_into().unwrap()) as usize;
        let row_count = u32::from_le_bytes(body[36..40].try_into().unwrap()) as usize;
        let file_count = u32::from_le_bytes(body[40..44].try_into().unwrap()) as usize;
        // Every count is checked against the packet's length, itself at most
        // 8 MiB, before anything is allocated from it.
        if packet_size(source_count, row_count, file_count)? != packet.len()
            || row_count > MAX_RECOVERY_EXPONENT as usize + 1
        {
            return Err(unavailable("extension counts do not match the packet"));
        }
        let slice_offset = INDEX_HEADER + file_count * 64;
        let files = body[INDEX_HEADER..slice_offset]
            .as_chunks::<64>()
            .0
            .iter()
            .map(|entry| FileDigests {
                full: entry[..32].try_into().unwrap(),
                prefix: entry[32..].try_into().unwrap(),
            })
            .collect();
        let row_offset = slice_offset + source_count * 32;
        let slices = body[slice_offset..row_offset].as_chunks::<32>().0.to_vec();
        let mut rows = BTreeMap::new();
        let mut previous = None;
        for entry in body[row_offset..].as_chunks::<ROW>().0.iter() {
            let exponent = u32::from_le_bytes(entry[..4].try_into().unwrap());
            if exponent > MAX_RECOVERY_EXPONENT || previous.is_some_and(|prev| prev >= exponent) {
                return Err(unavailable(
                    "invalid, duplicate, or unordered recovery exponent",
                ));
            }
            previous = Some(exponent);
            rows.insert(
                exponent,
                (
                    entry[4..20].try_into().unwrap(),
                    entry[20..].try_into().unwrap(),
                ),
            );
        }
        Ok(Self {
            metadata: body[..32].try_into().unwrap(),
            files,
            slices,
            rows,
        })
    }
}

struct RowLocation {
    volume: usize,
    offset: u64,
    md5: [u8; 16],
}

/// Experimental digest extension bound to the current set's standard metadata.
pub struct Blake3Verifier {
    core: std::sync::Arc<Blake3Index>,
    volumes: Vec<File>,
    rows: BTreeMap<u32, Vec<RowLocation>>,
    /// Recovery exponents found in the parity files that the index omits.
    uncovered: Vec<u32>,
}

impl Blake3Verifier {
    /// The extension's PAR2 packet type, for
    /// [`crate::par2_set::Par2FileSetScanner::saw_packet_type`].
    pub const PACKET_TYPE: [u8; 16] = PACKET_TYPE;

    /// Digests of the full file and of its first 16 KiB, respectively.
    ///
    /// The prefix digest is always the canonical BLAKE3 of those bytes. The
    /// full digest is the canonical BLAKE3 of the file when the slice size is
    /// a power of two of at least 1024 bytes; for other slice sizes it is a
    /// keyed BLAKE3 of the file's slice digests.
    pub fn file_hashes(&self, id: &crate::FileId) -> Option<([u8; 32], [u8; 32])> {
        self.core.file_hashes(id)
    }

    /// Embedded slice digests for one protected file, in file order.
    pub fn file_digests(&self, id: &crate::FileId) -> Option<&[[u8; 32]]> {
        self.core.file_digests(id)
    }

    /// Whether `bytes`, read as slice `index` of file `id`, match the
    /// embedded digest for that slice. `false` for an unknown file or slice.
    pub fn slice_matches(&self, id: &crate::FileId, index: usize, bytes: &[u8]) -> bool {
        self.core.slice_matches(id, index, bytes)
    }

    /// The authenticated index this verifier holds, for the checks that read
    /// no files ([`Blake3Index::file_check`], [`Blake3Index::recovery_check`]).
    ///
    /// Clone the [`Arc`](std::sync::Arc) into
    /// [`RebuiltCheckMode::Blake3`](crate::RebuiltCheckMode::Blake3) to
    /// check rebuilt slices against it.
    pub fn index(&self) -> &std::sync::Arc<Blake3Index> {
        &self.core
    }

    /// The pin of the extension copy this verifier accepted: the BLAKE3 of
    /// the complete packet. See [`Blake3Index::pin`].
    pub fn pin(&self) -> Blake3Pin {
        self.core.pin()
    }

    /// Open a pinned extension using the supplied parity files and source metadata.
    ///
    /// Damage to the parity files is tolerated as described for
    /// [`Self::open_unpinned`]. Only an extension copy whose BLAKE3 equals
    /// `pin` is accepted; other copies are skipped. When no copy matches,
    /// or the matching copy does not authenticate the critical packets, an
    /// error is returned so the caller can retry using legacy PAR2 checks.
    pub fn open(paths: &[PathBuf], set: &Par2FileSet, pin: Blake3Pin) -> Result<Self> {
        Self::open_with_pin(paths, set, Some(pin))
    }

    /// Open an embedded extension with the standard PAR2 integrity trust model.
    ///
    /// The embedded digests detect disagreement but grant no independent
    /// provenance. Source mismatches identify damaged slices; recovery copies
    /// with mismatching digests are excluded from reconstruction.
    ///
    /// Creation stores the extension in the index file and in every recovery
    /// volume, so any one parity file can supply it. Damaged parity files do
    /// not prevent opening. A parity input that is not a readable regular
    /// file is treated as absent. Within a file, an unparsable or truncated
    /// packet is skipped by searching for the next packet magic, packets of
    /// other recovery sets are ignored, and a copy of a metadata or extension
    /// packet whose MD5 fails, or an extension copy that does not decode, is
    /// dropped. Further copies identical to the accepted extension or to an
    /// accepted metadata packet, as their header names it, are not read. Recovery packets whose header disagrees
    /// with the extension are not offered for repair. The open fails only
    /// when no usable extension copy is found, when two usable copies differ,
    /// or when the clean critical packets do not match the extension's
    /// metadata digest and the loaded set.
    ///
    /// A set loaded with an authenticated index (see
    /// [`Par2FileSet::extension`]) that still describes the set supplies
    /// that index, and the parity files are not authenticated again; their
    /// recovery packets are still scanned. The same holds for
    /// [`Self::open`] when the loaded index matches the pin.
    pub fn open_unpinned(paths: &[PathBuf], set: &Par2FileSet) -> Result<Self> {
        Self::open_with_pin(paths, set, None)
    }

    fn open_with_pin(paths: &[PathBuf], set: &Par2FileSet, pin: Option<Blake3Pin>) -> Result<Self> {
        supported_slice_size(set.slice_size)?;
        if paths.len() > MAX_VOLUMES {
            return Err(unavailable("at most 1024 parity inputs may be opened"));
        }
        let mut budget = MAX_PACKETS;
        // The index the set was loaded with, when it describes this set and
        // is the copy the pin names: the scan then only locates recovery
        // packets.
        let loaded = set.extension.index.clone().filter(|index| {
            same_metadata(&index.metadata, set) && pin.is_none_or(|pin| index.pin() == pin)
        });
        // Copies are judged by the same rules as for callers that offer
        // packets as bytes.
        let mut builder = match pin {
            Some(pin) => Blake3IndexBuilder::pinned(set.recovery_set_id, pin),
            None => Blake3IndexBuilder::new(set.recovery_set_id),
        };
        let mut rows: BTreeMap<u32, Vec<RowLocation>> = BTreeMap::new();
        let mut volumes = Vec::new();
        // Critical packets already accepted, by the packet MD5 and length
        // their header states. Every volume repeats them many times.
        let mut accepted: HashSet<([u8; 16], u64)> = HashSet::new();
        for path in paths {
            // Hold the same opened parity file for later recovery reads.
            let Some(mut scan) = HeaderScan::open(path) else {
                continue;
            };
            let volume = volumes.len();
            loop {
                // A read failure ends this file; what was read stays usable.
                let candidate = match scan.next(&mut budget) {
                    Ok(Step::Packet(candidate)) => candidate,
                    Ok(Step::Exhausted) => {
                        return Err(unavailable("packet scan exceeds one million packets"));
                    }
                    Ok(Step::End) | Err(_) => break,
                };
                let (offset, header) = (candidate.offset, &candidate.header);
                let mut next = candidate.end();
                match header.packet_type {
                    _ if header.recovery_set_id != set.recovery_set_id => {}
                    PacketType::Main
                    | PacketType::FileDescription
                    | PacketType::InputFileSliceChecksum
                    | PacketType::Unknown(PACKET_TYPE)
                        if loaded.is_some() => {}
                    // A copy whose header names the accepted copy's packet
                    // hash cannot add anything: it is not read.
                    PacketType::Unknown(PACKET_TYPE) if builder.repeats_extension(header) => {}
                    // Likewise a critical packet whose header names one
                    // already accepted.
                    PacketType::Main
                    | PacketType::FileDescription
                    | PacketType::InputFileSliceChecksum
                        if accepted.contains(&(header.packet_hash, header.length)) => {}
                    PacketType::Main
                    | PacketType::FileDescription
                    | PacketType::InputFileSliceChecksum
                    | PacketType::Unknown(PACKET_TYPE) => {
                        let mut packet = Vec::new();
                        let valid = header.length <= MAX_PACKET as u64 && {
                            packet.resize(header.length as usize, 0);
                            packet[..HEADER].copy_from_slice(&candidate.raw);
                            if scan.read_exact(&mut packet[HEADER..]).is_err() {
                                break;
                            }
                            header.validate_hash(&packet, offset).is_ok()
                        };
                        if !valid {
                            // A damaged copy: look for the next packet inside it.
                            next = offset + 1;
                        } else {
                            builder.offer_valid(header, &packet, offset)?;
                            if header.packet_type != PacketType::Unknown(PACKET_TYPE) {
                                accepted.insert((header.packet_hash, header.length));
                            }
                        }
                    }
                    PacketType::RecoverySlice => {
                        if header.length.checked_sub(HEADER as u64 + 4) != Some(set.slice_size) {
                            // Not a recovery packet of this layout; the
                            // length is untrusted, so resynchronise inside it.
                            next = offset + 1;
                        } else {
                            let mut exponent = [0; 4];
                            if scan.read_exact(&mut exponent).is_err() {
                                break;
                            }
                            let exponent = u32::from_le_bytes(exponent);
                            if exponent <= MAX_RECOVERY_EXPONENT {
                                rows.entry(exponent).or_default().push(RowLocation {
                                    volume,
                                    offset: offset + HEADER as u64 + 4,
                                    md5: header.packet_hash,
                                });
                            }
                        }
                    }
                    _ => {}
                }
                if scan.seek(next).is_err() {
                    break;
                }
            }
            volumes.push(scan.into_file());
        }
        let core = match loaded {
            Some(index) => index,
            None => std::sync::Arc::new(builder.finish(set)?),
        };
        let uncovered = rows
            .keys()
            .copied()
            .filter(|&exponent| core.recovery_packet_hash(exponent).is_none())
            .collect();
        // Only a copy whose header names the extension's packet hash can be
        // the recovery packet the extension describes.
        rows.retain(|exponent, locations| {
            let Some(md5) = core.recovery_packet_hash(*exponent) else {
                return false;
            };
            locations.retain(|location| location.md5 == md5);
            !locations.is_empty()
        });
        Ok(Self {
            core,
            volumes,
            rows,
            uncovered,
        })
    }

    /// Exponents of this set's recovery packets that the parity files hold
    /// but the index has no digest for, ascending: packets of the slice
    /// size whose header names this set, found when the verifier opened.
    /// Only their packet MD5 can check them, and the verifier never offers
    /// them for repair. A set created with the index has none; a damaged
    /// packet whose exponent field changed can appear here.
    pub fn uncovered_recovery_exponents(&self) -> &[u32] {
        &self.uncovered
    }

    fn verify_metadata(&self, set: &Par2FileSet) -> Result<()> {
        self.core.verify_metadata(set)
    }

    /// Replace the set's repair rows with an owned, BLAKE3-verified subset
    /// held in memory.
    ///
    /// Verifies rows in exponent order until `verification.total_missing_blocks`
    /// rows are accepted, trying further copies of a row whose digest fails.
    /// Returns the number of rejected copies encountered. When too few rows
    /// verify, returns [`Par2Error::InsufficientRecoveryData`] and leaves the
    /// set and verification result unchanged. The rows needed must fit the
    /// 128 MiB in-memory limit; [`Self::select_repair_rows`] has no such
    /// limit and reads the rows from the parity files instead.
    pub fn prepare_repair(
        &self,
        set: &mut Par2FileSet,
        verification: &mut VerificationResult,
    ) -> Result<u32> {
        self.verify_metadata(set)?;
        let needed = verification.total_missing_blocks as usize;
        if needed as u64 * set.slice_size > repair_bytes_limit() {
            return Err(unavailable(
                "verified recovery rows exceed the 128 MiB preparation limit",
            ));
        }
        let mut verified = BTreeMap::new();
        let rejected = self.visit_verified_rows(needed, |exponent, bytes| {
            verified.insert(
                exponent,
                RecoverySlice {
                    exponent,
                    data: RecoverySliceData::in_memory(bytes.to_vec().into()),
                },
            );
            Ok(())
        })?;
        if verified.len() < needed {
            return Err(Par2Error::InsufficientRecoveryData {
                needed: needed as u32,
                available: verified.len() as u32,
                deficit: (needed - verified.len()) as u32,
            });
        }
        set.recovery_slices = verified;
        verification.recovery_blocks_available = set.recovery_block_count();
        verification.refresh_repairability();
        Ok(rejected)
    }

    /// Authenticate the recovery rows a repair needs and name them on the set
    /// as [`RecoverySliceData::Provided`] payloads, read from the opened
    /// parity files in place.
    ///
    /// Verifies rows in exponent order until `verification.total_missing_blocks`
    /// rows are accepted, trying further copies of a row whose digest fails,
    /// and replaces the set's recovery rows and the verification's available
    /// count with the accepted ones. When too few rows verify, the
    /// verification reports the shortfall. Returns the accepted rows and the
    /// number of rejected copies. Plan with [`VerifiedRecovery::plan_repair`],
    /// which authenticates further rows only when the accepted ones give a
    /// singular matrix. Repair must read the rows through
    /// [`VerifiedRecovery::access`].
    ///
    /// Nothing is copied: the repair reads each accepted row again from the
    /// parity file it was verified in. A parity file rewritten in place
    /// between the two reads is not detected here; check each repaired file
    /// with [`Self::verify_repaired_file`] afterwards.
    pub fn select_repair_rows(
        &self,
        set: &mut Par2FileSet,
        verification: &mut VerificationResult,
    ) -> Result<(VerifiedRecovery<'_>, u32)> {
        self.verify_metadata(set)?;
        let needed = verification.total_missing_blocks as usize;
        let mut copies = BTreeMap::new();
        let rejected = self.visit_rows(None, needed, false, |exponent, copy, _| {
            copies.insert(exponent, copy);
            Ok(())
        })?;
        set.recovery_slices = copies
            .keys()
            .map(|&exponent| {
                let data = RecoverySliceData::provided(set.slice_size as usize);
                (exponent, RecoverySlice { exponent, data })
            })
            .collect();
        verification.recovery_blocks_available = set.recovery_block_count();
        verification.refresh_repairability();
        Ok((
            VerifiedRecovery {
                verifier: self,
                copies,
            },
            rejected,
        ))
    }

    /// Supply up to `limit` distinct authenticated recovery rows in exponent
    /// order. Tries redundant copies when a digest fails or a copy cannot be
    /// read, and returns the number of rejected copies. Use `usize::MAX` to
    /// inspect all available rows.
    ///
    /// Each row is handed to `accept` whole, so a row must fit the 128 MiB
    /// in-memory limit: a set whose slice size is larger is refused. Rows of
    /// more than 16 MiB are read and checked one at a time.
    pub fn visit_verified_rows(
        &self,
        limit: usize,
        mut accept: impl FnMut(u32, &[u8]) -> Result<()>,
    ) -> Result<u32> {
        if limit > 0 && self.core.metadata.slice_size > repair_bytes_limit() {
            return Err(unavailable(
                "a recovery row exceeds the 128 MiB in-memory limit",
            ));
        }
        self.visit_rows(None, limit, true, |exponent, _, bytes| {
            accept(exponent, bytes)
        })
    }

    /// The exponents of up to `limit` distinct authenticated recovery rows,
    /// in exponent order, as [`Self::visit_verified_rows`] accepts them, for
    /// a caller that does not use the row bytes. Returns the number of
    /// rejected copies.
    ///
    /// Any slice size is accepted: rows of more than 16 MiB are hashed in
    /// pieces and never held whole.
    pub fn visit_verified_row_exponents(
        &self,
        limit: usize,
        mut accept: impl FnMut(u32) -> Result<()>,
    ) -> Result<u32> {
        self.visit_rows(None, limit, false, |exponent, _, _| accept(exponent))
    }

    /// Visit rows in exponent order, starting after exponent `after` when
    /// one is given. With `keep` each accepted row's bytes are handed to
    /// `accept`; without it `accept` gets no bytes, and rows of more than
    /// [`WHOLE_ROW_BYTES`] are hashed in bounded pieces, never held whole.
    fn visit_rows(
        &self,
        after: Option<u32>,
        limit: usize,
        keep: bool,
        mut accept: impl FnMut(u32, usize, &[u8]) -> Result<()>,
    ) -> Result<u32> {
        use rayon::prelude::*;

        let size = self.core.metadata.slice_size as usize;
        if !keep && size > WHOLE_ROW_BYTES {
            return self.visit_rows_in_pieces(after, limit, accept);
        }
        let stride = size.saturating_add(HEADER + 4);
        // Keep two workers available for rows of up to 16 MiB; a larger
        // row, which only a caller that takes the bytes reads whole, is held
        // one at a time.
        let capacity = (8 * 1024 * 1024 / stride)
            .clamp(if size > WHOLE_ROW_BYTES { 1 } else { 2 }, 128)
            .min(self.rows.len())
            .min(limit);
        let mut buffer = vec![0; capacity * stride];
        let mut batch = Vec::with_capacity(capacity);
        let mut prefilled = Vec::with_capacity(capacity);
        let mut rows = match after {
            Some(after) => self
                .rows
                .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded)),
            None => self.rows.range(..),
        };
        let mut remaining = limit;
        let mut rejected = 0;
        while remaining > 0 {
            batch.clear();
            batch.extend(rows.by_ref().take(capacity.min(remaining)));
            if batch.is_empty() {
                break;
            }
            let window = &mut buffer[..batch.len() * stride];
            // A contiguous read includes the headers between payloads. Only
            // payload bytes at offsets recorded by the packet scanner are used.
            let adjacent = |a: &(&u32, &Vec<RowLocation>), b: &(&u32, &Vec<RowLocation>)| {
                let (a, b) = (&a.1[0], &b.1[0]);
                a.volume == b.volume && a.offset.checked_add(stride as u64) == Some(b.offset)
            };
            // A run whose read fails leaves its rows to be read one copy at a
            // time below, where an unreadable copy counts as rejected.
            prefilled.clear();
            let mut start = 0;
            for run in batch.chunk_by(adjacent) {
                let row = &run[0].1[0];
                let end = start + run.len() * stride;
                let read = crate::repairer::read_exact_file_at(
                    &self.volumes[row.volume],
                    &mut window[start..end - (HEADER + 4)],
                    row.offset,
                );
                prefilled.extend(std::iter::repeat_n(read.is_ok(), run.len()));
                start = end;
            }

            let verify = |(index, slot): (usize, &mut [u8])| -> (Option<usize>, u32) {
                let (&exponent, copies) = batch[index];
                let expected = self.core.index.rows[&exponent].1;
                let prefix = recovery_prefix(self.core.metadata.recovery_set_id, exponent);
                let bytes = &mut slot[..size];
                for (i, copy) in copies.iter().enumerate() {
                    if (i > 0 || !prefilled[index])
                        && crate::repairer::read_exact_file_at(
                            &self.volumes[copy.volume],
                            bytes,
                            copy.offset,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    let mut hash = blake3_scryer_media::Hasher::new();
                    if hash.update(&prefix).update(bytes).finalize() == expected {
                        return (Some(i), i as u32);
                    }
                }
                (None, copies.len() as u32)
            };
            let checked: Vec<_> =
                if batch.len() > 1 && reedsolomon_rs::threading::parallel_enabled() {
                    window
                        .par_chunks_mut(stride)
                        .enumerate()
                        .map(verify)
                        .collect()
                } else {
                    window.chunks_mut(stride).enumerate().map(verify).collect()
                };
            for (((&exponent, _), bytes), (valid, failures)) in batch
                .iter()
                .copied()
                .zip(window.chunks(stride))
                .zip(checked)
            {
                rejected += failures;
                if let Some(copy) = valid {
                    accept(exponent, copy, if keep { &bytes[..size] } else { &[] })?;
                    remaining -= 1;
                }
            }
        }
        Ok(rejected)
    }

    /// [`Self::visit_rows`] without the bytes, for rows larger than
    /// [`WHOLE_ROW_BYTES`]: each copy is read and hashed in pieces of one
    /// worker's share of the verification budget, rows side by side on the
    /// current pool, so no row is held whole.
    fn visit_rows_in_pieces(
        &self,
        after: Option<u32>,
        limit: usize,
        mut accept: impl FnMut(u32, usize, &[u8]) -> Result<()>,
    ) -> Result<u32> {
        use rayon::prelude::*;

        let size = self.core.metadata.slice_size;
        let piece = crate::verify::worker_piece_bytes().min(size as usize);
        let rows: Vec<_> = match after {
            Some(after) => self
                .rows
                .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                .collect(),
            None => self.rows.iter().collect(),
        };
        let width = if reedsolomon_rs::threading::parallel_enabled() {
            rayon::current_num_threads().max(1)
        } else {
            1
        };
        let verify = |&(&exponent, copies): &(&u32, &Vec<RowLocation>)| -> (Option<usize>, u32) {
            let expected = self.core.index.rows[&exponent].1;
            let prefix = recovery_prefix(self.core.metadata.recovery_set_id, exponent);
            let mut buffer = vec![0; piece];
            for (i, copy) in copies.iter().enumerate() {
                let mut hash = blake3_scryer_media::Hasher::new();
                hash.update(&prefix);
                let mut offset = 0;
                let read = loop {
                    if offset == size {
                        break true;
                    }
                    let take = (size - offset).min(piece as u64) as usize;
                    let bytes = &mut buffer[..take];
                    if crate::repairer::read_exact_file_at(
                        &self.volumes[copy.volume],
                        bytes,
                        copy.offset + offset,
                    )
                    .is_err()
                    {
                        break false;
                    }
                    hash.update(bytes);
                    offset += take as u64;
                };
                if read && hash.finalize() == expected {
                    return (Some(i), i as u32);
                }
            }
            (None, copies.len() as u32)
        };
        let mut remaining = limit;
        let mut rejected = 0;
        let mut rows = rows.as_slice();
        while remaining > 0 && !rows.is_empty() {
            let (batch, rest) = rows.split_at(width.min(remaining).min(rows.len()));
            rows = rest;
            let checked: Vec<_> = if batch.len() > 1 {
                batch.par_iter().map(verify).collect()
            } else {
                batch.iter().map(verify).collect()
            };
            for (&(&exponent, _), (valid, failures)) in batch.iter().zip(checked) {
                rejected += failures;
                if let Some(copy) = valid {
                    accept(exponent, copy, &[])?;
                    remaining -= 1;
                }
            }
        }
        Ok(rejected)
    }
}

/// Recovery rows [`Blake3Verifier::select_repair_rows`] authenticated for one
/// repair, read from the parity files the verifier holds open.
pub struct VerifiedRecovery<'a> {
    verifier: &'a Blake3Verifier,
    /// Exponent to the index of the copy that verified.
    copies: BTreeMap<u32, usize>,
}

impl<'a> VerifiedRecovery<'a> {
    /// Number of accepted rows.
    pub fn len(&self) -> usize {
        self.copies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.copies.is_empty()
    }

    /// Plan the repair from the accepted rows, as [`crate::plan_repair`]
    /// does, with `set` and `verification` as
    /// [`Blake3Verifier::select_repair_rows`] left them.
    ///
    /// Selection accepts exactly as many rows as there are missing slices.
    /// When those rows give a singular matrix, the planner has no other row
    /// to try; this authenticates the next row after the accepted ones,
    /// adds it to the set and to these rows, and plans again, until a
    /// selection inverts or no row is left. A selection that inverts the
    /// first time reads nothing more. Returns the plan and the number of
    /// further copies rejected.
    pub fn plan_repair(
        &mut self,
        set: &mut Par2FileSet,
        verification: &mut VerificationResult,
    ) -> Result<(crate::RepairPlan, u32)> {
        let mut rejected = 0;
        loop {
            let error = match crate::plan_repair(set, verification) {
                Err(error @ Par2Error::InsufficientRecoveryData { .. })
                    if matches!(
                        verification.repairable,
                        crate::Repairability::Repairable { .. }
                    ) =>
                {
                    error
                }
                other => return other.map(|plan| (plan, rejected)),
            };
            // Selection stops at the last row it accepts, so every row after
            // the highest accepted exponent is still unread.
            let after = self.copies.keys().next_back().copied();
            let mut added = None;
            rejected += self
                .verifier
                .visit_rows(after, 1, false, |exponent, copy, _| {
                    added = Some((exponent, copy));
                    Ok(())
                })?;
            let Some((exponent, copy)) = added else {
                return Err(error);
            };
            self.copies.insert(exponent, copy);
            let data = RecoverySliceData::provided(set.slice_size as usize);
            set.recovery_slices
                .insert(exponent, RecoverySlice { exponent, data });
            verification.recovery_blocks_available = set.recovery_block_count();
            verification.refresh_repairability();
        }
    }

    /// Fill `dst` with payload bytes of accepted row `exponent` from byte
    /// `offset` of the payload on.
    pub fn read_recovery_range_into(
        &self,
        exponent: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> std::io::Result<()> {
        let location = self
            .copies
            .get(&exponent)
            .map(|&copy| &self.verifier.rows[&exponent][copy])
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("recovery block {exponent} was not verified for this repair"),
                )
            })?;
        if offset
            .checked_add(dst.len() as u64)
            .is_none_or(|end| end > self.verifier.core.metadata.slice_size)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "recovery range exceeds the slice size",
            ));
        }
        crate::repairer::read_exact_file_at(
            &self.verifier.volumes[location.volume],
            dst,
            location.offset + offset,
        )
    }

    /// Wrap the repair's file access so it reads the accepted rows.
    pub fn access<'b, A: FileAccess + ?Sized>(
        &'b self,
        inner: &'b mut A,
    ) -> VerifiedRecoveryAccess<'b, 'a, A> {
        VerifiedRecoveryAccess { inner, rows: self }
    }
}

/// A [`FileAccess`] that serves source files from `inner` and recovery rows
/// from a [`VerifiedRecovery`].
pub struct VerifiedRecoveryAccess<'b, 'a, A: FileAccess + ?Sized> {
    inner: &'b mut A,
    rows: &'b VerifiedRecovery<'a>,
}

impl<A: FileAccess + ?Sized> FileAccess for VerifiedRecoveryAccess<'_, '_, A> {
    fn read_file_range(
        &self,
        file_id: &crate::FileId,
        offset: u64,
        len: u64,
    ) -> std::io::Result<Vec<u8>> {
        self.inner.read_file_range(file_id, offset, len)
    }

    fn read_file_range_into(
        &self,
        file_id: &crate::FileId,
        offset: u64,
        dst: &mut [u8],
    ) -> std::io::Result<usize> {
        self.inner.read_file_range_into(file_id, offset, dst)
    }

    fn open_sequential_reader(
        &self,
        file_id: &crate::FileId,
    ) -> std::io::Result<Option<Box<dyn std::io::Read>>> {
        self.inner.open_sequential_reader(file_id)
    }

    fn open_range_reader(
        &self,
        file_id: &crate::FileId,
    ) -> std::io::Result<Option<Box<dyn crate::verify::FileRangeReader>>> {
        self.inner.open_range_reader(file_id)
    }

    fn positioned_reads(&self, file_id: &crate::FileId) -> bool {
        self.inner.positioned_reads(file_id)
    }

    fn advise(&self, file_id: &crate::FileId, offset: u64, len: u64) -> std::io::Result<bool> {
        self.inner.advise(file_id, offset, len)
    }

    fn file_exists(&self, file_id: &crate::FileId) -> bool {
        self.inner.file_exists(file_id)
    }

    fn file_length(&self, file_id: &crate::FileId) -> Option<u64> {
        self.inner.file_length(file_id)
    }

    fn read_file(&self, file_id: &crate::FileId) -> std::io::Result<Vec<u8>> {
        self.inner.read_file(file_id)
    }

    fn write_file_range(
        &mut self,
        file_id: &crate::FileId,
        offset: u64,
        data: &[u8],
    ) -> std::io::Result<()> {
        self.inner.write_file_range(file_id, offset, data)
    }

    fn read_recovery_range_into(
        &self,
        exponent: u32,
        offset: u64,
        dst: &mut [u8],
    ) -> std::io::Result<()> {
        self.rows.read_recovery_range_into(exponent, offset, dst)
    }
}

fn recovery_prefix(set_id: RecoverySetId, exponent: u32) -> [u8; 36] {
    let mut prefix = [0; 36];
    prefix[..16].copy_from_slice(set_id.as_bytes());
    prefix[16..32].copy_from_slice(TYPE_RECOVERY);
    prefix[32..].copy_from_slice(&exponent.to_le_bytes());
    prefix
}

fn same_metadata(a: &Par2FileSet, b: &Par2FileSet) -> bool {
    a.recovery_set_id == b.recovery_set_id
        && a.slice_size == b.slice_size
        && a.recovery_file_ids == b.recovery_file_ids
        && a.non_recovery_file_ids == b.non_recovery_file_ids
        && a.files == b.files
        && a.slice_checksums == b.slice_checksums
}
