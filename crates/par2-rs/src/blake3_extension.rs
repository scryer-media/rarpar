//! Experimental embedded PAR2 digest extension using the zero-padded `b3sumIDXv01` packet type.

mod capture;
mod hashing;
#[cfg(test)]
mod tests;
mod verify;
pub(crate) use capture::Capture;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use crate::checksum::md5;
use crate::packet::header::TYPE_RECOVERY;
use crate::packet::{PacketHeader, PacketType, RecoverySliceData, parse_packet};
use crate::{
    MAX_RECOVERY_EXPONENT, Par2Error, Par2FileSet, RecoverySetId, RecoverySlice, Result,
    VerificationResult,
};

const PACKET_TYPE: [u8; 16] = *b"b3sumIDXv01\0\0\0\0\0";
const HEADER: usize = 64;
const MANIFEST_HEADER: usize = 44;
const ROW: usize = 52;
const MAX_SLICE: u64 = 16 * 1024 * 1024;
const MAX_PACKET: usize = 8 * 1024 * 1024;
const MAX_CRITICAL_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_PACKETS: usize = 1_000_000;
const MAX_VOLUMES: usize = 1024;
const MAX_REPAIR_BYTES: u64 = 128 * 1024 * 1024;

type Digest = [u8; 32];
type RowDigest = ([u8; 16], Digest);

/// Digest of the complete experimental extension packet.
///
/// Obtain this pin through a trusted channel. Matching a pin supplied by the
/// same untrusted party as the PAR2 set gives no additional authenticity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake3Pin(blake3::Hash);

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
        reason: format!("experimental BLAKE3: {}", reason.into()),
    }
}

fn supported_slice_size(size: u64) -> Result<()> {
    if !(1..=MAX_SLICE).contains(&size) {
        return Err(unavailable("slice size must be between 1 byte and 16 MiB"));
    }
    Ok(())
}

fn flat_name(name: &str) -> Result<()> {
    let mut parts = Path::new(name).components();
    if name.contains(['/', '\\', ':', '\0'])
        || !matches!(parts.next(), Some(Component::Normal(_)))
        || parts.next().is_some()
    {
        return Err(unavailable("source paths must be flat filenames"));
    }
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

struct Manifest {
    files: Vec<FileDigests>,
    metadata: Digest,
    slices: Vec<Digest>,
    rows: BTreeMap<u32, RowDigest>,
}

fn packet_size(slices: usize, rows: usize, files: usize) -> Result<usize> {
    let length = HEADER as u64
        + MANIFEST_HEADER as u64
        + files as u64 * 64
        + slices as u64 * 32
        + rows as u64 * ROW as u64;
    usize::try_from(length)
        .ok()
        .filter(|&length| length <= MAX_PACKET)
        .ok_or_else(|| unavailable("extension packet exceeds the 8 MiB limit"))
}

impl Manifest {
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
            .filter(|body| body.len() >= MANIFEST_HEADER)
            .ok_or_else(|| unavailable("incomplete extension packet"))?;
        let source_count = u32::from_le_bytes(body[32..36].try_into().unwrap()) as usize;
        let row_count = u32::from_le_bytes(body[36..40].try_into().unwrap()) as usize;
        let file_count = u32::from_le_bytes(body[40..44].try_into().unwrap()) as usize;
        if packet_size(source_count, row_count, file_count)? != packet.len()
            || file_count > verify::MAX_SOURCE_FILES
            || row_count > MAX_RECOVERY_EXPONENT as usize + 1
        {
            return Err(unavailable("extension counts do not match the packet"));
        }
        let slice_offset = MANIFEST_HEADER + file_count * 64;
        let files = body[MANIFEST_HEADER..slice_offset]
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
    metadata: Par2FileSet,
    manifest: Manifest,
    volumes: Vec<File>,
    rows: BTreeMap<u32, Vec<RowLocation>>,
}

impl Blake3Verifier {
    /// Inspect packet headers for the extension without hashing any payloads.
    /// This is only a discovery hint; opening the manifest validates it.
    pub fn manifest_present(paths: &[PathBuf], set_id: RecoverySetId) -> Result<bool> {
        let mut budget = MAX_PACKETS;
        for path in paths {
            let mut file = File::open(path)?;
            let length = file.metadata()?.len();
            let mut offset = 0;
            while length.saturating_sub(offset) >= HEADER as u64 {
                if budget == 0 {
                    return Ok(false);
                }
                budget -= 1;
                let mut raw = [0; HEADER];
                file.read_exact(&mut raw)?;
                let Ok(header) = PacketHeader::parse(&raw, offset) else {
                    break;
                };
                if header.packet_type == PacketType::Unknown(PACKET_TYPE)
                    && header.recovery_set_id == set_id
                {
                    return Ok(true);
                }
                let Some(next) = offset
                    .checked_add(header.length)
                    .filter(|&end| end <= length)
                else {
                    break;
                };
                offset = next;
                file.seek(SeekFrom::Start(next))?;
            }
        }
        Ok(false)
    }

    /// Canonical BLAKE3 digests of the full file and its first 16 KiB, respectively.
    pub fn file_hashes(&self, id: &crate::FileId) -> Option<([u8; 32], [u8; 32])> {
        let index = self
            .metadata
            .recovery_file_ids
            .iter()
            .position(|file| file == id)?;
        let hashes = self.manifest.files[index];
        Some((hashes.full, hashes.prefix))
    }

    /// Embedded slice digests for one protected file, in file order.
    pub fn file_digests(&self, id: &crate::FileId) -> Option<&[[u8; 32]]> {
        let mut offset = 0;
        for file_id in &self.metadata.recovery_file_ids {
            let count = self.metadata.files[file_id]
                .length
                .div_ceil(self.metadata.slice_size) as usize;
            if file_id == id {
                return Some(&self.manifest.slices[offset..offset + count]);
            }
            offset += count;
        }
        None
    }

    /// Open a pinned extension using the supplied parity files and source metadata.
    ///
    /// Missing, malformed, conflicting and unsupported extensions return an
    /// error so the caller can retry using legacy PAR2 checks.
    pub fn open(paths: &[PathBuf], set: &Par2FileSet, pin: Blake3Pin) -> Result<Self> {
        Self::open_with_pin(paths, set, Some(pin))
    }

    /// Open an embedded extension with the standard PAR2 integrity trust model.
    ///
    /// The embedded digests detect disagreement but grant no independent
    /// provenance. Source mismatches identify damaged slices; recovery copies
    /// with mismatching digests are excluded from reconstruction.
    pub fn open_unpinned(paths: &[PathBuf], set: &Par2FileSet) -> Result<Self> {
        Self::open_with_pin(paths, set, None)
    }

    fn open_with_pin(paths: &[PathBuf], set: &Par2FileSet, pin: Option<Blake3Pin>) -> Result<Self> {
        supported_slice_size(set.slice_size)?;
        if paths.len() > MAX_VOLUMES {
            return Err(unavailable("at most 1024 parity inputs may be opened"));
        }
        let mut remaining = MAX_PACKETS;
        let mut critical_bytes = 0usize;
        let mut critical_digests = BTreeSet::new();
        let mut critical = Vec::new();
        let mut extension = None;
        let mut rows: BTreeMap<u32, Vec<RowLocation>> = BTreeMap::new();
        let mut volumes = Vec::new();
        for (volume, path) in paths.iter().enumerate() {
            // Hold the same opened parity file for later recovery reads.
            let mut file = BufReader::new(verify::open_regular(path)?);
            let metadata = file.get_ref().metadata()?;
            if !metadata.is_file() {
                return Err(unavailable("parity inputs must be regular files"));
            }
            let mut offset = 0u64;
            while offset < metadata.len() {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| unavailable("packet scan exceeds one million packets"))?;
                let mut raw = [0; HEADER];
                file.read_exact(&mut raw)?;
                let header = PacketHeader::parse(&raw, offset)?;
                let next = offset
                    .checked_add(header.length)
                    .filter(|&next| next <= metadata.len())
                    .ok_or_else(|| unavailable("truncated packet or packet offset overflow"))?;
                if header.recovery_set_id != set.recovery_set_id {
                    return Err(unavailable("mixed recovery sets"));
                }
                match header.packet_type {
                    PacketType::Main
                    | PacketType::FileDescription
                    | PacketType::InputFileSliceChecksum
                    | PacketType::Unknown(PACKET_TYPE) => {
                        if header.length > MAX_PACKET as u64 {
                            return Err(unavailable("metadata packet exceeds the 8 MiB limit"));
                        }
                        let mut packet = vec![0; header.length as usize];
                        packet[..HEADER].copy_from_slice(&raw);
                        file.read_exact(&mut packet[HEADER..])?;
                        let digest = blake3::hash(&packet);
                        if header.packet_type == PacketType::Unknown(PACKET_TYPE) {
                            header.validate_hash(&packet, offset)?;
                            if pin.is_some_and(|pin| digest != pin.0) {
                                return Err(unavailable("extension differs from its trusted pin"));
                            }
                            if extension
                                .as_ref()
                                .is_some_and(|existing| existing != &packet)
                            {
                                return Err(unavailable("conflicting extension packets"));
                            }
                            extension = Some(packet);
                        } else if critical_digests.insert(*digest.as_bytes()) {
                            critical_bytes += packet.len();
                            if critical_bytes > MAX_CRITICAL_BYTES {
                                return Err(unavailable("retained critical packets exceed 32 MiB"));
                            }
                            critical.push(parse_packet(&packet, offset)?.0);
                        }
                    }
                    PacketType::RecoverySlice => {
                        if header.length != HEADER as u64 + 4 + set.slice_size {
                            return Err(unavailable(
                                "recovery packet length does not match slice size",
                            ));
                        }
                        let mut exponent = [0; 4];
                        file.read_exact(&mut exponent)?;
                        let exponent = u32::from_le_bytes(exponent);
                        if exponent > MAX_RECOVERY_EXPONENT {
                            return Err(unavailable("invalid recovery exponent"));
                        }
                        rows.entry(exponent).or_default().push(RowLocation {
                            volume,
                            offset: offset + HEADER as u64 + 4,
                            md5: header.packet_hash,
                        });
                        file.seek(SeekFrom::Start(next))?;
                    }
                    _ => {
                        file.seek(SeekFrom::Start(next))?;
                    }
                }
                offset = next;
            }
            volumes.push(file.into_inner());
        }
        let manifest = Manifest::decode(
            extension
                .as_deref()
                .ok_or_else(|| unavailable("extension packet absent"))?,
        )?;
        if manifest.metadata != metadata_digest(&critical_digests) {
            return Err(unavailable(
                "legacy critical packets differ from the pinned extension",
            ));
        }
        let metadata = Par2FileSet::from_packets(critical)?;
        if !same_metadata(&metadata, set) {
            return Err(unavailable(
                "loaded set does not match authenticated critical packets",
            ));
        }
        for (exponent, locations) in &rows {
            if manifest
                .rows
                .get(exponent)
                .is_none_or(|(md5, _)| locations.iter().any(|location| &location.md5 != md5))
            {
                return Err(unavailable(
                    "recovery header differs from the pinned extension",
                ));
            }
        }
        if manifest.files.len() != set.recovery_file_ids.len() {
            return Err(unavailable("file digest count differs from Main"));
        }
        verify::validate_sources(set, manifest.slices.len())?;
        Ok(Self {
            metadata,
            manifest,
            volumes,
            rows,
        })
    }

    fn verify_metadata(&self, set: &Par2FileSet) -> Result<()> {
        if !same_metadata(&self.metadata, set) {
            return Err(unavailable("source metadata changed"));
        }
        Ok(())
    }

    /// Replace the set's repair rows with an owned, BLAKE3-verified subset.
    ///
    /// Returns the number of rejected copies encountered. The set and
    /// verification result are changed only after all required rows have
    /// been checked. The in-memory recovery limit is 128 MiB.
    pub fn prepare_repair(
        &self,
        set: &mut Par2FileSet,
        verification: &mut VerificationResult,
    ) -> Result<u32> {
        self.verify_metadata(set)?;
        let needed = verification.total_missing_blocks as usize;
        if needed as u64 * set.slice_size > MAX_REPAIR_BYTES {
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

    /// Supply up to `limit` distinct authenticated recovery rows in exponent
    /// order. Tries redundant copies when a digest fails and returns the number
    /// of rejected copies. Use `usize::MAX` to inspect all available rows.
    pub fn visit_verified_rows(
        &self,
        limit: usize,
        mut accept: impl FnMut(u32, &[u8]) -> Result<()>,
    ) -> Result<u32> {
        use rayon::prelude::*;

        let size = self.metadata.slice_size as usize;
        let stride = size + HEADER + 4;
        // Keep two workers available even for the largest supported slices.
        let capacity = (8 * 1024 * 1024 / stride)
            .clamp(2, 128)
            .min(self.rows.len())
            .min(limit);
        let mut buffer = vec![0; capacity * stride];
        let mut batch = Vec::with_capacity(capacity);
        let mut rows = self.rows.iter();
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
            let mut start = 0;
            for run in batch.chunk_by(adjacent) {
                let row = &run[0].1[0];
                let end = start + run.len() * stride;
                crate::repairer::read_exact_file_at(
                    &self.volumes[row.volume],
                    &mut window[start..end - (HEADER + 4)],
                    row.offset,
                )?;
                start = end;
            }

            let verify = |(index, slot): (usize, &mut [u8])| -> Result<(bool, u32)> {
                let (&exponent, copies) = batch[index];
                let expected = self.manifest.rows[&exponent].1;
                let prefix = recovery_prefix(self.metadata.recovery_set_id, exponent);
                let bytes = &mut slot[..size];
                for (i, copy) in copies.iter().enumerate() {
                    if i > 0 {
                        crate::repairer::read_exact_file_at(
                            &self.volumes[copy.volume],
                            bytes,
                            copy.offset,
                        )?;
                    }
                    let mut hash = blake3::Hasher::new();
                    if hash.update(&prefix).update(bytes).finalize().as_bytes() == &expected {
                        return Ok((true, i as u32));
                    }
                }
                Ok((false, copies.len() as u32))
            };
            let checked: Vec<_> =
                if batch.len() > 1 && reedsolomon_rs::threading::parallel_enabled() {
                    window
                        .par_chunks_mut(stride)
                        .enumerate()
                        .map(verify)
                        .collect::<Result<_>>()?
                } else {
                    window
                        .chunks_mut(stride)
                        .enumerate()
                        .map(verify)
                        .collect::<Result<_>>()?
                };
            for (((&exponent, _), bytes), (valid, failures)) in batch
                .iter()
                .copied()
                .zip(window.chunks(stride))
                .zip(checked)
            {
                rejected += failures;
                if valid {
                    accept(exponent, &bytes[..size])?;
                    remaining -= 1;
                }
            }
        }
        Ok(rejected)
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
