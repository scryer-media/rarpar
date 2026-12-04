pub mod budget;
pub mod creator;
pub(crate) mod encode;
pub mod file_desc;
pub mod file_verify;
pub mod header;
pub mod main;
pub mod recovery;
pub mod unicode_filename;

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tracing::{debug, trace, warn};

use crate::checksum::Md5State;
use crate::error::{Par2Error, Result};
use crate::evidence::FileStatFingerprint;
use crate::types::{MAX_FILES_PER_SET, RecoverySetId};

pub use budget::{
    DEFAULT_MAX_EXAMINED_PACKETS, DEFAULT_MAX_RETAINED_METADATA_BYTES,
    DEFAULT_MAX_RETAINED_PACKETS, MAX_RECOVERY_EXPONENT, PacketScanBudget, PacketScanLimits,
    RECOVERY_EXPONENT_DOMAIN,
};

const MAX_MAIN_BODY_BYTES: usize = 12 + MAX_FILES_PER_SET * 16;
const MAX_FILE_DESC_BODY_BYTES: usize = 56 + 100_000;
const MAX_IFSC_BODY_BYTES: usize = 16 + 32_768 * 20;
const MAX_CREATOR_BODY_BYTES: usize = 100_000;

pub use creator::CreatorPacket;
pub use file_desc::FileDescriptionPacket;
pub use file_verify::IfscPacket;
pub use header::{HEADER_SIZE, MAGIC, PacketHeader, PacketType};
pub use main::MainPacket;
pub use recovery::{RecoverySliceData, RecoverySlicePacket};
pub use unicode_filename::UnicodeFilenamePacket;

/// A parsed PAR2 packet (any type).
#[derive(Debug, Clone)]
pub enum Packet {
    Main(MainPacket),
    FileDescription(FileDescriptionPacket),
    InputFileSliceChecksum(IfscPacket),
    RecoverySlice(RecoverySlicePacket),
    Creator(CreatorPacket),
    UnicodeFilename(UnicodeFilenamePacket),
    Unknown {
        packet_type: [u8; 16],
        body: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
pub struct ScannedPacket {
    pub packet: Packet,
    pub offset: u64,
    pub recovery_set_id: RecoverySetId,
}

/// Where a bounded scan delivers each accepted packet.
///
/// The scanners hand packets over one at a time instead of returning a vector,
/// so a caller that deduplicates — [`crate::par2_set::Par2FileSet`]'s builder,
/// or the repairer's inventory loader — can drop a packet the moment it decides
/// not to keep it. Nothing accumulates on the scanner's side, so the peak is
/// whatever the sink itself retains, and that is what the shared
/// [`PacketScanBudget`] meters.
///
/// Returning an error aborts the scan; the error reaches the caller unchanged.
pub trait PacketSink {
    fn accept(&mut self, packet: Packet, offset: u64, recovery_set_id: RecoverySetId)
    -> Result<()>;

    /// Told of each packet of an unknown type the on-disk scan met, and
    /// whether its MD5 held (`authenticated`). Its body is not kept. The
    /// default ignores it.
    fn note_unknown(
        &mut self,
        _packet_type: [u8; 16],
        _offset: u64,
        _recovery_set_id: RecoverySetId,
        _authenticated: bool,
    ) {
    }
}

impl<F> PacketSink for F
where
    F: FnMut(Packet, u64, RecoverySetId) -> Result<()>,
{
    fn accept(
        &mut self,
        packet: Packet,
        offset: u64,
        recovery_set_id: RecoverySetId,
    ) -> Result<()> {
        self(packet, offset, recovery_set_id)
    }
}

/// Sink that keeps every packet it is handed, charging each one to the budget.
///
/// This is the shape the vector-returning scanners are built from. It applies
/// no deduplication, so its retained-packet meter counts the raw stream.
struct CollectingSink<'a> {
    budget: &'a PacketScanBudget,
    packets: Vec<ScannedPacket>,
}

impl<'a> CollectingSink<'a> {
    fn new(budget: &'a PacketScanBudget) -> Self {
        Self {
            budget,
            packets: Vec::new(),
        }
    }
}

impl PacketSink for CollectingSink<'_> {
    fn accept(
        &mut self,
        packet: Packet,
        offset: u64,
        recovery_set_id: RecoverySetId,
    ) -> Result<()> {
        self.budget
            .charge_retained(budget::packet_retained_bytes(&packet))?;
        // `Vec` growth is amortised doubling, so charge the slot the packet is
        // about to occupy on top of the packet's own metadata.
        self.budget.charge_bytes(size_of::<ScannedPacket>())?;
        budget::reserve_fallible(&mut self.packets, 1)?;
        let admission = self.budget.scan_admission(&packet, &recovery_set_id);
        self.packets.push(ScannedPacket {
            packet,
            offset,
            recovery_set_id,
        });
        if let Some(admission) = admission {
            admission.record();
        }
        Ok(())
    }
}

/// Parse a single packet from a byte slice that starts at the packet header.
///
/// Returns the parsed packet and the number of bytes consumed.
/// `offset` is used for error reporting (position in the file/stream).
///
/// An unknown packet's body is copied only when `keep_unknown_body` asks: the
/// scanner drops unknown packets after their hash is checked, and their body
/// is bounded only by the input, so it gets an empty one instead of a copy.
fn parse_packet_internal(
    data: &[u8],
    offset: u64,
    recovery_path: Option<&Arc<Path>>,
    keep_unknown_body: bool,
) -> Result<(Packet, usize)> {
    let header = PacketHeader::parse(data, offset)?;
    // Checked against the data before narrowing, so a length that no slice
    // could hold is a packet that does not fit, never a resource error.
    if (data.len() as u64) < header.length {
        return Err(Par2Error::PacketTooShort {
            expected: header.length,
            actual: data.len() as u64,
        });
    }
    let total_len = header.length as usize;

    // Validate packet hash
    header.validate_hash(&data[..total_len], offset)?;

    let body = &data[HEADER_SIZE..total_len];

    let packet = match header.packet_type {
        PacketType::Main => {
            debug!("parsed Main packet at offset {offset}");
            Packet::Main(MainPacket::parse(body, header.recovery_set_id)?)
        }
        PacketType::FileDescription => {
            debug!("parsed FileDescription packet at offset {offset}");
            Packet::FileDescription(FileDescriptionPacket::parse(body)?)
        }
        PacketType::InputFileSliceChecksum => {
            debug!("parsed IFSC packet at offset {offset}");
            Packet::InputFileSliceChecksum(IfscPacket::parse(body)?)
        }
        PacketType::RecoverySlice => {
            debug!("parsed RecoverySlice packet at offset {offset}");
            if let Some(path) = recovery_path {
                if body.len() <= 4 {
                    return Err(Par2Error::InvalidRecoveryPacket {
                        reason: format!("body too short: {} bytes, need more than 4", body.len()),
                    });
                }
                let exponent = u32::from_le_bytes(body[0..4].try_into().unwrap());
                Packet::RecoverySlice(RecoverySlicePacket {
                    exponent,
                    data: RecoverySliceData::file_backed_shared(
                        Arc::clone(path),
                        offset + HEADER_SIZE as u64 + 4,
                        body.len() - 4,
                        None,
                    ),
                })
            } else {
                Packet::RecoverySlice(RecoverySlicePacket::parse(body)?)
            }
        }
        PacketType::Creator => {
            debug!("parsed Creator packet at offset {offset}");
            Packet::Creator(CreatorPacket::parse(body)?)
        }
        PacketType::UnicodeFilename => {
            debug!("parsed UnicodeFilename packet at offset {offset}");
            Packet::UnicodeFilename(UnicodeFilenamePacket::parse(body)?)
        }
        PacketType::Unknown(sig) => {
            debug!("parsed Unknown packet type at offset {offset}");
            Packet::Unknown {
                packet_type: sig,
                body: if keep_unknown_body || keeps_unknown_body(&sig, body.len()) {
                    body.to_vec()
                } else {
                    Vec::new()
                },
            }
        }
    };

    Ok((packet, total_len))
}

pub fn parse_packet(data: &[u8], offset: u64) -> Result<(Packet, usize)> {
    parse_packet_internal(data, offset, None, true)
}

fn parse_packet_body(header: &PacketHeader, body: Vec<u8>) -> Result<Packet> {
    Ok(match header.packet_type {
        PacketType::Main => Packet::Main(MainPacket::parse(&body, header.recovery_set_id)?),
        PacketType::FileDescription => {
            Packet::FileDescription(FileDescriptionPacket::parse(&body)?)
        }
        PacketType::InputFileSliceChecksum => {
            Packet::InputFileSliceChecksum(IfscPacket::parse(&body)?)
        }
        PacketType::RecoverySlice => Packet::RecoverySlice(RecoverySlicePacket::parse(&body)?),
        PacketType::Creator => Packet::Creator(CreatorPacket::parse(&body)?),
        PacketType::UnicodeFilename => {
            Packet::UnicodeFilename(UnicodeFilenamePacket::parse(&body)?)
        }
        PacketType::Unknown(sig) => Packet::Unknown {
            packet_type: sig,
            body,
        },
    })
}

/// Scan an in-memory byte stream for PAR2 packets under the default limits.
///
/// Scans through `data` looking for valid PAR2 packets. When a valid packet is
/// found it is parsed and collected; when invalid data is encountered the scan
/// steps forward byte by byte looking for the next magic sequence.
///
/// `base_offset` is the offset of `data[0]` in the original file (for error
/// reporting).
///
/// The result is complete or it is an error. A stream that would exceed
/// [`PacketScanLimits::default`] yields [`Par2Error::ResourceLimitExceeded`]
/// rather than a silently truncated vector — a caller cannot tell a truncated
/// inventory from a small one, and acting on a truncated inventory means
/// repairing from recovery data that was quietly dropped.
pub fn scan_packets(data: &[u8], base_offset: u64) -> Result<Vec<(Packet, u64)>> {
    scan_packets_with_limits(data, base_offset, PacketScanLimits::default())
}

/// [`scan_packets`] under caller-chosen limits.
pub fn scan_packets_with_limits(
    data: &[u8],
    base_offset: u64,
    limits: PacketScanLimits,
) -> Result<Vec<(Packet, u64)>> {
    let budget = PacketScanBudget::new(limits);
    let mut sink = CollectingSink::new(&budget);
    scan_packets_bounded(data, base_offset, &budget, &mut sink)?;
    Ok(sink
        .packets
        .into_iter()
        .map(|scanned| (scanned.packet, scanned.offset))
        .collect())
}

/// Stream the packets of an in-memory byte range into `sink` under `budget`.
///
/// Nothing accumulates here: each packet is parsed, charged to the budget's
/// examined meter, and handed straight to the sink.
pub fn scan_packets_bounded(
    data: &[u8],
    base_offset: u64,
    budget: &PacketScanBudget,
    sink: &mut dyn PacketSink,
) -> Result<()> {
    scan_packets_internal(data, base_offset, None, budget, sink)
}

fn scan_packets_internal(
    data: &[u8],
    base_offset: u64,
    recovery_path: Option<&Arc<Path>>,
    budget: &PacketScanBudget,
    sink: &mut dyn PacketSink,
) -> Result<()> {
    let mut pos = 0;
    let mut rejected = budget::RejectedHashMeter::new(data.len() as u64);

    while pos + HEADER_SIZE <= data.len() {
        budget.check_cancelled()?;
        // Try to parse a packet at the current position
        let offset = base_offset + pos as u64;

        match parse_packet_internal(&data[pos..], offset, recovery_path, false) {
            Ok((packet, consumed)) => {
                trace!("packet at offset {offset}, size {consumed}");
                budget.charge_examined()?;
                // Unknown packet bodies are never usable, and their length is
                // bounded only by the input, so drop them here exactly as the
                // streaming path does rather than handing a sink something it
                // would only throw away.
                match packet {
                    Packet::Unknown { packet_type, body } if body.is_empty() => {
                        debug!(
                            "ignoring unknown packet type {packet_type:02x?} at offset {offset}"
                        );
                    }
                    packet => {
                        let recovery_set_id = header_recovery_set_id(&data[pos..]);
                        sink.accept(packet, offset, recovery_set_id)?;
                    }
                }
                pos += consumed;
            }
            Err(Par2Error::ResourceLimitExceeded { reason }) => {
                return Err(Par2Error::ResourceLimitExceeded { reason });
            }
            Err(Par2Error::Cancelled) => return Err(Par2Error::Cancelled),
            Err(_) => {
                // A candidate that fit the data was hashed before it failed.
                if let Ok(header) = PacketHeader::parse(&data[pos..], offset)
                    && header.length <= (data.len() - pos) as u64
                {
                    rejected.charge(header.length)?;
                }
                // Scan forward to find the next magic sequence
                match find_next_magic(&data[pos + 1..]) {
                    Some(skip) => {
                        let skipped = skip + 1;
                        warn!("skipped {skipped} bytes at offset {offset} looking for next packet");
                        pos += skipped;
                    }
                    None => {
                        // No more magic sequences found
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

/// The recovery set ID of a packet whose header has already parsed cleanly.
fn header_recovery_set_id(packet: &[u8]) -> RecoverySetId {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&packet[32..48]);
    RecoverySetId::from_bytes(bytes)
}

fn find_next_magic_in_reader(
    reader: &mut BufReader<File>,
    offset: &mut u64,
    budget: &PacketScanBudget,
) -> Result<Option<u64>> {
    let mut matched = 0usize;

    loop {
        budget.check_cancelled()?;
        let mut found = None;
        let mut consumed = 0usize;

        {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                return Ok(None);
            }

            while consumed < buf.len() {
                let byte = buf[consumed];
                // PAR2's magic contains a second P. Retain that overlapping
                // prefix when a partial marker precedes the next real one.
                const PREFIX: [usize; MAGIC.len()] = [0, 0, 0, 0, 0, 1, 0, 0];
                while matched > 0 && byte != MAGIC[matched] {
                    matched = PREFIX[matched - 1];
                }
                if byte == MAGIC[matched] {
                    matched += 1;
                    if matched == MAGIC.len() {
                        found = Some(*offset + consumed as u64 + 1 - MAGIC.len() as u64);
                        consumed += 1;
                        break;
                    }
                }
                consumed += 1;
            }
        }

        reader.consume(consumed);
        *offset += consumed as u64;

        if let Some(found) = found {
            return Ok(Some(found));
        }
    }
}

fn validate_streamed_hash(
    header: &PacketHeader,
    header_bytes: &[u8; HEADER_SIZE],
    body: &[u8],
    offset: u64,
) -> Result<()> {
    let mut hasher = Md5State::new();
    hasher.update(&header_bytes[32..HEADER_SIZE]);
    hasher.update(body);
    let computed = hasher.finalize();
    if computed != header.packet_hash {
        return Err(Par2Error::PacketHashMismatch { offset });
    }
    Ok(())
}

fn validate_streamed_packet_from_reader(
    reader: &mut BufReader<File>,
    header: &PacketHeader,
    header_bytes: &[u8; HEADER_SIZE],
    body_len: usize,
    offset: u64,
    budget: &PacketScanBudget,
) -> Result<()> {
    let mut hasher = Md5State::new();
    hasher.update(&header_bytes[32..HEADER_SIZE]);

    hash_reader_body(reader, &mut hasher, body_len, budget)?;

    let computed = hasher.finalize();
    if computed != header.packet_hash {
        return Err(Par2Error::PacketHashMismatch { offset });
    }
    Ok(())
}

fn hash_reader_body(
    reader: &mut impl Read,
    hasher: &mut Md5State,
    mut remaining: usize,
    budget: &PacketScanBudget,
) -> Result<()> {
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        budget.check_cancelled()?;
        let take = remaining.min(buf.len());
        reader.read_exact(&mut buf[..take]).map_err(Par2Error::Io)?;
        hasher.update(&buf[..take]);
        remaining -= take;
    }
    Ok(())
}

fn read_exact_cancellable(
    reader: &mut BufReader<File>,
    destination: &mut [u8],
    budget: &PacketScanBudget,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < destination.len() {
        budget.check_cancelled()?;
        let take = (destination.len() - offset).min(64 * 1024);
        reader
            .read_exact(&mut destination[offset..offset + take])
            .map_err(Par2Error::Io)?;
        offset += take;
    }
    Ok(())
}

/// Whether a scan keeps the body of an unknown packet of this type: only the
/// BLAKE3 extension's, up to its size limit, which a loading set
/// authenticates (feature `blake3`).
fn keeps_unknown_body(packet_type: &[u8; 16], body_len: usize) -> bool {
    #[cfg(feature = "blake3")]
    {
        crate::blake3_extension::is_extension_type(packet_type)
            && body_len <= crate::blake3_extension::MAX_EXTENSION_BODY
    }
    #[cfg(not(feature = "blake3"))]
    {
        let _ = (packet_type, body_len);
        false
    }
}

fn max_buffered_non_recovery_body_len(packet_type: PacketType) -> Option<usize> {
    match packet_type {
        #[cfg(feature = "blake3")]
        PacketType::Unknown(sig) if keeps_unknown_body(&sig, 0) => {
            Some(crate::blake3_extension::MAX_EXTENSION_BODY)
        }
        PacketType::Main => Some(MAX_MAIN_BODY_BYTES),
        PacketType::FileDescription => Some(MAX_FILE_DESC_BODY_BYTES),
        PacketType::InputFileSliceChecksum => Some(MAX_IFSC_BODY_BYTES),
        PacketType::Creator => Some(MAX_CREATOR_BODY_BYTES),
        PacketType::UnicodeFilename => Some(unicode_filename::MAX_UNICODE_FILENAME_BODY_BYTES),
        PacketType::RecoverySlice | PacketType::Unknown(_) => None,
    }
}

/// [`parse_non_recovery_packet_from_reader`] for a packet whose bytes the
/// recovery lookahead window already holds.
fn parse_non_recovery_packet_from_bytes(
    header: &PacketHeader,
    header_bytes: &[u8; HEADER_SIZE],
    body: &[u8],
    offset: u64,
) -> Result<Option<Packet>> {
    validate_streamed_hash(header, header_bytes, body, offset)?;
    match max_buffered_non_recovery_body_len(header.packet_type) {
        Some(max_body_len) if body.len() <= max_body_len => {
            parse_packet_body(header, body.to_vec())
                .map(Some)
                .or(Ok(None))
        }
        _ => Ok(None),
    }
}

fn parse_non_recovery_packet_from_reader(
    reader: &mut BufReader<File>,
    header: &PacketHeader,
    header_bytes: &[u8; HEADER_SIZE],
    offset: u64,
    budget: &PacketScanBudget,
) -> Result<Option<Packet>> {
    let body_len =
        usize::try_from(header.body_length()).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: format!(
                "packet body length {} exceeds addressable memory",
                header.body_length()
            ),
        })?;
    let Some(max_body_len) = max_buffered_non_recovery_body_len(header.packet_type) else {
        validate_streamed_packet_from_reader(
            reader,
            header,
            header_bytes,
            body_len,
            offset,
            budget,
        )?;
        return Ok(None);
    };
    if body_len > max_body_len {
        validate_streamed_packet_from_reader(
            reader,
            header,
            header_bytes,
            body_len,
            offset,
            budget,
        )?;
        return Ok(None);
    }

    let mut body = vec![0u8; body_len];
    read_exact_cancellable(reader, &mut body, budget)?;
    validate_streamed_hash(header, header_bytes, &body, offset)?;
    parse_packet_body(header, body).map(Some).or(Ok(None))
}

fn parse_recovery_packet_from_reader(
    reader: &mut BufReader<File>,
    header: &PacketHeader,
    header_bytes: &[u8; HEADER_SIZE],
    offset: u64,
    path: &Arc<Path>,
    budget: &PacketScanBudget,
) -> Result<Packet> {
    let body_len =
        usize::try_from(header.body_length()).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: format!(
                "packet body length {} exceeds addressable memory",
                header.body_length()
            ),
        })?;
    if body_len <= 4 {
        return Err(Par2Error::InvalidRecoveryPacket {
            reason: format!("body too short: {body_len} bytes, need more than 4"),
        });
    }

    let mut exponent_bytes = [0u8; 4];
    read_exact_cancellable(reader, &mut exponent_bytes, budget)?;
    let exponent = u32::from_le_bytes(exponent_bytes);
    let payload_len = body_len - 4;
    let payload_offset = offset + HEADER_SIZE as u64 + 4;
    // A damaged length can overlap the next valid packet. Authenticate before
    // accepting that boundary so the scanner can resynchronize from offset + 1.
    let mut hasher = Md5State::new();
    hasher.update(&header_bytes[32..HEADER_SIZE]);
    hasher.update(&exponent_bytes);
    hash_reader_body(reader, &mut hasher, payload_len, budget)?;
    if hasher.finalize() != header.packet_hash {
        return Err(Par2Error::PacketHashMismatch { offset });
    }

    // Keep the hash for repair-time revalidation: the file may change after
    // this authenticated scan without changing its retained span. The
    // fingerprint lets that revalidation skip the read while it has not.
    // When the volume's fingerprint settled, the budget holds it and the
    // authentication is recorded only if the sink keeps this packet.
    Ok(authenticated_recovery(
        path,
        header,
        payload_offset,
        exponent,
    ))
}

fn authenticated_recovery(
    path: &Arc<Path>,
    header: &PacketHeader,
    payload_offset: u64,
    exponent: u32,
) -> Packet {
    let data = RecoverySliceData::file_backed_shared(
        Arc::clone(path),
        payload_offset,
        (header.body_length() - 4) as usize,
        Some(header.packet_hash),
    );
    Packet::RecoverySlice(RecoverySlicePacket { exponent, data })
}

/// Hash neighboring recovery packets together. Only the ordinary scanner
/// accepts boundaries, charges the budget and delivers packets to the sink.
/// A miss (including a bad hash) follows its usual streaming/resync path.
struct RecoveryHashWindow<'a> {
    /// Borrowed from the caller so one allocation serves every volume of a
    /// set scan rather than faulting in a fresh 8 MiB per volume.
    bytes: &'a mut Vec<u8>,
    verified: std::collections::VecDeque<(u64, [u8; HEADER_SIZE], u32)>,
    next_window: u64,
    /// File offset of `bytes[0]`, and the end of the run of whole packets
    /// parsed from it (equal to `start` when the window holds none).
    start: u64,
    parsed_end: u64,
}

impl<'a> RecoveryHashWindow<'a> {
    const WINDOW: usize = 8 * 1024 * 1024;

    fn new(bytes: &'a mut Vec<u8>) -> Self {
        bytes.clear();
        Self {
            bytes,
            verified: std::collections::VecDeque::new(),
            next_window: 0,
            start: 0,
            parsed_end: 0,
        }
    }

    /// The window for a recovery packet of `length` at `offset`, when one
    /// is opened there: whole packets of that length, up to 8 MiB.
    fn window_size(&self, offset: u64, file_len: u64, length: u64) -> Option<usize> {
        let available = file_len - offset;
        (offset >= self.next_window
            && (64 * 1024..=Self::WINDOW as u64 / 2).contains(&length)
            && available >= 2 * length)
            .then(|| available.min(Self::WINDOW as u64 / length * length) as usize)
    }

    fn lookup(
        &mut self,
        reader: &mut BufReader<File>,
        offset: u64,
        file_len: u64,
        header: &[u8; HEADER_SIZE],
        budget: &PacketScanBudget,
    ) -> Result<Option<u32>> {
        let length = u64::from_le_bytes(header[8..16].try_into().unwrap());
        if let Some(size) = self.window_size(offset, file_len, length) {
            self.bytes.resize(size, 0);
            self.bytes[..HEADER_SIZE].copy_from_slice(header);
            self.fill(reader, offset, HEADER_SIZE, budget)?;
        }
        while self.verified.front().is_some_and(|(at, _, _)| *at < offset) {
            self.verified.pop_front();
        }
        if self
            .verified
            .front()
            .is_some_and(|(at, bytes, _)| *at == offset && bytes == header)
        {
            let (_, _, exponent) = self.verified.pop_front().unwrap();
            reader.seek(SeekFrom::Start(offset + length))?;
            return Ok(Some(exponent));
        }
        Ok(None)
    }

    /// Open the next window at `offset`, where the current one ends partway
    /// into a recovery packet, starting from the bytes it already holds.
    /// Packets of mixed lengths rarely end exactly on the window's edge, and
    /// without this the scanner would read that partial packet again.
    fn carry(
        &mut self,
        reader: &mut BufReader<File>,
        offset: u64,
        file_len: u64,
        budget: &PacketScanBudget,
    ) -> Result<bool> {
        if offset != self.parsed_end || offset >= self.start + self.bytes.len() as u64 {
            return Ok(false);
        }
        let held = (offset - self.start) as usize;
        let carried = self.bytes.len() - held;
        let Some(Ok(header)) = self
            .bytes
            .get(held..held + HEADER_SIZE)
            .map(|bytes| PacketHeader::parse(bytes, offset))
        else {
            return Ok(false);
        };
        if header.packet_type != PacketType::RecoverySlice {
            return Ok(false);
        }
        let Some(size) = self
            .window_size(offset, file_len, header.length)
            .filter(|size| carried <= *size)
        else {
            return Ok(false);
        };
        self.bytes.copy_within(held.., 0);
        self.bytes.resize(size, 0);
        reader.seek(SeekFrom::Start(offset + carried as u64))?;
        self.fill(reader, offset, carried, budget)?;
        Ok(true)
    }

    /// Read the rest of a window whose first `held` bytes (at least the
    /// header) are already in place, then parse and hash its packets.
    fn fill(
        &mut self,
        reader: &mut BufReader<File>,
        offset: u64,
        held: usize,
        budget: &PacketScanBudget,
    ) -> Result<()> {
        use rayon::prelude::*;
        let size = self.bytes.len();
        {
            self.start = offset;
            self.parsed_end = offset;
            let read = read_exact_cancellable(reader, &mut self.bytes[held..], budget);
            reader.seek(SeekFrom::Start(offset + HEADER_SIZE as u64))?;
            self.next_window = offset + size as u64;
            self.verified.clear();
            // An optional read ahead can cross a short read or I/O error in a
            // later packet. Let the scanner encounter it at its actual position.
            if matches!(read, Err(Par2Error::Cancelled)) {
                return Err(Par2Error::Cancelled);
            }
            if read.is_ok() {
                let mut candidates = Vec::new();
                let mut pos = 0;
                for _ in 0..128 {
                    let data = &self.bytes[pos..];
                    let Ok(h) = PacketHeader::parse(data, offset + pos as u64) else {
                        break;
                    };
                    let Some(packet) = usize::try_from(h.length).ok().and_then(|n| data.get(..n))
                    else {
                        break;
                    };
                    if h.packet_type == PacketType::RecoverySlice && h.body_length() > 4 {
                        candidates.push((offset + pos as u64, packet));
                    }
                    pos += packet.len();
                }
                self.parsed_end = offset + pos as u64;
                // One multi-buffer pass per group of lanes: neighbouring
                // recovery packets are the same length, so a group costs
                // about one packet's worth of block steps.
                let hash_group = |group: &[(u64, &[u8])]| {
                    let bodies: Vec<&[u8]> =
                        group.iter().map(|(_, packet)| &packet[32..]).collect();
                    let digests = crate::md5_simd::md5_multi(&bodies, None);
                    group
                        .iter()
                        .zip(digests)
                        .filter(|((_, packet), digest)| digest[..] == packet[16..32])
                        .map(|((at, packet), _)| {
                            (
                                *at,
                                <[u8; HEADER_SIZE]>::try_from(&packet[..HEADER_SIZE]).unwrap(),
                                u32::from_le_bytes(packet[64..68].try_into().unwrap()),
                            )
                        })
                        .collect::<Vec<_>>()
                };
                let lanes = crate::md5_simd::max_lanes().max(2);
                self.verified = if reedsolomon_rs::threading::parallel_enabled()
                    && rayon::current_num_threads() > 1
                    && candidates.len() > lanes
                {
                    candidates
                        .par_chunks(lanes)
                        .flat_map_iter(hash_group)
                        .collect::<Vec<_>>()
                        .into()
                } else {
                    candidates.chunks(lanes).flat_map(hash_group).collect()
                };
                // At most half a window overlaps the next speculative read,
                // even if a corrupt header leads the lookahead off course.
                self.next_window = offset + pos.max(size.div_ceil(2)) as u64;
            }
        }
        Ok(())
    }

    /// The window's verified recovery packet starting at `offset`, if any:
    /// its header bytes and exponent. The scanner takes it without reading
    /// the packet's header from the file again, so a run of verified packets
    /// costs no reads beyond the window's own.
    fn take_verified_at(&mut self, offset: u64) -> Option<([u8; HEADER_SIZE], u32)> {
        while self.verified.front().is_some_and(|(at, _, _)| *at < offset) {
            self.verified.pop_front();
        }
        if self
            .verified
            .front()
            .is_some_and(|(at, _, _)| *at == offset)
        {
            let (_, header, exponent) = self.verified.pop_front()?;
            return Some((header, exponent));
        }
        None
    }

    /// The whole packet starting at `offset` when the window parsed it, so
    /// the scanner can take a non-recovery packet between recovery packets
    /// without refilling its buffer over bytes the window already read.
    fn packet_at(&self, offset: u64) -> Option<&[u8]> {
        if offset < self.start || offset >= self.parsed_end {
            return None;
        }
        let data =
            &self.bytes[(offset - self.start) as usize..(self.parsed_end - self.start) as usize];
        let header = PacketHeader::parse(data, offset).ok()?;
        data.get(..usize::try_from(header.length).ok()?)
    }
}

/// How long a volume's mtime must have stood still before a scan may vouch
/// for its recovery payloads by fingerprint. Two seconds is the coarsest
/// mtime granularity in common use (FAT); below it, a write landing in the
/// same tick as the scan would leave the fingerprint unchanged.
const SCAN_FINGERPRINT_SETTLE: Duration = Duration::from_secs(2);

/// The fingerprint a scan may record next to the recovery payloads it
/// authenticates, or `None` when it may not record one.
///
/// `before_open` is the path's fingerprint taken before the scan opened it and
/// `opened` the open handle's metadata. They must agree — a path replaced
/// between the two is not vouched for — and the mtime must exist and be at
/// least [`SCAN_FINGERPRINT_SETTLE`] older than `scan_started`. That last rule
/// is what makes an unchanged fingerprint mean unchanged bytes: any write at
/// or after `scan_started` stamps an mtime at least one granule newer than
/// the recorded one, so a later stat sees it and validation reads the bytes
/// again. A volume still being written, or written moments ago, is therefore
/// re-hashed at repair time exactly as before.
fn settled_scan_fingerprint(
    before_open: Option<FileStatFingerprint>,
    opened: &std::fs::Metadata,
    scan_started: SystemTime,
) -> Option<FileStatFingerprint> {
    let fingerprint = before_open?;
    if fingerprint != FileStatFingerprint::from_metadata(opened) {
        return None;
    }
    let age = scan_started.duration_since(fingerprint.modified()?).ok()?;
    (age >= SCAN_FINGERPRINT_SETTLE).then_some(fingerprint)
}

/// Collect every packet of an on-disk PAR2 file under the default limits.
///
/// Prefer [`scan_packets_from_path_bounded`] when the packets are going to be
/// deduplicated anyway: this variant retains the raw stream, duplicates
/// included, and so meters the physical packet count rather than the logical
/// inventory.
pub fn scan_packets_from_path_with_set_ids(path: &Path) -> Result<Vec<ScannedPacket>> {
    scan_packets_from_path_with_set_ids_limited(path, PacketScanLimits::default())
}

/// [`scan_packets_from_path_with_set_ids`] under caller-chosen limits.
pub fn scan_packets_from_path_with_set_ids_limited(
    path: &Path,
    limits: PacketScanLimits,
) -> Result<Vec<ScannedPacket>> {
    let budget = PacketScanBudget::new(limits);
    collect_packets_from_path(path, &budget, true)
}

/// Read authenticated metadata packets for discovery without reading recovery payloads.
pub fn scan_metadata_from_path(path: &Path) -> Result<Vec<ScannedPacket>> {
    collect_packets_from_path(
        path,
        &PacketScanBudget::new(PacketScanLimits::default()),
        false,
    )
}

fn collect_packets_from_path(
    path: &Path,
    budget: &PacketScanBudget,
    authenticate_recovery: bool,
) -> Result<Vec<ScannedPacket>> {
    let mut sink = CollectingSink::new(budget);
    scan_path_packets(
        path,
        budget,
        &mut sink,
        authenticate_recovery,
        &mut Vec::new(),
    )?;
    Ok(sink.packets)
}

/// Stream the packets of an on-disk PAR2 file into `sink` under `budget`.
///
/// Recovery payloads are authenticated in a bounded lookahead window (up to
/// 8 MiB per active volume scan) or with a smaller serial streaming buffer.
/// They are recorded as file-backed spans into `path` and share a single
/// interned `Arc<Path>` so a file holding tens of
/// thousands of recovery packets costs one path allocation rather than one per
/// packet. Oversized known packets and unknown packets are hash-validated and
/// discarded without being buffered.
pub fn scan_packets_from_path_bounded(
    path: &Path,
    budget: &PacketScanBudget,
    sink: &mut dyn PacketSink,
) -> Result<()> {
    scan_path_packets(path, budget, sink, true, &mut Vec::new())
}

pub(crate) fn scan_path_packets(
    path: &Path,
    budget: &PacketScanBudget,
    sink: &mut dyn PacketSink,
    authenticate_recovery: bool,
    window: &mut Vec<u8>,
) -> Result<()> {
    // Fingerprinted before the open (see `settled_scan_fingerprint`), so the
    // fingerprint can only describe the bytes this scan reads or a state from
    // before them.
    let scan_started = SystemTime::now();
    let fingerprint_before_open = FileStatFingerprint::capture_path(path);
    let file = File::open(path).map_err(Par2Error::Io)?;
    let metadata = file.metadata().map_err(Par2Error::Io)?;
    let file_len = metadata.len();
    let authenticated_at =
        settled_scan_fingerprint(fingerprint_before_open, &metadata, scan_started);
    crate::file_cache::advise_sequential(&file, path, file_len);
    let mut reader = BufReader::with_capacity(
        if authenticate_recovery {
            256 * 1024
        } else {
            8192
        },
        file,
    );
    let shared_path: Arc<Path> = Arc::from(path);
    if let Some(fingerprint) = authenticated_at {
        budget.note_scan_fingerprint(&shared_path, fingerprint);
    }
    let mut recovery_hashes = RecoveryHashWindow::new(window);
    let mut interned_path_charged = false;
    let mut offset = 0u64;
    let mut rejected = budget::RejectedHashMeter::new(file_len);
    // Whether `reader` stands behind `offset` after packets were taken from
    // the lookahead window without reading them again.
    let mut reader_behind = false;

    loop {
        if let Some((header_bytes, exponent)) = recovery_hashes.take_verified_at(offset) {
            budget.check_cancelled()?;
            // The window parsed and hashed these exact bytes.
            let header = PacketHeader::parse(&header_bytes, offset)?;
            budget.charge_examined()?;
            let packet = authenticated_recovery(
                &shared_path,
                &header,
                offset + HEADER_SIZE as u64 + 4,
                exponent,
            );
            sink.accept(packet, offset, header.recovery_set_id)?;
            offset += header.length;
            reader_behind = true;
            continue;
        }
        // A packet between recovery packets in the window. Only a packet
        // that validates is taken here; anything else goes through the
        // ordinary path below, which reports or resyncs as usual.
        if let Some(bytes) = recovery_hashes.packet_at(offset) {
            let header_bytes = <[u8; HEADER_SIZE]>::try_from(&bytes[..HEADER_SIZE]).unwrap();
            let header = PacketHeader::parse(&header_bytes, offset)?;
            if header.packet_type != PacketType::RecoverySlice
                && let Ok(packet) = parse_non_recovery_packet_from_bytes(
                    &header,
                    &header_bytes,
                    &bytes[HEADER_SIZE..],
                    offset,
                )
            {
                budget.check_cancelled()?;
                budget.charge_examined()?;
                if let Some(packet) = packet {
                    sink.accept(packet, offset, header.recovery_set_id)?;
                } else if let PacketType::Unknown(packet_type) = header.packet_type {
                    sink.note_unknown(packet_type, offset, header.recovery_set_id, true);
                }
                offset += header.length;
                reader_behind = true;
                continue;
            }
        }
        if reader_behind && recovery_hashes.carry(&mut reader, offset, file_len, budget)? {
            continue;
        }
        if reader_behind {
            reader.seek(SeekFrom::Start(offset))?;
            reader_behind = false;
        }
        let Some(packet_offset) = find_next_magic_in_reader(&mut reader, &mut offset, budget)?
        else {
            break;
        };
        budget.check_cancelled()?;
        let mut header_bytes = [0u8; HEADER_SIZE];
        header_bytes[..MAGIC.len()].copy_from_slice(MAGIC);

        match read_exact_cancellable(&mut reader, &mut header_bytes[MAGIC.len()..], budget) {
            Ok(()) => {}
            Err(Par2Error::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error),
        }

        let header = match PacketHeader::parse(&header_bytes, packet_offset) {
            Ok(header) => header,
            Err(_) => {
                reader
                    .seek(SeekFrom::Start(packet_offset + 1))
                    .map_err(Par2Error::Io)?;
                offset = packet_offset + 1;
                continue;
            }
        };
        if packet_offset
            .checked_add(header.length)
            .is_none_or(|packet_end| packet_end > file_len)
        {
            reader
                .seek(SeekFrom::Start(packet_offset + 1))
                .map_err(Par2Error::Io)?;
            offset = packet_offset + 1;
            continue;
        }

        if !authenticate_recovery && header.packet_type == PacketType::RecoverySlice {
            budget.charge_examined()?;
            offset = packet_offset + header.length;
            reader.seek(SeekFrom::Start(offset))?;
            continue;
        }
        if matches!(header.packet_type, PacketType::RecoverySlice) && !interned_path_charged {
            budget.charge_bytes(budget::interned_path_bytes(path))?;
            interned_path_charged = true;
        }

        let packet = match header.packet_type {
            PacketType::RecoverySlice => {
                if let Some(exponent) = recovery_hashes.lookup(
                    &mut reader,
                    packet_offset,
                    file_len,
                    &header_bytes,
                    budget,
                )? {
                    Ok(Some(authenticated_recovery(
                        &shared_path,
                        &header,
                        packet_offset + HEADER_SIZE as u64 + 4,
                        exponent,
                    )))
                } else {
                    parse_recovery_packet_from_reader(
                        &mut reader,
                        &header,
                        &header_bytes,
                        packet_offset,
                        &shared_path,
                        budget,
                    )
                    .map(Some)
                }
            }
            _ => parse_non_recovery_packet_from_reader(
                &mut reader,
                &header,
                &header_bytes,
                packet_offset,
                budget,
            ),
        };

        match packet {
            Ok(packet) => {
                // Charged even when the packet is discarded here: an unknown or
                // oversized packet still cost a full hash pass, and a stream of
                // nothing but those must stay bounded.
                budget.charge_examined()?;
                if let Some(packet) = packet {
                    sink.accept(packet, packet_offset, header.recovery_set_id)?;
                } else if let PacketType::Unknown(packet_type) = header.packet_type {
                    sink.note_unknown(packet_type, packet_offset, header.recovery_set_id, true);
                }
                offset = packet_offset + header.length;
            }
            Err(Par2Error::Cancelled) => return Err(Par2Error::Cancelled),
            Err(error @ Par2Error::ResourceLimitExceeded { .. }) => return Err(error),
            Err(_) => {
                if let PacketType::Unknown(packet_type) = header.packet_type {
                    sink.note_unknown(packet_type, packet_offset, header.recovery_set_id, false);
                }
                rejected.charge(header.length)?;
                reader
                    .seek(SeekFrom::Start(packet_offset + 1))
                    .map_err(Par2Error::Io)?;
                offset = packet_offset + 1;
            }
        }
    }

    // The volume stays in the page cache: this scan is discovery, and a
    // repair reads the recovery payloads it recorded straight afterwards.
    Ok(())
}

pub fn scan_packets_from_path(path: &Path) -> Result<Vec<(Packet, u64)>> {
    scan_packets_from_path_with_set_ids(path).map(|packets| {
        packets
            .into_iter()
            .map(|packet| (packet.packet, packet.offset))
            .collect()
    })
}

/// Find the byte offset of the next PAR2 magic sequence in `data`.
fn find_next_magic(data: &[u8]) -> Option<usize> {
    if data.len() < MAGIC.len() {
        return None;
    }
    for i in 0..=data.len() - MAGIC.len() {
        if &data[i..i + MAGIC.len()] == MAGIC {
            return Some(i);
        }
    }
    None
}

/// Extract the recovery set ID from the first Main packet found in the data.
pub fn find_recovery_set_id(packets: &[(Packet, u64)]) -> Option<RecoverySetId> {
    for (packet, _) in packets {
        if let Packet::Main(main) = packet {
            return Some(main.recovery_set_id);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CancellationToken;
    use md5::{Digest, Md5};
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn recovery_hash_observes_cancellation_between_bounded_reads() {
        struct CancelAfterRead {
            token: CancellationToken,
            reads: usize,
        }
        impl Read for CancelAfterRead {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                assert!(bytes.len() <= 64 * 1024);
                bytes.fill(0x5a);
                self.reads += 1;
                self.token.cancel();
                Ok(bytes.len())
            }
        }
        let token = CancellationToken::new();
        let budget =
            PacketScanBudget::with_cancellation(PacketScanLimits::default(), Some(token.clone()));
        let mut reader = CancelAfterRead { token, reads: 0 };
        assert!(matches!(
            hash_reader_body(&mut reader, &mut Md5State::new(), 128 * 1024, &budget),
            Err(Par2Error::Cancelled)
        ));
        assert_eq!(reader.reads, 1);
    }

    #[test]
    fn batched_recovery_scan_keeps_valid_packets_on_both_sides_of_damage() {
        let rsid = [0x5a; 16];
        let size = 128 * 1024;
        let mut stream = make_main_packet_bytes(size as u64, rsid);
        for exponent in 0..70 {
            let mut bytes = make_recovery_packet(exponent, &vec![exponent as u8; size], rsid);
            if matches!(exponent, 3 | 65) {
                *bytes.last_mut().unwrap() ^= 1;
            }
            stream.extend_from_slice(&bytes);
        }
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), stream).unwrap();
        let expected: Vec<_> = (0..70).filter(|n| !matches!(n, 3 | 65)).collect();
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let exponents: Vec<_> = pool
                .install(|| scan_packets_from_path(file.path()).unwrap())
                .into_iter()
                .filter_map(|(packet, _)| match packet {
                    Packet::RecoverySlice(slice) => Some(slice.exponent),
                    _ => None,
                })
                .collect();
            assert_eq!(exponents, expected);
        }
    }

    /// Packets between recovery packets in the lookahead window are taken
    /// from it; the scan must still match the in-memory scanner exactly,
    /// damaged packets and unknown types included.
    #[test]
    fn packets_between_windowed_recovery_packets_match_the_memory_scan() {
        // 600 KiB packets leave each 8 MiB window ending partway into a
        // recovery packet, which the next window carries over; packet 12 is
        // the first one cut and is damaged.
        for size in [96 * 1024, 600 * 1024] {
            scan_matches_memory_with_packets_between(size);
        }
    }

    fn scan_matches_memory_with_packets_between(size: usize) {
        let rsid = [0x3c; 16];
        let mut stream = make_main_packet_bytes(size as u64, rsid);
        for exponent in 0..40u32 {
            let mut recovery = make_recovery_packet(exponent, &vec![exponent as u8; size], rsid);
            if matches!(exponent, 12 | 17 | 25) {
                recovery[HEADER_SIZE + 9] ^= 1;
            }
            stream.extend_from_slice(&recovery);
            let mut between = match exponent % 3 {
                0 => make_full_packet(b"PAR 2.0\0Unknown\0", &[exponent as u8; 16], rsid),
                _ => make_main_packet_bytes(size as u64, rsid),
            };
            if matches!(exponent, 10 | 21) {
                *between.last_mut().unwrap() ^= 1;
            }
            stream.extend_from_slice(&between);
        }
        let summary = |packets: Vec<(Packet, u64)>| -> Vec<String> {
            packets
                .into_iter()
                .map(|(packet, offset)| match packet {
                    Packet::RecoverySlice(slice) => format!("{offset} R{}", slice.exponent),
                    other => format!("{offset} {other:?}"),
                })
                .collect()
        };
        let expected = summary(scan_packets(&stream, 0).unwrap());
        assert!(expected.len() > 60);
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &stream).unwrap();
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let got = pool.install(|| scan_packets_from_path(file.path()).unwrap());
            assert_eq!(summary(got), expected, "size={size} threads={threads}");
        }
    }

    #[test]
    fn every_recovery_bit_flip_and_truncation_resynchronizes_before_the_next_packet() {
        let rsid = [0x8b; 16];
        let valid = make_recovery_packet(7, &[0xc3; 64], rsid);
        let file = NamedTempFile::new().unwrap();
        for mutation in 0..valid.len() * 9 {
            let mut bad = valid.clone();
            if mutation < valid.len() * 8 {
                bad[mutation / 8] ^= 1 << (mutation % 8);
            } else {
                bad.truncate(mutation - valid.len() * 8);
            }
            for bad_first in [false, true] {
                let mut stream = make_main_packet_bytes(64, rsid);
                for packet in if bad_first {
                    [&bad, &valid]
                } else {
                    [&valid, &bad]
                } {
                    stream.extend_from_slice(packet);
                }
                std::fs::write(file.path(), stream).unwrap();
                let packets = scan_packets_from_path(file.path()).unwrap();
                let recovery = packets
                    .iter()
                    .filter_map(|(packet, _)| match packet {
                        Packet::RecoverySlice(slice) => Some(slice),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    recovery.len(),
                    1,
                    "mutation={mutation} bad_first={bad_first}"
                );
                assert_eq!(recovery[0].exponent, 7);
                assert!(recovery[0].data.as_bytes().is_none());
                assert_eq!(recovery[0].data.to_vec().unwrap(), vec![0xc3; 64]);
            }
        }
    }

    /// Helper to build a complete valid packet (header + body).
    fn make_full_packet(packet_type: &[u8; 16], body: &[u8], recovery_set_id: [u8; 16]) -> Vec<u8> {
        let length = (HEADER_SIZE + body.len()) as u64;

        // Build bytes 32..length for hashing
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&recovery_set_id);
        hash_input.extend_from_slice(packet_type);
        hash_input.extend_from_slice(body);

        let packet_hash: [u8; 16] = Md5::digest(&hash_input).into();

        let mut data = Vec::new();
        data.extend_from_slice(MAGIC);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&packet_hash);
        data.extend_from_slice(&recovery_set_id);
        data.extend_from_slice(packet_type);
        data.extend_from_slice(body);
        data
    }

    fn make_creator_packet(creator: &str, rsid: [u8; 16]) -> Vec<u8> {
        // Pad creator to multiple of 4 for body alignment
        let mut body = creator.as_bytes().to_vec();
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        make_full_packet(header::TYPE_CREATOR, &body, rsid)
    }

    fn make_main_packet_bytes(slice_size: u64, rsid: [u8; 16]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&slice_size.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // 0 recovery file IDs
        make_full_packet(header::TYPE_MAIN, &body, rsid)
    }

    #[test]
    fn parse_creator_packet() {
        let rsid = [0x42; 16];
        let data = make_creator_packet("TestCreator", rsid);
        let (packet, consumed) = parse_packet(&data, 0).unwrap();
        assert_eq!(consumed, data.len());
        match packet {
            Packet::Creator(c) => assert_eq!(c.creator_id, "TestCreator"),
            other => panic!("expected Creator, got {other:?}"),
        }
    }

    #[test]
    fn scan_multiple_packets() {
        let rsid = [0x11; 16];
        let mut stream = Vec::new();
        stream.extend_from_slice(&make_creator_packet("App1", rsid));
        stream.extend_from_slice(&make_main_packet_bytes(4096, rsid));
        stream.extend_from_slice(&make_creator_packet("App2", rsid));

        let packets = scan_packets(&stream, 0).unwrap();
        assert_eq!(packets.len(), 3);
        assert!(matches!(&packets[0].0, Packet::Creator(_)));
        assert!(matches!(&packets[1].0, Packet::Main(_)));
        assert!(matches!(&packets[2].0, Packet::Creator(_)));
    }

    #[test]
    fn scan_skips_garbage() {
        let rsid = [0x22; 16];
        let mut stream = Vec::new();
        // Some garbage bytes before the first packet
        stream.extend_from_slice(&[0xFF; 37]);
        stream.extend_from_slice(&make_creator_packet("Found", rsid));

        let packets = scan_packets(&stream, 0).unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].1, 37); // offset should be 37
        match &packets[0].0 {
            Packet::Creator(c) => assert_eq!(c.creator_id, "Found"),
            other => panic!("expected Creator, got {other:?}"),
        }
    }

    #[test]
    fn scan_handles_garbage_between_packets() {
        let rsid = [0x33; 16];
        let mut stream = Vec::new();
        stream.extend_from_slice(&make_creator_packet("First", rsid));
        // Garbage between packets
        stream.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        stream.extend_from_slice(&make_creator_packet("Second", rsid));

        let packets = scan_packets(&stream, 100).unwrap();
        assert_eq!(packets.len(), 2);
    }

    #[test]
    fn scan_empty_data() {
        let packets = scan_packets(&[], 0).unwrap();
        assert!(packets.is_empty());
    }

    #[test]
    fn scan_short_data() {
        let packets = scan_packets(&[0u8; 10], 0).unwrap();
        assert!(packets.is_empty());
    }

    #[test]
    fn find_next_magic_works() {
        let mut data = vec![0u8; 20];
        data.extend_from_slice(MAGIC);
        data.extend_from_slice(&[0u8; 10]);
        assert_eq!(find_next_magic(&data), Some(20));
    }

    #[test]
    fn find_next_magic_at_start() {
        let mut data = Vec::new();
        data.extend_from_slice(MAGIC);
        assert_eq!(find_next_magic(&data), Some(0));
    }

    #[test]
    fn find_next_magic_not_found() {
        let data = [0u8; 100];
        assert_eq!(find_next_magic(&data), None);
    }

    #[test]
    fn parse_packet_hash_mismatch() {
        let rsid = [0; 16];
        let mut data = make_creator_packet("test", rsid);
        // Corrupt a body byte
        let last = data.len() - 1;
        data[last] ^= 0x01;
        let err = parse_packet(&data, 5).unwrap_err();
        assert!(matches!(err, Par2Error::PacketHashMismatch { offset: 5 }));
    }

    #[test]
    fn parse_unknown_packet_type() {
        let custom_type = b"PAR 2.0\x00TestType";
        let body = [0u8; 16]; // 16 bytes body
        let rsid = [0; 16];
        let data = make_full_packet(custom_type, &body, rsid);

        let (packet, _) = parse_packet(&data, 0).unwrap();
        match packet {
            Packet::Unknown {
                packet_type,
                body: b,
            } => {
                assert_eq!(packet_type, *custom_type);
                assert_eq!(b.len(), 16);
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn parse_unicode_filename_packet() {
        let mut body = [0x42u8; 16].to_vec();
        for unit in "\u{c9}t\u{e9}.mkv".encode_utf16() {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        // Seven code units: one NUL unit pads the packet to four bytes.
        body.extend_from_slice(&[0, 0]);
        let data = make_full_packet(header::TYPE_UNICODE_FILENAME, &body, [0; 16]);

        let (packet, _) = parse_packet(&data, 0).unwrap();
        match packet {
            Packet::UnicodeFilename(name) => {
                assert_eq!(*name.file_id.as_bytes(), [0x42; 16]);
                assert_eq!(name.name, "\u{c9}t\u{e9}.mkv");
            }
            other => panic!("expected UnicodeFilename, got {other:?}"),
        }
    }

    #[test]
    fn path_scanner_streams_and_ignores_large_unknown_packets() {
        let custom_type = b"PAR 2.0\x00TestType";
        let rsid = [0x55; 16];
        let unknown_body = vec![0xA5; 1024 * 1024 + 4];
        let mut stream = make_full_packet(custom_type, &unknown_body, rsid);
        stream.extend_from_slice(&make_main_packet_bytes(4096, rsid));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let packets = scan_packets_from_path(file.path()).unwrap();
        assert_eq!(packets.len(), 1);
        assert!(matches!(&packets[0].0, Packet::Main(_)));
    }

    #[test]
    fn path_scanner_walks_large_valid_packet_inventory() {
        let rsid = [0x5A; 16];
        let creator = make_creator_packet("stress", rsid);
        let mut stream = Vec::with_capacity(creator.len() * 70_000 + HEADER_SIZE + 12);
        for _ in 0..70_000 {
            stream.extend_from_slice(&creator);
        }
        stream.extend_from_slice(&make_main_packet_bytes(4096, rsid));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let packets = scan_packets_from_path(file.path()).unwrap();
        assert_eq!(packets.len(), 70_001);
        assert!(matches!(&packets[70_000].0, Packet::Main(_)));
    }

    #[test]
    fn path_scanner_skips_valid_hash_oversized_known_packets_by_boundary() {
        let rsid = [0x66; 16];
        let embedded_rsid = [0x99; 16];
        let embedded_main = make_main_packet_bytes(8192, embedded_rsid);
        let mut oversized_creator_body = vec![0u8; MAX_CREATOR_BODY_BYTES + 4];
        oversized_creator_body[..embedded_main.len()].copy_from_slice(&embedded_main);

        let mut stream = make_full_packet(header::TYPE_CREATOR, &oversized_creator_body, rsid);
        stream.extend_from_slice(&make_main_packet_bytes(4096, rsid));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let packets = scan_packets_from_path(file.path()).unwrap();
        assert_eq!(packets.len(), 1);
        match &packets[0].0 {
            Packet::Main(main) => assert_eq!(*main.recovery_set_id.as_bytes(), rsid),
            other => panic!("expected Main, got {other:?}"),
        }
    }

    #[test]
    fn find_recovery_set_id_works() {
        let rsid = [0x77; 16];
        let stream = make_main_packet_bytes(1024, rsid);
        let packets = scan_packets(&stream, 0).unwrap();
        let found = find_recovery_set_id(&packets).unwrap();
        assert_eq!(*found.as_bytes(), rsid);
    }

    #[test]
    fn find_recovery_set_id_none() {
        let rsid = [0; 16];
        let stream = make_creator_packet("test", rsid);
        let packets = scan_packets(&stream, 0).unwrap();
        assert!(find_recovery_set_id(&packets).is_none());
    }

    fn make_recovery_packet(exponent: u32, payload: &[u8], rsid: [u8; 16]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&exponent.to_le_bytes());
        body.extend_from_slice(payload);
        make_full_packet(header::TYPE_RECOVERY, &body, rsid)
    }

    /// `count` distinct creator packets, so nothing collapses under dedup.
    fn creator_run(count: usize, rsid: [u8; 16]) -> Vec<u8> {
        let mut stream = Vec::new();
        for i in 0..count {
            stream.extend_from_slice(&make_creator_packet(&format!("app-{i}"), rsid));
        }
        stream
    }

    #[test]
    fn in_memory_scan_refuses_one_packet_past_the_configured_limit() {
        let rsid = [0x81; 16];
        let limits = PacketScanLimits::default()
            .with_max_retained_packets(8)
            .with_max_examined_packets(8);

        let at_limit = creator_run(8, rsid);
        assert_eq!(
            scan_packets_with_limits(&at_limit, 0, limits)
                .unwrap()
                .len(),
            8
        );

        let over_limit = creator_run(9, rsid);
        let error = scan_packets_with_limits(&over_limit, 0, limits).unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    #[test]
    fn disk_scan_refuses_one_packet_past_the_configured_limit() {
        let rsid = [0x82; 16];
        let limits = PacketScanLimits::default()
            .with_max_retained_packets(8)
            .with_max_examined_packets(8);

        let mut at_limit = NamedTempFile::new().unwrap();
        at_limit.write_all(&creator_run(8, rsid)).unwrap();
        assert_eq!(
            scan_packets_from_path_with_set_ids_limited(at_limit.path(), limits)
                .unwrap()
                .len(),
            8
        );

        let mut over_limit = NamedTempFile::new().unwrap();
        over_limit.write_all(&creator_run(9, rsid)).unwrap();
        let error =
            scan_packets_from_path_with_set_ids_limited(over_limit.path(), limits).unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    /// Exhaustion must be distinguishable from "this file held nothing". A
    /// caller that saw an empty vector would carry on with a set that quietly
    /// lost recovery data.
    #[test]
    fn limit_exhaustion_never_looks_like_an_empty_scan() {
        let rsid = [0x83; 16];
        let limits = PacketScanLimits::default().with_max_retained_packets(1);
        let stream = creator_run(4, rsid);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        assert!(matches!(
            scan_packets_with_limits(&stream, 0, limits),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
        assert!(matches!(
            scan_packets_from_path_with_set_ids_limited(file.path(), limits),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn the_byte_meter_alone_can_refuse_a_scan() {
        let rsid = [0x84; 16];
        let stream = creator_run(64, rsid);
        let limits = PacketScanLimits::default().with_max_retained_metadata_bytes(256);
        let error = scan_packets_with_limits(&stream, 0, limits).unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));
    }

    #[test]
    fn duplicate_packets_spend_work_budget_but_not_retention_budget() {
        // The collecting scanners keep every packet, so the raw stream is what
        // they meter; the deduplicating sinks are covered where they live.
        let rsid = [0x85; 16];
        let identical = make_creator_packet("same", rsid);
        let mut stream = Vec::new();
        for _ in 0..16 {
            stream.extend_from_slice(&identical);
        }

        let budget = PacketScanBudget::new(PacketScanLimits::default());
        let mut kept = 0usize;
        let mut sink = |_packet: Packet, _offset: u64, _set: RecoverySetId| -> Result<()> {
            // A deduplicating sink retains only the first of the run.
            if kept == 0 {
                kept += 1;
                budget.charge_retained(64)?;
            }
            Ok(())
        };
        scan_packets_bounded(&stream, 0, &budget, &mut sink).unwrap();

        assert_eq!(budget.examined(), 16, "every duplicate is work");
        assert_eq!(budget.retained_packets(), 1, "only one is retention");
    }

    #[test]
    fn scanning_stops_on_cancellation_rather_than_running_to_the_end() {
        let rsid = [0x86; 16];
        let stream = creator_run(64, rsid);
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let cancel = CancellationToken::new();
        cancel.cancel();
        let budget =
            PacketScanBudget::with_cancellation(PacketScanLimits::default(), Some(cancel.clone()));
        let mut sink = CollectingSink::new(&budget);
        assert!(matches!(
            scan_packets_from_path_bounded(file.path(), &budget, &mut sink),
            Err(Par2Error::Cancelled)
        ));

        let budget = PacketScanBudget::with_cancellation(PacketScanLimits::default(), Some(cancel));
        let mut sink = CollectingSink::new(&budget);
        assert!(matches!(
            scan_packets_bounded(&stream, 0, &budget, &mut sink),
            Err(Par2Error::Cancelled)
        ));
    }

    /// Cancellation asserted partway through: the scan must stop, and it must
    /// not hand back the packets it had already collected.
    #[test]
    fn cancellation_mid_scan_aborts_instead_of_truncating() {
        let rsid = [0x87; 16];
        let stream = creator_run(64, rsid);
        let cancel = CancellationToken::new();
        let budget =
            PacketScanBudget::with_cancellation(PacketScanLimits::default(), Some(cancel.clone()));

        let mut seen = 0usize;
        let mut sink = |_packet: Packet, _offset: u64, _set: RecoverySetId| -> Result<()> {
            seen += 1;
            if seen == 4 {
                cancel.cancel();
            }
            Ok(())
        };
        let error = scan_packets_bounded(&stream, 0, &budget, &mut sink).unwrap_err();
        assert!(matches!(error, Par2Error::Cancelled));
        assert!(seen < 64, "the scan stopped early, seen={seen}");
    }

    #[test]
    fn in_memory_scan_drops_unknown_packet_bodies() {
        let custom_type = b"PAR 2.0\x00TestType";
        let rsid = [0x88; 16];
        let mut stream = make_full_packet(custom_type, &vec![0xA5; 4096], rsid);
        stream.extend_from_slice(&make_main_packet_bytes(4096, rsid));

        let packets = scan_packets(&stream, 0).unwrap();
        assert_eq!(packets.len(), 1, "the unknown packet is not delivered");
        assert!(matches!(&packets[0].0, Packet::Main(_)));
    }

    /// The scanner checks a large unknown packet's hash and skips it without
    /// copying its body; the public single-packet parser still returns it.
    #[test]
    fn scanner_skips_a_large_unknown_body_without_copying_it() {
        let custom_type = b"PAR 2.0\x00TestType";
        let rsid = [0x8B; 16];
        let body = vec![0x5A; 8 << 20];
        let unknown = make_full_packet(custom_type, &body, rsid);

        let (scanned, consumed) = parse_packet_internal(&unknown, 0, None, false).unwrap();
        assert_eq!(consumed, unknown.len());
        assert!(matches!(scanned, Packet::Unknown { body, .. } if body.is_empty()));
        let (parsed, _) = parse_packet(&unknown, 0).unwrap();
        assert!(matches!(parsed, Packet::Unknown { body: kept, .. } if kept == body));

        let mut stream = make_main_packet_bytes(4, rsid);
        stream.extend_from_slice(&unknown);
        stream.extend_from_slice(&make_creator_packet("after", rsid));
        let packets = scan_packets(&stream, 0).unwrap();
        assert_eq!(packets.len(), 2);
        assert!(matches!(&packets[0].0, Packet::Main(_)));
        assert!(matches!(&packets[1].0, Packet::Creator(_)));

        let limits = PacketScanLimits::default().with_max_examined_packets(0);
        assert!(matches!(
            scan_packets_with_limits(&unknown, 0, limits),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    /// Unknown packets still cost the examined meter: a stream of nothing but
    /// unknown packets must not be able to run unbounded just because none of
    /// them is retained.
    #[test]
    fn unknown_packets_still_spend_the_examined_meter() {
        let custom_type = b"PAR 2.0\x00TestType";
        let rsid = [0x89; 16];
        let mut stream = Vec::new();
        for i in 0..12u8 {
            stream.extend_from_slice(&make_full_packet(custom_type, &[i; 16], rsid));
        }
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let limits = PacketScanLimits::default().with_max_examined_packets(8);
        assert!(matches!(
            scan_packets_with_limits(&stream, 0, limits),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
        assert!(matches!(
            scan_packets_from_path_with_set_ids_limited(file.path(), limits),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    #[test]
    fn every_recovery_packet_in_a_volume_shares_one_interned_path() {
        let rsid = [0x8A; 16];
        let mut stream = make_main_packet_bytes(4, rsid);
        for exponent in 0..64u32 {
            stream.extend_from_slice(&make_recovery_packet(exponent, &[0xAB; 4], rsid));
        }
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let packets = scan_packets_from_path_with_set_ids(file.path()).unwrap();
        let paths: Vec<Arc<Path>> = packets
            .iter()
            .filter_map(|scanned| match &scanned.packet {
                Packet::RecoverySlice(slice) => match &slice.data {
                    RecoverySliceData::FileBacked { path, .. } => Some(Arc::clone(path)),
                    RecoverySliceData::InMemory(_) | RecoverySliceData::Provided { .. } => None,
                },
                _ => None,
            })
            .collect();

        assert_eq!(paths.len(), 64);
        for path in &paths[1..] {
            assert!(
                Arc::ptr_eq(&paths[0], path),
                "recovery packets must share one allocation for the volume path"
            );
        }
    }

    /// The scanner's authentication of a payload lives beside
    /// `RecoverySliceData::FileBacked`, not in it, so the variant keeps the
    /// field set it was published with: the literal and the exhaustive pattern
    /// below are written against exactly those four fields. A clone of a
    /// scanned payload keeps its authentication; a payload built by hand over
    /// the scanner's interned path, but naming a span the scan did not hash,
    /// gets none.
    #[test]
    fn scan_authentication_stays_out_of_the_public_variant() {
        let rsid = [0x8C; 16];
        let mut stream = make_main_packet_bytes(8, rsid);
        stream.extend_from_slice(&make_recovery_packet(3, &[0x5A; 8], rsid));
        let file = NamedTempFile::new().unwrap();
        file.as_file().write_all(&stream).unwrap();
        file.as_file()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            )
            .unwrap();

        let packets = scan_packets_from_path(file.path()).unwrap();
        let Packet::RecoverySlice(slice) = &packets[1].0 else {
            panic!("expected a recovery packet, got {:?}", packets[1].0);
        };
        let RecoverySliceData::FileBacked {
            path,
            offset,
            len,
            packet_hash: Some(packet_hash),
        } = &slice.data
        else {
            panic!("expected a hashed file-backed payload");
        };
        assert!(
            recovery::scan_authentication(path, *offset, *len, packet_hash, &rsid, 3).is_some(),
            "a settled scan vouches for the payload it hashed"
        );

        let cloned = slice.data.clone();
        let RecoverySliceData::FileBacked {
            path: cloned_path, ..
        } = &cloned
        else {
            unreachable!();
        };
        assert!(
            recovery::scan_authentication(cloned_path, *offset, *len, packet_hash, &rsid, 3)
                .is_some()
        );

        let hand_built = RecoverySliceData::FileBacked {
            path: Arc::clone(path),
            offset: *offset + 1,
            len: *len - 1,
            packet_hash: Some(*packet_hash),
        };
        let RecoverySliceData::FileBacked {
            path: hand_path,
            offset: hand_offset,
            len: hand_len,
            packet_hash: _,
        } = &hand_built
        else {
            unreachable!();
        };
        assert!(
            recovery::scan_authentication(
                hand_path,
                *hand_offset,
                *hand_len,
                packet_hash,
                &rsid,
                3
            )
            .is_none(),
            "a span the scan never hashed is not vouched for"
        );
        assert!(!hand_built.validate_packet_hash(&rsid, 3).unwrap());
        assert!(slice.data.validate_packet_hash(&rsid, 3).unwrap());
    }

    /// A settled volume of one Main packet and `recovery` recovery packets of
    /// distinct exponents.
    fn settled_volume(rsid: [u8; 16], recovery: u32) -> NamedTempFile {
        let mut stream = make_main_packet_bytes(8, rsid);
        for exponent in 0..recovery {
            stream.extend_from_slice(&make_recovery_packet(exponent, &[0x6D; 8], rsid));
        }
        let file = NamedTempFile::new().unwrap();
        file.as_file().write_all(&stream).unwrap();
        file.as_file()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            )
            .unwrap();
        file
    }

    fn recovery_path(packet: &Packet) -> Option<Arc<Path>> {
        match packet {
            Packet::RecoverySlice(RecoverySlicePacket {
                data: RecoverySliceData::FileBacked { path, .. },
                ..
            }) => Some(Arc::clone(path)),
            _ => None,
        }
    }

    /// A scan of a settled volume whose sink keeps nothing records no
    /// authentication: only payloads a sink keeps can be validated again.
    /// The same volume scanned into a sink that keeps everything records
    /// every payload.
    #[test]
    fn a_sink_that_keeps_nothing_leaves_no_scan_authentications() {
        let rsid = [0x8D; 16];
        let volume = settled_volume(rsid, 16);

        let budget = PacketScanBudget::new(PacketScanLimits::default());
        let mut seen = None;
        let mut drop_all = |packet: Packet, _offset: u64, _set_id: RecoverySetId| -> Result<()> {
            seen = seen.take().or_else(|| recovery_path(&packet));
            Ok(())
        };
        scan_packets_from_path_bounded(volume.path(), &budget, &mut drop_all).unwrap();
        // Held here, so the allocation the table would be keyed by is live.
        let path = seen.expect("the volume has recovery packets");
        assert_eq!(recovery::scan_authentication_count(&path), 0);

        let packets = scan_packets_from_path_with_set_ids(volume.path()).unwrap();
        let kept = recovery_path(&packets[1].packet).unwrap();
        assert_eq!(recovery::scan_authentication_count(&kept), 16);
    }

    /// The authentications a scan records are the payloads its sink kept, so
    /// a low metadata limit, which stops the sink keeping more, bounds them.
    #[test]
    fn a_low_metadata_limit_bounds_the_scan_authentications() {
        let rsid = [0x8E; 16];
        let volume = settled_volume(rsid, 64);
        let limit = 1024;
        let budget = PacketScanBudget::new(
            PacketScanLimits::default().with_max_retained_metadata_bytes(limit),
        );
        let mut builder = crate::par2_set::Par2FileSetBuilder::new();
        let mut seen = None;
        let mut sink = |packet: Packet, offset: u64, set_id: RecoverySetId| -> Result<()> {
            seen = seen.take().or_else(|| recovery_path(&packet));
            builder
                .add_packet_budgeted(packet, offset, Some(set_id), &budget)
                .map(drop)
        };

        let result = scan_packets_from_path_bounded(volume.path(), &budget, &mut sink);
        assert!(
            matches!(result, Err(Par2Error::ResourceLimitExceeded { .. })),
            "{result:?}"
        );
        let path = seen.expect("the volume has recovery packets");
        let recorded = recovery::scan_authentication_count(&path);
        assert!(recorded > 0);
        assert!(
            recorded < 64,
            "{recorded} of 64 recorded under a {limit}-byte limit"
        );
        // One retained packet is the Main packet; every other is a recovery
        // packet the builder kept, and each of those has its record.
        assert_eq!(recorded, budget.retained_packets() - 1);
        assert!(budget.retained_bytes() <= limit);
    }

    /// An authenticated file-backed span must still detect later mutations.
    #[test]
    fn file_backed_recovery_payloads_still_validate_their_packet_hash() {
        let rsid = [0x8B; 16];
        let mut stream = make_main_packet_bytes(8, rsid);
        stream.extend_from_slice(&make_recovery_packet(7, &[0xC3; 8], rsid));
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&stream).unwrap();

        let packets = scan_packets_from_path(file.path()).unwrap();
        let Packet::RecoverySlice(slice) = &packets[1].0 else {
            panic!("expected a recovery packet, got {:?}", packets[1].0);
        };
        assert!(slice.data.as_bytes().is_none(), "payload stays file-backed");
        assert_eq!(slice.data.to_vec().unwrap(), vec![0xC3; 8]);
        assert!(slice.data.validate_packet_hash(&rsid, 7).unwrap());

        // Corrupt the payload on disk and the same check must now fail.
        let mut corrupted = stream.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xFF;
        std::fs::write(file.path(), &corrupted).unwrap();
        assert!(!slice.data.validate_packet_hash(&rsid, 7).unwrap());
    }

    /// A scan vouches for a volume's payloads only when the stat it took
    /// before opening the volume matches the opened handle and the mtime is
    /// old enough that any later write must stamp a newer one. The clock is
    /// passed in, so the boundary is exercised exactly.
    #[test]
    fn a_scan_vouches_only_for_a_settled_volume_it_actually_opened() {
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let volume = NamedTempFile::new().unwrap();
        volume
            .as_file()
            .write_all(b"invented volume bytes")
            .unwrap();
        volume
            .as_file()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        let opened = volume.as_file().metadata().unwrap();
        let before = FileStatFingerprint::capture_path(volume.path());
        assert!(before.is_some());

        let settled = modified + SCAN_FINGERPRINT_SETTLE;
        assert_eq!(
            settled_scan_fingerprint(before.clone(), &opened, settled),
            before
        );
        // One millisecond, not one nanosecond: Windows `SystemTime` ticks in
        // 100 ns units, so a 1 ns step truncates to no step at all.
        let racy = settled - Duration::from_millis(1);
        assert_eq!(
            settled_scan_fingerprint(before.clone(), &opened, racy),
            None
        );
        let clock_behind_mtime = modified - Duration::from_secs(1);
        assert_eq!(
            settled_scan_fingerprint(before.clone(), &opened, clock_behind_mtime),
            None
        );
        assert_eq!(settled_scan_fingerprint(None, &opened, settled), None);

        // The path named another file when it was stat'ed than the one opened.
        let other = NamedTempFile::new().unwrap();
        other
            .as_file()
            .write_all(b"a different invented volume")
            .unwrap();
        other
            .as_file()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
        let other_opened = other.as_file().metadata().unwrap();
        assert_eq!(
            settled_scan_fingerprint(before, &other_opened, settled),
            None
        );
    }
}
