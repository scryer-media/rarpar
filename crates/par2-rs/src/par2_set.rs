use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use tracing::{debug, warn};

use crate::checksum;
use crate::error::{Par2Error, Result};
use crate::packet::budget::packet_retained_bytes;
use crate::packet::{
    MAX_RECOVERY_EXPONENT, Packet, PacketScanBudget, PacketScanLimits, PacketSink,
    RecoverySliceData, UnicodeFilenamePacket, scan_packets_bounded, scan_packets_from_path_bounded,
};
use crate::path::translate_par2_name_to_relative;
use crate::types::{FileId, MAX_FILES_PER_SET, RecoveryExponent, RecoverySetId, SliceChecksum};

/// Description of a single file in the PAR2 set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDescription {
    pub file_id: FileId,
    pub hash_full: [u8; 16],
    pub hash_16k: [u8; 16],
    pub length: u64,
    pub par2_name: String,
    pub filename: String,
}

impl FileDescription {
    /// Take a Unicode Filename packet's spelling in place of the File
    /// Description's.
    ///
    /// Only the name changes: the file ID and the hashes are the File
    /// Description's own. A spelling that cannot be translated to a safe
    /// relative path leaves the File Description's name standing.
    ///
    /// Returns the replaced `(par2_name, filename)`, moved out rather than
    /// copied, or `None` when the name stands.
    fn adopt_unicode_name(&mut self, name: &str) -> Option<(String, String)> {
        match translate_par2_name_to_relative(name) {
            Ok(filename) => Some((
                std::mem::replace(&mut self.par2_name, name.to_owned()),
                std::mem::replace(&mut self.filename, filename),
            )),
            Err(error) => {
                warn!(
                    file = %self.filename,
                    %error,
                    "unicode filename cannot be translated, keeping the file description's name"
                );
                None
            }
        }
    }
}

/// The Unicode Filename spellings a set's packets carry, keyed by file ID.
///
/// A file's name is the one spelling its Unicode Filename packets agree on,
/// and the File Description's decoded name when there is none. Two packets
/// that disagree for one file ID leave the File Description's name standing,
/// whichever of them arrived first.
///
/// [`Par2FileSet`] keeps this state so that [`Par2FileSet::merge_packets`]
/// reaches the same names as one scan of every packet: a name merged before
/// its File Description is applied when the description arrives, and a later
/// disagreeing packet restores the File Description's spelling. Sets built by
/// hand start from [`UnicodeNames::default`].
#[derive(Debug, Clone, Default)]
pub struct UnicodeNames {
    /// Agreed spelling per file ID; `None` once two packets disagree.
    names: HashMap<FileId, Option<String>>,
    /// The File Description's `(par2_name, filename)` for each file that
    /// took a Unicode spelling, so a later disagreement can restore it.
    originals: HashMap<FileId, (String, String)>,
}

impl UnicodeNames {
    fn would_duplicate(&self, packet: &UnicodeFilenamePacket) -> bool {
        match self.names.get(&packet.file_id) {
            Some(Some(name)) => *name == packet.name,
            Some(None) => true,
            None => false,
        }
    }

    fn would_retain(&self, packet: &UnicodeFilenamePacket) -> bool {
        !self.names.contains_key(&packet.file_id) && self.names.len() < MAX_FILES_PER_SET
    }

    fn add(&mut self, packet: UnicodeFilenamePacket) -> PacketAdmission {
        let full = self.names.len() >= MAX_FILES_PER_SET;
        match self.names.get_mut(&packet.file_id) {
            Some(Some(name)) if *name == packet.name => PacketAdmission::Duplicate,
            Some(agreed @ Some(_)) => {
                warn!(
                    file_id = %packet.file_id,
                    "unicode filename packets disagree, keeping the file description's name"
                );
                *agreed = None;
                PacketAdmission::Rejected
            }
            Some(None) => PacketAdmission::Duplicate,
            None if full => {
                warn!("discarding unicode filename beyond the {MAX_FILES_PER_SET}-file set limit");
                PacketAdmission::Rejected
            }
            None => {
                self.names.insert(packet.file_id, Some(packet.name));
                PacketAdmission::Retained
            }
        }
    }

    /// Give every described file the spelling its Unicode Filename packets
    /// agree on, and the File Description's own spelling back to any file
    /// whose packets have since disagreed.
    fn apply(&mut self, files: &mut HashMap<FileId, FileDescription>) {
        let Self { names, originals } = self;
        for (file_id, name) in names.iter() {
            let Some(description) = files.get_mut(file_id) else {
                continue;
            };
            match name {
                Some(name) if description.par2_name != *name => {
                    if let Some(previous) = description.adopt_unicode_name(name) {
                        originals.entry(*file_id).or_insert(previous);
                    }
                }
                Some(_) => {}
                None => {
                    if let Some((par2_name, filename)) = originals.remove(file_id) {
                        description.par2_name = par2_name;
                        description.filename = filename;
                    }
                }
            }
        }
    }

    /// Approximate heap bytes this state holds.
    pub(crate) fn estimated_retained_bytes(&self) -> usize {
        let names = self
            .names
            .capacity()
            .saturating_mul(std::mem::size_of::<(FileId, Option<String>)>())
            .saturating_add(self.names.values().flatten().map(String::capacity).sum());
        let originals = self
            .originals
            .capacity()
            .saturating_mul(std::mem::size_of::<(FileId, (String, String))>())
            .saturating_add(
                self.originals
                    .values()
                    .map(|(par2_name, filename)| par2_name.capacity() + filename.capacity())
                    .sum(),
            );
        names.saturating_add(originals)
    }
}

/// A recovery slice: exponent + data.
#[derive(Debug, Clone)]
pub struct RecoverySlice {
    pub exponent: RecoveryExponent,
    pub data: RecoverySliceData,
}

/// Aggregated state from one or more .par2 files.
///
/// Collects Main, FileDescription, IFSC, RecoverySlice, and Creator packets
/// into a unified view of the PAR2 recovery set.
#[derive(Debug, Clone)]
pub struct Par2FileSet {
    /// The recovery set ID (MD5 of the main packet body).
    pub recovery_set_id: RecoverySetId,
    /// Block/slice size in bytes.
    pub slice_size: u64,
    /// File IDs that are in the recovery set (order matters for RS coding).
    pub recovery_file_ids: Vec<FileId>,
    /// File IDs that are NOT in the recovery set.
    pub non_recovery_file_ids: Vec<FileId>,
    /// File descriptions keyed by file ID.
    pub files: HashMap<FileId, FileDescription>,
    /// Slice checksums (IFSC data) keyed by file ID.
    pub slice_checksums: HashMap<FileId, Vec<SliceChecksum>>,
    /// Recovery slices keyed by exponent.
    pub recovery_slices: BTreeMap<RecoveryExponent, RecoverySlice>,
    /// Creator application identifier, if found.
    pub creator: Option<String>,
    /// Unicode Filename agreement carried across merges.
    pub unicode_names: UnicodeNames,
    /// The authenticated digest index the set was loaded with, if any. A set
    /// built field by field takes `SetExtension::default()`, which holds
    /// none, and is checked with the standard checksums.
    pub extension: SetExtension,
}

/// The authenticated BLAKE3 index a loaded set carries (feature `blake3`),
/// opaque to callers.
///
/// A loader ([`Par2FileSet::from_files`], [`Par2FileSet::from_paths`],
/// [`Par2FileSet::from_packets`], [`Par2FileSetScanner`] and the repairer's
/// inventory) fills it when the packets it met include a BLAKE3 extension
/// copy that authenticates against the set's own Main, File Description and
/// IFSC packets. The checks that take bytes ([`crate::FileChecksumStream`],
/// [`crate::RecoveryBlockCheck`]) and the path-based BLAKE3 open use it when
/// it still describes the set, and the standard checksums otherwise. The
/// type exists in every build, so a set is built the same way with or
/// without the feature; the default holds no index.
#[derive(Clone, Default)]
pub struct SetExtension {
    #[cfg(feature = "blake3")]
    pub(crate) index: Option<std::sync::Arc<crate::Blake3Index>>,
}

impl std::fmt::Debug for SetExtension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(feature = "blake3")]
        let present = self.index.is_some();
        #[cfg(not(feature = "blake3"))]
        let present = false;
        f.debug_struct("SetExtension")
            .field("index", &present)
            .finish()
    }
}

/// Incremental disk scan of one recovery set, with a shared packet budget.
///
/// Discovery can inspect the authenticated Main and File Description packets,
/// then append volumes and finish without reopening the seed. IFSC validation
/// is deferred until `finish`, so descriptions split across volumes work in
/// either order. Recovery payloads remain file-backed.
pub struct Par2FileSetScanner {
    authenticate_recovery: bool,
    budget: PacketScanBudget,
    builder: Par2FileSetBuilder,
    failed: bool,
    /// Distinct `(set, type)` pairs of unknown packets met, capped, each with
    /// whether any copy passed its MD5 check.
    unknown_types: Vec<(RecoverySetId, [u8; 16], bool)>,
    /// The recovery lookahead window's buffer, kept across volumes so a
    /// set scan allocates it once instead of once per volume.
    recovery_window: Vec<u8>,
}

/// Distinct unknown packet types a scan remembers; further ones are ignored.
const MAX_NOTED_UNKNOWN_TYPES: usize = 64;

struct ScannerSink<'a> {
    builder: &'a mut Par2FileSetBuilder,
    budget: &'a PacketScanBudget,
    unknown_types: &'a mut Vec<(RecoverySetId, [u8; 16], bool)>,
}

impl PacketSink for ScannerSink<'_> {
    fn accept(&mut self, packet: Packet, offset: u64, set_id: RecoverySetId) -> Result<()> {
        // The scan hands over an extension copy's body instead of noting it;
        // it passed its MD5 check either way.
        if let Packet::Unknown { packet_type, .. } = &packet {
            self.note_unknown(*packet_type, offset, set_id, true);
        }
        self.builder
            .add_packet_budgeted(packet, offset, Some(set_id), self.budget)?;
        Ok(())
    }

    fn note_unknown(
        &mut self,
        packet_type: [u8; 16],
        _offset: u64,
        set_id: RecoverySetId,
        authenticated: bool,
    ) {
        let types = &mut *self.unknown_types;
        if let Some((_, _, valid)) = types
            .iter_mut()
            .find(|(set, kind, _)| *set == set_id && *kind == packet_type)
        {
            *valid |= authenticated;
        } else if types.len() < MAX_NOTED_UNKNOWN_TYPES {
            types.push((set_id, packet_type, authenticated));
        }
    }
}

impl Par2FileSetScanner {
    /// Start an empty scan under caller-selected resource limits.
    pub fn new(limits: PacketScanLimits) -> Self {
        Self {
            authenticate_recovery: true,
            budget: PacketScanBudget::new(limits),
            builder: Par2FileSetBuilder::new(),
            failed: false,
            unknown_types: Vec::new(),
            recovery_window: Vec::new(),
        }
    }

    /// Scan authenticated metadata for source verification, seeking past recovery
    /// packets. The resulting set contains no usable recovery blocks. Scan the
    /// volumes with `new` before assessing repairability or starting repair.
    pub fn metadata_only(limits: PacketScanLimits) -> Self {
        Self {
            authenticate_recovery: false,
            ..Self::new(limits)
        }
    }

    /// Append a volume. A scan error must be propagated: finishing after one
    /// would accept an incomplete inventory.
    pub fn scan_path(&mut self, path: &Path) -> Result<()> {
        if self.failed {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "cannot resume a failed packet scan".into(),
            });
        }
        self.failed = true;
        let mut sink = ScannerSink {
            builder: &mut self.builder,
            budget: &self.budget,
            unknown_types: &mut self.unknown_types,
        };
        crate::packet::scan_path_packets(
            path,
            &self.budget,
            &mut sink,
            self.authenticate_recovery,
            &mut self.recovery_window,
        )?;
        self.failed = false;
        Ok(())
    }

    /// The authenticated Main packet's set ID, once a Main has been scanned.
    pub fn recovery_set_id(&self) -> Option<RecoverySetId> {
        self.builder
            .main_packet
            .as_ref()
            .map(|main| main.recovery_set_id)
    }

    /// Whether a scanned volume held a packet of `packet_type`, a type this
    /// crate does not interpret, for `set_id`: `Some(true)` when a copy passed
    /// its MD5 check, `Some(false)` when only damaged copies did not, `None`
    /// when no copy was met. The scan validates such packets anyway; it
    /// remembers up to 64 distinct types.
    pub fn saw_packet_type(&self, set_id: RecoverySetId, packet_type: [u8; 16]) -> Option<bool> {
        self.unknown_types
            .iter()
            .find(|(set, kind, _)| *set == set_id && *kind == packet_type)
            .map(|&(_, _, valid)| valid)
    }

    /// File descriptions discovered so far, before cross-volume validation.
    pub fn file_descriptions(&self) -> impl Iterator<Item = &FileDescription> {
        self.builder.files.values()
    }

    /// Validate the combined inventory and produce a usable set.
    pub fn finish(self) -> Result<Par2FileSet> {
        if self.failed {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "cannot finish a failed packet scan".into(),
            });
        }
        self.builder.build()
    }
}

/// Whether a file's IFSC entries list one checksum per slice of `desc`, or
/// cannot be measured yet because the slice size is unknown (`None`) or zero.
fn checksums_fit(
    desc: &FileDescription,
    slice_size: Option<u64>,
    checksums: &[SliceChecksum],
) -> bool {
    match slice_size {
        Some(size) if size != 0 => checksums.len() as u64 == desc.length.div_ceil(size),
        _ => true,
    }
}

fn warn_unfit_checksums(desc: &FileDescription, checksums: &[SliceChecksum]) {
    warn!(
        file = %desc.filename,
        actual = checksums.len(),
        "IFSC entry count does not match file block count, discarding"
    );
}

/// What [`take_checksums`] did with an IFSC packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChecksumIntake {
    Held,
    /// The file already holds an IFSC packet.
    Duplicate,
    /// The file is described and the packet does not list one entry per slice.
    Unfit,
}

/// The one intake rule for IFSC packets, shared by the builder and by
/// [`Par2FileSet::merge_packets`]. A described file takes the first packet
/// that fits it; one that does not fit is not held and does not block a later
/// one. An undescribed file, or any file while the slice size is unknown,
/// holds the first packet that arrives, and [`settle_checksums`] checks it
/// once the description and slice size are both known. Each file holds at
/// most one packet.
fn take_checksums(
    files: &HashMap<FileId, FileDescription>,
    held: &mut HashMap<FileId, Vec<SliceChecksum>>,
    slice_size: Option<u64>,
    file_id: FileId,
    checksums: Vec<SliceChecksum>,
) -> ChecksumIntake {
    if held.contains_key(&file_id) {
        return ChecksumIntake::Duplicate;
    }
    if let Some(desc) = files.get(&file_id)
        && !checksums_fit(desc, slice_size, &checksums)
    {
        warn_unfit_checksums(desc, &checksums);
        return ChecksumIntake::Unfit;
    }
    held.insert(file_id, checksums);
    ChecksumIntake::Held
}

/// Drop the IFSC packet held for `desc`'s file if it does not fit, so a later
/// fitting one can be taken. Run when a description arrives and when a
/// builder learns the slice size.
fn settle_checksums(
    desc: &FileDescription,
    held: &mut HashMap<FileId, Vec<SliceChecksum>>,
    slice_size: Option<u64>,
) {
    if let Some(checksums) = held.get(&desc.file_id)
        && !checksums_fit(desc, slice_size, checksums)
    {
        warn_unfit_checksums(desc, checksums);
        held.remove(&desc.file_id);
    }
}

/// The slice size as a buffer length. Verify, scan and repair each hold a
/// whole slice in memory, so a slice size that `usize` cannot hold, or one
/// past the largest possible allocation (`isize::MAX`), is refused. A set
/// that passes this keeps every `slice_size as usize` in the crate exact.
pub(crate) fn checked_slice_len(slice_size: u64) -> Result<usize> {
    usize::try_from(slice_size)
        .ok()
        .filter(|size| isize::try_from(*size).is_ok())
        .ok_or_else(|| Par2Error::ResourceLimitExceeded {
            reason: format!("PAR2 slice size {slice_size} is too large for this target"),
        })
}

/// The most zero padding a short last slice may carry when its file is
/// smaller than that.
const MAX_SLICE_PADDING: u64 = 1 << 30;

/// Refuse a slice size that pads a file's last slice with more zeros than
/// both [`MAX_SLICE_PADDING`] and the file's own length.
///
/// The slice MD5 covers the padding, so checking a one-byte file costs a
/// whole slice of hashing. A slice larger than its file is ordinary, since
/// creators take any slice size the caller asks for; this keeps the hashing
/// within 1 GiB or in proportion to the file. A slice of 1 GiB or less always
/// passes.
pub(crate) fn check_slice_padding(slice_size: u64, desc: &FileDescription) -> Result<()> {
    padding_allowed(slice_size, desc.length, &desc.filename)
}

fn padding_allowed(slice_size: u64, length: u64, filename: &str) -> Result<()> {
    if slice_size <= MAX_SLICE_PADDING || length.is_multiple_of(slice_size) {
        return Ok(());
    }
    let padding = slice_size - length % slice_size;
    if padding <= MAX_SLICE_PADDING.max(length) {
        return Ok(());
    }
    Err(Par2Error::ResourceLimitExceeded {
        reason: format!(
            "PAR2 slice size {slice_size} pads {filename} ({length} bytes) with {padding} zero \
             bytes; at most {MAX_SLICE_PADDING} bytes or the file's length is accepted"
        ),
    })
}

impl Par2FileSet {
    /// Create a new Par2FileSet by parsing packets from one or more .par2 file contents.
    ///
    /// Each element of `par2_files` is the raw bytes of a .par2 file. Packets
    /// stream straight into the builder, which deduplicates as it goes, so the
    /// peak is the deduplicated inventory rather than the packet stream. One
    /// [`PacketScanBudget`] spans every input, under the default limits.
    pub fn from_files(par2_files: &[&[u8]]) -> Result<Self> {
        Self::from_files_with_limits(par2_files, PacketScanLimits::default())
    }

    /// [`Self::from_files`] under caller-chosen limits.
    pub fn from_files_with_limits(par2_files: &[&[u8]], limits: PacketScanLimits) -> Result<Self> {
        let budget = PacketScanBudget::new(limits);
        let mut sink = BuilderSink::new(&budget);

        for (i, data) in par2_files.iter().enumerate() {
            debug!("scanning par2 file {} ({} bytes)", i, data.len());
            scan_packets_bounded(data, 0, &budget, &mut sink)?;
        }

        sink.into_builder().build()
    }

    /// Create a new Par2FileSet by parsing packets directly from one or more
    /// on-disk .par2 files. Recovery slice payloads are kept file-backed.
    pub fn from_paths<P: AsRef<Path>>(par2_files: &[P]) -> Result<Self> {
        Self::from_paths_with_limits(par2_files, PacketScanLimits::default())
    }

    /// [`Self::from_paths`] under caller-chosen limits.
    pub fn from_paths_with_limits<P: AsRef<Path>>(
        par2_files: &[P],
        limits: PacketScanLimits,
    ) -> Result<Self> {
        let budget = PacketScanBudget::new(limits);
        let mut sink = BuilderSink::new(&budget);

        for (i, path) in par2_files.iter().enumerate() {
            debug!("scanning par2 file {} ({})", i, path.as_ref().display());
            scan_packets_from_path_bounded(path.as_ref(), &budget, &mut sink)?;
        }

        sink.into_builder().build()
    }

    /// Create a Par2FileSet with diagnostic information about parse errors.
    ///
    /// Unlike [`Self::from_files`], this does not fail on individual file parse errors.
    /// Instead, errors are collected into [`Par2Diagnostic`]. Returns an error
    /// only if no valid main packet was found across all files — or if the
    /// shared budget is exhausted, which is never downgraded to a diagnostic
    /// because a partial inventory is indistinguishable from a small one.
    pub fn from_files_with_diagnostics(par2_files: &[&[u8]]) -> Result<Par2ParseResult> {
        let budget = PacketScanBudget::new(PacketScanLimits::default());
        let mut builder = Par2FileSetBuilder::new();
        let mut diagnostic = Par2Diagnostic::default();

        for (i, data) in par2_files.iter().enumerate() {
            debug!("scanning par2 file {} ({} bytes)", i, data.len());
            let mut accepted = 0usize;
            let mut sink = |packet: Packet, offset: u64, _set_id: RecoverySetId| -> Result<()> {
                accepted += 1;
                match builder.add_packet_budgeted(packet, offset, None, &budget) {
                    Ok(_) => {}
                    // A budget refusal is the caller's problem, not a per-file
                    // diagnostic: it means the inventory would be incomplete.
                    Err(
                        error @ (Par2Error::ResourceLimitExceeded { .. } | Par2Error::Cancelled),
                    ) => {
                        return Err(error);
                    }
                    Err(error) => {
                        diagnostic
                            .damaged_files
                            .push((i, format!("packet error at offset {offset}: {error}")));
                        diagnostic.skipped_packets += 1;
                    }
                }
                Ok(())
            };
            scan_packets_bounded(data, 0, &budget, &mut sink)?;

            if accepted == 0 && !data.is_empty() {
                diagnostic
                    .damaged_files
                    .push((i, "no valid packets found".to_string()));
                diagnostic.skipped_packets += 1;
            }
        }

        let file_set = builder.build()?;
        Ok(Par2ParseResult {
            file_set,
            diagnostic,
        })
    }

    /// Create from an already-parsed list of packets.
    ///
    /// The caller already holds the packets, so this charges only the builder's
    /// own retention against a default budget.
    pub fn from_packets(packets: Vec<Packet>) -> Result<Self> {
        let budget = PacketScanBudget::new(PacketScanLimits::default());
        let mut builder = Par2FileSetBuilder::new();
        for packet in packets {
            builder.add_packet_budgeted(packet, 0, None, &budget)?;
        }
        builder.build()
    }

    /// Get the file description for a given file ID.
    pub fn file_description(&self, file_id: &FileId) -> Option<&FileDescription> {
        self.files.get(file_id)
    }

    /// Get the slice checksums for a given file ID.
    pub fn file_checksums(&self, file_id: &FileId) -> Option<&[SliceChecksum]> {
        self.slice_checksums.get(file_id).map(|v| v.as_slice())
    }

    /// Return the CRC32 expected for the unpadded bytes of a file.
    ///
    /// PAR2 IFSC records store the CRC32 for each full input slice. A short
    /// final slice is zero-padded before its IFSC checksum is calculated, so
    /// its padding must be removed in GF(2) before the per-slice CRCs can be
    /// combined into the file's actual CRC32. Missing or internally
    /// inconsistent metadata produces no value.
    pub fn expected_file_crc32(&self, file_id: FileId) -> Option<u32> {
        let description = self.files.get(&file_id)?;
        if self.slice_size == 0 {
            return None;
        }

        // Empty files have a well-defined CRC32 without IFSC data. PAR2
        // producers commonly omit the corresponding zero-entry IFSC packet;
        // accept that absence, but reject a contradictory non-empty packet.
        if description.length == 0 {
            return match self.slice_checksums.get(&file_id) {
                Some(checksums) if !checksums.is_empty() => None,
                _ => Some(checksum::crc32(&[])),
            };
        }

        let expected_slice_count = description.length.div_ceil(self.slice_size);
        if expected_slice_count > u32::MAX as u64 {
            return None;
        }
        let expected_slice_count = usize::try_from(expected_slice_count).ok()?;
        let checksums = self.slice_checksums.get(&file_id)?;
        if checksums.len() != expected_slice_count {
            return None;
        }

        let mut file_crc = None;
        for (index, checksum) in checksums.iter().enumerate() {
            let is_last = index + 1 == checksums.len();
            let short_final_slice = is_last && description.length % self.slice_size != 0;
            let slice_len = if short_final_slice {
                description.length % self.slice_size
            } else {
                self.slice_size
            };
            let slice_crc = if short_final_slice {
                let padding_len = self.slice_size.checked_sub(slice_len)?;
                let padding_crc = checksum::crc32_padded(&[], padding_len);
                checksum::crc32_uncombine(checksum.crc32, padding_crc, padding_len)
            } else {
                checksum.crc32
            };

            file_crc = Some(match file_crc {
                Some(prefix_crc) => checksum::crc32_combine(prefix_crc, slice_crc, slice_len),
                None => slice_crc,
            });
        }

        file_crc
    }

    /// Return all file descriptions in the recovery set, in order.
    pub fn recovery_files(&self) -> Vec<&FileDescription> {
        self.recovery_file_ids
            .iter()
            .filter_map(|id| self.files.get(id))
            .collect()
    }

    /// Number of recovery blocks available.
    ///
    /// An upper bound for a set loaded from disk: the path scanner records
    /// recovery payloads as file-backed spans without hashing them, so a block
    /// whose payload is damaged is still counted here. It drops out only when
    /// something validates its packet hash, which repair does before using it.
    pub fn recovery_block_count(&self) -> u32 {
        self.recovery_slices.len() as u32
    }

    /// Merge additional packets into this file set.
    ///
    /// Used to add recovery slices from newly-downloaded PAR2 volumes.
    /// Ignores duplicate packets. Returns error if a conflicting recovery
    /// set ID is encountered, or if the slice size would pad a described
    /// file's last slice with more than 1 GiB of zeros and more than the
    /// file's length; the set is then unchanged.
    pub fn merge_packets(&mut self, packets: Vec<Packet>) -> Result<MergeResult> {
        if packets.iter().any(|packet| {
            matches!(
                packet,
                Packet::Main(main) if main.recovery_set_id != self.recovery_set_id
            )
        }) {
            return Err(Par2Error::ConflictingRecoverySet);
        }
        for packet in &packets {
            if let Packet::FileDescription(fd) = packet {
                padding_allowed(self.slice_size, fd.file_length, &fd.filename)?;
            }
        }

        let mut new_recovery_slices = 0u32;
        let mut duplicates_ignored = 0u32;

        for packet in packets {
            match packet {
                Packet::Main(main) => {
                    if main.recovery_set_id != self.recovery_set_id {
                        return Err(Par2Error::ConflictingRecoverySet);
                    }
                    duplicates_ignored += 1;
                }
                Packet::FileDescription(fd) => {
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        self.files.entry(fd.file_id)
                    {
                        let desc = e.insert(FileDescription {
                            file_id: fd.file_id,
                            hash_full: fd.hash_full,
                            hash_16k: fd.hash_16k,
                            length: fd.file_length,
                            par2_name: fd.par2_name,
                            filename: fd.filename,
                        });
                        settle_checksums(desc, &mut self.slice_checksums, Some(self.slice_size));
                    } else {
                        duplicates_ignored += 1;
                    }
                }
                Packet::InputFileSliceChecksum(ifsc) => {
                    if take_checksums(
                        &self.files,
                        &mut self.slice_checksums,
                        Some(self.slice_size),
                        ifsc.file_id,
                        ifsc.checksums,
                    ) == ChecksumIntake::Duplicate
                    {
                        duplicates_ignored += 1;
                    }
                }
                Packet::RecoverySlice(rs) => {
                    if let std::collections::btree_map::Entry::Vacant(e) =
                        self.recovery_slices.entry(rs.exponent)
                    {
                        e.insert(RecoverySlice {
                            exponent: rs.exponent,
                            data: rs.data,
                        });
                        new_recovery_slices += 1;
                    } else {
                        duplicates_ignored += 1;
                    }
                }
                Packet::Creator(c) => {
                    if self.creator.is_none() {
                        self.creator = Some(c.creator_id);
                    } else {
                        duplicates_ignored += 1;
                    }
                }
                Packet::UnicodeFilename(name) => {
                    if self.unicode_names.add(name) == PacketAdmission::Duplicate {
                        duplicates_ignored += 1;
                    }
                }
                Packet::Unknown { .. } => {}
            }
        }
        self.unicode_names.apply(&mut self.files);

        Ok(MergeResult {
            new_recovery_slices,
            duplicates_ignored,
        })
    }

    /// Compute the number of slices for a file given its length and the slice size.
    ///
    /// Uses checked arithmetic to avoid overflow on malicious inputs.
    /// Returns 0 for zero-length files and caps at `u32::MAX` (the PAR2 spec
    /// uses 32-bit slice indices, so files larger than `slice_size * u32::MAX`
    /// are already outside spec).
    pub fn slice_count_for_file(&self, file_length: u64) -> u32 {
        if file_length == 0 || self.slice_size == 0 {
            return 0;
        }
        let count = file_length.div_ceil(self.slice_size);
        // Saturate to u32::MAX rather than silently truncating.
        u32::try_from(count).unwrap_or(u32::MAX)
    }
}

/// Result of merging packets into an existing [`Par2FileSet`].
#[derive(Debug, Clone)]
pub struct MergeResult {
    /// Number of new recovery slices added.
    pub new_recovery_slices: u32,
    /// Number of duplicate packets ignored.
    pub duplicates_ignored: u32,
}

/// Diagnostic information about PAR2 file parsing issues.
#[derive(Debug, Clone, Default)]
pub struct Par2Diagnostic {
    /// Files that had errors during parsing. (file_index, error description).
    pub damaged_files: Vec<(usize, String)>,
    /// Total number of packets that were skipped due to corruption.
    pub skipped_packets: u32,
}

/// Result of [`Par2FileSet::from_files_with_diagnostics`].
#[derive(Debug)]
pub struct Par2ParseResult {
    pub file_set: Par2FileSet,
    pub diagnostic: Par2Diagnostic,
}

/// Sink that feeds a [`Par2FileSetBuilder`] directly from a scan.
///
/// This is the streaming replacement for scan-into-`Vec` then drain-into-
/// builder: a duplicate or rejected packet is dropped where it is parsed, and
/// its budget charge is handed straight back, so redundant critical packets
/// spread across many volumes never accumulate.
struct BuilderSink<'a> {
    budget: &'a PacketScanBudget,
    builder: Par2FileSetBuilder,
}

impl<'a> BuilderSink<'a> {
    fn new(budget: &'a PacketScanBudget) -> Self {
        Self {
            budget,
            builder: Par2FileSetBuilder::new(),
        }
    }

    fn into_builder(self) -> Par2FileSetBuilder {
        self.builder
    }
}

impl PacketSink for BuilderSink<'_> {
    fn accept(
        &mut self,
        packet: Packet,
        offset: u64,
        recovery_set_id: RecoverySetId,
    ) -> Result<()> {
        self.builder
            .add_packet_budgeted(packet, offset, Some(recovery_set_id), self.budget)?;
        Ok(())
    }
}

/// What [`Par2FileSetBuilder::add_packet`] did with a packet.
///
/// The caller needs this to keep its budget honest — a duplicate holds nothing,
/// so its charge must be released — and to count diagnostics without keeping a
/// second set of dedup maps beside the builder's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketAdmission {
    /// The packet's contents are now held by the builder.
    Retained,
    /// A packet of this kind and key was already held; nothing was kept.
    Duplicate,
    /// The packet cannot contribute to a repair and nothing was kept: an
    /// unknown packet type, a recovery exponent outside the usable GF domain,
    /// or a packet that would push a logical bound past its limit.
    Rejected,
}

/// Builder that aggregates packets into a Par2FileSet.
///
/// Packets arrive one at a time and are deduplicated on arrival, so the builder
/// holds the logical inventory and never a copy of the packet stream.
pub(crate) struct Par2FileSetBuilder {
    main_packet: Option<crate::packet::MainPacket>,
    files: HashMap<FileId, FileDescription>,
    slice_checksums: HashMap<FileId, Vec<SliceChecksum>>,
    recovery_slices: BTreeMap<RecoveryExponent, RecoverySlice>,
    creator: Option<String>,
    unicode_names: UnicodeNames,
    /// Each retained File Description's name bytes as the packet carried
    /// them, which re-encoding the packet for the BLAKE3 index needs.
    #[cfg(feature = "blake3")]
    name_bytes: HashMap<FileId, Vec<u8>>,
    /// Distinct BLAKE3 extension packet bodies met, at most
    /// [`crate::blake3_extension::MAX_LOADED_COPIES`].
    #[cfg(feature = "blake3")]
    extension_copies: Vec<Vec<u8>>,
}

impl Par2FileSetBuilder {
    pub(crate) fn new() -> Self {
        Self {
            main_packet: None,
            files: HashMap::new(),
            slice_checksums: HashMap::new(),
            recovery_slices: BTreeMap::new(),
            creator: None,
            unicode_names: UnicodeNames::default(),
            #[cfg(feature = "blake3")]
            name_bytes: HashMap::new(),
            #[cfg(feature = "blake3")]
            extension_copies: Vec::new(),
        }
    }

    /// Whether an unknown packet is a BLAKE3 extension copy the builder
    /// would keep.
    #[cfg(feature = "blake3")]
    fn wants_extension(&self, packet_type: &[u8; 16], body: &[u8]) -> bool {
        crate::blake3_extension::is_extension_type(packet_type)
            && !body.is_empty()
            && self.extension_copies.len() < crate::blake3_extension::MAX_LOADED_COPIES
            && !self.extension_copies.iter().any(|copy| copy == body)
    }

    /// The slice size, once the Main packet is held.
    fn slice_size(&self) -> Option<u64> {
        self.main_packet.as_ref().map(|main| main.slice_size)
    }

    /// Whether a packet with this key is already held for good.
    ///
    /// Lets a caller that must defer a packet decide, before retaining it, that
    /// it is bound to be a duplicate. Keys only accumulate, except an IFSC
    /// packet's: one held before its file's description or the slice size is
    /// known may still be dropped by [`settle_checksums`], so it is not final.
    pub(crate) fn would_duplicate(&self, packet: &Packet) -> bool {
        match packet {
            Packet::Main(_) => self.main_packet.is_some(),
            Packet::FileDescription(desc) => self.files.contains_key(&desc.file_id),
            Packet::InputFileSliceChecksum(ifsc) => {
                self.slice_checksums.contains_key(&ifsc.file_id)
                    && self.files.contains_key(&ifsc.file_id)
                    && self.slice_size().is_some()
            }
            Packet::RecoverySlice(slice) => self.recovery_slices.contains_key(&slice.exponent),
            Packet::Creator(_) => self.creator.is_some(),
            Packet::UnicodeFilename(name) => self.unicode_names.would_duplicate(name),
            Packet::Unknown { .. } => false,
        }
    }

    /// Whether [`Self::add_packet`] would keep this packet's contents.
    ///
    /// Mirrors `add_packet`'s decision exactly so a caller can charge its budget
    /// *before* handing the packet over. Charging first and refunding on a
    /// duplicate would make a duplicate briefly occupy a retained slot, and an
    /// inventory sitting exactly on its limit would then be refused by its own
    /// redundancy.
    pub(crate) fn would_retain(&self, packet: &Packet) -> bool {
        match packet {
            Packet::Main(_) => self.main_packet.is_none(),
            Packet::FileDescription(desc) => {
                !self.files.contains_key(&desc.file_id) && self.files.len() < MAX_FILES_PER_SET
            }
            Packet::InputFileSliceChecksum(ifsc) => {
                !self.slice_checksums.contains_key(&ifsc.file_id)
                    && self.slice_checksums.len() < MAX_FILES_PER_SET
                    && self
                        .files
                        .get(&ifsc.file_id)
                        .is_none_or(|desc| checksums_fit(desc, self.slice_size(), &ifsc.checksums))
            }
            Packet::RecoverySlice(slice) => {
                slice.exponent <= MAX_RECOVERY_EXPONENT
                    && !self.recovery_slices.contains_key(&slice.exponent)
            }
            Packet::Creator(_) => self.creator.is_none(),
            Packet::UnicodeFilename(name) => self.unicode_names.would_retain(name),
            #[cfg(feature = "blake3")]
            Packet::Unknown { packet_type, body } => self.wants_extension(packet_type, body),
            #[cfg(not(feature = "blake3"))]
            Packet::Unknown { .. } => false,
        }
    }

    /// [`Self::add_packet`], charging `budget` for exactly what is kept.
    ///
    /// A duplicate, an unknown packet, or a packet past a logical bound costs
    /// the budget nothing: it is never charged in the first place.
    ///
    /// `scanned_under` is the recovery set ID the packet's header named when a
    /// scan under `budget` handed it over, and `None` for a packet from
    /// anywhere else. A scanned recovery payload the builder keeps has its
    /// scan authentication recorded; one it drops leaves none behind.
    pub(crate) fn add_packet_budgeted(
        &mut self,
        packet: Packet,
        offset: u64,
        scanned_under: Option<RecoverySetId>,
        budget: &PacketScanBudget,
    ) -> Result<PacketAdmission> {
        if !self.would_retain(&packet) {
            // Still goes through `add_packet`, which is where a Main packet from
            // a foreign recovery set is detected.
            return self.add_packet(packet, offset);
        }
        let bytes = packet_retained_bytes(&packet);
        budget.charge_retained(bytes)?;
        let scan_admission =
            scanned_under.and_then(|set_id| budget.scan_admission(&packet, &set_id));
        let admission = self.add_packet(packet, offset)?;
        if admission == PacketAdmission::Retained {
            if let Some(scan_admission) = scan_admission {
                scan_admission.record();
            }
        } else {
            budget.release_retained(bytes);
        }
        Ok(admission)
    }

    pub(crate) fn add_packet(&mut self, packet: Packet, _offset: u64) -> Result<PacketAdmission> {
        Ok(match packet {
            Packet::Main(main) => {
                if let Some(existing) = &self.main_packet {
                    if existing.recovery_set_id != main.recovery_set_id {
                        return Err(Par2Error::ConflictingRecoverySet);
                    }
                    // Duplicate main packet with same RSID: ignore
                    debug!("duplicate main packet (same recovery set ID), ignoring");
                    PacketAdmission::Duplicate
                } else {
                    let slice_size = Some(main.slice_size);
                    self.main_packet = Some(main);
                    for desc in self.files.values() {
                        settle_checksums(desc, &mut self.slice_checksums, slice_size);
                    }
                    PacketAdmission::Retained
                }
            }
            Packet::FileDescription(fd) => {
                let file_id = fd.file_id;
                if self.files.contains_key(&file_id) {
                    PacketAdmission::Duplicate
                } else if self.files.len() >= MAX_FILES_PER_SET {
                    // Bound the map before it grows: a Main packet cannot name
                    // more than MAX_FILES_PER_SET files, so descriptions past
                    // that describe files no repair can address.
                    warn!(
                        "discarding file description beyond the {MAX_FILES_PER_SET}-file set limit"
                    );
                    PacketAdmission::Rejected
                } else {
                    #[cfg(feature = "blake3")]
                    self.name_bytes.insert(file_id, fd.par2_name_bytes);
                    let slice_size = self.slice_size();
                    let desc = self.files.entry(file_id).or_insert(FileDescription {
                        file_id: fd.file_id,
                        hash_full: fd.hash_full,
                        hash_16k: fd.hash_16k,
                        length: fd.file_length,
                        par2_name: fd.par2_name,
                        filename: fd.filename,
                    });
                    settle_checksums(desc, &mut self.slice_checksums, slice_size);
                    PacketAdmission::Retained
                }
            }
            Packet::InputFileSliceChecksum(ifsc) => {
                if !self.slice_checksums.contains_key(&ifsc.file_id)
                    && self.slice_checksums.len() >= MAX_FILES_PER_SET
                {
                    warn!("discarding IFSC packet beyond the {MAX_FILES_PER_SET}-file set limit");
                    PacketAdmission::Rejected
                } else {
                    let slice_size = self.slice_size();
                    match take_checksums(
                        &self.files,
                        &mut self.slice_checksums,
                        slice_size,
                        ifsc.file_id,
                        ifsc.checksums,
                    ) {
                        ChecksumIntake::Held => PacketAdmission::Retained,
                        ChecksumIntake::Duplicate => PacketAdmission::Duplicate,
                        ChecksumIntake::Unfit => PacketAdmission::Rejected,
                    }
                }
            }
            Packet::RecoverySlice(rs) => {
                if rs.exponent > MAX_RECOVERY_EXPONENT {
                    // Outside the usable GF exponent domain, so this block can
                    // never take part in a solve. Refuse it before it claims a
                    // map slot.
                    warn!(
                        exponent = rs.exponent,
                        "discarding recovery block outside the usable exponent domain"
                    );
                    PacketAdmission::Rejected
                } else {
                    match self.recovery_slices.entry(rs.exponent) {
                        std::collections::btree_map::Entry::Occupied(_) => {
                            PacketAdmission::Duplicate
                        }
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(RecoverySlice {
                                exponent: rs.exponent,
                                data: rs.data,
                            });
                            PacketAdmission::Retained
                        }
                    }
                }
            }
            Packet::Creator(c) => {
                if self.creator.is_none() {
                    self.creator = Some(c.creator_id);
                    PacketAdmission::Retained
                } else {
                    PacketAdmission::Duplicate
                }
            }
            Packet::UnicodeFilename(name) => self.unicode_names.add(name),
            #[cfg(feature = "blake3")]
            Packet::Unknown { packet_type, body } if self.wants_extension(&packet_type, &body) => {
                self.extension_copies.push(body);
                PacketAdmission::Retained
            }
            #[cfg(feature = "blake3")]
            Packet::Unknown { packet_type, body }
                if crate::blake3_extension::is_extension_type(&packet_type) && !body.is_empty() =>
            {
                debug!("BLAKE3 extension copy already held or over the copy limit");
                PacketAdmission::Duplicate
            }
            Packet::Unknown { packet_type, .. } => {
                warn!("ignoring unknown packet type: {packet_type:02x?}");
                PacketAdmission::Rejected
            }
        })
    }

    pub(crate) fn build(mut self) -> Result<Par2FileSet> {
        let main = self.main_packet.ok_or(Par2Error::NoMainPacket)?;
        checked_slice_len(main.slice_size)?;
        self.unicode_names.apply(&mut self.files);
        for desc in self.files.values() {
            check_slice_padding(main.slice_size, desc)?;
        }

        // Validate recovery block data lengths against slice_size.
        // PAR2 spec requires each recovery block to be exactly slice_size bytes.
        // Wrong-sized recovery blocks are unusable and must not be zero-padded.
        let mut recovery_slices = self.recovery_slices;
        let slice_size = main.slice_size;

        recovery_slices.retain(|exp, rs| {
            let data_len = rs.data.len() as u64;
            if data_len != slice_size {
                warn!(
                    "recovery block exponent {exp}: data length {data_len} does not equal slice_size {slice_size}, discarding"
                );
                return false;
            }
            true
        });

        // Every held IFSC packet was settled against its description and the
        // slice size as each arrived.
        let slice_checksums = self.slice_checksums;

        #[cfg_attr(not(feature = "blake3"), allow(unused_mut))]
        let mut set = Par2FileSet {
            recovery_set_id: main.recovery_set_id,
            slice_size,
            recovery_file_ids: main.recovery_file_ids,
            non_recovery_file_ids: main.non_recovery_file_ids,
            files: self.files,
            slice_checksums,
            recovery_slices,
            creator: self.creator,
            unicode_names: self.unicode_names,
            extension: SetExtension::default(),
        };
        #[cfg(feature = "blake3")]
        {
            set.extension.index = crate::blake3_extension::authenticate_loaded(
                &set,
                &self.name_bytes,
                &self.extension_copies,
            );
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum;
    use crate::packet::header;
    use md5::{Digest, Md5};
    use tempfile::tempdir;

    /// Helper to build a complete valid packet (header + body).
    fn make_full_packet(packet_type: &[u8; 16], body: &[u8], recovery_set_id: [u8; 16]) -> Vec<u8> {
        let length = (header::HEADER_SIZE + body.len()) as u64;

        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&recovery_set_id);
        hash_input.extend_from_slice(packet_type);
        hash_input.extend_from_slice(body);

        let packet_hash: [u8; 16] = Md5::digest(&hash_input).into();

        let mut data = Vec::new();
        data.extend_from_slice(header::MAGIC);
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&packet_hash);
        data.extend_from_slice(&recovery_set_id);
        data.extend_from_slice(packet_type);
        data.extend_from_slice(body);
        data
    }

    fn make_main_body(slice_size: u64, file_ids: &[[u8; 16]]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&slice_size.to_le_bytes());
        body.extend_from_slice(&(file_ids.len() as u32).to_le_bytes());
        for id in file_ids {
            body.extend_from_slice(id);
        }
        body
    }

    fn make_file_desc_body(
        file_id: [u8; 16],
        hash_full: [u8; 16],
        hash_16k: [u8; 16],
        file_length: u64,
        filename: &str,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&file_id);
        body.extend_from_slice(&hash_full);
        body.extend_from_slice(&hash_16k);
        body.extend_from_slice(&file_length.to_le_bytes());
        body.extend_from_slice(filename.as_bytes());
        // Pad to multiple of 4
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body
    }

    fn make_ifsc_body(file_id: [u8; 16], checksums: &[(u32, [u8; 16])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&file_id);
        for &(crc, md5) in checksums {
            // PAR2 spec order: MD5 (16 bytes) then CRC32 (4 bytes)
            body.extend_from_slice(&md5);
            body.extend_from_slice(&crc.to_le_bytes());
        }
        body
    }

    /// Compute RSID as MD5 of main body (that's how PAR2 spec works).
    fn compute_rsid(main_body: &[u8]) -> [u8; 16] {
        Md5::digest(main_body).into()
    }

    fn crc_test_set(
        slice_size: u64,
        length: u64,
        checksums: Vec<SliceChecksum>,
    ) -> (Par2FileSet, FileId) {
        let file_id = FileId::from_bytes([0x7A; 16]);
        let description = FileDescription {
            file_id,
            hash_full: [0; 16],
            hash_16k: [0; 16],
            length,
            par2_name: "crc-test.bin".to_string(),
            filename: "crc-test.bin".to_string(),
        };
        let set = Par2FileSet {
            recovery_set_id: RecoverySetId::from_bytes([0; 16]),
            slice_size,
            recovery_file_ids: vec![file_id],
            non_recovery_file_ids: Vec::new(),
            files: std::collections::HashMap::from([(file_id, description)]),
            slice_checksums: std::collections::HashMap::from([(file_id, checksums)]),
            recovery_slices: std::collections::BTreeMap::new(),
            creator: None,
            unicode_names: Default::default(),
            extension: Default::default(),
        };
        (set, file_id)
    }

    #[test]
    fn incremental_scan_does_not_finish_after_error() {
        let dir = tempdir().unwrap();
        let mut scanner = Par2FileSetScanner::new(PacketScanLimits::default());
        assert!(scanner.scan_path(&dir.path().join("missing.par2")).is_err());
        assert!(scanner.finish().is_err());
    }

    #[test]
    fn incremental_scan_has_one_examined_packet_budget() {
        let dir = tempdir().unwrap();
        let body = make_main_body(4, &[]);
        let bytes = make_full_packet(header::TYPE_MAIN, &body, compute_rsid(&body));
        let path = dir.path().join("main.par2");
        std::fs::write(&path, bytes).unwrap();
        let mut scanner = Par2FileSetScanner::new(PacketScanLimits {
            max_examined_packets: 1,
            ..PacketScanLimits::default()
        });
        scanner.scan_path(&path).unwrap();
        assert!(scanner.scan_path(&path).is_err());
        assert!(scanner.finish().is_err());
    }

    #[test]
    fn loading_refuses_a_slice_size_no_buffer_can_hold() {
        let main_body = make_main_body(!3u64, &[]);
        let rsid = compute_rsid(&main_body);
        let stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        assert!(matches!(
            Par2FileSet::from_files(&[&stream]),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
        assert_eq!(checked_slice_len(4096).unwrap(), 4096);
        assert_eq!(
            checked_slice_len(1u64 << 32).is_ok(),
            cfg!(target_pointer_width = "64")
        );
    }

    #[test]
    fn a_slice_size_may_not_pad_a_small_file_without_end() {
        let gib = 1u64 << 30;
        // Up to 1 GiB, or whole slices, or padding within the file's length.
        for (slice, length) in [
            (gib, 1),
            (4 * gib, 0),
            (4 * gib, 4 * gib),
            (4 * gib, 3 * gib),
            (4 * gib, 6 * gib),
        ] {
            padding_allowed(slice, length, "a").unwrap();
        }
        for (slice, length) in [(gib + 4, 1), (4 * gib, gib), (1 << 62, 1)] {
            assert!(matches!(
                padding_allowed(slice, length, "a"),
                Err(Par2Error::ResourceLimitExceeded { .. })
            ));
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn loading_and_merging_refuse_a_tiny_file_in_a_huge_slice() {
        let id = [0x07; 16];
        let main_body = make_main_body(1 << 61, &[id]);
        let rsid = compute_rsid(&main_body);
        let main = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        let body = make_file_desc_body(id, [0xAA; 16], [0xAA; 16], 1, "file.bin");
        let description = make_full_packet(header::TYPE_FILE_DESC, &body, rsid);
        assert!(matches!(
            Par2FileSet::from_files(&[&main, &description]),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));

        let mut set = Par2FileSet::from_files(&[&main]).unwrap();
        let packets = crate::packet::scan_packets(&description, 0)
            .unwrap()
            .into_iter()
            .map(|(packet, _)| packet)
            .collect();
        assert!(matches!(
            set.merge_packets(packets),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
        assert!(set.files.is_empty());
    }

    /// Main, File Description, two fitting IFSC packets that differ, and one
    /// that does not fit, for an 8192-byte file in 4096-byte slices.
    struct IfscCase {
        file_id: FileId,
        main: Packet,
        description: Packet,
        fit_a: Packet,
        fit_b: Packet,
        unfit: Packet,
    }

    impl IfscCase {
        fn new() -> Self {
            let id = [0x07; 16];
            let main_body = make_main_body(4096, &[id]);
            let rsid = compute_rsid(&main_body);
            let packet = |packet_type: &[u8; 16], body: &[u8]| {
                let bytes = make_full_packet(packet_type, body, rsid);
                let mut packets = crate::packet::scan_packets(&bytes, 0).unwrap();
                assert_eq!(packets.len(), 1);
                packets.pop().unwrap().0
            };
            let fd_body = make_file_desc_body(id, [0xAA; 16], [0xAA; 16], 8192, "file.bin");
            Self {
                file_id: FileId::from_bytes(id),
                main: packet(header::TYPE_MAIN, &main_body),
                description: packet(header::TYPE_FILE_DESC, &fd_body),
                fit_a: packet(
                    header::TYPE_IFSC,
                    &make_ifsc_body(id, &[(1, [1; 16]), (2, [2; 16])]),
                ),
                fit_b: packet(
                    header::TYPE_IFSC,
                    &make_ifsc_body(id, &[(3, [3; 16]), (4, [4; 16])]),
                ),
                unfit: packet(
                    header::TYPE_IFSC,
                    &make_ifsc_body(id, &[(5, [5; 16]), (6, [6; 16]), (7, [7; 16])]),
                ),
            }
        }

        fn crcs(packet: &Packet) -> Vec<u32> {
            let Packet::InputFileSliceChecksum(ifsc) = packet else {
                panic!("an IFSC packet");
            };
            ifsc.checksums.iter().map(|c| c.crc32).collect()
        }

        /// The set built from `packets` in one call, and the set built from
        /// the first packet with each later one merged on its own.
        fn both_ways(packets: &[Packet]) -> (Par2FileSet, Par2FileSet) {
            let built = Par2FileSet::from_packets(packets.to_vec()).unwrap();
            let mut merged = Par2FileSet::from_packets(packets[..1].to_vec()).unwrap();
            for packet in &packets[1..] {
                merged.merge_packets(vec![packet.clone()]).unwrap();
            }
            (built, merged)
        }

        fn held_crcs(&self, set: &Par2FileSet) -> Option<Vec<u32>> {
            set.file_checksums(&self.file_id)
                .map(|checksums| checksums.iter().map(|c| c.crc32).collect())
        }
    }

    /// Building a set in one call holds the same IFSC checksums as starting
    /// from the Main packet and merging the rest one at a time, for two
    /// different IFSC packets of one file with its description anywhere
    /// among them.
    #[test]
    fn two_ifsc_packets_for_a_file_are_held_the_same_built_or_merged() {
        let case = IfscCase::new();
        let pairs = [
            (&case.fit_a, &case.fit_b),
            (&case.unfit, &case.fit_a),
            (&case.fit_a, &case.unfit),
        ];
        for (first, second) in pairs {
            for position in 0..3 {
                let mut rest = vec![first.clone(), second.clone()];
                rest.insert(position, case.description.clone());
                let mut packets = vec![case.main.clone()];
                packets.extend(rest);
                let (built, merged) = IfscCase::both_ways(&packets);
                assert_eq!(
                    case.held_crcs(&built),
                    case.held_crcs(&merged),
                    "first {:?}, second {:?}, description at {position}",
                    IfscCase::crcs(first),
                    IfscCase::crcs(second),
                );
            }
        }
    }

    /// A described file takes the first IFSC packet that fits it; one that
    /// does not fit is not held and does not block a later fitting one.
    #[test]
    fn a_described_file_takes_the_first_fitting_ifsc() {
        let case = IfscCase::new();
        let (built, merged) = IfscCase::both_ways(&[
            case.main.clone(),
            case.description.clone(),
            case.unfit.clone(),
            case.fit_a.clone(),
            case.fit_b.clone(),
        ]);
        for set in [built, merged] {
            assert_eq!(case.held_crcs(&set), Some(vec![1, 2]));
        }
    }

    /// An undescribed file holds the first IFSC packet that arrives; a later
    /// different one is ignored while it is held.
    #[test]
    fn an_undescribed_file_holds_the_first_ifsc() {
        let case = IfscCase::new();
        let (built, merged) =
            IfscCase::both_ways(&[case.main.clone(), case.unfit.clone(), case.fit_a.clone()]);
        for set in [built, merged] {
            assert_eq!(case.held_crcs(&set), Some(vec![5, 6, 7]));
        }
    }

    /// A description drops a held IFSC packet that does not fit it, after
    /// which a later fitting one is taken.
    #[test]
    fn a_description_drops_a_held_ifsc_that_does_not_fit() {
        let case = IfscCase::new();
        let packets = [
            case.main.clone(),
            case.unfit.clone(),
            case.description.clone(),
        ];
        let (built, mut merged) = IfscCase::both_ways(&packets);
        assert_eq!(case.held_crcs(&built), None);
        assert_eq!(case.held_crcs(&merged), None);
        merged.merge_packets(vec![case.fit_b.clone()]).unwrap();
        assert_eq!(case.held_crcs(&merged), Some(vec![3, 4]));
    }

    #[test]
    fn ifsc_count_is_compared_at_full_width() {
        // 2^32 + 2 slices: a count cut to 32 bits would read as 2.
        let file_id = [0x02; 16];
        let main_body = make_main_body(4, &[file_id]);
        let rsid = compute_rsid(&main_body);
        let length = ((1u64 << 32) + 2) * 4;
        let fd_body = make_file_desc_body(file_id, [0xAA; 16], [0xAA; 16], length, "big.bin");
        let ifsc_body = make_ifsc_body(file_id, &[(1, [1; 16]), (2, [2; 16])]);
        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, &ifsc_body, rsid));
        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        assert!(set.file_checksums(&FileId::from_bytes(file_id)).is_none());
    }

    #[test]
    fn build_par2_set_from_single_file() {
        let file_id_a = [0x01; 16];
        let main_body = make_main_body(4096, &[file_id_a]);
        let rsid = compute_rsid(&main_body);

        let fd_body = make_file_desc_body(file_id_a, [0xAA; 16], [0xAA; 16], 8192, "test.bin");
        let ifsc_body = make_ifsc_body(file_id_a, &[(0x1234, [0xCC; 16]), (0x5678, [0xDD; 16])]);
        let creator_body = b"TestApp\x00";

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_IFSC, &ifsc_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_CREATOR, creator_body, rsid));

        let set = Par2FileSet::from_files(&[&stream]).unwrap();

        assert_eq!(set.slice_size, 4096);
        assert_eq!(set.recovery_file_ids.len(), 1);
        assert_eq!(*set.recovery_file_ids[0].as_bytes(), file_id_a);

        let fd = set
            .file_description(&FileId::from_bytes(file_id_a))
            .unwrap();
        assert_eq!(fd.filename, "test.bin");
        assert_eq!(fd.length, 8192);

        let checksums = set.file_checksums(&FileId::from_bytes(file_id_a)).unwrap();
        assert_eq!(checksums.len(), 2);
        assert_eq!(checksums[0].crc32, 0x1234);

        assert_eq!(set.creator.as_deref(), Some("TestApp"));
        assert_eq!(set.recovery_block_count(), 0);
    }

    fn make_unicode_filename_body(file_id: [u8; 16], name: &str) -> Vec<u8> {
        let mut body = file_id.to_vec();
        for unit in name.encode_utf16() {
            body.extend_from_slice(&unit.to_le_bytes());
        }
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        body
    }

    /// A Main packet naming one file, its File Description spelled `ascii`,
    /// and one Unicode Filename packet per entry of `unicode`, in the order
    /// given, before or after the File Description.
    fn unicode_stream(ascii: &str, unicode: &[&str], unicode_first: bool) -> Vec<u8> {
        let file_id = [0x07; 16];
        let main_body = make_main_body(4096, &[file_id]);
        let rsid = compute_rsid(&main_body);
        let description = make_full_packet(
            header::TYPE_FILE_DESC,
            &make_file_desc_body(file_id, [0xAA; 16], [0xAA; 16], 4, ascii),
            rsid,
        );
        let names: Vec<u8> = unicode
            .iter()
            .flat_map(|name| {
                make_full_packet(
                    header::TYPE_UNICODE_FILENAME,
                    &make_unicode_filename_body(file_id, name),
                    rsid,
                )
            })
            .collect();
        let mut stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        if unicode_first {
            stream.extend_from_slice(&names);
            stream.extend_from_slice(&description);
        } else {
            stream.extend_from_slice(&description);
            stream.extend_from_slice(&names);
        }
        stream
    }

    #[test]
    fn a_unicode_filename_packet_overrides_a_lossy_file_description_spelling() {
        let dir = tempdir().unwrap();
        for unicode_first in [false, true] {
            let stream = unicode_stream("Bjork.mkv", &["Bj\u{f6}rk.mkv"], unicode_first);
            let path = dir.path().join(format!("set-{unicode_first}.par2"));
            std::fs::write(&path, &stream).unwrap();
            for set in [
                Par2FileSet::from_files(&[&stream]).unwrap(),
                Par2FileSet::from_paths(&[&path]).unwrap(),
            ] {
                let fd = set
                    .file_description(&FileId::from_bytes([0x07; 16]))
                    .unwrap();
                assert_eq!(
                    fd.par2_name, "Bj\u{f6}rk.mkv",
                    "unicode_first={unicode_first}"
                );
                assert_eq!(
                    fd.filename, "Bj\u{f6}rk.mkv",
                    "unicode_first={unicode_first}"
                );
                // Only the name changes.
                assert_eq!(fd.hash_full, [0xAA; 16]);
                assert_eq!(fd.length, 4);
            }
        }
    }

    #[test]
    fn disagreeing_unicode_filename_packets_leave_the_file_description_name() {
        for unicode_first in [false, true] {
            for names in [
                ["\u{dc}n\u{f6}.mkv", "\u{dc}n\u{e4}.mkv"],
                ["\u{dc}n\u{e4}.mkv", "\u{dc}n\u{f6}.mkv"],
            ] {
                let stream = unicode_stream("ascii.mkv", &names, unicode_first);
                let set = Par2FileSet::from_files(&[&stream]).unwrap();
                let fd = set
                    .file_description(&FileId::from_bytes([0x07; 16]))
                    .unwrap();
                assert_eq!(
                    fd.filename, "ascii.mkv",
                    "{names:?} unicode_first={unicode_first}"
                );
            }
        }
    }

    #[test]
    fn merging_a_unicode_filename_packet_renames_a_described_file() {
        let stream = unicode_stream("Bjork.mkv", &[], false);
        let mut set = Par2FileSet::from_files(&[&stream]).unwrap();
        let file_id = FileId::from_bytes([0x07; 16]);
        assert_eq!(
            set.file_description(&file_id).unwrap().filename,
            "Bjork.mkv"
        );

        let packet = crate::packet::UnicodeFilenamePacket::parse(&make_unicode_filename_body(
            [0x07; 16],
            "Bj\u{f6}rk.mkv",
        ))
        .unwrap();
        set.merge_packets(vec![Packet::UnicodeFilename(packet)])
            .unwrap();
        assert_eq!(
            set.file_description(&file_id).unwrap().filename,
            "Bj\u{f6}rk.mkv"
        );
    }

    fn unicode_packet(name: &str) -> Packet {
        Packet::UnicodeFilename(
            crate::packet::UnicodeFilenamePacket::parse(&make_unicode_filename_body(
                [0x07; 16], name,
            ))
            .unwrap(),
        )
    }

    fn description_packet(name: &str) -> Packet {
        Packet::FileDescription(
            crate::packet::FileDescriptionPacket::parse(&make_file_desc_body(
                [0x07; 16], [0xAA; 16], [0xAA; 16], 4, name,
            ))
            .unwrap(),
        )
    }

    #[test]
    fn a_disagreeing_unicode_name_in_a_later_merge_restores_the_file_description_name() {
        let file_id = FileId::from_bytes([0x07; 16]);
        let stream = unicode_stream("Bjork.mkv", &["Bj\u{f6}rk.mkv"], false);
        let mut set = Par2FileSet::from_files(&[&stream]).unwrap();
        assert_eq!(
            set.file_description(&file_id).unwrap().filename,
            "Bj\u{f6}rk.mkv"
        );

        set.merge_packets(vec![unicode_packet("Bj\u{e4}rk.mkv")])
            .unwrap();
        let fd = set.file_description(&file_id).unwrap();
        assert_eq!(fd.filename, "Bjork.mkv");
        assert_eq!(fd.par2_name, "Bjork.mkv");

        // A combined scan of the same packets agrees.
        let combined = unicode_stream("Bjork.mkv", &["Bj\u{f6}rk.mkv", "Bj\u{e4}rk.mkv"], false);
        let combined = Par2FileSet::from_files(&[&combined]).unwrap();
        assert_eq!(
            combined.file_description(&file_id).unwrap().filename,
            "Bjork.mkv"
        );
    }

    #[test]
    fn a_unicode_name_merged_before_its_file_description_is_applied_when_it_arrives() {
        let file_id = FileId::from_bytes([0x07; 16]);
        // The index carries the Main packet only.
        let main_body = make_main_body(4096, &[[0x07; 16]]);
        let rsid = compute_rsid(&main_body);
        let stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        let mut set = Par2FileSet::from_files(&[&stream]).unwrap();
        assert!(set.file_description(&file_id).is_none());

        set.merge_packets(vec![unicode_packet("Bj\u{f6}rk.mkv")])
            .unwrap();
        set.merge_packets(vec![description_packet("Bjork.mkv")])
            .unwrap();
        assert_eq!(
            set.file_description(&file_id).unwrap().filename,
            "Bj\u{f6}rk.mkv"
        );
    }

    #[test]
    fn build_par2_set_from_multiple_files() {
        let file_id_a = [0x01; 16];
        let main_body = make_main_body(1024, &[file_id_a]);
        let rsid = compute_rsid(&main_body);

        // File 1: main + file desc
        let mut file1 = Vec::new();
        file1.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        let fd_body = make_file_desc_body(file_id_a, [0; 16], [0; 16], 2048, "data.bin");
        file1.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));

        // File 2: recovery slice
        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes()); // exponent 0
        recovery_body.extend_from_slice(&[0xAB; 1024]); // recovery data
        let mut file2 = Vec::new();
        file2.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        file2.extend_from_slice(&make_full_packet(
            header::TYPE_RECOVERY,
            &recovery_body,
            rsid,
        ));

        let set = Par2FileSet::from_files(&[&file1[..], &file2[..]]).unwrap();
        assert_eq!(set.files.len(), 1);
        assert_eq!(set.recovery_block_count(), 1);
        assert!(set.recovery_slices.contains_key(&0));
    }

    #[test]
    fn build_par2_set_from_paths_keeps_recovery_file_backed() {
        let file_id_a = [0x01; 16];
        let main_body = make_main_body(1024, &[file_id_a]);
        let rsid = compute_rsid(&main_body);

        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes());
        recovery_body.extend_from_slice(&[0xAB; 1024]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(
            header::TYPE_RECOVERY,
            &recovery_body,
            rsid,
        ));

        let dir = tempdir().unwrap();
        let path = dir.path().join("sample.par2");
        std::fs::write(&path, &stream).unwrap();

        let set = Par2FileSet::from_paths(&[path]).unwrap();
        let recovery = set.recovery_slices.get(&0).unwrap();
        assert!(recovery.data.as_bytes().is_none());

        let mut head = vec![0u8; 16];
        recovery.data.read_range_padded(0, &mut head).unwrap();
        assert_eq!(head, vec![0xAB; 16]);
    }

    /// `from_paths` keeps a recovery packet whatever set it names, so a
    /// volume from another set lands in the inventory under its exponent.
    /// Its packet hash covers that other set's ID, so validating it under
    /// this set's ID must fail: when the scan read it moments ago and must
    /// hash it again, and when the scan vouched for it on a settled volume
    /// whose stat is unchanged. The vouching holds only for the set ID and
    /// exponent the scan hashed it under.
    #[test]
    fn a_foreign_recovery_packet_fails_validation_fresh_and_cached() {
        let file_id = [0x01; 16];
        let main_a = make_main_body(1024, &[file_id]);
        let rsid_a = compute_rsid(&main_a);
        let main_b = make_main_body(2048, &[file_id]);
        let rsid_b = compute_rsid(&main_b);
        assert_ne!(rsid_a, rsid_b);

        let mut recovery_body = 5u32.to_le_bytes().to_vec();
        recovery_body.extend_from_slice(&[0xCD; 1024]);
        let index_a = make_full_packet(header::TYPE_MAIN, &main_a, rsid_a);
        let volume_b = make_full_packet(header::TYPE_RECOVERY, &recovery_body, rsid_b);

        for settled in [false, true] {
            let dir = tempdir().unwrap();
            let index_path = dir.path().join("fixture_set_a.par2");
            let volume_path = dir.path().join("fixture_set_b.vol05+01.par2");
            std::fs::write(&index_path, &index_a).unwrap();
            std::fs::write(&volume_path, &volume_b).unwrap();
            if settled {
                // An mtime far in the past: the scan's fingerprint has
                // settled, so it records its authentication.
                std::fs::File::options()
                    .write(true)
                    .open(&volume_path)
                    .unwrap()
                    .set_times(std::fs::FileTimes::new().set_modified(
                        std::time::SystemTime::UNIX_EPOCH
                            + std::time::Duration::from_secs(1_700_000_000),
                    ))
                    .unwrap();
            }

            let set = Par2FileSet::from_paths(&[&index_path, &volume_path]).unwrap();
            assert_eq!(set.recovery_set_id.as_bytes(), &rsid_a);
            let slice = set
                .recovery_slices
                .get(&5)
                .expect("the builder keeps the foreign packet");
            assert!(slice.data.as_bytes().is_none(), "payload stays file-backed");

            assert!(
                !slice
                    .data
                    .validate_packet_hash(set.recovery_set_id.as_bytes(), 5)
                    .unwrap(),
                "settled={settled}: a packet of another set fails under this set's ID"
            );
            assert!(
                !slice.data.validate_packet_hash(&rsid_b, 6).unwrap(),
                "settled={settled}: the right set under another exponent fails"
            );
            assert!(
                slice.data.validate_packet_hash(&rsid_b, 5).unwrap(),
                "settled={settled}: the set and exponent it was hashed under pass"
            );
        }
    }

    #[test]
    fn no_main_packet_error() {
        let rsid = [0; 16];
        let creator_body = b"test";
        let stream = make_full_packet(header::TYPE_CREATOR, creator_body, rsid);

        let err = Par2FileSet::from_files(&[&stream]).unwrap_err();
        assert!(matches!(err, Par2Error::NoMainPacket));
    }

    #[test]
    fn conflicting_recovery_set_error() {
        let main_body_1 = make_main_body(1024, &[]);
        let rsid_1 = compute_rsid(&main_body_1);
        let main_body_2 = make_main_body(2048, &[]);
        let rsid_2 = compute_rsid(&main_body_2);

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body_1, rsid_1));
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body_2, rsid_2));

        let err = Par2FileSet::from_files(&[&stream]).unwrap_err();
        assert!(matches!(err, Par2Error::ConflictingRecoverySet));
    }

    #[test]
    fn slice_count_calculation() {
        let main_body = make_main_body(1000, &[]);
        let rsid = compute_rsid(&main_body);
        let stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        let set = Par2FileSet::from_files(&[&stream]).unwrap();

        assert_eq!(set.slice_count_for_file(0), 0);
        assert_eq!(set.slice_count_for_file(1), 1);
        assert_eq!(set.slice_count_for_file(999), 1);
        assert_eq!(set.slice_count_for_file(1000), 1);
        assert_eq!(set.slice_count_for_file(1001), 2);
        assert_eq!(set.slice_count_for_file(3000), 3);
    }

    #[test]
    fn expected_file_crc32_handles_empty_and_exact_slices() {
        let (empty_set, empty_id) = crc_test_set(4, 0, Vec::new());
        assert_eq!(
            empty_set.expected_file_crc32(empty_id),
            Some(checksum::crc32(&[]))
        );

        let (mut empty_without_ifsc, empty_id) = crc_test_set(4, 0, Vec::new());
        empty_without_ifsc.slice_checksums.clear();
        assert_eq!(
            empty_without_ifsc.expected_file_crc32(empty_id),
            Some(checksum::crc32(&[]))
        );

        let data = b"exactly-four-bytes";
        let (set, file_id) = crc_test_set(
            6,
            data.len() as u64,
            vec![
                SliceChecksum {
                    crc32: checksum::crc32(&data[..6]),
                    md5: [0; 16],
                },
                SliceChecksum {
                    crc32: checksum::crc32(&data[6..12]),
                    md5: [0; 16],
                },
                SliceChecksum {
                    crc32: checksum::crc32(&data[12..]),
                    md5: [0; 16],
                },
            ],
        );
        assert_eq!(
            set.expected_file_crc32(file_id),
            Some(checksum::crc32(data))
        );
    }

    #[test]
    fn expected_file_crc32_unpads_short_final_slice_before_combining() {
        let data = b"abcdefghij";
        let (set, file_id) = crc_test_set(
            4,
            data.len() as u64,
            vec![
                SliceChecksum {
                    crc32: checksum::crc32(&data[..4]),
                    md5: [0; 16],
                },
                SliceChecksum {
                    crc32: checksum::crc32(&data[4..8]),
                    md5: [0; 16],
                },
                SliceChecksum {
                    crc32: checksum::crc32_padded(&data[8..], 4),
                    md5: [0; 16],
                },
            ],
        );

        assert_eq!(
            set.expected_file_crc32(file_id),
            Some(checksum::crc32(data))
        );
    }

    #[test]
    fn expected_file_crc32_matches_randomized_direct_file_crc32() {
        let mut seed = 0xD1CE_BAAD_F00D_CAFEu64;
        for case in 0..128usize {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let slice_size = 1 + (seed as usize % 257);
            let length = 1 + ((seed >> 16) as usize % 4096) + case;
            let mut data = vec![0u8; length];
            for byte in &mut data {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
            let checksums = data
                .chunks(slice_size)
                .map(|slice| {
                    let mut state = checksum::SliceChecksumState::new();
                    state.update(slice);
                    let (crc32, md5) = state.finalize(Some(slice_size as u64));
                    SliceChecksum { crc32, md5 }
                })
                .collect();
            let (set, file_id) = crc_test_set(slice_size as u64, length as u64, checksums);

            assert_eq!(
                set.expected_file_crc32(file_id),
                Some(checksum::crc32(&data)),
                "case={case} slice_size={slice_size} length={length}"
            );
        }
    }

    #[test]
    fn expected_file_crc32_rejects_absent_or_inconsistent_metadata() {
        let data = b"five!";
        let checksums = vec![SliceChecksum {
            crc32: checksum::crc32_padded(data, 4),
            md5: [0; 16],
        }];
        let (mut set, file_id) = crc_test_set(4, data.len() as u64, checksums);
        assert_eq!(set.expected_file_crc32(file_id), None);

        set.slice_checksums.clear();
        assert_eq!(set.expected_file_crc32(file_id), None);

        let (mut no_description, file_id) = crc_test_set(4, 0, Vec::new());
        no_description.files.clear();
        assert_eq!(no_description.expected_file_crc32(file_id), None);

        let (zero_slice_size, file_id) = crc_test_set(0, 0, Vec::new());
        assert_eq!(zero_slice_size.expected_file_crc32(file_id), None);
    }

    #[test]
    fn merge_packets_adds_recovery() {
        let file_id_a = [0x01; 16];
        let main_body = make_main_body(1024, &[file_id_a]);
        let rsid = compute_rsid(&main_body);

        let mut file1 = Vec::new();
        file1.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        let fd_body = make_file_desc_body(file_id_a, [0; 16], [0; 16], 2048, "data.bin");
        file1.extend_from_slice(&make_full_packet(header::TYPE_FILE_DESC, &fd_body, rsid));

        let mut set = Par2FileSet::from_files(&[&file1[..]]).unwrap();
        assert_eq!(set.recovery_block_count(), 0);

        // Build recovery packet
        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes()); // exponent 0
        recovery_body.extend_from_slice(&[0xAB; 1024]);
        let mut file2 = Vec::new();
        file2.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        file2.extend_from_slice(&make_full_packet(
            header::TYPE_RECOVERY,
            &recovery_body,
            rsid,
        ));

        let packets: Vec<_> = crate::packet::scan_packets(&file2, 0)
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();

        let result = set.merge_packets(packets).unwrap();
        assert_eq!(result.new_recovery_slices, 1);
        assert_eq!(result.duplicates_ignored, 1); // duplicate main
        assert_eq!(set.recovery_block_count(), 1);
    }

    #[test]
    fn merge_packets_rejects_conflicting_rsid() {
        let file_id_a = [0x01; 16];
        let main_body = make_main_body(1024, &[file_id_a]);
        let rsid = compute_rsid(&main_body);

        let stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        let mut set = Par2FileSet::from_files(&[&stream[..]]).unwrap();

        // Different main body = different RSID
        let other_main_body = make_main_body(2048, &[file_id_a]);
        let other_rsid = compute_rsid(&other_main_body);
        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes());
        recovery_body.extend_from_slice(&[0xAB; 2048]);
        let mut other_stream = make_full_packet(header::TYPE_RECOVERY, &recovery_body, other_rsid);
        other_stream.extend_from_slice(&make_full_packet(
            header::TYPE_MAIN,
            &other_main_body,
            other_rsid,
        ));

        let packets: Vec<_> = crate::packet::scan_packets(&other_stream, 0)
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();

        let err = set.merge_packets(packets).unwrap_err();
        assert!(matches!(err, Par2Error::ConflictingRecoverySet));
        assert_eq!(set.recovery_block_count(), 0);
    }

    #[test]
    fn merge_packets_deduplicates() {
        let file_id_a = [0x01; 16];
        let main_body = make_main_body(1024, &[file_id_a]);
        let rsid = compute_rsid(&main_body);

        let mut recovery_body = Vec::new();
        recovery_body.extend_from_slice(&0u32.to_le_bytes());
        recovery_body.extend_from_slice(&[0xAB; 1024]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(
            header::TYPE_RECOVERY,
            &recovery_body,
            rsid,
        ));

        let mut set = Par2FileSet::from_files(&[&stream[..]]).unwrap();
        assert_eq!(set.recovery_block_count(), 1);

        // Merge the same recovery block again
        let packets: Vec<_> = crate::packet::scan_packets(&stream, 0)
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();

        let result = set.merge_packets(packets).unwrap();
        assert_eq!(result.new_recovery_slices, 0);
        assert_eq!(result.duplicates_ignored, 2); // main + recovery
        assert_eq!(set.recovery_block_count(), 1);
    }

    #[test]
    fn duplicate_main_same_rsid_accepted() {
        let main_body = make_main_body(4096, &[]);
        let rsid = compute_rsid(&main_body);

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));
        stream.extend_from_slice(&make_full_packet(header::TYPE_MAIN, &main_body, rsid));

        // Should succeed (duplicate with same RSID is ok)
        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        assert_eq!(set.slice_size, 4096);
    }

    fn make_recovery_body(exponent: u32, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&exponent.to_le_bytes());
        body.extend_from_slice(payload);
        body
    }

    /// Exponents outside the usable GF domain describe no recoverable block, so
    /// they must be refused before they claim a slot in the recovery map.
    #[test]
    fn recovery_exponents_outside_the_usable_domain_are_discarded() {
        let main_body = make_main_body(4, &[]);
        let rsid = compute_rsid(&main_body);

        let mut stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        for exponent in [
            0u32,
            MAX_RECOVERY_EXPONENT,
            MAX_RECOVERY_EXPONENT + 1,
            u32::MAX,
        ] {
            stream.extend_from_slice(&make_full_packet(
                header::TYPE_RECOVERY,
                &make_recovery_body(exponent, &[0xAB; 4]),
                rsid,
            ));
        }

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        assert_eq!(set.recovery_block_count(), 2);
        assert!(set.recovery_slices.contains_key(&0));
        assert!(set.recovery_slices.contains_key(&MAX_RECOVERY_EXPONENT));
        assert!(
            !set.recovery_slices
                .contains_key(&(MAX_RECOVERY_EXPONENT + 1))
        );
    }

    /// Redundant critical packets are what a real multi-volume set is mostly
    /// made of. They have to cost work but not retention, or the retained
    /// budget would be spent on copies of the same few packets.
    #[test]
    fn duplicate_packets_do_not_consume_the_retained_packet_budget() {
        let file_id = [0x31; 16];
        let main_body = make_main_body(4, &[file_id]);
        let rsid = compute_rsid(&main_body);
        let fd = make_full_packet(
            header::TYPE_FILE_DESC,
            &make_file_desc_body(file_id, [0xAA; 16], [0xAA; 16], 4, "dup.bin"),
            rsid,
        );
        let ifsc = make_full_packet(
            header::TYPE_IFSC,
            &make_ifsc_body(file_id, &[(0x1234, [0xCC; 16])]),
            rsid,
        );

        let mut stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        for _ in 0..2_000 {
            stream.extend_from_slice(&fd);
            stream.extend_from_slice(&ifsc);
        }

        // Exactly the logical inventory: Main + one File Description + one IFSC.
        let limits = PacketScanLimits::default().with_max_retained_packets(3);
        let set = Par2FileSet::from_files_with_limits(&[&stream], limits).unwrap();
        assert_eq!(set.files.len(), 1);
        assert_eq!(set.slice_checksums.len(), 1);
    }

    /// A Unicode name is charged for what adopting it allocates, so a long
    /// name beside a short File Description name cannot slip past the limit.
    #[test]
    fn adopting_a_long_unicode_name_is_charged_to_the_metadata_budget() {
        let long = format!("{}.mkv", "\u{1}".repeat(4096));
        let stream = unicode_stream("a.mkv", &[&long], false);
        let fits = Par2FileSet::from_files(&[&stream]).unwrap();
        let fd = fits
            .file_description(&FileId::from_bytes([0x07; 16]))
            .unwrap();
        // Control characters escape to three bytes each.
        assert_eq!(fd.filename.len(), 3 * 4096 + 4);

        let without_name = unicode_stream("a.mkv", &[], false);
        let mut limit = 1usize;
        while Par2FileSet::from_files_with_limits(
            &[&without_name],
            PacketScanLimits::default().with_max_retained_metadata_bytes(limit),
        )
        .is_err()
        {
            limit *= 2;
        }
        // Room for the File Description and the stored name, not for adopting it.
        let limit = limit + long.len() * 2;
        assert!(matches!(
            Par2FileSet::from_files_with_limits(
                &[&stream],
                PacketScanLimits::default().with_max_retained_metadata_bytes(limit),
            ),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }

    /// One budget spans every input, so redundancy spread across volumes is
    /// counted once for the load rather than once per file.
    #[test]
    fn the_retained_budget_is_shared_across_every_input_file() {
        let main_body = make_main_body(4, &[]);
        let rsid = compute_rsid(&main_body);

        let build = |exponents: std::ops::Range<u32>| {
            let mut stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
            for exponent in exponents {
                stream.extend_from_slice(&make_full_packet(
                    header::TYPE_RECOVERY,
                    &make_recovery_body(exponent, &[0xAB; 4]),
                    rsid,
                ));
            }
            stream
        };
        let first = build(0..5);
        let second = build(5..10);

        // Main plus five recovery blocks fits either file on its own.
        let limits = PacketScanLimits::default().with_max_retained_packets(6);
        assert_eq!(
            Par2FileSet::from_files_with_limits(&[&first], limits)
                .unwrap()
                .recovery_block_count(),
            5
        );
        assert_eq!(
            Par2FileSet::from_files_with_limits(&[&second], limits)
                .unwrap()
                .recovery_block_count(),
            5
        );

        // Together they need eleven, and the shared budget refuses them.
        let error = Par2FileSet::from_files_with_limits(&[&first, &second], limits).unwrap_err();
        assert!(matches!(error, Par2Error::ResourceLimitExceeded { .. }));

        let limits = limits.with_max_retained_packets(11);
        assert_eq!(
            Par2FileSet::from_files_with_limits(&[&first, &second], limits)
                .unwrap()
                .recovery_block_count(),
            10
        );
    }

    /// A set right up against the documented ceilings still loads.
    #[test]
    fn an_inventory_near_the_documented_recovery_ceiling_still_loads() {
        let main_body = make_main_body(4, &[]);
        let rsid = compute_rsid(&main_body);
        let mut stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        // A slice of the domain rather than all 65,536: the full-scale run lives
        // in the repairer's reproduction test, which owns the slow path.
        for exponent in (MAX_RECOVERY_EXPONENT - 999)..=MAX_RECOVERY_EXPONENT {
            stream.extend_from_slice(&make_full_packet(
                header::TYPE_RECOVERY,
                &make_recovery_body(exponent, &[0xAB; 4]),
                rsid,
            ));
        }

        let set = Par2FileSet::from_files(&[&stream]).unwrap();
        assert_eq!(set.recovery_block_count(), 1_000);
        assert!(set.recovery_slices.contains_key(&MAX_RECOVERY_EXPONENT));
    }

    /// A refused load yields an error and nothing else. There is no partially
    /// built set to observe, by construction: the builder is consumed to
    /// produce a `Par2FileSet` and the error path never reaches that point.
    #[test]
    fn a_refused_load_produces_no_file_set_at_all() {
        let main_body = make_main_body(4, &[]);
        let rsid = compute_rsid(&main_body);
        let mut stream = make_full_packet(header::TYPE_MAIN, &main_body, rsid);
        for exponent in 0..32u32 {
            stream.extend_from_slice(&make_full_packet(
                header::TYPE_RECOVERY,
                &make_recovery_body(exponent, &[0xAB; 4]),
                rsid,
            ));
        }

        let limits = PacketScanLimits::default().with_max_retained_packets(4);
        let outcome = Par2FileSet::from_files_with_limits(&[&stream], limits);
        assert!(matches!(
            outcome,
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
        assert!(outcome.is_err(), "no Par2FileSet is reachable from Err");

        let dir = tempdir().unwrap();
        let path = dir.path().join("refused.par2");
        std::fs::write(&path, &stream).unwrap();
        assert!(matches!(
            Par2FileSet::from_paths_with_limits(&[path], limits),
            Err(Par2Error::ResourceLimitExceeded { .. })
        ));
    }
}
