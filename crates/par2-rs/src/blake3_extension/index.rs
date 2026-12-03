//! The BLAKE3 index without parity file paths, for callers that meet the
//! set's packets as bytes and read its members and volumes themselves.

use std::collections::{BTreeMap, BTreeSet};

use crate::packet::{Packet, PacketHeader, PacketType, parse_packet};
use crate::{
    FileAccess, FileId, Par2Error, Par2FileSet, RecoverySetId, RecoverySlice, RepairPlan, Result,
    VerificationResult,
};

use super::{
    Blake3Pin, Digest, Index, MAX_CRITICAL_BYTES, MAX_PACKET, MAX_PACKETS, PACKET_TYPE,
    full_digest, metadata_digest, recovery_prefix, same_metadata, supported_slice_size,
    tree_layout, unavailable,
};

/// What [`Blake3IndexBuilder::offer_packet`] did with one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketOffer {
    /// Another recovery set's packet, or a type the index does not use
    /// (recovery, creator, Unicode filename and other packets).
    Ignored,
    /// The header does not parse, its length is not the packet's, the
    /// packet exceeds 8 MiB, or its MD5 fails. Another copy may replace it.
    Damaged,
    /// A Main, File Description or IFSC packet, retained for authentication.
    Critical,
    /// A critical packet with the same bytes as one already retained, or an
    /// extension copy whose header names the accepted copy's packet hash and
    /// length. Neither adds anything.
    Duplicate,
    /// The extension copy, accepted.
    Extension,
    /// An extension copy whose BLAKE3 differs from the pin: skipped.
    Unpinned,
    /// An extension copy whose MD5 passes but whose body does not decode:
    /// skipped.
    Undecodable,
}

/// Collects the packets of one PAR2 set as byte strings and builds a
/// [`Blake3Index`] from them, with the trust model of
/// [`Blake3Verifier::open_unpinned`](super::Blake3Verifier::open_unpinned)
/// or, when built with [`pinned`](Self::pinned), of
/// [`Blake3Verifier::open`](super::Blake3Verifier::open).
///
/// The extension authenticates the set's Main, File Description and IFSC
/// packets by a digest over their exact bytes, so those packets are offered
/// too, not only the extension: offer every complete packet met, in any
/// order and from any volume. Copies are handled as the path-based open
/// handles them: a copy whose MD5 fails is dropped, a copy that repeats
/// what was accepted is not hashed again, and two decodable extension
/// copies that differ fail the offer of the second.
pub struct Blake3IndexBuilder {
    set_id: RecoverySetId,
    pin: Option<Blake3Pin>,
    offered: usize,
    critical_bytes: usize,
    critical_digests: BTreeSet<Digest>,
    critical: Vec<Packet>,
    /// The accepted extension copy: its header hash and length, decoded.
    chosen: Option<([u8; 16], u64, Index, Blake3Pin)>,
    unpinned_copy: bool,
    undecodable_copy: bool,
}

impl Blake3IndexBuilder {
    /// A builder for set `set_id` under the standard PAR2 integrity trust
    /// model: the digests detect disagreement but grant no independent
    /// provenance.
    pub fn new(set_id: RecoverySetId) -> Self {
        Self {
            set_id,
            pin: None,
            offered: 0,
            critical_bytes: 0,
            critical_digests: BTreeSet::new(),
            critical: Vec::new(),
            chosen: None,
            unpinned_copy: false,
            undecodable_copy: false,
        }
    }

    /// A builder that accepts only an extension copy whose BLAKE3 equals
    /// `pin`. Obtain the pin through a trusted channel.
    pub fn pinned(set_id: RecoverySetId, pin: Blake3Pin) -> Self {
        Self {
            pin: Some(pin),
            ..Self::new(set_id)
        }
    }

    /// Whether an extension copy has been accepted.
    pub fn has_extension(&self) -> bool {
        self.chosen.is_some()
    }

    /// Offer one complete packet, header included.
    ///
    /// Nothing of a recovery or other ignored packet is kept or copied. Of a
    /// critical packet the builder keeps its parsed form and a 32-byte
    /// digest of its bytes; of the accepted extension copy, its decoded
    /// index. The packet bytes themselves are not retained.
    ///
    /// Fails when a second decodable extension copy differs from the
    /// accepted one, when more than one million packets are offered, or when
    /// the distinct critical packets retained exceed 32 MiB. Every other
    /// outcome is reported in the returned [`PacketOffer`].
    pub fn offer_packet(&mut self, packet: &[u8]) -> Result<PacketOffer> {
        self.offered += 1;
        if self.offered > MAX_PACKETS {
            return Err(unavailable("packet scan exceeds one million packets"));
        }
        let Ok(header) = PacketHeader::parse(packet, 0) else {
            return Ok(PacketOffer::Damaged);
        };
        if header.length != packet.len() as u64 {
            return Ok(PacketOffer::Damaged);
        }
        match header.packet_type {
            _ if header.recovery_set_id != self.set_id => Ok(PacketOffer::Ignored),
            PacketType::Unknown(PACKET_TYPE) if self.repeats_extension(&header) => {
                Ok(PacketOffer::Duplicate)
            }
            PacketType::Main
            | PacketType::FileDescription
            | PacketType::InputFileSliceChecksum
            | PacketType::Unknown(PACKET_TYPE) => {
                if packet.len() > MAX_PACKET || header.validate_hash(packet, 0).is_err() {
                    Ok(PacketOffer::Damaged)
                } else {
                    self.offer_valid(&header, packet, 0)
                }
            }
            _ => Ok(PacketOffer::Ignored),
        }
    }

    /// Whether `header` names the accepted extension copy's packet hash and
    /// length; such a copy is not read.
    pub(super) fn repeats_extension(&self, header: &PacketHeader) -> bool {
        self.chosen.as_ref().is_some_and(|(md5, length, _, _)| {
            *md5 == header.packet_hash && *length == header.length
        })
    }

    /// Take a critical or extension packet of this set whose MD5 passed.
    pub(super) fn offer_valid(
        &mut self,
        header: &PacketHeader,
        packet: &[u8],
        offset: u64,
    ) -> Result<PacketOffer> {
        if header.packet_type == PacketType::Unknown(PACKET_TYPE) {
            // Only a copy that matches the pin, when there is one, and
            // decodes is a candidate; any other copy is damage another copy
            // may replace.
            let pin = Blake3Pin(blake3::hash(packet));
            if self.pin.is_some_and(|trusted| trusted != pin) {
                self.unpinned_copy = true;
                return Ok(PacketOffer::Unpinned);
            }
            let Ok(decoded) = Index::decode(packet) else {
                self.undecodable_copy = true;
                return Ok(PacketOffer::Undecodable);
            };
            // Same bytes are skipped before this, so a second valid copy
            // differs.
            if self.chosen.is_some() {
                return Err(unavailable("conflicting extension packets"));
            }
            self.chosen = Some((header.packet_hash, header.length, decoded, pin));
            return Ok(PacketOffer::Extension);
        }
        let Ok((parsed, _)) = parse_packet(packet, offset) else {
            return Ok(PacketOffer::Damaged);
        };
        if !self
            .critical_digests
            .insert(*blake3::hash(packet).as_bytes())
        {
            return Ok(PacketOffer::Duplicate);
        }
        self.critical_bytes += packet.len();
        if self.critical_bytes > MAX_CRITICAL_BYTES {
            return Err(unavailable("retained critical packets exceed 32 MiB"));
        }
        self.critical.push(parsed);
        Ok(PacketOffer::Critical)
    }

    /// Authenticate the offered critical packets against the accepted
    /// extension and bind it to `set`.
    ///
    /// Fails when no usable extension copy was offered, when the distinct
    /// critical packets offered do not match the extension's metadata
    /// digest, or when they do not describe `set`. The caller can then fall
    /// back to the legacy PAR2 checks.
    pub fn finish(self, set: &Par2FileSet) -> Result<Blake3Index> {
        supported_slice_size(set.slice_size)?;
        let Some((_, _, index, pin)) = self.chosen else {
            return Err(unavailable(if self.unpinned_copy {
                "extension differs from its trusted pin"
            } else if self.undecodable_copy {
                "no extension copy decodes"
            } else {
                "extension packet absent"
            }));
        };
        if index.metadata != metadata_digest(&self.critical_digests) {
            return Err(unavailable(
                "legacy critical packets differ from the extension",
            ));
        }
        let metadata = Par2FileSet::from_packets(self.critical)?;
        if !same_metadata(&metadata, set) {
            return Err(unavailable(
                "loaded set does not match authenticated critical packets",
            ));
        }
        if index.files.len() != set.recovery_file_ids.len() {
            return Err(unavailable("file digest count differs from Main"));
        }
        super::verify::validate_sources(set, index.slices.len())?;
        Ok(Blake3Index {
            metadata,
            index,
            pin,
        })
    }
}

/// An authenticated BLAKE3 index bound to one set's metadata, holding no
/// files. Built by [`Blake3IndexBuilder`]; a
/// [`Blake3Verifier`](super::Blake3Verifier) holds one too
/// ([`Blake3Verifier::index`](super::Blake3Verifier::index)).
#[cfg_attr(test, derive(Clone))]
pub struct Blake3Index {
    pub(super) metadata: Par2FileSet,
    pub(super) index: Index,
    pin: Blake3Pin,
}

impl Blake3Index {
    /// The pin of the accepted extension copy: the BLAKE3 of the complete
    /// packet, header included. It is the value a pinned open
    /// ([`Blake3IndexBuilder::pinned`],
    /// [`Blake3Verifier::open`](super::Blake3Verifier::open)) checks, and the
    /// value creation returns. Publish it through a channel independent of
    /// the set, such as the listing that names the set's files, for it to add
    /// any authenticity.
    pub fn pin(&self) -> Blake3Pin {
        self.pin
    }

    /// Digests of the full file and of its first 16 KiB, respectively.
    ///
    /// The prefix digest is always the canonical BLAKE3 of those bytes. The
    /// full digest is the canonical BLAKE3 of the file when the slice size is
    /// a power of two of at least 1024 bytes; for other slice sizes it is a
    /// keyed BLAKE3 of the file's slice digests.
    pub fn file_hashes(&self, id: &FileId) -> Option<([u8; 32], [u8; 32])> {
        let index = self
            .metadata
            .recovery_file_ids
            .iter()
            .position(|file| file == id)?;
        let hashes = self.index.files[index];
        Some((hashes.full, hashes.prefix))
    }

    /// Embedded slice digests for one protected file, in file order.
    pub fn file_digests(&self, id: &FileId) -> Option<&[[u8; 32]]> {
        let mut offset = 0;
        for file_id in &self.metadata.recovery_file_ids {
            let count = self.metadata.files[file_id]
                .length
                .div_ceil(self.metadata.slice_size) as usize;
            if file_id == id {
                return Some(&self.index.slices[offset..offset + count]);
            }
            offset += count;
        }
        None
    }

    /// Whether `bytes`, read as slice `index` of file `id`, match the
    /// embedded digest for that slice. `false` for an unknown file or slice.
    /// `bytes` is the slice without padding: a file's last slice is shorter.
    pub fn slice_matches(&self, id: &FileId, index: usize, bytes: &[u8]) -> bool {
        let (Some(desc), Some(digests)) = (self.metadata.files.get(id), self.file_digests(id))
        else {
            return false;
        };
        let Some(expected) = digests.get(index) else {
            return false;
        };
        let slice_size = self.metadata.slice_size;
        if bytes.is_empty() || bytes.len() as u64 > slice_size {
            return false;
        }
        &super::slice_value(desc.length, slice_size, index as u64 * slice_size, bytes) == expected
    }

    /// Recovery exponents the index carries a digest for, ascending.
    pub fn recovery_exponents(&self) -> impl Iterator<Item = u32> + '_ {
        self.index.rows.keys().copied()
    }

    /// The packet hash (header MD5) the index records for recovery block
    /// `exponent`. A recovery packet whose header names another hash is not
    /// the block the index describes.
    pub fn recovery_packet_hash(&self, exponent: u32) -> Option<[u8; 16]> {
        self.index.rows.get(&exponent).map(|(md5, _)| *md5)
    }

    /// A check of recovery block `exponent`'s payload against its index
    /// digest, or `None` when the index has no digest for it.
    ///
    /// The digest is a BLAKE3 of the set ID, the recovery packet type and
    /// the exponent followed by the payload, so the payload can be fed in
    /// pieces of any size and is never held whole.
    ///
    /// It judges by the index alone. [`crate::RecoveryBlockCheck`] checks a
    /// block whichever hash its set carries.
    pub fn recovery_check(&self, exponent: u32) -> Option<Blake3RecoveryCheck> {
        let (_, expected) = self.index.rows.get(&exponent)?;
        let mut hasher = blake3_scryer_media::Hasher::new();
        hasher.update(&recovery_prefix(self.metadata.recovery_set_id, exponent));
        Some(Blake3RecoveryCheck {
            hasher,
            expected: *expected,
            fed: 0,
            size: self.metadata.slice_size,
        })
    }

    /// An incremental check of file `id` against its slice digests and its
    /// full-file and 16 KiB digests, or `None` for a file outside the index.
    ///
    /// It judges by the index alone, with none of the IFSC cross-checks of
    /// the path verification. [`crate::FileChecksumStream`] checks a file
    /// whichever hash its set carries, under those checks.
    pub fn file_check(&self, id: &FileId) -> Option<Blake3FileCheck<'_>> {
        let length = self.metadata.files.get(id)?.length;
        let digests = self.file_digests(id)?;
        let (full, prefix) = self.file_hashes(id)?;
        let slice_size = self.metadata.slice_size;
        Some(Blake3FileCheck {
            digests,
            full,
            prefix,
            length,
            slice_size,
            tree: tree_layout(slice_size),
            current: Box::default(),
            filled: 0,
            computed: Vec::with_capacity(digests.len()),
            valid: Vec::with_capacity(digests.len()),
            prefix_hasher: blake3::Hasher::new(),
            fed: 0,
            pool_hash: false,
        })
    }

    pub(super) fn verify_metadata(&self, set: &Par2FileSet) -> Result<()> {
        if !same_metadata(&self.metadata, set) {
            return Err(unavailable("source metadata changed"));
        }
        Ok(())
    }

    /// Authenticate the recovery rows a repair needs, reading them through
    /// `access`, and keep only the accepted rows on the set.
    ///
    /// The candidates are the set's recovery rows that the index has a
    /// digest for, in exponent order. A row held in memory is checked in
    /// place; any other is read with
    /// [`FileAccess::read_recovery_range_into`] in pieces of at most 1 MiB,
    /// so no row is held whole. Rows are checked until
    /// `verification.total_missing_blocks` are accepted. The accepted rows
    /// replace the set's recovery rows, keeping their data, and the
    /// verification's available count is updated; when too few verify, the
    /// verification reports the shortfall. Returns the number of rejected
    /// rows, a row that cannot be read included. The rows not checked are
    /// dropped, so a planner cannot replace an accepted row that gives a
    /// singular matrix; [`Self::plan_repair_from`] selects and plans in one
    /// step and tries further rows in that case.
    ///
    /// The repair reads each accepted row again through the same access. A
    /// row that changes between the two reads is not detected here; check
    /// each repaired file afterwards, for example with
    /// [`Self::file_check`].
    pub fn select_repair_rows_from(
        &self,
        access: &dyn FileAccess,
        set: &mut Par2FileSet,
        verification: &mut VerificationResult,
    ) -> Result<u32> {
        self.verify_metadata(set)?;
        let needed = verification.total_missing_blocks as usize;
        let mut candidates = std::mem::take(&mut set.recovery_slices);
        let mut accepted = BTreeMap::new();
        let rejected = self.authenticate_rows(access, &mut candidates, &mut accepted, needed);
        set.recovery_slices = accepted;
        verification.recovery_blocks_available = set.recovery_block_count();
        verification.refresh_repairability();
        Ok(rejected)
    }

    /// [`Self::select_repair_rows_from`] followed by
    /// [`crate::plan_repair`]. When the accepted rows give a singular
    /// matrix, the next candidate rows are authenticated one at a time and
    /// the repair planned again, until a selection inverts or no candidate is
    /// left; a selection that inverts the first time reads nothing more.
    /// Returns the plan and the number of rejected rows. On success the set
    /// holds the rows the plan may use.
    pub fn plan_repair_from(
        &self,
        access: &dyn FileAccess,
        set: &mut Par2FileSet,
        verification: &mut VerificationResult,
    ) -> Result<(RepairPlan, u32)> {
        self.verify_metadata(set)?;
        let needed = verification.total_missing_blocks as usize;
        let mut candidates = std::mem::take(&mut set.recovery_slices);
        let mut accepted = BTreeMap::new();
        let mut rejected = self.authenticate_rows(access, &mut candidates, &mut accepted, needed);
        loop {
            set.recovery_slices = accepted;
            verification.recovery_blocks_available = set.recovery_block_count();
            verification.refresh_repairability();
            match crate::plan_repair(set, verification) {
                Err(Par2Error::InsufficientRecoveryData { .. })
                    if !candidates.is_empty()
                        && matches!(
                            verification.repairable,
                            crate::Repairability::Repairable { .. }
                        ) => {}
                other => return other.map(|plan| (plan, rejected)),
            }
            accepted = std::mem::take(&mut set.recovery_slices);
            let want = accepted.len() + 1;
            rejected += self.authenticate_rows(access, &mut candidates, &mut accepted, want);
        }
    }

    /// Check candidates in exponent order, moving each that verifies into
    /// `accepted`, until `accepted` holds `want` rows or no candidate is
    /// left. Returns the number rejected, a row that cannot be read
    /// included. A candidate the index has no digest for is dropped.
    fn authenticate_rows(
        &self,
        access: &dyn FileAccess,
        candidates: &mut BTreeMap<u32, RecoverySlice>,
        accepted: &mut BTreeMap<u32, RecoverySlice>,
        want: usize,
    ) -> u32 {
        let size = self.metadata.slice_size;
        let mut buffer = Vec::new();
        let mut rejected = 0;
        while accepted.len() < want {
            let Some((exponent, slice)) = candidates.pop_first() else {
                break;
            };
            let Some(mut check) = self.recovery_check(exponent) else {
                continue;
            };
            let read = if let Some(bytes) = slice.data.as_bytes() {
                check.update(bytes);
                true
            } else {
                buffer.resize(size.min(1024 * 1024) as usize, 0);
                let mut offset = 0;
                loop {
                    if offset == size {
                        break true;
                    }
                    let take = (size - offset).min(buffer.len() as u64) as usize;
                    if access
                        .read_recovery_range_into(exponent, offset, &mut buffer[..take])
                        .is_err()
                    {
                        break false;
                    }
                    check.update(&buffer[..take]);
                    offset += take as u64;
                }
            };
            if read && check.matches() {
                accepted.insert(exponent, slice);
            } else {
                rejected += 1;
            }
        }
        rejected
    }
}

/// Recovery payload check from [`Blake3Index::recovery_check`].
pub struct Blake3RecoveryCheck {
    hasher: blake3_scryer_media::Hasher,
    expected: Digest,
    fed: u64,
    size: u64,
}

impl Blake3RecoveryCheck {
    /// Feed the next payload bytes, the bytes after the packet header and
    /// the 4-byte exponent.
    pub fn update(&mut self, payload: &[u8]) {
        self.hasher.update(payload);
        self.fed += payload.len() as u64;
    }

    /// Payload bytes fed so far.
    pub fn bytes_fed(&self) -> u64 {
        self.fed
    }

    /// Whether exactly one slice of payload was fed and it matches the index.
    pub fn matches(self) -> bool {
        self.fed == self.size && self.hasher.finalize() == self.expected
    }
}

/// Incremental check of one file from [`Blake3Index::file_check`].
///
/// Feed the file's bytes in order, in pieces of any size. Each slice is
/// judged as soon as its last byte arrives; the full-file and 16 KiB digests
/// are judged by [`finish`](Self::finish). Each byte is hashed once: the
/// full-file digest is derived from the slice digests, in the tree layout as
/// the root of the file's BLAKE3 tree and otherwise as the keyed digest of
/// the slice list, exactly as the index was made.
pub struct Blake3FileCheck<'a> {
    digests: &'a [Digest],
    full: Digest,
    prefix: Digest,
    length: u64,
    slice_size: u64,
    tree: bool,
    current: Box<blake3_scryer_media::Hasher>,
    /// Bytes of the slice `current` holds; zero before its first byte.
    filled: u64,
    computed: Vec<Digest>,
    valid: Vec<bool>,
    prefix_hasher: blake3::Hasher,
    fed: u64,
    /// See [`Blake3FileCheck::set_pool_hashing`].
    pool_hash: bool,
}

/// Outcome of [`Blake3FileCheck::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blake3FileVerdict {
    /// One verdict per described slice; a slice not fed in full is `false`.
    pub valid_slices: Vec<bool>,
    /// The first 16 KiB (the whole file when shorter) match the index.
    pub prefix_matches: bool,
    /// Exactly the described length was fed and the file matches the
    /// index's full-file digest.
    pub full_matches: bool,
}

impl Blake3FileCheck<'_> {
    /// Hash the next bytes of the file. Returns how many slices this call
    /// completed; their verdicts are the tail of
    /// [`slice_verdicts`](Self::slice_verdicts). Bytes past the described
    /// length are counted but not hashed, and fail the full-file verdict.
    pub fn update(&mut self, bytes: &[u8]) -> usize {
        let before = self.valid.len();
        let prefix_end = (16 * 1024u64).min(self.length);
        if self.fed < prefix_end {
            let take = ((prefix_end - self.fed) as usize).min(bytes.len());
            self.prefix_hasher.update(&bytes[..take]);
        }
        let inside = self.length.saturating_sub(self.fed).min(bytes.len() as u64) as usize;
        self.fed += bytes.len() as u64;
        let mut bytes = &bytes[..inside];
        let split = self.pool_hash
            && bytes.len() >= super::POOL_HASH_BYTES.saturating_mul(rayon::current_num_threads());
        if split {
            if self.filled != 0 {
                bytes = self.hash_segment(bytes, true);
            }
            bytes = self.hash_whole_slices(bytes);
        }
        while !bytes.is_empty() {
            bytes = self.hash_segment(bytes, split);
        }
        self.valid.len() - before
    }

    /// Let [`Self::update`] hash on the Rayon pool the calling thread is in.
    /// Off by default.
    ///
    /// Hashing forks onto whatever pool `update` is called from, or Rayon's
    /// global pool when it is called from no pool, so turn this on only
    /// when every `update` call is made from inside the pool that should do
    /// the work (inside its `install`, or from one of its tasks). A piece of
    /// at least [`POOL_HASH_BYTES`](crate::POOL_HASH_BYTES) per pool thread
    /// is split across the pool: the whole slices it holds side by side, a
    /// stretch within one slice as one split hash. Anything smaller stays on
    /// the calling thread. Every fork wakes the pool's idle workers, so the
    /// CPU a split costs grows with the pool's width: size the pool, and
    /// the pieces, for the work. Verdicts are the same either way.
    pub fn set_pool_hashing(&mut self, enabled: bool) {
        self.pool_hash = enabled;
    }

    /// Whether [`Self::set_pool_hashing`] is on.
    #[must_use]
    pub fn pool_hashing(&self) -> bool {
        self.pool_hash
    }

    /// Hash the front of `bytes` into the slice in progress, up to the end
    /// of that slice, and judge the slice when it completes. Returns the
    /// rest.
    fn hash_segment<'b>(&mut self, bytes: &'b [u8], split: bool) -> &'b [u8] {
        let whole_file = self.length <= self.slice_size;
        if self.filled == 0 {
            *self.current = if self.tree && !whole_file {
                blake3_scryer_media::Hasher::with_input_offset(
                    self.computed.len() as u64 * self.slice_size,
                )
            } else {
                blake3_scryer_media::Hasher::new()
            };
        }
        let start = self.computed.len() as u64 * self.slice_size;
        let slice_len = (self.length - start).min(self.slice_size);
        let take = ((slice_len - self.filled).min(bytes.len() as u64)) as usize;
        if split {
            self.current.update_rayon(&bytes[..take]);
        } else {
            self.current.update(&bytes[..take]);
        }
        self.filled += take as u64;
        if self.filled == slice_len {
            let digest = if self.tree && !whole_file {
                self.current.finalize_non_root()
            } else {
                *self.current.finalize().as_bytes()
            };
            self.push_digest(digest);
            self.filled = 0;
        }
        &bytes[take..]
    }

    fn push_digest(&mut self, digest: Digest) {
        self.valid
            .push(self.digests.get(self.computed.len()) == Some(&digest));
        self.computed.push(digest);
    }

    /// Hash the complete slices at the front of `bytes`, which starts on a
    /// slice boundary, side by side on the current pool when there are
    /// at least two. Returns the rest.
    fn hash_whole_slices<'b>(&mut self, bytes: &'b [u8]) -> &'b [u8] {
        use rayon::prelude::*;
        let first = self.computed.len() as u64;
        let mut slices = Vec::new();
        let mut at = 0usize;
        loop {
            let start = (first + slices.len() as u64) * self.slice_size;
            let len = self.length.saturating_sub(start).min(self.slice_size) as usize;
            if len == 0 || bytes.len() - at < len {
                break;
            }
            slices.push((start, &bytes[at..at + len]));
            at += len;
        }
        if slices.len() < 2 {
            return bytes;
        }
        let (length, slice_size) = (self.length, self.slice_size);
        let digests: Vec<Digest> = slices
            .par_iter()
            .map(|&(start, slice)| super::slice_value(length, slice_size, start, slice))
            .collect();
        for digest in digests {
            self.push_digest(digest);
        }
        &bytes[at..]
    }

    /// Whether the index's full-file digest is the one its slice digests
    /// imply. When it is not, the index contradicts itself and no stream can
    /// match it, so a caller checks this before feeding any bytes.
    pub fn full_digest_consistent(&self) -> bool {
        full_digest(self.length, self.slice_size, self.digests) == self.full
    }

    /// Bytes fed so far, including any past the described length.
    pub fn bytes_fed(&self) -> u64 {
        self.fed
    }

    /// Verdicts of the slices completed so far, in file order.
    pub fn slice_verdicts(&self) -> &[bool] {
        &self.valid
    }

    /// The verdicts once every byte has been fed.
    pub fn finish(self) -> Blake3FileVerdict {
        let mut valid_slices = self.valid;
        let complete = valid_slices.len() == self.digests.len();
        valid_slices.resize(self.digests.len(), false);
        let prefix_end = (16 * 1024u64).min(self.length);
        let prefix_matches =
            self.fed >= prefix_end && self.prefix_hasher.finalize().as_bytes() == &self.prefix;
        let full_matches = complete
            && self.fed == self.length
            && full_digest(self.length, self.slice_size, &self.computed) == self.full;
        Blake3FileVerdict {
            valid_slices,
            prefix_matches,
            full_matches,
        }
    }
}
