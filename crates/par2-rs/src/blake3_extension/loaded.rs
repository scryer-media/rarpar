//! The index a [`Par2FileSet`] carries from loading, and the checks that
//! use it when it still describes the set.

use std::collections::HashMap;
use std::sync::Arc;

use crate::packet::encode::encode_packet;
use crate::packet::header::{TYPE_FILE_DESC, TYPE_IFSC, TYPE_MAIN};
use crate::{FileId, Par2FileSet, SliceChecksum};

use super::{Blake3Index, Blake3IndexBuilder, PACKET_TYPE};

/// Distinct extension copies a loading set keeps. Two copies that decode
/// and differ already refuse the index, so more add nothing.
pub(crate) const MAX_LOADED_COPIES: usize = 4;

/// The longest extension body a scan keeps: the extension packet limit
/// less its header.
pub(crate) const MAX_EXTENSION_BODY: usize = super::MAX_PACKET - crate::packet::header::HEADER_SIZE;

/// Whether `packet_type` is the BLAKE3 extension's packet type.
pub(crate) fn is_extension_type(packet_type: &[u8; 16]) -> bool {
    *packet_type == PACKET_TYPE
}

/// Authenticate the extension copies a loader met against `set`, as
/// [`Blake3IndexBuilder`] does for packets offered as bytes.
///
/// The loader keeps parsed packets, so the set's Main, File Description and
/// IFSC packets are encoded again from their fields, each File Description
/// with the name bytes it carried, and the copies are wrapped in this set's
/// header. Packets written as the specification lays them out encode to the
/// bytes they were read from; any other encoding fails the extension's
/// metadata digest, and the set then has no index. `None` when there is no
/// copy or the index does not authenticate.
pub(crate) fn authenticate_loaded(
    set: &Par2FileSet,
    name_bytes: &HashMap<FileId, Vec<u8>>,
    copies: &[Vec<u8>],
) -> Option<Arc<Blake3Index>> {
    if copies.is_empty() {
        return None;
    }
    let result = (|| -> crate::Result<Blake3Index> {
        let set_id = set.recovery_set_id;
        let mut builder = Blake3IndexBuilder::new(set_id);
        let mut main = Vec::with_capacity(
            12 + 16 * (set.recovery_file_ids.len() + set.non_recovery_file_ids.len()),
        );
        main.extend_from_slice(&set.slice_size.to_le_bytes());
        main.extend_from_slice(&(set.recovery_file_ids.len() as u32).to_le_bytes());
        for id in set
            .recovery_file_ids
            .iter()
            .chain(&set.non_recovery_file_ids)
        {
            main.extend_from_slice(id.as_bytes());
        }
        builder.offer_packet(&encode_packet(TYPE_MAIN, set_id, &main)?)?;
        for id in set
            .recovery_file_ids
            .iter()
            .chain(&set.non_recovery_file_ids)
        {
            if let (Some(desc), Some(name)) = (set.files.get(id), name_bytes.get(id)) {
                let mut body = Vec::with_capacity(56 + name.len() + 3);
                body.extend_from_slice(id.as_bytes());
                body.extend_from_slice(&desc.hash_full);
                body.extend_from_slice(&desc.hash_16k);
                body.extend_from_slice(&desc.length.to_le_bytes());
                body.extend_from_slice(name);
                body.resize(body.len().next_multiple_of(4), 0);
                builder.offer_packet(&encode_packet(TYPE_FILE_DESC, set_id, &body)?)?;
            }
            if let Some(checksums) = set.slice_checksums.get(id) {
                builder.offer_packet(&encode_packet(
                    TYPE_IFSC,
                    set_id,
                    &ifsc_body(id, checksums),
                )?)?;
            }
        }
        for copy in copies {
            builder.offer_packet(&encode_packet(&PACKET_TYPE, set_id, copy)?)?;
        }
        builder.finish(set)
    })();
    match result {
        Ok(index) => Some(Arc::new(index)),
        Err(error) => {
            tracing::debug!("BLAKE3 index not used: {error}");
            None
        }
    }
}

fn ifsc_body(id: &FileId, checksums: &[SliceChecksum]) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + 20 * checksums.len());
    body.extend_from_slice(id.as_bytes());
    for checksum in checksums {
        body.extend_from_slice(&checksum.md5);
        body.extend_from_slice(&checksum.crc32.to_le_bytes());
    }
    body
}

impl Blake3Index {
    /// Whether this index still describes file `id` of `set` exactly as it
    /// was authenticated: the same set, slice size, description and IFSC
    /// entries. A set's fields are public, so a check made from the set
    /// confirms this for the one file it reads rather than trusting the
    /// load.
    pub(crate) fn describes_file(&self, set: &Par2FileSet, id: &FileId) -> bool {
        self.metadata.recovery_set_id == set.recovery_set_id
            && self.metadata.slice_size == set.slice_size
            && self
                .metadata
                .files
                .get(id)
                .is_some_and(|desc| set.files.get(id) == Some(desc))
            && self.metadata.slice_checksums.get(id) == set.slice_checksums.get(id)
    }
}

impl Par2FileSet {
    /// The set's loaded index when it still describes file `id`.
    pub(crate) fn blake3_index_for(&self, id: &FileId) -> Option<&Blake3Index> {
        self.extension
            .index
            .as_deref()
            .filter(|index| index.describes_file(self, id))
    }

    /// The authenticated BLAKE3 index this set was loaded with, while it
    /// still describes the set: the same recovery set, slice size, file
    /// lists, file descriptions and IFSC entries it was authenticated
    /// against. `None` otherwise, or when no index was loaded; the caller
    /// then uses the standard checksums.
    ///
    /// The index's own checks ([`Blake3Index::file_layout`],
    /// [`Blake3Index::positional_check`], [`Blake3Index::slice_matches`])
    /// return `None` or `false` for a file the index does not cover.
    ///
    /// Each call compares the set's file map and slice checksums with the
    /// index's, so it costs time in proportion to the set's files and
    /// slices; it does no I/O. Read it once when the set is built or
    /// changed, and keep the [`Arc`](std::sync::Arc).
    pub fn blake3_index(&self) -> Option<&std::sync::Arc<Blake3Index>> {
        self.extension.index.as_ref().filter(|index| {
            let metadata = &index.metadata;
            metadata.recovery_set_id == self.recovery_set_id
                && metadata.slice_size == self.slice_size
                && metadata.recovery_file_ids == self.recovery_file_ids
                && metadata.non_recovery_file_ids == self.non_recovery_file_ids
                && metadata.files == self.files
                && metadata.slice_checksums == self.slice_checksums
        })
    }

    /// The set's loaded index when it still names this set and slice size.
    pub(crate) fn blake3_index_for_rows(&self) -> Option<&Blake3Index> {
        self.extension.index.as_deref().filter(|index| {
            index.metadata.recovery_set_id == self.recovery_set_id
                && index.metadata.slice_size == self.slice_size
        })
    }
}

/// Bytes covered by a file's first-16-KiB digest.
const PREFIX_BYTES: u64 = 16 * 1024;

#[cfg(test)]
thread_local! {
    /// A carry budget a test sets in place of the worker's share, and the
    /// cross-checks the stream made from running checksums.
    pub(super) static TEST_CARRY: std::cell::Cell<(Option<usize>, usize)> =
        const { std::cell::Cell::new((None, 0)) };
}

/// Bytes of a slice in progress kept as bytes for its cross-check.
fn carry_limit() -> usize {
    #[cfg(test)]
    if let Some(limit) = TEST_CARRY.with(|cell| cell.get().0) {
        return limit;
    }
    crate::verify::worker_piece_bytes()
}

/// The BLAKE3 side of [`crate::FileChecksumStream`], for a file the set's
/// loaded index still describes.
///
/// It follows the default path verification
/// ([`Blake3Verifier::verify`](super::Blake3Verifier::verify)): a slice is
/// judged by its index digest, and a whole slice that fails it is checked
/// against its IFSC CRC32 and MD5 until four failed slices fail those too.
/// When the IFSC accepts a slice the index rejected, the index does not
/// describe these bytes and the path verification would refuse it: that
/// slice is valid, the index is dropped, and every later slice is judged by
/// its IFSC entry alone. To cross-check a slice whose bytes arrived over
/// several calls, the stream keeps the part fed by earlier calls, and only
/// while cross-checks may still run: as bytes while they fit one worker's
/// share of the verification budget, and past that as the slice's running
/// CRC32 and MD5, so no slice is held whole. It also keeps the first 16 KiB, so
/// that a prefix digest the index got wrong is replaced by the File
/// Description's 16 KiB MD5, as a fallback to the standard checks would do.
pub(crate) struct IndexedFileStream<'a> {
    check: super::Blake3FileCheck<'a>,
    checksums: &'a [SliceChecksum],
    length: u64,
    slice_size: u64,
    hash_16k: [u8; 16],
    /// Bytes fed within the described length.
    at: u64,
    valid: Vec<bool>,
    /// Slices that failed their index digest and their IFSC entry too.
    confirmed: usize,
    /// The IFSC accepted a slice the index rejected.
    refused: bool,
    /// The fed bytes of the slice in progress, while `keeping`.
    carry: Vec<u8>,
    /// The standard checksums of the fed bytes of the slice in progress, in
    /// place of `carry` once those bytes outgrow `carry_limit`.
    carry_state: Option<crate::SliceChecksumState>,
    carry_limit: usize,
    keeping: bool,
    prefix: Vec<u8>,
}

impl<'a> IndexedFileStream<'a> {
    /// `None` unless the set's loaded index describes file `id` as the set
    /// does and its full-file digest is the one its slice digests imply: a
    /// full path verification refuses an index that contradicts itself.
    pub(crate) fn new(
        set: &'a Par2FileSet,
        id: &FileId,
        checksums: &'a [SliceChecksum],
    ) -> Option<Self> {
        let index = set.blake3_index_for(id)?;
        let check = index.file_check(id)?;
        if !check.full_digest_consistent() {
            return None;
        }
        let desc = set.file_description(id)?;
        Some(Self {
            check,
            checksums,
            length: desc.length,
            slice_size: set.slice_size,
            hash_16k: desc.hash_16k,
            at: 0,
            valid: Vec::with_capacity(checksums.len()),
            confirmed: 0,
            refused: false,
            carry: Vec::new(),
            carry_state: None,
            carry_limit: carry_limit(),
            keeping: true,
            prefix: Vec::with_capacity(PREFIX_BYTES.min(desc.length) as usize),
        })
    }

    pub(crate) fn set_pool_hashing(&mut self, enabled: bool) {
        self.check.set_pool_hashing(enabled);
    }

    fn slice_end(&self, slice: usize) -> u64 {
        ((slice as u64 + 1) * self.slice_size).min(self.length)
    }

    /// Feed the next bytes, all within the described length.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let start = self.at;
        let end = start + bytes.len() as u64;
        let prefix_end = PREFIX_BYTES.min(self.length);
        if start < prefix_end {
            let take = (prefix_end - start).min(bytes.len() as u64) as usize;
            self.prefix.extend_from_slice(&bytes[..take]);
        }
        let first = self.valid.len();
        let mut completed = first;
        while completed < self.checksums.len() && self.slice_end(completed) <= end {
            completed += 1;
        }
        // The check is fed only while the index is trusted; once refused it
        // stays refused, so `!self.refused` below means it was fed.
        let before = self.check.slice_verdicts().len();
        if !self.refused {
            self.check.update(bytes);
        }
        for slice in first..completed {
            let indexed =
                (!self.refused).then(|| self.check.slice_verdicts()[before + slice - first]);
            let valid = match indexed {
                Some(true) => true,
                Some(false) if self.confirmed >= super::verify::CROSS_CHECK_CONFIRMATIONS => false,
                Some(false) => {
                    let accepted = self.standard_accepts(slice, start, bytes);
                    if accepted {
                        self.refused = true;
                    } else {
                        self.confirmed += 1;
                    }
                    accepted
                }
                None => self.standard_accepts(slice, start, bytes),
            };
            self.valid.push(valid);
        }
        if self.keeping
            && (self.refused || self.confirmed < super::verify::CROSS_CHECK_CONFIRMATIONS)
        {
            if completed > first {
                let boundary = (self.slice_end(completed - 1) - start) as usize;
                self.carry.clear();
                self.carry_state = None;
                self.keep(&bytes[boundary..]);
            } else {
                self.keep(bytes);
            }
        } else {
            self.keeping = false;
            self.carry = Vec::new();
            self.carry_state = None;
        }
        self.at = end;
    }

    /// Keep `bytes`, the next fed bytes of the slice in progress, for its
    /// cross-check: as bytes up to `carry_limit`, then as checksums.
    fn keep(&mut self, bytes: &[u8]) {
        if let Some(state) = &mut self.carry_state {
            state.update(bytes);
        } else if self.carry.len() + bytes.len() > self.carry_limit {
            let mut state = crate::SliceChecksumState::new();
            state.update(&self.carry);
            state.update(bytes);
            self.carry = Vec::new();
            self.carry_state = Some(state);
        } else {
            self.carry.extend_from_slice(bytes);
        }
    }

    /// Whether slice `slice`, which ends inside `bytes` (fed from `start`),
    /// matches its IFSC entry. A slice that began in an earlier call is
    /// joined to the part `carry` holds.
    fn standard_accepts(&mut self, slice: usize, start: u64, bytes: &[u8]) -> bool {
        let begin = slice as u64 * self.slice_size;
        let end = (self.slice_end(slice) - start) as usize;
        let expected = std::slice::from_ref(&self.checksums[slice]);
        if begin >= start {
            let piece = &bytes[(begin - start) as usize..end];
            return crate::verify::check_slices(&[piece], expected, self.slice_size)[0];
        }
        debug_assert!(
            self.keeping,
            "a cross-check needs the slice's earlier bytes"
        );
        if let Some(mut state) = self.carry_state.take() {
            #[cfg(test)]
            TEST_CARRY.with(|cell| cell.set((cell.get().0, cell.get().1 + 1)));
            state.update(&bytes[..end]);
            let (crc32, md5) = state.finalize(Some(self.slice_size));
            return crc32 == expected[0].crc32 && md5 == expected[0].md5;
        }
        let mut whole = std::mem::take(&mut self.carry);
        whole.extend_from_slice(&bytes[..end]);
        let accepted = crate::verify::check_slices(&[&whole], expected, self.slice_size)[0];
        whole.clear();
        self.carry = whole;
        accepted
    }

    pub(crate) fn slice_verdicts(&self) -> &[bool] {
        &self.valid
    }

    /// The slice verdicts and whether the first 16 KiB and the whole file
    /// match. `exact` is whether exactly the described length was fed.
    pub(crate) fn finish(self, exact: bool) -> (Vec<bool>, bool, bool) {
        let verdict = self.check.finish();
        let mut valid = self.valid;
        valid.resize(self.checksums.len(), false);
        let prefix_end = PREFIX_BYTES.min(self.length);
        let prefix_slices = prefix_end.div_ceil(self.slice_size) as usize;
        // Every slice over the first 16 KiB matched, yet its digest did not:
        // the index contradicts itself there.
        let prefix_wrong =
            !verdict.prefix_matches && valid[..prefix_slices].iter().all(|&valid| valid);
        let prefix = if self.refused || prefix_wrong {
            self.prefix.len() as u64 == prefix_end
                && crate::checksum::md5(&self.prefix) == self.hash_16k
        } else {
            verdict.prefix_matches
        };
        // Once the index is refused its full-file digest says nothing; every
        // byte lies in a slice that was judged.
        let full = exact
            && if self.refused {
                valid.iter().all(|&valid| valid)
            } else {
                verdict.full_matches
            };
        (valid, prefix, full)
    }
}
