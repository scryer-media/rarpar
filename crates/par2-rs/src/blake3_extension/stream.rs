//! The BLAKE3 index of a one-file set whose bytes arrive once, in order.

use std::collections::BTreeSet;

use crate::{RecoverySetId, Result};

use super::{
    Blake3Pin, Digest, FileDigests, Index, MAX_CRITICAL_BYTES, MAX_PACKET, full_digest,
    metadata_digest, packet_size, recovery_prefix, supported_slice_size, tree_layout, unavailable,
};

const PREFIX_BYTES: u64 = 16 * 1024;

/// Builds the BLAKE3 index packet for a set of one file from the file's
/// bytes as they stream by, for callers that assemble a PAR2 set without
/// [`Par2Creator`](crate::Par2Creator).
/// [`Par2StreamCreator`](crate::Par2StreamCreator) builds the same packet
/// itself, for sets of any number of files, when its options ask for it.
///
/// Feed every byte of the file to [`update`](Self::update) in order, then
/// call [`finish`](Self::finish) with the set's critical packets and
/// recovery rows. The packet is the one
/// [`Par2Creator::create_blake3`](crate::Par2Creator::create_blake3) writes
/// for the same file, slice size and recovery rows.
pub struct Blake3IndexStream {
    slice_size: u64,
    /// See [`tree_layout`].
    tree: bool,
    slices: Vec<Digest>,
    current: Box<blake3_scryer_media::Hasher>,
    /// Bytes of the slice `current` holds; zero before its first byte.
    filled: u64,
    prefix: blake3::Hasher,
    len: u64,
}

impl Blake3IndexStream {
    /// A stream for slices of `slice_size` bytes. Fails when the index does
    /// not cover that slice size.
    pub fn new(slice_size: u64) -> Result<Self> {
        supported_slice_size(slice_size)?;
        Ok(Self {
            slice_size,
            tree: tree_layout(slice_size),
            slices: Vec::new(),
            current: Box::default(),
            filled: 0,
            prefix: blake3::Hasher::new(),
            len: 0,
        })
    }

    /// Hash the next bytes of the file.
    pub fn update(&mut self, mut bytes: &[u8]) {
        if self.len < PREFIX_BYTES {
            let take = ((PREFIX_BYTES - self.len) as usize).min(bytes.len());
            self.prefix.update(&bytes[..take]);
        }
        self.len += bytes.len() as u64;
        while !bytes.is_empty() {
            if self.filled == self.slice_size {
                // More bytes follow, so this slice is not the whole file.
                self.close(false);
            }
            if self.filled == 0 {
                *self.current = if self.tree {
                    blake3_scryer_media::Hasher::with_input_offset(
                        self.slices.len() as u64 * self.slice_size,
                    )
                } else {
                    blake3_scryer_media::Hasher::new()
                };
            }
            let take = ((self.slice_size - self.filled).min(bytes.len() as u64)) as usize;
            self.current.update(&bytes[..take]);
            self.filled += take as u64;
            bytes = &bytes[take..];
        }
    }

    /// Record the slice in `current`. A slice that is the whole file is the
    /// root of its tree; any other tree slice is a node of it.
    fn close(&mut self, whole_file: bool) {
        let digest = if self.tree && !whole_file {
            self.current.finalize_non_root()
        } else {
            *self.current.finalize().as_bytes()
        };
        self.slices.push(digest);
        self.filled = 0;
    }

    /// The index packet of the finished file, and its pin: the BLAKE3 of the
    /// complete packet, which [`Blake3Index::pin`](super::Blake3Index::pin)
    /// reports when the set is opened.
    ///
    /// `critical` is every complete critical packet of the set (main, file
    /// description, slice checksums). `rows` gives, per recovery block, its
    /// exponent, the MD5 in its recovery packet header and its data.
    pub fn finish<'a>(
        mut self,
        set_id: RecoverySetId,
        critical: impl IntoIterator<Item = &'a [u8]>,
        rows: impl IntoIterator<Item = (u32, [u8; 16], &'a [u8])>,
    ) -> Result<(Vec<u8>, Blake3Pin)> {
        if self.filled != 0 {
            let whole_file = self.slices.is_empty();
            self.close(whole_file);
        }
        super::hashing::validate_source_work(self.slice_size as usize, std::iter::once(self.len))?;
        let row = |(exponent, md5, data): (u32, [u8; 16], &[u8])| {
            let mut hasher = blake3_scryer_media::Hasher::new();
            hasher.update(&recovery_prefix(set_id, exponent));
            hasher.update(data);
            (exponent, (md5, *hasher.finalize().as_bytes()))
        };
        // Rows are independent messages: hash them across the current pool.
        let rows: Vec<_> = rows.into_iter().collect();
        let rows: std::collections::BTreeMap<_, _> =
            if rows.len() > 1 && reedsolomon_rs::threading::parallel_enabled() {
                use rayon::prelude::*;
                rows.into_par_iter().map(row).collect()
            } else {
                rows.into_iter().map(row).collect()
            };
        packet_size(self.slices.len(), rows.len(), 1)?;
        let mut metadata_bytes = 0;
        let mut digests = BTreeSet::new();
        for packet in critical {
            metadata_bytes += packet.len();
            if packet.len() > MAX_PACKET || metadata_bytes > MAX_CRITICAL_BYTES {
                return Err(unavailable(
                    "standard critical packets exceed BLAKE3 index metadata limits",
                ));
            }
            digests.insert(*blake3::hash(packet).as_bytes());
        }
        let packet = Index {
            files: vec![FileDigests {
                full: full_digest(self.len, self.slice_size, &self.slices),
                prefix: *self.prefix.finalize().as_bytes(),
            }],
            metadata: metadata_digest(&digests),
            slices: self.slices,
            rows,
        }
        .encode(set_id)?;
        let pin = Blake3Pin(blake3::hash(&packet));
        Ok((packet, pin))
    }
}
