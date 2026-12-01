use std::sync::Mutex;

use blake3::hazmat::{HasherExt, Mode, merge_subtrees_root};

use crate::create::CreateByteObserver;
use crate::{Par2CreatePlan, RecoverySetId, Result};

use super::hashing::{SPAN_BYTES, children, subtree_cv};
use super::{
    Blake3Pin, Digest, Index, flat_name, full_digest, metadata_digest, packet_size,
    recovery_prefix, supported_slice_size, tree_layout, unavailable,
};

const PREFIX_BYTES: u64 = 16 * 1024;

#[derive(Default)]
struct State {
    consumed: u64,
    hasher: Option<Box<blake3::Hasher>>,
    digest: Option<Digest>,
    md5: Option<[u8; 16]>,
}

struct Slot {
    size: u64,
    state: Mutex<State>,
}

impl Slot {
    fn new(size: u64) -> Self {
        Self {
            size,
            state: Mutex::new(State::default()),
        }
    }

    /// Recovery rows: the BLAKE3 of `prefix` and the row payload.
    fn push(&self, offset: u64, bytes: &[u8], prefix: &[u8]) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= self.size)
            .ok_or_else(|| unavailable("digest bytes exceed their slot"))?;
        if state.consumed != offset || state.digest.is_some() {
            return Err(unavailable("digest bytes are out of order or duplicated"));
        }
        state.consumed = end;
        let hasher = state.hasher.get_or_insert_with(|| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(prefix);
            Box::new(hasher)
        });
        hasher.update(bytes);
        if end == self.size {
            state.digest = Some(*hasher.finalize().as_bytes());
            state.hasher = None;
        }
        Ok(())
    }
}

/// Chaining values of `bytes` in `SPAN_BYTES` spans, the first at file offset
/// `base`. `base` is zero or a multiple of a slice size of more than one
/// span, so each span is an aligned subtree.
fn span_cvs(bytes: &[u8], base: u64) -> Vec<Digest> {
    use rayon::prelude::*;

    let hash = |(index, span): (usize, &[u8])| {
        let mut hasher = blake3::Hasher::new();
        hasher
            .set_input_offset(base + (index * SPAN_BYTES) as u64)
            .update(span);
        hasher.finalize_non_root()
    };
    if reedsolomon_rs::threading::parallel_enabled() {
        bytes.par_chunks(SPAN_BYTES).enumerate().map(hash).collect()
    } else {
        bytes.chunks(SPAN_BYTES).enumerate().map(hash).collect()
    }
}

/// One whole slice's digest: its chaining value at file offset `position`,
/// or with `None` the BLAKE3 of the slice as its own message. Slices larger
/// than one span hash their spans on the pool.
fn whole_slice(bytes: &[u8], position: Option<u64>) -> Digest {
    if bytes.len() <= SPAN_BYTES {
        return match position {
            Some(start) => {
                let mut hasher = blake3::Hasher::new();
                hasher.set_input_offset(start).update(bytes);
                hasher.finalize_non_root()
            }
            None => *blake3::hash(bytes).as_bytes(),
        };
    }
    let cvs = span_cvs(bytes, position.unwrap_or(0));
    if position.is_some() {
        subtree_cv(&cvs)
    } else {
        let (left, right) = children(&cvs);
        *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
    }
}

#[derive(Default)]
struct FileState {
    prefix_hash: blake3::Hasher,
    prefix: Option<Digest>,
}

struct FileSlot {
    first_slice: usize,
    length: u64,
    state: Mutex<FileState>,
}

pub(crate) struct Capture {
    files: Vec<FileSlot>,
    slice_size: u64,
    /// See [`tree_layout`].
    tree: bool,
    sources: Vec<Slot>,
    rows: Vec<Slot>,
    set_id: std::sync::OnceLock<RecoverySetId>,
    first_exponent: u32,
    pin: Mutex<Option<Blake3Pin>>,
}

impl Capture {
    pub(crate) fn new(plan: &Par2CreatePlan) -> Result<Self> {
        if plan.recovery_exponents.len() != plan.recovery_count as usize {
            return Err(unavailable(
                "inconsistent recovery layout or too many parity outputs",
            ));
        }
        let capture = Self::for_layout(
            plan.slice_size,
            plan.sources.iter().map(|source| {
                (
                    source.par2_name.as_str(),
                    source.file_length,
                    source.slice_count(),
                )
            }),
            plan.source_slice_count,
            plan.first_exponent,
            plan.recovery_count,
            plan.output_paths.len(),
        )?;
        capture.set_recovery_set_id(plan.recovery_set_id);
        Ok(capture)
    }

    /// A capture for files given as `(name, length, slice count)` in encoder
    /// order, whose recovery set id is supplied later through
    /// [`Self::set_recovery_set_id`], before any recovery byte.
    pub(crate) fn for_layout<'n>(
        slice_size: u64,
        files: impl Iterator<Item = (&'n str, u64, u32)> + Clone,
        source_slice_count: u32,
        first_exponent: u32,
        recovery_count: u32,
        outputs: usize,
    ) -> Result<Self> {
        supported_slice_size(slice_size)?;
        let file_count = files.clone().count();
        packet_size(
            source_slice_count as usize,
            recovery_count as usize,
            file_count,
        )?;
        if file_count > super::verify::MAX_SOURCE_FILES {
            return Err(unavailable("at most 1024 source files are supported"));
        }
        super::hashing::validate_source_work(
            slice_size as usize,
            files.clone().map(|(_, length, _)| length),
        )?;
        if outputs > super::MAX_VOLUMES {
            return Err(unavailable(
                "inconsistent recovery layout or too many parity outputs",
            ));
        }
        let mut remaining = u64::from(source_slice_count);
        for (name, length, slices) in files.clone() {
            flat_name(name)?;
            let count = length.div_ceil(slice_size);
            if count != u64::from(slices) || count > remaining {
                return Err(unavailable("creation plan has inconsistent source slices"));
            }
            remaining -= count;
        }
        if remaining != 0 {
            return Err(unavailable("creation plan has inconsistent source slices"));
        }
        let sources = files
            .clone()
            .flat_map(|(_, length, slices)| {
                (0..slices).map(move |slice| {
                    let offset = u64::from(slice) * slice_size;
                    Slot::new((length - offset).min(slice_size))
                })
            })
            .collect();
        let rows = (0..recovery_count).map(|_| Slot::new(slice_size)).collect();
        let mut first_slice = 0;
        let files = files
            .map(|(_, length, slices)| {
                let slot = FileSlot {
                    first_slice,
                    length,
                    state: Mutex::default(),
                };
                first_slice += slices as usize;
                slot
            })
            .collect();
        Ok(Self {
            files,
            slice_size,
            tree: tree_layout(slice_size),
            sources,
            rows,
            set_id: std::sync::OnceLock::new(),
            first_exponent,
            pin: Mutex::new(None),
        })
    }

    /// Fix the recovery set id the recovery rows are hashed under. Only the
    /// first call takes effect.
    pub(crate) fn set_recovery_set_id(&self, set_id: RecoverySetId) {
        let _ = self.set_id.set(set_id);
    }

    fn set_id(&self) -> Result<RecoverySetId> {
        self.set_id
            .get()
            .copied()
            .ok_or_else(|| unavailable("recovery set id is not known yet"))
    }

    pub(crate) fn pin(&self) -> Blake3Pin {
        self.pin.lock().unwrap().expect("a committed set has a pin")
    }

    /// The file's full-file digest from its slice digests.
    fn full(&self, file: &FileSlot) -> Result<Digest> {
        let count = file.length.div_ceil(self.slice_size) as usize;
        let values = self.sources[file.first_slice..file.first_slice + count]
            .iter()
            .map(|slot| {
                slot.state
                    .lock()
                    .unwrap()
                    .digest
                    .ok_or_else(|| unavailable("incomplete full-file digest"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(full_digest(file.length, self.slice_size, &values))
    }

    fn row(&self, exponent: u32) -> Result<&Slot> {
        exponent
            .checked_sub(self.first_exponent)
            .and_then(|index| self.rows.get(index as usize))
            .ok_or_else(|| unavailable("unexpected recovery exponent"))
    }
}

impl CreateByteObserver for Capture {
    fn begin_attempt(&self) -> Result<()> {
        for file in &self.files {
            *file.state.lock().unwrap() = FileState::default();
        }
        for slot in self.sources.iter().chain(&self.rows) {
            *slot.state.lock().unwrap() = State::default();
        }
        Ok(())
    }

    /// Every slice is hashed once, independently of the others; only the
    /// 16 KiB prefix digest is a stream in file order.
    fn source_bytes(&self, index: usize, offset: usize, bytes: &[u8]) -> Result<()> {
        let slice = self
            .sources
            .get(index)
            .ok_or_else(|| unavailable("unexpected source slice"))?;
        let file = &self.files[self.files.partition_point(|file| file.first_slice <= index) - 1];
        let start = (index - file.first_slice) as u64 * self.slice_size;
        let offset = offset as u64;
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= slice.size)
            .ok_or_else(|| unavailable("digest bytes exceed their slot"))?;
        let at = start + offset;
        let prefix_len = file.length.min(PREFIX_BYTES);
        if at < prefix_len {
            let mut state = file.state.lock().unwrap();
            if state.prefix_hash.count() != at {
                return Err(unavailable("unexpected file digest offset"));
            }
            let take = (prefix_len.min(start + end) - at) as usize;
            state.prefix_hash.update(&bytes[..take]);
            if at + take as u64 == prefix_len {
                state.prefix = Some(*state.prefix_hash.finalize().as_bytes());
            }
        }
        // A slice that is the whole file is the root of its tree.
        let position = (self.tree && slice.size != file.length).then_some(start);
        let mut state = slice.state.lock().unwrap();
        if state.consumed != offset || state.digest.is_some() {
            return Err(unavailable("digest bytes are out of order or duplicated"));
        }
        state.consumed = end;
        if offset == 0 && end == slice.size {
            state.digest = Some(whole_slice(bytes, position));
            return Ok(());
        }
        let hasher = state.hasher.get_or_insert_with(|| {
            let mut hasher = blake3::Hasher::new();
            if let Some(start) = position {
                hasher.set_input_offset(start);
            }
            Box::new(hasher)
        });
        hasher.update(bytes);
        if end == slice.size {
            state.digest = Some(if position.is_some() {
                hasher.finalize_non_root()
            } else {
                *hasher.finalize().as_bytes()
            });
            state.hasher = None;
        }
        Ok(())
    }

    fn recovery_bytes(&self, exponent: u32, offset: u64, bytes: &[u8]) -> Result<()> {
        self.row(exponent)?
            .push(offset, bytes, &recovery_prefix(self.set_id()?, exponent))
    }

    fn recovery_header(&self, exponent: u32, md5: [u8; 16]) -> Result<()> {
        self.row(exponent)?.state.lock().unwrap().md5 = Some(md5);
        Ok(())
    }

    fn finish_attempt(&self, metadata_packets: &mut dyn Iterator<Item = &[u8]>) -> Result<Vec<u8>> {
        let slices = self
            .sources
            .iter()
            .map(|slot| {
                slot.state
                    .lock()
                    .unwrap()
                    .digest
                    .ok_or_else(|| unavailable("incomplete source digest"))
            })
            .collect::<Result<_>>()?;
        let rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(index, slot)| {
                let state = slot.state.lock().unwrap();
                let exponent = self.first_exponent + index as u32;
                let md5 = state
                    .md5
                    .ok_or_else(|| unavailable("missing standard recovery packet hash"))?;
                let digest = state
                    .digest
                    .ok_or_else(|| unavailable("incomplete recovery digest"))?;
                Ok((exponent, (md5, digest)))
            })
            .collect::<Result<_>>()?;
        let mut metadata_bytes = 0;
        let mut digests = std::collections::BTreeSet::new();
        for packet in metadata_packets {
            metadata_bytes += packet.len();
            if packet.len() > super::MAX_PACKET || metadata_bytes > super::MAX_CRITICAL_BYTES {
                return Err(unavailable(
                    "standard critical packets exceed BLAKE3 index metadata limits",
                ));
            }
            digests.insert(*blake3::hash(packet).as_bytes());
        }
        let metadata = metadata_digest(&digests);
        let files = self
            .files
            .iter()
            .map(|file| {
                let prefix = if file.length == 0 {
                    Some(*blake3::hash(&[]).as_bytes())
                } else {
                    file.state.lock().unwrap().prefix
                };
                Ok(super::FileDigests {
                    full: self.full(file)?,
                    prefix: prefix.ok_or_else(|| unavailable("incomplete prefix digest"))?,
                })
            })
            .collect::<Result<_>>()?;
        let packet = Index {
            files,
            metadata,
            slices,
            rows,
        }
        .encode(self.set_id()?)?;
        *self.pin.lock().unwrap() = Some(Blake3Pin(blake3::hash(&packet)));
        Ok(packet)
    }
}
