use std::sync::Mutex;

use crate::create::CreateByteObserver;
use crate::{Par2CreatePlan, RecoverySetId, Result};

use super::{
    Blake3Pin, Digest, Manifest, flat_name, metadata_digest, packet_size, recovery_prefix,
    supported_slice_size, unavailable,
};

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
        if offset == 0 && end == self.size && prefix.is_empty() {
            state.digest = Some(*blake3::hash(bytes).as_bytes());
        } else {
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
        }
        Ok(())
    }
}

#[derive(Default)]
struct FileState {
    hash: blake3::Hasher,
    prefix: Option<Digest>,
    full: Option<Digest>,
}

struct FileSlot {
    first_slice: usize,
    length: u64,
    state: Mutex<FileState>,
}

pub(crate) struct Capture {
    files: Vec<FileSlot>,
    slice_size: u64,
    sources: Vec<Slot>,
    rows: Vec<Slot>,
    set_id: RecoverySetId,
    first_exponent: u32,
    pin: Mutex<Option<Blake3Pin>>,
}

impl Capture {
    pub(crate) fn new(plan: &Par2CreatePlan) -> Result<Self> {
        supported_slice_size(plan.slice_size)?;
        packet_size(
            plan.source_slice_count as usize,
            plan.recovery_count as usize,
            plan.sources.len(),
        )?;
        if plan.sources.len() > super::verify::MAX_SOURCE_FILES {
            return Err(unavailable("at most 1024 source files are supported"));
        }
        super::hashing::validate_source_work(
            plan.slice_size as usize,
            plan.sources.iter().map(|source| source.file_length),
        )?;
        if plan.output_paths.len() > super::MAX_VOLUMES
            || plan.recovery_exponents.len() != plan.recovery_count as usize
        {
            return Err(unavailable(
                "inconsistent recovery layout or too many parity outputs",
            ));
        }
        let mut remaining = u64::from(plan.source_slice_count);
        for source in &plan.sources {
            flat_name(&source.par2_name)?;
            let count = source.file_length.div_ceil(plan.slice_size);
            if count != u64::from(source.slice_count()) || count > remaining {
                return Err(unavailable("creation plan has inconsistent source slices"));
            }
            remaining -= count;
        }
        if remaining != 0 {
            return Err(unavailable("creation plan has inconsistent source slices"));
        }
        let sources = plan
            .sources
            .iter()
            .flat_map(|source| {
                (0..source.slice_count()).map(|slice| {
                    let offset = u64::from(slice) * plan.slice_size;
                    Slot::new((source.file_length - offset).min(plan.slice_size))
                })
            })
            .collect();
        let rows = plan
            .recovery_exponents
            .iter()
            .map(|_| Slot::new(plan.slice_size))
            .collect();
        let mut first_slice = 0;
        let files = plan
            .sources
            .iter()
            .map(|source| {
                let slot = FileSlot {
                    first_slice,
                    length: source.file_length,
                    state: Mutex::default(),
                };
                first_slice += source.slice_count() as usize;
                slot
            })
            .collect();
        Ok(Self {
            files,
            slice_size: plan.slice_size,
            sources,
            rows,
            set_id: plan.recovery_set_id,
            first_exponent: plan.first_exponent,
            pin: Mutex::new(None),
        })
    }

    pub(crate) fn pin(&self) -> Blake3Pin {
        self.pin
            .lock()
            .unwrap()
            .expect("a committed experimental set has a pin")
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

    fn source_bytes(&self, index: usize, offset: usize, bytes: &[u8]) -> Result<()> {
        let slice = self
            .sources
            .get(index)
            .ok_or_else(|| unavailable("unexpected source slice"))?;
        let file = &self.files[self.files.partition_point(|file| file.first_slice <= index) - 1];
        let mut state = file.state.lock().unwrap();
        let at = (index - file.first_slice) as u64 * self.slice_size + offset as u64;
        if state.hash.count() != at || bytes.len() as u64 > file.length - at {
            return Err(unavailable("unexpected file digest offset"));
        }
        let end = at + bytes.len() as u64;
        let prefix_len = file.length.min(16384);
        let mut tail = bytes;
        if at < prefix_len && prefix_len <= end {
            let (head, rest) = bytes.split_at((prefix_len - at) as usize);
            state.hash.update(head);
            state.prefix = Some(*state.hash.finalize().as_bytes());
            tail = rest;
        }
        if index != file.first_slice {
            // Different BLAKE3 messages use different chunk counters. Feed both
            // from the borrowed window while it is hot; keep small calls local.
            let hash = &mut state.hash;
            let update_file = || {
                hash.update(tail);
            };
            let update_slice = || slice.push(offset as u64, bytes, &[]);
            if bytes.len() >= 256 * 1024 && reedsolomon_rs::threading::parallel_enabled() {
                rayon::join(update_file, update_slice).1?;
            } else {
                let mut update_file = update_file;
                update_file();
                update_slice()?;
            }
        } else {
            state.hash.update(tail);
        }
        // Prefix, first slice and whole file start at chunk counter zero.
        // Finalize once at each distinct boundary without refeeding those bytes.
        let first_slice_done = index == file.first_slice && end == slice.size;
        if first_slice_done || end == file.length {
            let digest = if end == prefix_len {
                state
                    .prefix
                    .unwrap_or_else(|| *state.hash.finalize().as_bytes())
            } else {
                *state.hash.finalize().as_bytes()
            };
            if first_slice_done {
                slice.state.lock().unwrap().digest = Some(digest);
            }
            if end == file.length {
                state.full = Some(digest);
            }
        }
        Ok(())
    }

    fn recovery_bytes(&self, exponent: u32, offset: u64, bytes: &[u8]) -> Result<()> {
        self.row(exponent)?
            .push(offset, bytes, &recovery_prefix(self.set_id, exponent))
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
                    "standard critical packets exceed experimental metadata limits",
                ));
            }
            digests.insert(*blake3::hash(packet).as_bytes());
        }
        let metadata = metadata_digest(&digests);
        let files = self
            .files
            .iter()
            .map(|file| {
                let state = file.state.lock().unwrap();
                if file.length == 0 {
                    let empty = *state.hash.finalize().as_bytes();
                    return Ok(super::FileDigests {
                        full: empty,
                        prefix: empty,
                    });
                }
                Ok(super::FileDigests {
                    full: state
                        .full
                        .ok_or_else(|| unavailable("incomplete full-file digest"))?,
                    prefix: state
                        .prefix
                        .ok_or_else(|| unavailable("incomplete prefix digest"))?,
                })
            })
            .collect::<Result<_>>()?;
        let packet = Manifest {
            files,
            metadata,
            slices,
            rows,
        }
        .encode(self.set_id)?;
        *self.pin.lock().unwrap() = Some(Blake3Pin(blake3::hash(&packet)));
        Ok(packet)
    }
}
