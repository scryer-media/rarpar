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

pub(crate) struct Capture {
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
        Ok(Self {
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
        for slot in self.sources.iter().chain(&self.rows) {
            *slot.state.lock().unwrap() = State::default();
        }
        Ok(())
    }

    fn source_bytes(&self, index: usize, offset: usize, bytes: &[u8]) -> Result<()> {
        self.sources
            .get(index)
            .ok_or_else(|| unavailable("unexpected source slice"))?
            .push(offset as u64, bytes, &[])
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
        let packet = Manifest {
            metadata,
            slices,
            rows,
        }
        .encode(self.set_id)?;
        *self.pin.lock().unwrap() = Some(Blake3Pin(blake3::hash(&packet)));
        Ok(packet)
    }
}
