//! A creation delivered as packets instead of files.

use std::cell::RefCell;

use crate::error::{Par2Error, Result};
use crate::types::{CancellationToken, RecoveryExponent, RecoverySetId};

use super::CreateByteObserver;
use super::encode::{
    EncodeAttempt, ForwardEncoder, ForwardEncoderOptions, ForwardRecoverySink, StripePolicy,
    forward_feed_shape,
};
use super::metal::SelectedBackend;
use super::options::Par2CreatorOptions;
use super::plan::{Par2CreatePlan, default_memory_limit};
use super::run::{RecoveryTarget, encode_set, transform_policy};
use super::source::{CreationSource, FusedSourceHasher, SourceIdentities, SourceProvider};
use super::stream::{PacketKind, Par2PacketSink, critical_and_creator, recovery_headers};
use super::transform::TransformPolicy;

type Band<'a, 'd> = &'a (dyn Fn(usize, usize) -> (RecoveryExponent, u64, &'d [u8]) + Sync);

/// Encode `plan` and hand every packet of the set to `sink`, once. Nothing is
/// handed over before every source has been read and found unchanged.
pub(super) fn write_packets(
    plan: &Par2CreatePlan,
    mut sources: Vec<CreationSource>,
    identities: &SourceIdentities,
    options: &Par2CreatorOptions,
    mut backend: SelectedBackend,
    observer: Option<&dyn CreateByteObserver>,
    sink: &mut dyn Par2PacketSink,
) -> Result<()> {
    let slice_size =
        usize::try_from(plan.slice_size).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "slice size exceeds addressable memory".to_string(),
        })?;
    let emitter = Emitter {
        set_id: plan.recovery_set_id,
        slice_size,
        observer,
        cancellation: &options.cancellation,
    };
    if options.stripe == StripePolicy::SinglePass
        && plan.recovery_count > 0
        && matches!(backend, SelectedBackend::Cpu)
    {
        let shape = forward_feed_shape(
            plan.slice_size,
            plan.source_slice_count as usize,
            &plan.recovery_exponents,
            options.memory_limit.unwrap_or_else(default_memory_limit),
            options.memory_limit.is_some(),
            options.forward_kernel,
            options.stripe,
            transform_policy(plan),
        )?;
        if shape.passes == 1 && !shape.transform {
            return emit_from_encoder(plan, &sources, identities, options, &emitter, sink);
        }
    }

    // Any other pass delivers the rows in pieces, so they are gathered first.
    let mut options = options.clone();
    let mut rows = ResidentRows::plan(plan, slice_size, &mut options)?;
    encode_set(
        plan,
        &mut sources,
        identities,
        &options,
        &mut backend,
        observer,
        &mut rows,
    )?;
    let critical = settle(plan, &sources, identities)?;
    let bytes = rows.complete()?;
    emitter.emit(
        critical,
        plan.recovery_exponents.len(),
        1,
        &|row, _| {
            (
                plan.recovery_exponents[row],
                0,
                &bytes[row * slice_size..][..slice_size],
            )
        },
        sink,
    )
}

/// The packets before the recovery data, once every source is known to be
/// what was hashed.
fn settle(
    plan: &Par2CreatePlan,
    sources: &[CreationSource],
    identities: &SourceIdentities,
) -> Result<Vec<(PacketKind, Vec<u8>)>> {
    for source in sources {
        identities.verify_unchanged(source)?;
    }
    critical_and_creator(plan.slice_size, plan.recovery_set_id, sources)
}

/// One pass over whole slices holds every finished row in the encoder's own
/// buffer, which the packets are handed over from.
fn emit_from_encoder(
    plan: &Par2CreatePlan,
    sources: &[CreationSource],
    identities: &SourceIdentities,
    options: &Par2CreatorOptions,
    emitter: &Emitter<'_>,
    sink: &mut dyn Par2PacketSink,
) -> Result<()> {
    if let Some(observer) = emitter.observer {
        observer.begin_attempt()?;
    }
    let mut provider = SourceProvider::open(
        sources,
        identities,
        emitter.slice_size,
        &options.cancellation,
    )?;
    provider.read_in_order();
    let mut hasher = FusedSourceHasher::new(sources, plan.slice_size)?;
    hasher.observe_bytes(emitter.observer);
    let critical = RefCell::new(None);
    let mut before_rows = |hasher: &mut FusedSourceHasher<'_>| -> Result<()> {
        let (hashes, _) = hasher.take_hashes()?;
        let mut hashed = sources.to_vec();
        hashes.apply(&mut hashed)?;
        *critical.borrow_mut() = Some(settle(plan, &hashed, identities)?);
        Ok(())
    };
    let mut rows = EncoderRows {
        emitter,
        critical: &critical,
        sink,
    };
    let encoder = ForwardEncoder::new(emitter.slice_size, plan.recovery_exponents.clone())?;
    match encoder.encode_attempt_hooked(
        &mut provider,
        &ForwardEncoderOptions {
            memory_limit: options.memory_limit,
            cancel: Some(options.cancellation.clone()),
            progress: options.progress.clone(),
            kernel: options.forward_kernel,
            stripe: options.stripe,
            transform: TransformPolicy::Never,
            beside_hash_bytes: 0,
        },
        &mut rows,
        Some(&mut hasher),
        Some(&mut before_rows),
    )? {
        EncodeAttempt::Complete => Ok(()),
        EncodeAttempt::TransformProbeMismatch => Err(Par2Error::InvalidCreationOptions {
            reason: "a one-pass encode took the transform arm".to_string(),
        }),
    }
}

// The critical packets: set once the sources are hashed, taken when the
// recovery rows are written.
type HeldCritical = RefCell<Option<Vec<(PacketKind, Vec<u8>)>>>;

struct EncoderRows<'a, 's> {
    emitter: &'a Emitter<'a>,
    critical: &'a HeldCritical,
    sink: &'s mut dyn Par2PacketSink,
}

impl ForwardRecoverySink for EncoderRows<'_, '_> {
    fn write_recovery_chunk(
        &mut self,
        _: usize,
        _: RecoveryExponent,
        _: u64,
        _: &[u8],
    ) -> Result<()> {
        Err(out_of_order())
    }

    fn write_recovery_band<'d>(
        &mut self,
        rows: usize,
        chunks: usize,
        chunk: Band<'_, 'd>,
    ) -> Result<()> {
        let critical = self.critical.borrow_mut().take().ok_or_else(out_of_order)?;
        self.emitter.emit(critical, rows, chunks, chunk, self.sink)
    }
}

fn out_of_order() -> Par2Error {
    Par2Error::CreationValidation {
        path: "recovery packets".to_string(),
        reason: "encoder recovery chunks are out of order".to_string(),
    }
}

struct Emitter<'a> {
    set_id: RecoverySetId,
    slice_size: usize,
    observer: Option<&'a dyn CreateByteObserver>,
    cancellation: &'a CancellationToken,
}

impl Emitter<'_> {
    fn emit(
        &self,
        critical: Vec<(PacketKind, Vec<u8>)>,
        rows: usize,
        chunks: usize,
        chunk: Band<'_, '_>,
        sink: &mut dyn Par2PacketSink,
    ) -> Result<()> {
        let headers = recovery_headers(
            self.set_id,
            self.slice_size,
            rows,
            chunks,
            chunk,
            self.observer,
        )?;
        let index = match self.observer {
            Some(observer) => Some(
                observer.finish_attempt(
                    &mut critical
                        .iter()
                        .filter(|(kind, _)| *kind != PacketKind::Creator)
                        .map(|(_, bytes)| bytes.as_slice()),
                )?,
            ),
            None => None,
        };
        let mut hand_over = |kind, parts: &[&[u8]]| {
            if self.cancellation.is_cancelled() {
                return Err(Par2Error::Cancelled);
            }
            sink.packet(kind, parts)
        };
        for (kind, bytes) in &critical {
            hand_over(*kind, &[bytes])?;
        }
        for (row, header) in headers.iter().enumerate() {
            let exponent = chunk(row, 0).0.to_le_bytes();
            let mut parts: Vec<&[u8]> = Vec::with_capacity(2 + chunks);
            parts.push(header);
            parts.push(&exponent);
            parts.extend((0..chunks).map(|at| chunk(row, at).2));
            hand_over(PacketKind::Recovery, &parts)?;
        }
        if let Some(index) = &index {
            hand_over(PacketKind::Blake3Index, &[index])?;
        }
        Ok(())
    }
}

/// Every recovery row in memory, back to back.
struct ResidentRows {
    slice_size: usize,
    bytes: Vec<u8>,
    /// How much of each row has arrived.
    filled: Vec<usize>,
}

impl ResidentRows {
    /// Take the rows of `plan` out of the memory limit in `options`, or refuse
    /// the set. Nothing is allocated yet.
    fn plan(
        plan: &Par2CreatePlan,
        slice_size: usize,
        options: &mut Par2CreatorOptions,
    ) -> Result<Self> {
        let rows = plan.recovery_exponents.len();
        let limit = options.memory_limit.unwrap_or_else(default_memory_limit);
        let left = slice_size
            .checked_mul(rows)
            .and_then(|bytes| limit.checked_sub(bytes))
            .filter(|&left| {
                left > 0
                    && (options.memory_limit.is_some() || left >= plan.memory.processing_peak_bytes)
            })
            .ok_or_else(|| Par2Error::ResourceLimitExceeded {
                reason: format!(
                    "handing over {rows} recovery packets of {slice_size} bytes needs them in \
                     memory, which does not fit the {limit}-byte memory limit"
                ),
            })?;
        if options.memory_limit.is_some() {
            options.memory_limit = Some(left);
        }
        Ok(Self {
            slice_size,
            bytes: Vec::new(),
            filled: vec![0; rows],
        })
    }

    fn complete(&self) -> Result<&[u8]> {
        if self.filled.iter().any(|&filled| filled != self.slice_size) {
            return Err(out_of_order());
        }
        Ok(&self.bytes)
    }
}

impl RecoveryTarget for ResidentRows {
    fn begin(&mut self, _: &[CreationSource]) -> Result<()> {
        if self.bytes.is_empty() {
            self.bytes = vec![0; self.slice_size * self.filled.len()];
        }
        self.filled.fill(0);
        Ok(())
    }
}

impl ForwardRecoverySink for ResidentRows {
    fn write_recovery_chunk(
        &mut self,
        output_index: usize,
        _: RecoveryExponent,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let filled = self.filled.get_mut(output_index).ok_or_else(out_of_order)?;
        let end = *filled + data.len();
        if offset != *filled as u64 || end > self.slice_size {
            return Err(out_of_order());
        }
        let start = output_index * self.slice_size;
        self.bytes[start + *filled..start + end].copy_from_slice(data);
        *filled = end;
        Ok(())
    }
}
