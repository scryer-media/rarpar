//! The read of the sources and the arithmetic of one creation, for whatever
//! its recovery rows are delivered to.

use crate::error::{Par2Error, Result};

use super::CreateByteObserver;
use super::encode::{
    EncodeAttempt, ForwardEncoder, ForwardEncoderOptions, ForwardRecoverySink, plan_creation_feed,
};
use super::metal::SelectedBackend;
use super::options::Par2CreatorOptions;
use super::plan::Par2CreatePlan;
use super::source::{
    CreationSource, FusedSourceHasher, SourceIdentities, SourceProvider, hash_identified_sources,
    hydrate_source_hashes,
};
use super::transform::TransformPolicy;

/// Where the recovery rows of a set go.
pub(super) trait RecoveryTarget: ForwardRecoverySink {
    /// Get ready for every recovery row, from its first byte. `sources` carry
    /// their content hashes only when those were read ahead of the encode.
    /// Called again when the encode starts over.
    fn begin(&mut self, sources: &[CreationSource]) -> Result<()>;
}

/// The transform policy of a creation of `plan`: a transform reads every
/// slice more than once, so sources that can be read only once rule it out.
pub(super) fn transform_policy(plan: &Par2CreatePlan) -> TransformPolicy {
    if plan.forward_prefix_bytes.is_some() {
        TransformPolicy::Never
    } else {
        super::transform::policy_from_env()
    }
}

/// Encode the recovery rows of `plan` into `target` and complete `sources`
/// with their content hashes, having checked that no source changed.
///
/// Returns whether the hashes became known only after `target` began.
pub(super) fn encode_set<T: RecoveryTarget>(
    plan: &Par2CreatePlan,
    sources: &mut [CreationSource],
    identities: &SourceIdentities,
    options: &Par2CreatorOptions,
    backend: &mut SelectedBackend,
    observer: Option<&dyn CreateByteObserver>,
    target: &mut T,
) -> Result<bool> {
    let slice_size =
        usize::try_from(plan.slice_size).map_err(|_| Par2Error::ResourceLimitExceeded {
            reason: "slice size exceeds addressable memory".to_string(),
        })?;
    // The transform arm checks its own arithmetic against the dense definition
    // once per band (see `super::transform`). A disagreement is not something
    // the written rows can be repaired from — the bytes already written are
    // the suspect ones — so the target starts over and the create runs
    // again with the arm switched off. It can happen at most once.
    let mut transform_policy = transform_policy(plan);
    let mut hydrated = false;
    loop {
        // The plan's sources carry their identity but not their content hashes
        // (see `CreationSource`). Dense single-stripe feeds can hash directly.
        // Transform feeds use a file-parallel hashing sweep that also fills
        // their first band (see `SourceProvider::hash_during_first_band`).
        // Other feeds need a separate file-order scan.
        let feed = if plan.recovery_count > 0 && matches!(backend, SelectedBackend::Cpu) {
            Some(plan_creation_feed(
                plan.slice_size,
                plan.source_slice_count as usize,
                &plan.recovery_exponents,
                sources.len(),
                options
                    .memory_limit
                    .unwrap_or_else(super::plan::default_memory_limit),
                options.memory_limit.is_some(),
                options.forward_kernel,
                options.stripe,
                transform_policy,
            )?)
        } else {
            None
        };
        let beside = feed.and_then(|feed| feed.beside);
        let feed = feed.map(|feed| feed.shape);
        let fuse_source_hashing = feed.is_some_and(|feed| !feed.transform && feed.passes == 1);
        // Planning admitted such a set for one pass only; every other shape
        // reads the sources more than once.
        if plan.forward_prefix_bytes.is_some() && plan.recovery_count > 0 && !fuse_source_hashing {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "a forward source is read once, and the set does not fit one pass"
                    .to_string(),
            });
        }
        let hash_during_first_band = !hydrated && feed.is_some_and(|feed| feed.transform);
        // A stripe-major dense encode cannot feed the ordered file digests, so
        // the file-order hashing read runs on its own thread beside it, as
        // the reference runs its reader and hasher beside the compute
        // threads (one compute thread at `-t1`), rather than before it. Its
        // read windows come out of the memory limit (see `plan_creation_feed`).
        // Under `ReadStrategy::Sequential` the hashing read runs first, on its
        // own, so one read of a file is in flight at a time.
        let hash_beside = beside
            .filter(|_| !hydrated && options.read_strategy != crate::ReadStrategy::Sequential);
        if let Some(observer) = observer {
            observer.begin_attempt()?;
        }
        if !fuse_source_hashing && !hash_during_first_band && hash_beside.is_none() && !hydrated {
            hydrate_source_hashes(
                sources,
                identities,
                plan.slice_size,
                &options.cancellation,
                observer,
            )?;
            hydrated = true;
        }
        if plan.recovery_count == 0 {
            // No provider reads them again, so nothing else would find a
            // source that changed under the hashing read.
            for source in &*sources {
                identities.verify_unchanged(source)?;
            }
            target.begin(sources)?;
            return Ok(false);
        }
        target.begin(sources)?;

        let mut provider =
            SourceProvider::open(sources, identities, slice_size, &options.cancellation)?;
        if fuse_source_hashing {
            provider.read_in_order();
        }
        if hash_during_first_band {
            provider.hash_during_first_band(observer);
        }
        let (attempt, fused) = match backend {
            SelectedBackend::Cpu => {
                let encoder = ForwardEncoder::new(slice_size, plan.recovery_exponents.clone())?;
                let encoder_options = ForwardEncoderOptions {
                    memory_limit: options.memory_limit,
                    cancel: Some(options.cancellation.clone()),
                    progress: options.progress.clone(),
                    kernel: options.forward_kernel,
                    stripe: options.stripe,
                    transform: transform_policy,
                    beside_hash_bytes: hash_beside
                        .map_or(0, super::source::HashReads::window_bytes),
                };
                if fuse_source_hashing {
                    let mut hasher = FusedSourceHasher::new(sources, plan.slice_size)?;
                    hasher.observe_bytes(observer);
                    let attempt = encoder.encode_attempt(
                        &mut provider,
                        &encoder_options,
                        target,
                        Some(&mut hasher),
                    )?;
                    match attempt {
                        EncodeAttempt::Complete => (attempt, Some(hasher.finish()?)),
                        EncodeAttempt::TransformProbeMismatch => (attempt, None),
                    }
                } else {
                    let mut encode =
                        || encoder.encode_attempt(&mut provider, &encoder_options, target, None);
                    if let Some(reads) = hash_beside {
                        // A scoped OS thread rather than `rayon::join`:
                        // with a one-thread pool the join would run the
                        // two halves one after the other.
                        let sources = &*sources;
                        let (attempt, hashes) = std::thread::scope(|scope| {
                            let hashing = scope.spawn(|| {
                                hash_identified_sources(
                                    sources,
                                    identities,
                                    plan.slice_size,
                                    reads,
                                    &options.cancellation,
                                    observer,
                                )
                            });
                            let attempt = encode();
                            let hashes = hashing
                                .join()
                                .unwrap_or_else(|payload| std::panic::resume_unwind(payload));
                            (attempt, hashes)
                        });
                        (attempt?, Some(hashes?))
                    } else {
                        (encode()?, None)
                    }
                }
            }
            #[cfg(all(feature = "metal", target_os = "macos", target_arch = "aarch64"))]
            SelectedBackend::Metal(state) => {
                state.encode(
                    &mut provider,
                    &plan.recovery_exponents,
                    slice_size,
                    &options.cancellation,
                    options.progress.clone(),
                    target,
                )?;
                (EncodeAttempt::Complete, None)
            }
        };
        if attempt == EncodeAttempt::TransformProbeMismatch {
            tracing::warn!(
                "PAR2 transform recovery arithmetic disagreed with the dense definition; \
                 recreating the recovery volumes from the dense encoder"
            );
            transform_policy = TransformPolicy::Never;
            if observer.is_some() {
                hydrated = false;
            }
            continue;
        }
        provider.verify_unchanged()?;
        if let Some(fused) = fused.or_else(|| provider.take_content_hashes()) {
            drop(provider);
            fused.apply(sources)?;
            return Ok(true);
        }
        drop(provider);
        // The first-band sweep was asked for but the encode did not
        // take the transform arm it was planned against; read the
        // hashes now rather than write placeholder packets.
        if hash_during_first_band {
            hydrate_source_hashes(
                sources,
                identities,
                plan.slice_size,
                &options.cancellation,
                observer,
            )?;
        }
        return Ok(hash_during_first_band);
    }
}
