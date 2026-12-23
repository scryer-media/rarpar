//! Validated PAR2 creation with deterministic packet allocation and transactional outputs.
//! Output transactions detect ordinary replacement races, but assume no other process with
//! equivalent filesystem permissions mutates their staging or backup paths.

pub mod options;
pub mod source;
pub mod volume;

mod access;
mod encode;
mod metal;
mod output;
mod plan;
mod stream;
mod transform;

pub use access::{
    CreationSourceAccess, CreationSourceId, CreationSourceSnapshot, NamedCreationSource,
};
/// The process-stable worker width, under a name that says why the repairer
/// wants it: sizing rayon's global pool on wasm (see
/// [`reedsolomon_rs::threading::ensure_pool`]). Repair has no width knob of its
/// own, and this value is already the crate's single embedder-supplied answer
/// to "how wide is the host", so both sides agree by construction.
pub(crate) use encode::configured_create_threads as configured_create_threads_for_pool;
pub use encode::{ForwardKernel, StripePolicy};
pub use options::{BlockSizing, CreationBackend, Par2CreatorOptions, RecoveryAmount, VolumeScheme};
#[cfg(windows)]
pub(crate) use output::FileIdentity;
pub use output::Par2CreateOutcome;
pub(crate) use plan::host_memory;
pub use plan::{Par2CreatePlan, Par2MemoryPlan};
pub use source::CreationSource;
pub use stream::{
    PacketKind, Par2PacketSink, Par2StreamCreator, StreamCreateOutcome, StreamCreatorOptions,
    StreamFile,
};
pub use volume::RecoveryVolumePlan;

use crate::error::{Par2Error, Result};

use self::access::{AccessSources, CreatorSources};
#[cfg(all(test, feature = "blake3"))]
pub(crate) use self::output::blake3_output_packets;
use self::output::write_outputs;
use self::plan::build_plan_with_cache;

pub(crate) trait CreateByteObserver: Sync {
    /// Discard any observations from a failed forward-encode attempt.
    fn begin_attempt(&self) -> Result<()>;

    /// Observe real, unpadded bytes from the standard content hash buffer.
    fn source_bytes(&self, source: usize, offset: usize, bytes: &[u8]) -> Result<()>;

    /// Observe recovery payload bytes before writing their slot.
    fn recovery_bytes(&self, exponent: u32, offset: u64, bytes: &[u8]) -> Result<()>;

    fn recovery_header(&self, exponent: u32, md5: [u8; 16]) -> Result<()>;

    /// Build the extension packet that every output then carries. Only the
    /// `blake3` feature writes it.
    #[cfg_attr(not(feature = "blake3"), allow(dead_code))]
    fn finish_attempt(&self, metadata_packets: &mut dyn Iterator<Item = &[u8]>) -> Result<Vec<u8>>;
}

/// High-level PAR2 creator.
#[derive(Clone)]
pub struct Par2Creator {
    options: Par2CreatorOptions,
    /// Source scan shared by this creator's `plan()` and `create()` calls, so
    /// one creation reads and hashes its inputs once rather than once per
    /// plan build. See [`self::source::SourceScanCache`] for what a reused
    /// entry still re-validates. Clones share it: a clone is the same creator
    /// over the same inputs, not a second opinion about them.
    scan: std::sync::Arc<self::source::SourceScanCache>,
    /// Where the sources come from and the names the caller chose for them.
    sources: CreatorSources,
}

impl Par2Creator {
    /// Construct a creator from explicit source and output options.
    pub fn new(options: Par2CreatorOptions) -> Self {
        Self {
            options,
            scan: std::sync::Arc::new(self::source::SourceScanCache::new()),
            sources: CreatorSources::Paths { names: None },
        }
    }

    /// Construct a creator that records `names[i]` as the name of
    /// `options.inputs[i]`, in place of that input's path below the base
    /// path.
    ///
    /// Each input is still read from its own path, which need not lie below
    /// the base path. A name is relative, with `/` (or `\`) between its
    /// parts; it goes through the same translation and limits as a name
    /// derived from a path, and the set's file and recovery set identifiers
    /// follow from it, so the outputs are the ones a set created from files
    /// laid out under those names would have. Planning refuses a name that is
    /// empty, absolute or has a `..` part, two inputs with one name, and a
    /// list whose length differs from the inputs'.
    pub fn with_source_names(options: Par2CreatorOptions, names: Vec<String>) -> Self {
        Self {
            sources: CreatorSources::Paths { names: Some(names) },
            ..Self::new(options)
        }
    }

    /// Construct a creator that reads its sources through `access` instead of
    /// opening paths: each entry of `sources` is read by its id and recorded
    /// under its name.
    ///
    /// Names follow the rules of [`Self::with_source_names`], and stand for
    /// the source in errors, in [`CreationSource::path`] and in
    /// [`Par2CreatePlan::skipped_empty`]. `options.inputs` must be empty and
    /// `options.base_path` unset; planning refuses them otherwise. The outputs
    /// are staged and published at `options.output` on the local filesystem,
    /// and are the ones a set created from local files of the same names and
    /// bytes would have. Creation cannot tell whether an output path names a
    /// file `access` reads: with `overwrite` set, keep the two apart.
    pub fn with_source_access(
        options: Par2CreatorOptions,
        access: std::sync::Arc<dyn CreationSourceAccess>,
        sources: Vec<NamedCreationSource>,
    ) -> Self {
        let (ids, names) = sources
            .into_iter()
            .map(|source| (source.id, source.name))
            .unzip();
        Self {
            sources: CreatorSources::Access(AccessSources { access, ids, names }),
            ..Self::new(options)
        }
    }

    /// Borrow the options used by this creator.
    pub fn options(&self) -> &Par2CreatorOptions {
        &self.options
    }

    /// The names given by [`Self::with_source_names`] or
    /// [`Self::with_source_access`], by input index.
    pub fn source_names(&self) -> Option<&[String]> {
        match &self.sources {
            CreatorSources::Paths { names } => names.as_deref(),
            CreatorSources::Access(sources) => Some(&sources.names),
        }
    }

    /// Validate inputs, hash sources, and allocate packets and output volumes.
    pub fn plan(&self) -> Result<Par2CreatePlan> {
        build_plan_with_cache(&self.options, &self.sources, Some(&self.scan))
    }

    /// Create the outputs described by a validated plan.
    ///
    /// Each volume is staged beside its target, checked against the layout
    /// it was written from, and published only once every volume passes.
    /// Nothing is read back and nothing is synced: callers that need the
    /// outputs on stable storage sync them (and their directory) after this
    /// returns.
    ///
    /// A cancel through [`Par2CreatorOptions::cancellation`] is honoured
    /// until publishing begins: the call returns [`Par2Error::Cancelled`]
    /// and leaves no output and no `.par2-create-` entry. A cancel after
    /// publishing has begun is not honoured: the call completes, returns
    /// `Ok` with every output installed, and the caller owns the outputs.
    /// [`create_blake3`](Self::create_blake3) follows the same rule.
    pub fn create(&self, plan: &Par2CreatePlan) -> Result<Par2CreateOutcome> {
        self.create_inner(plan, None)
    }

    /// Whether [`create_blake3`](Self::create_blake3) can write the BLAKE3
    /// index for `plan`: not a dry run, at least one recovery row, the CPU
    /// backend, and a set within the index format's limits (packet size and
    /// one million packets across the outputs). File names, file count and
    /// slice size are those standard creation accepts.
    ///
    /// Callers that embed the index by default use this to fall back to
    /// [`create`](Self::create) for a set the format does not cover. It
    /// reads no source data and writes nothing.
    #[cfg(feature = "blake3")]
    pub fn blake3_index_supported(&self, plan: &Par2CreatePlan) -> bool {
        if self.options.dry_run || plan.recovery_count == 0 {
            return false;
        }
        let Ok(slice_size) = usize::try_from(plan.slice_size) else {
            return false;
        };
        let cpu = metal::select_backend(
            self.options.backend,
            slice_size,
            plan.source_slice_count as usize,
            plan.recovery_count as usize,
            self.options.memory_limit,
        )
        .is_ok_and(|selected| metal::selected_policy(&selected) == CreationBackend::Cpu);
        cpu && Self::blake3_packets_fit(plan) && crate::blake3_extension::Capture::new(plan).is_ok()
    }

    #[cfg(feature = "blake3")]
    fn blake3_packets_fit(plan: &Par2CreatePlan) -> bool {
        self::output::blake3_output_packets(plan) <= crate::blake3_extension::MAX_PACKETS as u64
    }

    /// Create a CPU recovery set with the BLAKE3 index packet.
    ///
    /// Use the ordinary creation method for dry runs. The returned pin must
    /// be delivered to verifiers through a trusted channel.
    #[cfg(feature = "blake3")]
    pub fn create_blake3(
        &self,
        plan: &Par2CreatePlan,
    ) -> Result<(Par2CreateOutcome, crate::Blake3Pin)> {
        use crate::blake3_extension::Capture;
        if self.options.dry_run || plan.recovery_count == 0 {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "BLAKE3 index creation requires a non-dry-run plan with recovery rows"
                    .into(),
            });
        }
        // Refused here, before any source is read, rather than once the
        // recovery data is encoded.
        if !Self::blake3_packets_fit(plan) {
            return Err(Par2Error::ResourceLimitExceeded {
                reason: "BLAKE3 index output exceeds one million packets".into(),
            });
        }
        let capture = Capture::new(plan)?;
        let outcome = self.create_inner(plan, Some(&capture))?;
        Ok((outcome, capture.pin()))
    }

    fn create_inner(
        &self,
        plan: &Par2CreatePlan,
        observer: Option<&dyn CreateByteObserver>,
    ) -> Result<Par2CreateOutcome> {
        if self.options.cancellation.is_cancelled() {
            return Err(Par2Error::Cancelled);
        }
        // No-op on native (rayon's default sizing is already right). On
        // `wasm32-wasip1-threads` this is what actually gives the banded
        // accumulation and parallel source hashing a pool wider than one
        // worker — the guest cannot read the
        // host core count, so the width comes from the same process-stable
        // value the band shape uses. Placed on the execution entry point, never
        // on `plan()`, so plan-only callers still never spawn a pool.
        reedsolomon_rs::threading::ensure_pool(self::encode::configured_create_threads);
        plan.validate_integrity()?;
        self::plan::validate_output_targets(
            &plan.output_paths,
            &plan.sources,
            self.options.overwrite,
        )?;
        // Rebuilt from the current inputs, exactly as before: every path is
        // resolved and stat'ed again and every derived quantity recomputed.
        // What the memo removes is the second READ of bytes whose fingerprint
        // has not moved since `plan()` produced them.
        // The identity scan's snapshots come back with it: every later
        // open of a source for its bytes is checked against them.
        let (canonical, identities) =
            self::plan::build_plan_with_identities(&self.options, &self.sources, Some(&self.scan))?;
        if plan != &canonical {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "creation plan differs from creator options or current inputs".to_string(),
            });
        }
        let slice_size =
            usize::try_from(plan.slice_size).map_err(|_| Par2Error::ResourceLimitExceeded {
                reason: "slice size exceeds addressable memory".to_string(),
            })?;
        let selected = metal::select_backend(
            self.options.backend,
            slice_size,
            plan.source_slice_count as usize,
            plan.recovery_count as usize,
            self.options.memory_limit,
        )?;
        let selected_backend = metal::selected_policy(&selected);
        if observer.is_some() && selected_backend != CreationBackend::Cpu {
            return Err(Par2Error::InvalidCreationOptions {
                reason: "BLAKE3 index creation requires the CPU backend".into(),
            });
        }
        if self.options.dry_run {
            return Ok(Par2CreateOutcome {
                recovery_set_id: plan.recovery_set_id,
                main_path: plan.main_path.clone(),
                volume_paths: plan.volume_paths.clone(),
                output_paths: plan.output_paths.clone(),
                source_slice_count: plan.source_slice_count,
                recovery_count: plan.recovery_count,
                bytes_written: 0,
                dry_run: true,
                requested_backend: self.options.backend,
                selected_backend,
            });
        }

        write_outputs(
            plan,
            canonical.sources,
            &identities,
            &self.options,
            selected,
            observer,
        )
    }
}
